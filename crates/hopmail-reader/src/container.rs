//! The container, version 1 and suite 1: `docs/storage/container.md`, check by check.
//!
//! A whole file is held in memory. Its plaintext leaves [`open()`] only once every tag has verified,
//! the last segment as the last (STO.3), and the body's own hash matches (STO.9).

use std::io::Read;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use hkdf::Hkdf;
use ruzstd::decoding::StreamingDecoder;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cbor::{self, Fields};
use crate::key::{Secret, sha256};
use crate::{Hash, Id};

const MAGIC: [u8; 8] = *b"\x89HOP\r\n\x1a\n";
pub const HEADER: usize = 96;
pub const TRAILER: usize = 32;
pub const TAG: usize = 16;
const SEGMENT: usize = 65_536;
const SEALED: usize = SEGMENT + TAG;
const MAX_METADATA: usize = 1 << 20;
const MAX_BODY: u64 = 1 << 30;
const MAX_RATIO: u64 = 1024;
const MAX_WINDOW: u64 = 8 << 20;
/// What the padding fills at least, so that the smallest file has 4096 bytes.
const MIN_PLAIN: u64 = 3952;

/// The most bytes a container has: the largest metadata and body, padded, with every tag.
pub const MAX_FILE: u64 = (MAX_BODY + MAX_METADATA as u64) / 8 * 9;

/// What a file is for. Its number is part of its key (KEY.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs, reason = "named as the page names them")]
pub enum Purpose {
    Object = 1,
    Journal = 2,
    Keyring = 3,
    Recovery = 4,
    Checkpoint = 7,
}

/// Where a file was found, which has to be where it belongs.
pub struct Place {
    /// What files there are for.
    pub purpose: Purpose,
    /// Whose files those are.
    pub account: Id,
    /// The file's id, if its name is one.
    pub id: Option<Id>,
}

/// What's wrong with a file.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Fault {
    /// It doesn't start as containers do.
    #[error("isn't a hopmail container")]
    Magic,
    /// It's shorter than any container.
    #[error("is cut short")]
    Short,
    /// Another version's.
    #[error("says it's container version {0}, which this reader doesn't know")]
    Version(u16),
    /// Sealed in another way.
    #[error("says it's sealed with suite {0}, which this reader doesn't know")]
    Suite(u16),
    /// A header field has a value that files of this kind don't have.
    #[error("has a header that files of its kind don't have: {0}")]
    Header(&'static str),
    /// There's no such key.
    #[error("needs key {}, which isn't there", hex::encode(.0))]
    Key(Id),
    /// The key belongs to another account.
    #[error("is sealed with a key of account {}", hex::encode(.0))]
    Account(Id),
    /// The commitment isn't the one this key and header give.
    #[error("has a damaged header: its key commitment doesn't match")]
    Commitment,
    /// A segment's tag doesn't verify.
    #[error("is damaged in segment {0}")]
    Segment(u32),
    /// What's there is sound, but the last segment isn't the last one.
    #[error("is cut short after segment {0}")]
    Cut(u32),
    /// The metadata isn't what the schema says.
    #[error("has metadata that {0}")]
    Metadata(&'static str),
    /// Zeros, and how many, are all the padding may be.
    #[error("has padding that isn't as it has to be")]
    Padding,
    /// The SHA-256 at the end is another's.
    #[error("doesn't match its trailer")]
    Trailer,
    /// The body can't be decompressed, or not within the limits.
    #[error("has a body that can't be decompressed: {0}")]
    Compression(&'static str),
    /// The body isn't the one that was stored.
    #[error("has a body that doesn't match its hash")]
    Body,
}

impl Fault {
    /// The fault of this file, and whether its trailer tells it from a file that's merely unknown.
    /// Another version might have no trailer, so nothing is said of that.
    pub(crate) fn explain(&self, file: &[u8]) -> String {
        let unknown = matches!(self, Self::Suite(_) | Self::Header(_) | Self::Key(_));
        if unknown && !trailer(file) {
            format!("{self}; it's damaged, as it doesn't match its trailer")
        } else {
            self.to_string()
        }
    }
}

/// Whether a file ends with the SHA-256 of what's before it.
pub fn trailer(file: &[u8]) -> bool {
    file.split_last_chunk::<TRAILER>()
        .is_some_and(|(before, sum)| sha256(before) == *sum)
}

/// The plain start of a file.
pub struct Header {
    /// The first 64 bytes, which the key is derived from.
    bound: [u8; 64],
    /// The id of the key it's sealed with.
    pub key: Id,
    /// What the journal calls the file by (JRN.7).
    pub commitment: Hash,
}

impl Header {
    /// Checks the magic, the version and every value there's a rule for.
    pub fn read(file: &[u8], purpose: Purpose) -> Result<Self, Fault> {
        let start = &file[..file.len().min(MAGIC.len())];
        if start != &MAGIC[..start.len()] {
            return Err(Fault::Magic);
        }
        let header: &[u8; HEADER] = file.first_chunk().ok_or(Fault::Short)?;
        let u16_at = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
        match u16_at(8) {
            1 => {}
            other => return Err(Fault::Version(other)),
        }
        match u16_at(10) {
            1 => {}
            other => return Err(Fault::Suite(other)),
        }
        let size = if purpose == Purpose::Journal { 0 } else { 16 };
        if header[12] != size {
            return Err(Fault::Header("the segment size"));
        }
        if header[13] != purpose as u8 {
            return Err(Fault::Header("the purpose"));
        }
        if u16_at(14) != 0 {
            return Err(Fault::Header("the number of recipients"));
        }
        let (bound, commitment) = header.split_at(64);
        let mut out = Self {
            bound: [0; 64],
            key: Id::default(),
            commitment: Hash::default(),
        };
        out.bound.copy_from_slice(bound);
        out.key.copy_from_slice(&bound[16..32]);
        out.commitment.copy_from_slice(commitment);
        Ok(out)
    }

    /// The key that seals this file, if `key` is the one it's derived from.
    pub(crate) fn seal(&self, key: &Secret) -> Result<Seal, Fault> {
        let mut info = Vec::with_capacity(19 + 64 + 32);
        info.extend_from_slice(b"hopmail container 1");
        info.extend_from_slice(&self.bound);
        // Suite 1 has no recipients, so it's the hash of nothing.
        info.extend_from_slice(&sha256(&[]));
        let mut okm = Zeroizing::new([0; 64]);
        Hkdf::<Sha256>::new(Some(&self.bound[32..]), key.as_slice())
            .expand(&info, okm.as_mut_slice())
            .expect("64 bytes are fewer than HKDF gives");
        let (seal, commitment) = okm.split_at(32);
        if !bool::from(commitment.ct_eq(&self.commitment)) {
            return Err(Fault::Commitment);
        }
        let cipher = Aes256Gcm::new_from_slice(seal).expect("the key has 32 bytes");
        Ok(Seal(cipher))
    }
}

/// A file's own key.
pub struct Seal(Aes256Gcm);

impl Seal {
    /// Segment or frame `i`, if its tag verifies.
    pub fn open(&self, i: u32, last: bool, sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0; 12];
        nonce[7..11].copy_from_slice(&i.to_be_bytes());
        nonce[11] = u8::from(last);
        let payload = Payload { msg: sealed, aad };
        self.0.decrypt(&nonce.into(), payload).ok()
    }
}

/// What a file's metadata says.
#[derive(Clone, Debug)]
pub struct Meta {
    /// This file.
    pub id: Id,
    /// Whose it is.
    pub account: Id,
    /// What the body is, by the schema's number.
    pub kind: u64,
    /// When it was received or made, in milliseconds since 1970.
    pub time: i64,
    /// Which writing of a keyring or recovery file it is.
    pub generation: Option<u64>,
    /// A checkpoint's commit number, chain hash and oldest complete commit.
    pub checkpoint: Option<(u64, Hash, u64)>,
    /// Fields the schema doesn't number. They're kept and ignored.
    pub unknown: Vec<u64>,
    compressed: bool,
    stored: u64,
    original: u64,
    hash: Hash,
}

/// A file that opened.
#[derive(Clone, Debug)]
pub struct Opened {
    /// What it says about itself.
    pub meta: Meta,
    /// What it holds.
    pub body: Vec<u8>,
    /// What the journal calls it by.
    pub commitment: Hash,
    /// What's wrong with it that the body doesn't suffer from: the padding, the trailer, the
    /// encoding.
    pub flaws: Vec<Fault>,
}

/// Opens a file, with the key that `key` gives for the id in its header.
pub fn open(
    file: &[u8],
    place: &Place,
    key: impl FnOnce(&Id) -> Option<Secret>,
) -> Result<Opened, Fault> {
    let header = Header::read(file, place.purpose)?;
    let secret = key(&header.key).ok_or(Fault::Key(header.key))?;
    let seal = header.seal(&secret)?;
    let end = file.len().checked_sub(TRAILER).filter(|end| *end > HEADER);
    let plain = segments(&seal, &file[HEADER..end.ok_or(Fault::Short)?])?;

    let mut flaws = Vec::new();
    let length = plain.first_chunk::<4>().map(|n| u32::from_be_bytes(*n));
    let length = length.and_then(|n| usize::try_from(n).ok());
    let length = length.filter(|n| *n <= MAX_METADATA);
    let (metadata, rest) = length
        .and_then(|n| plain[4..].split_at_checked(n))
        .ok_or(Fault::Metadata("is longer than it may be"))?;
    let value = cbor::decode(metadata).map_err(Fault::Metadata)?;
    if !cbor::is_deterministic(metadata, &value) {
        flaws.push(Fault::Metadata("isn't encoded deterministically"));
    }
    let meta = cbor::fields(value)
        .ok_or(Fault::Metadata("isn't a map from numbers"))
        .and_then(|fields| Meta::read(&fields, place.purpose))?;
    if meta.account != place.account {
        return Err(Fault::Metadata("says it's another account's"));
    }
    if place.id.is_some_and(|id| id != meta.id) {
        return Err(Fault::Metadata("says it's another file"));
    }

    let stored = usize::try_from(meta.stored).ok();
    let (stored, padding) = stored
        .and_then(|n| rest.split_at_checked(n))
        .ok_or(Fault::Metadata("says the body is longer than the file"))?;
    let unpadded = plain.len() - padding.len();
    if plain.len() as u64 != padded(unpadded as u64) || padding.iter().any(|b| *b != 0) {
        flaws.push(Fault::Padding);
    }
    if !trailer(file) {
        flaws.push(Fault::Trailer);
    }
    let body = if meta.compressed {
        decompress(stored, meta.original)?
    } else {
        stored.to_vec()
    };
    if body.len() as u64 != meta.original || sha256(&body) != meta.hash {
        return Err(Fault::Body);
    }
    Ok(Opened {
        meta,
        body,
        commitment: header.commitment,
        flaws,
    })
}

fn segments(seal: &Seal, sealed: &[u8]) -> Result<Vec<u8>, Fault> {
    let mut plain = Vec::with_capacity(sealed.len());
    let last = sealed.len().div_ceil(SEALED) - 1;
    for (n, segment) in sealed.chunks(SEALED).enumerate() {
        let i = u32::try_from(n).map_err(|_| Fault::Segment(u32::MAX))?;
        // An empty last one isn't allowed, so neither is one that's all tag.
        let opened = (segment.len() > TAG)
            .then(|| seal.open(i, n == last, segment, &[]))
            .flatten();
        match opened {
            Some(bytes) => plain.extend_from_slice(&bytes),
            None if n == last && seal.open(i, false, segment, &[]).is_some() => {
                return Err(Fault::Cut(i));
            }
            None => return Err(Fault::Segment(i)),
        }
    }
    Ok(plain)
}

/// How many bytes `n` are padded to: the least if they fit in it, otherwise Padmé.
fn padded(n: u64) -> u64 {
    if n <= MIN_PLAIN {
        return MIN_PLAIN;
    }
    let e = n.ilog2();
    let s = e.ilog2() + 1;
    n.next_multiple_of(1 << (e - s))
}

fn decompress(stored: &[u8], original: u64) -> Result<Vec<u8>, Fault> {
    let mut rest = stored;
    let decoder = StreamingDecoder::new_with_max_window_size(&mut rest, MAX_WINDOW);
    let decoder = decoder.map_err(|_| Fault::Compression("its frame's header is wrong"))?;
    let mut body = Vec::new();
    decoder
        .take(original + 1)
        .read_to_end(&mut body)
        .map_err(|_| Fault::Compression("its frame is damaged"))?;
    if body.len() as u64 > original {
        return Err(Fault::Compression("it's longer than it says"));
    }
    if rest.is_empty() {
        Ok(body)
    } else {
        Err(Fault::Compression("something follows its frame"))
    }
}

impl Meta {
    fn read(fields: &Fields, purpose: Purpose) -> Result<Self, Fault> {
        const FORM: Fault = Fault::Metadata("isn't in the schema's form");
        let uint = |n| fields.get(&n).and_then(cbor::uint);
        if uint(0) != Some(1) {
            return Err(Fault::Metadata("is of a schema this reader doesn't know"));
        }
        let kind = uint(3).ok_or(FORM)?;
        let fits = match purpose {
            Purpose::Object => (1..=4).contains(&kind),
            Purpose::Keyring => kind == 16,
            Purpose::Recovery => kind == 17,
            Purpose::Checkpoint => kind == 18,
            Purpose::Journal => false,
        };
        if !fits {
            return Err(Fault::Metadata("says it's another kind of file"));
        }
        let keys = matches!(purpose, Purpose::Keyring | Purpose::Recovery);
        let compressed = match uint(4) {
            Some(0) => false,
            Some(1) if !keys => true,
            _ => return Err(FORM),
        };
        let checkpoint = fields.get(&10).map(|value| {
            let [commit, chain, oldest] = value.as_array()?.as_slice() else {
                return None;
            };
            Some((
                cbor::uint(commit)?,
                cbor::bytes(chain)?,
                cbor::uint(oldest)?,
            ))
        });
        let generation = fields.get(&9).map(cbor::uint);
        if generation.is_some() != keys
            || checkpoint.is_some() != (purpose == Purpose::Checkpoint)
            || generation == Some(None)
            || checkpoint == Some(None)
        {
            return Err(FORM);
        }
        let (stored, original) = (uint(5).ok_or(FORM)?, uint(6).ok_or(FORM)?);
        if original > MAX_BODY || stored > original {
            return Err(Fault::Metadata("says the body is longer than it may be"));
        }
        if compressed && original > stored.saturating_mul(MAX_RATIO) {
            return Err(Fault::Metadata("says the body shrank more than it may"));
        }
        let known = |n: &u64| matches!(n, 0..=10 | 16..=19);
        Ok(Self {
            id: fields.get(&1).and_then(cbor::bytes).ok_or(FORM)?,
            account: fields.get(&2).and_then(cbor::bytes).ok_or(FORM)?,
            kind,
            time: fields.get(&8).and_then(cbor::int).ok_or(FORM)?,
            generation: generation.flatten(),
            checkpoint: checkpoint.flatten(),
            unknown: fields.keys().copied().filter(|n| !known(n)).collect(),
            compressed,
            stored,
            original,
            hash: fields.get(&7).and_then(cbor::bytes).ok_or(FORM)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, decompress, padded};

    #[test]
    fn padding_follows_the_page() {
        // Worked out by hand from the page's formula.
        for (n, to) in [
            (0, 3952),
            (1, 3952),
            (3840, 3952),
            (3841, 3952),
            (3952, 3952),
            (3953, 3968),
            (4096, 4096),
            (4097, 4352),
            (65_536, 65_536),
            (65_537, 67_584),
            (1_000_000, 1_015_808),
        ] {
            assert_eq!(padded(n), to, "{n}");
        }
    }

    #[test]
    fn a_body_is_one_frame_of_the_size_it_says() {
        // A frame with one raw block, "hopmail", and its content size.
        let frame = b"\x28\xb5\x2f\xfd\x20\x07\x39\x00\x00hopmail";
        assert_eq!(decompress(frame, 7).unwrap(), b"hopmail");
        let wrong = |bytes: &[u8], n| matches!(decompress(bytes, n), Err(Fault::Compression(_)));
        assert!(wrong(frame, 6));
        assert!(wrong(&[frame.as_slice(), frame].concat(), 7));
        assert!(wrong(&frame[..12], 7));
        // A window of 16 MiB: more than a reader has to allow.
        assert!(wrong(b"\x28\xb5\x2f\xfd\x00\x70\x01\x00\x00", 0));
    }
}
