//! Sealing: how a message and its metadata become ciphertext only the drain can open.
//!
//! The plaintext inside the seal is a frame:
//!
//! ```text
//! "HOPMAIL1"  message bytes (exactly as received)  meta JSON  u32 BE meta length  "HOPMEND1"
//! ```
//!
//! The metadata goes last because it isn't known until DATA ends (authentication results need the
//! whole message), and the message streams in first. The drain reads the frame whole: it runs on
//! the private site, and a message is bounded by `max_message_size`.
//!
//! Fields added to the metadata keep the magic: readers ignore what they don't know. Anything an
//! older drain would misread gets a new magic, and drains keep reading the old ones
//! ([`crate::schema`]).
//!
//! The seal is an [age](https://age-encryption.org) file to post-quantum hybrid recipients
//! (ML-KEM-768 + X25519, stanza tag `mlkem768x25519`). With `[queue.seal] none = true` the frame
//! is stored as-is.

use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::id::MessageId;
use crate::secret::{SecretString, SecretVec, Zeroizing};

const HEAD: &[u8; 8] = b"HOPMAIL1";
const TAIL: &[u8; 8] = b"HOPMEND1";
const AGE_MAGIC: &[u8] = b"age-encryption.org/v1";
/// The age stanza tag of a post-quantum hybrid recipient.
pub const PQ_TAG: &str = "mlkem768x25519";

/// Everything the relay knows about a message besides its bytes. Sealed with it. Its `Debug`
/// shows only the id and counts: the rest is what sealing protects.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Meta {
    /// Stable id; becomes the `X-Hopmail-Id` header.
    pub id: MessageId,
    /// Arrival time, RFC 3339.
    pub received_at: String,
    /// The queue's hostname.
    pub received_by: String,
    /// Client address after PROXY protocol.
    pub client_ip: String,
    /// EHLO/HELO name.
    pub helo: String,
    /// TLS version and cipher, if STARTTLS was used.
    pub tls: Option<String>,
    /// MAIL FROM (empty for null sender).
    pub mail_from: String,
    /// One entry per accepted recipient.
    pub recipients: Vec<SealedRecipient>,
    /// The `Authentication-Results` header value the queue computed, without the field name.
    pub authentication_results: String,
    /// Set when a `handoff` recipient was accepted: which class vouched, and how.
    pub handoff: Option<String>,
}

impl std::fmt::Debug for Meta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Meta")
            .field("id", &self.id)
            .field("recipients", &self.recipients.len())
            .finish_non_exhaustive()
    }
}

/// An accepted recipient. Its `Debug` shows nothing but the state.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedRecipient {
    /// The address the sender used.
    pub original: String,
    /// The downstream mailbox to deliver to, when it's `default_target` (empty otherwise).
    pub target: String,
    /// The alias's or owner's target, sealed to the drain's keys (base64 of a hopmail frame whose
    /// message is the address). Takes precedence over `target`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_target: Option<String>,
    /// The alias's state at acceptance; `disabled` means deliver as junk.
    pub state: String,
    /// The alias's site note, if any.
    pub note: Option<String>,
}

impl std::fmt::Debug for SealedRecipient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedRecipient")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// A set of recipients to seal to, or none.
#[derive(Clone)]
pub struct Recipients(Option<Arc<Vec<age::pq::Recipient>>>);

impl std::fmt::Debug for Recipients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(r) => write!(f, "Recipients({} keys)", r.len()),
            None => f.write_str("Recipients(none)"),
        }
    }
}

impl Recipients {
    /// Seal nothing: frames are stored as plaintext.
    pub fn none() -> Self {
        Self(None)
    }

    /// Parses recipients given as `age1pq1…` strings or as paths to files of them (one per line,
    /// `#` comments allowed).
    pub fn load(entries: &[String]) -> Result<Self, SealError> {
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.trim();
            if entry.starts_with("age1") {
                out.push(parse_recipient(entry)?);
                continue;
            }
            let text = std::fs::read_to_string(entry)
                .map_err(|e| SealError::Key(format!("reading {entry}: {e}")))?;
            let before = out.len();
            for line in text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                out.push(parse_recipient(line)?);
            }
            if out.len() == before {
                return Err(SealError::Key(format!("{entry} holds no recipient")));
            }
        }
        if out.is_empty() {
            return Err(SealError::Key("no recipients".into()));
        }
        Ok(Self(Some(Arc::new(out))))
    }

    /// How many keys a sealed message carries a stanza for.
    pub fn len(&self) -> usize {
        self.0.as_ref().map_or(0, |r| r.len())
    }

    /// True when sealing is off.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The public keys, `age1pq1…`, sorted: two sets with the same keys compare equal.
    pub fn keys(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .0
            .as_ref()
            .map_or_default(|r| r.iter().map(ToString::to_string).collect());
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Starts sealing one message.
    pub fn sealer(&self) -> Result<Sealer, SealError> {
        let pipe = Pipe::default();
        let inner = match &self.0 {
            None => Inner::Plain(pipe.clone()),
            Some(keys) => {
                let enc =
                    age::Encryptor::with_recipients(keys.iter().map(|k| k as &dyn age::Recipient))
                        .map_err(|e| SealError::Seal(e.to_string()))?;
                Inner::Age(Box::new(enc.wrap_output(pipe.clone())?))
            }
        };
        let mut s = Sealer {
            inner,
            pipe,
            written: 0,
        };
        s.write_inner(HEAD)?;
        Ok(s)
    }
}

fn parse_recipient(s: &str) -> Result<age::pq::Recipient, SealError> {
    s.parse().map_err(|e: &str| {
        SealError::Key(format!(
            "`{}…` is not an age post-quantum recipient: {e}",
            &s[..s.len().min(12)]
        ))
    })
}

/// An in-memory byte pipe: the sealer writes ciphertext in, the caller takes it out and writes it
/// to disk or the network. It never holds more than one chunk's worth between takes.
#[derive(Clone, Default)]
struct Pipe(Arc<Mutex<Vec<u8>>>);

impl Pipe {
    fn take(&self) -> Vec<u8> {
        std::mem::take(&mut *self.0.lock().expect("pipe lock is never poisoned"))
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .expect("pipe lock is never poisoned")
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum Inner {
    Plain(Pipe),
    Age(Box<age::stream::StreamWriter<Pipe>>),
}

/// Seals one message as it streams. Feed message bytes with [`Sealer::write`], collect ciphertext
/// with [`Sealer::take`] after each write, and end with [`Sealer::finish`].
pub struct Sealer {
    inner: Inner,
    pipe: Pipe,
    written: u64,
}

impl Sealer {
    fn write_inner(&mut self, buf: &[u8]) -> io::Result<()> {
        match &mut self.inner {
            Inner::Plain(p) => p.write_all(buf),
            Inner::Age(w) => w.write_all(buf),
        }
    }

    /// Adds message bytes.
    pub fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        self.written += buf.len() as u64;
        self.write_inner(buf)
    }

    /// Message bytes written so far.
    pub fn message_len(&self) -> u64 {
        self.written
    }

    /// Ciphertext produced since the last take.
    pub fn take(&self) -> Vec<u8> {
        self.pipe.take()
    }

    /// Appends the metadata, closes the seal, and returns the last ciphertext.
    pub fn finish(mut self, meta: &Meta) -> Result<Vec<u8>, SealError> {
        let json = serde_json::to_vec(meta).map_err(|e| SealError::Seal(e.to_string()))?;
        let len =
            u32::try_from(json.len()).map_err(|_| SealError::Seal("metadata too large".into()))?;
        self.write_inner(&json)?;
        self.write_inner(&len.to_be_bytes())?;
        self.write_inner(TAIL)?;
        if let Inner::Age(w) = self.inner {
            w.finish()?;
        }
        Ok(self.pipe.take())
    }
}

/// Seals `data` to one post-quantum age recipient (`age1pq1…`), as a plain age file: for small
/// records only the holder of that key reads, such as an alias address sealed to its owner.
pub fn seal_to(recipient: &str, data: &[u8]) -> Result<Vec<u8>, SealError> {
    use std::io::Write as _;
    let r: age::pq::Recipient = recipient
        .parse()
        .map_err(|e| SealError::Key(format!("recipient: {e}")))?;
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))
        .map_err(|e| SealError::Seal(e.to_string()))?;
    let mut out = Vec::with_capacity(data.len() + 2048);
    let mut w = enc
        .wrap_output(&mut out)
        .map_err(|e| SealError::Seal(e.to_string()))?;
    w.write_all(data)
        .and_then(|()| w.finish().map(drop))
        .map_err(|e| SealError::Seal(e.to_string()))?;
    Ok(out)
}

/// Seals a whole message in one call, for small payloads such as sealed alias notes.
pub fn seal_all(
    recipients: &Recipients,
    message: &[u8],
    meta: &Meta,
) -> Result<Vec<u8>, SealError> {
    let mut s = recipients.sealer()?;
    s.write(message)?;
    let mut out = s.take();
    out.extend(s.finish(meta)?);
    Ok(out)
}

/// The identities that open sealed messages, with the pinning rule: the stanza counts a sealed
/// frame may carry. More than one count is for a key rotation, while frames sealed to the old
/// key set and to the new one both exist.
pub struct Opener {
    identities: Vec<age::pq::Identity>,
    /// Sorted, deduplicated, never empty; `[0]` means plaintext only.
    expect_stanzas: Vec<usize>,
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Opener({} identities, expect {:?} stanzas)",
            self.identities.len(),
            self.expect_stanzas
        )
    }
}

/// An opened message. The plaintext is zeroed when it's dropped.
#[derive(Debug)]
pub struct Opened {
    /// The sealed metadata.
    pub meta: Meta,
    /// The message exactly as received.
    pub message: SecretVec,
}

impl Opener {
    /// Loads identity files (`AGE-SECRET-KEY-PQ-1…`, one per line, `#` comments allowed).
    /// `expect_stanzas` lists the accepted stanza counts; `[0]` means the queue doesn't seal and
    /// plaintext frames are accepted.
    pub fn load(paths: &[impl AsRef<Path>], expect_stanzas: &[usize]) -> Result<Self, SealError> {
        let mut identities = Vec::new();
        for p in paths {
            let p = p.as_ref();
            let text = Zeroizing::new(
                std::fs::read_to_string(p)
                    .map_err(|e| SealError::Key(format!("reading {}: {e}", p.display())))?,
            );
            for line in text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
            {
                identities.push(line.parse().map_err(|e: &str| {
                    SealError::Key(format!(
                        "{}: not an age post-quantum identity: {e}",
                        p.display()
                    ))
                })?);
            }
        }
        Self::new(identities, expect_stanzas)
    }

    /// Builds an opener from parsed identities. `expect_stanzas` must hold at least one count,
    /// and `0` only on its own.
    pub fn new(
        identities: Vec<age::pq::Identity>,
        expect_stanzas: &[usize],
    ) -> Result<Self, SealError> {
        let mut expect = expect_stanzas.to_vec();
        expect.sort_unstable();
        expect.dedup();
        match expect.as_slice() {
            [] => return Err(SealError::Key("no stanza count to expect".into())),
            [0, _, ..] => {
                return Err(SealError::Key(
                    "plaintext (0 stanzas) can't be accepted beside sealed counts".into(),
                ));
            }
            [0] => {}
            _ if identities.is_empty() => return Err(SealError::Key("no identities".into())),
            _ => {}
        }
        Ok(Self {
            identities,
            expect_stanzas: expect,
        })
    }

    /// The public halves of the identities, `age1pq1…`.
    pub fn public_keys(&self) -> Vec<String> {
        self.identities
            .iter()
            .map(|i| i.to_public().to_string())
            .collect()
    }

    fn plaintext(&self) -> bool {
        self.expect_stanzas == [0]
    }

    /// Opens a sealed (or, when allowed, plaintext) frame.
    pub fn open(&self, sealed: &[u8]) -> Result<Opened, SealError> {
        let frame = if sealed.starts_with(AGE_MAGIC) {
            if self.plaintext() {
                return Err(SealError::Pinning(
                    "message is sealed but the drain expects plaintext (expect_stanzas = 0)".into(),
                ));
            }
            let recorder = StanzaRecorder::default();
            let decryptor =
                age::Decryptor::new(sealed).map_err(|e| SealError::Open(e.to_string()))?;
            let ids = std::iter::once(&recorder as &dyn age::Identity)
                .chain(self.identities.iter().map(|i| i as &dyn age::Identity));
            let mut reader = decryptor
                .decrypt(ids)
                .map_err(|e| SealError::Open(e.to_string()))?;
            self.check_pinning(&recorder.0.lock().expect("recorder lock is never poisoned"))?;
            // The plaintext is never longer than the ciphertext, so this never reallocates.
            let mut out = SecretVec::with_capacity(sealed.len());
            std::io::copy(&mut reader, &mut out).map_err(|e| SealError::Open(e.to_string()))?;
            out
        } else if sealed.starts_with(HEAD) {
            if !self.plaintext() {
                return Err(SealError::Pinning(
                    "message is plaintext but the drain expects sealed messages".into(),
                ));
            }
            let mut out = SecretVec::with_capacity(sealed.len());
            out.extend_from_slice(sealed);
            out
        } else {
            return Err(SealError::Open("not a hopmail frame".into()));
        };
        parse_frame(&frame)
    }

    fn check_pinning(&self, stanzas: &[(String, usize)]) -> Result<(), SealError> {
        // age adds one random `*-grease` stanza to every file to keep parsers tolerant of unknown
        // stanza types; it wraps no key.
        let stanzas: Vec<_> = stanzas
            .iter()
            .filter(|(t, _)| !t.ends_with("-grease"))
            .collect();
        if !self.expect_stanzas.contains(&stanzas.len()) {
            let expected = self
                .expect_stanzas
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" or ");
            return Err(SealError::Pinning(format!(
                "sealed to {} keys, expected {expected}: the relay may be sealing to a key it shouldn't",
                stanzas.len(),
            )));
        }
        if let Some((tag, _)) = stanzas.iter().find(|(t, _)| t != PQ_TAG) {
            return Err(SealError::Pinning(format!(
                "stanza `{tag}` isn't post-quantum"
            )));
        }
        Ok(())
    }
}

/// Sees every stanza of a file header before the real identities try them, and unwraps nothing.
#[derive(Default)]
struct StanzaRecorder(Mutex<Vec<(String, usize)>>);

impl age::Identity for StanzaRecorder {
    fn unwrap_stanza(
        &self,
        _: &age_core::format::Stanza,
    ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
        None
    }

    fn unwrap_stanzas(
        &self,
        stanzas: &[age_core::format::Stanza],
    ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
        let mut seen = self.0.lock().expect("recorder lock is never poisoned");
        seen.extend(stanzas.iter().map(|s| (s.tag.clone(), s.args.len())));
        None
    }
}

/// Parses an opened frame. Public for the fuzzer; [`Opener::open`] is the way in.
#[doc(hidden)]
pub fn parse_frame(frame: &SecretVec) -> Result<Opened, SealError> {
    let bad = || SealError::Open("truncated or malformed frame".into());
    if frame.len() < HEAD.len() + 4 + TAIL.len()
        || !frame.starts_with(HEAD)
        || !frame.ends_with(TAIL)
    {
        return Err(bad());
    }
    let end = frame.len() - TAIL.len();
    let len_bytes: [u8; 4] = frame[end - 4..end].try_into().map_err(|_| bad())?;
    let meta_len = u32::from_be_bytes(len_bytes) as usize;
    let meta_end = end - 4;
    let meta_start = meta_end
        .checked_sub(meta_len)
        .filter(|s| *s >= HEAD.len())
        .ok_or_else(bad)?;
    let meta: Meta = serde_json::from_slice(&frame[meta_start..meta_end])
        .map_err(|e| SealError::Open(format!("metadata: {e}")))?;
    let mut message = SecretVec::with_capacity(meta_start - HEAD.len());
    message.extend_from_slice(&frame[HEAD.len()..meta_start]);
    Ok(Opened { meta, message })
}

/// A new identity and its public recipient, in age's text form.
pub struct Keypair {
    /// `AGE-SECRET-KEY-PQ-1…`
    pub identity: SecretString,
    /// `age1pq1…`
    pub recipient: String,
}

/// Generates a post-quantum keypair.
pub fn generate() -> Keypair {
    let id = age::pq::Identity::generate();
    Keypair {
        identity: id.to_string(),
        recipient: id.to_public().to_string(),
    }
}

/// Why sealing or opening failed.
#[derive(Debug, thiserror::Error)]
pub enum SealError {
    /// A key couldn't be loaded.
    #[error("key: {0}")]
    Key(String),
    /// Encryption failed.
    #[error("seal: {0}")]
    Seal(String),
    /// Decryption failed: wrong key, corruption, or not a hopmail frame.
    #[error("open: {0}")]
    Open(String),
    /// The message was sealed to an unexpected key set.
    #[error("pinning: {0}")]
    Pinning(String),
    /// I/O on the pipe.
    #[error(transparent)]
    Io(#[from] io::Error),
}

impl SealError {
    /// A stable label for logs and metrics.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Key(_) => "seal_key",
            Self::Seal(_) => "seal",
            Self::Open(_) => "open",
            Self::Pinning(_) => "pinning",
            Self::Io(_) => "seal_io",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::ExposeSecret as _;

    #[test]
    fn seal_to_is_a_plain_age_file_for_that_key() {
        use std::io::Read as _;
        let kp = generate();
        let sealed = seal_to(&kp.recipient, b"quiet-otter@example.org").unwrap();
        let id: age::pq::Identity = kp.identity.expose_secret().parse().unwrap();
        let mut out = Vec::new();
        age::Decryptor::new(&sealed[..])
            .unwrap()
            .decrypt(std::iter::once(&id as &dyn age::Identity))
            .unwrap()
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"quiet-otter@example.org");
        assert!(seal_to("age1notakey", b"x").is_err());
    }

    #[test]
    fn frames_from_a_newer_relay_still_open() {
        // A newer relay may add metadata fields; this reader ignores them.
        let mut v = serde_json::to_value(meta()).unwrap();
        v["added_later"] = serde_json::json!({"x": 1});
        v["recipients"][0]["also_new"] = serde_json::json!(true);
        let json = serde_json::to_vec(&v).unwrap();
        let mut frame = SecretVec::with_capacity(64 + json.len());
        frame.extend_from_slice(HEAD);
        frame.extend_from_slice(b"body");
        frame.extend_from_slice(&json);
        frame.extend_from_slice(&u32::try_from(json.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(TAIL);
        let opened = parse_frame(&frame).unwrap();
        assert_eq!(&opened.message[..], b"body");
        assert_eq!(opened.meta.recipients[0].target, "me@mail.internal");
    }

    fn meta() -> Meta {
        Meta {
            id: MessageId::new(),
            received_at: "2026-12-01T00:00:00Z".into(),
            received_by: "mx.example.org".into(),
            client_ip: "192.0.2.1".into(),
            helo: "sender.example".into(),
            tls: Some("TLSv1.3".into()),
            mail_from: "a@sender.example".into(),
            recipients: vec![SealedRecipient {
                original: "quiet-otter@example.org".into(),
                target: "me@mail.internal".into(),
                sealed_target: None,
                state: "enabled".into(),
                note: None,
            }],
            authentication_results: "mx.example.org; spf=pass".into(),
            handoff: None,
        }
    }

    fn keys(n: usize) -> (Vec<age::pq::Identity>, Recipients) {
        let ids: Vec<_> = (0..n).map(|_| age::pq::Identity::generate()).collect();
        let recips: Vec<String> = ids.iter().map(|i| i.to_public().to_string()).collect();
        (ids, Recipients::load(&recips).unwrap())
    }

    #[test]
    fn round_trip_streamed_in_chunks() {
        let (mut ids, recips) = keys(2);
        let msg = b"Subject: hi\r\n\r\nbody\r\n".repeat(5_000);
        let m = meta();
        let mut s = recips.sealer().unwrap();
        let mut sealed = Vec::new();
        for chunk in msg.chunks(1_000) {
            s.write(chunk).unwrap();
            sealed.extend(s.take());
        }
        assert_eq!(s.message_len(), msg.len() as u64);
        sealed.extend(s.finish(&m).unwrap());
        assert!(
            !sealed.windows(11).any(|w| w == b"Subject: hi"),
            "no plaintext in the seal"
        );

        // Either key opens it.
        let recovery = ids.pop().unwrap();
        for id in [recovery, ids.pop().unwrap()] {
            let opened = Opener::new(vec![id], &[2]).unwrap().open(&sealed).unwrap();
            assert_eq!(opened.message.as_slice(), msg.as_slice());
            assert_eq!(opened.meta, m);
        }
    }

    #[test]
    fn pinning_refuses_an_extra_key() {
        let (mut ids, recips) = keys(3);
        let sealed = seal_all(&recips, b"x\r\n", &meta()).unwrap();
        let err = Opener::new(vec![ids.pop().unwrap()], &[2])
            .unwrap()
            .open(&sealed)
            .unwrap_err();
        assert_eq!(err.kind(), "pinning");
    }

    #[test]
    fn a_rotation_window_accepts_each_listed_count() {
        let (mut old_ids, old) = keys(2);
        let drain = old_ids.pop().unwrap();
        let new_key = age::pq::Identity::generate();
        let stranger = age::pq::Identity::generate();
        let to = |ids: &[&age::pq::Identity]| {
            let r: Vec<String> = ids.iter().map(|i| i.to_public().to_string()).collect();
            Recipients::load(&r).unwrap()
        };
        let during = to(&[&old_ids[0], &drain, &new_key]);
        let extra = to(&[&old_ids[0], &drain, &new_key, &stranger]);
        let opener = Opener::new(vec![drain, new_key], &[3, 2]).unwrap();
        for r in [&old, &during] {
            let sealed = seal_all(r, b"x\r\n", &meta()).unwrap();
            assert_eq!(opener.open(&sealed).unwrap().message.as_slice(), b"x\r\n");
        }
        let sealed = seal_all(&extra, b"x\r\n", &meta()).unwrap();
        let err = opener.open(&sealed).unwrap_err();
        assert_eq!(err.kind(), "pinning");
        assert!(err.to_string().contains("expected 2 or 3"), "{err}");
    }

    #[test]
    fn plaintext_never_mixes_with_sealed_counts() {
        let (ids, _) = keys(1);
        assert!(Opener::new(ids, &[0, 2]).is_err());
        assert!(Opener::new(vec![], &[]).is_err());
        assert!(Opener::new(vec![], &[2]).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let (_, recips) = keys(1);
        let sealed = seal_all(&recips, b"x\r\n", &meta()).unwrap();
        let err = Opener::new(vec![age::pq::Identity::generate()], &[1])
            .unwrap()
            .open(&sealed)
            .unwrap_err();
        assert_eq!(err.kind(), "open");
    }

    #[test]
    fn plaintext_mode_and_its_pinning() {
        let sealed = seal_all(&Recipients::none(), b"hello\r\n", &meta()).unwrap();
        assert!(sealed.starts_with(HEAD));
        assert_eq!(
            Opener::new(vec![], &[0])
                .unwrap()
                .open(&sealed)
                .unwrap()
                .message
                .as_slice(),
            b"hello\r\n"
        );
        let (ids, _) = keys(1);
        assert_eq!(
            Opener::new(ids, &[1])
                .unwrap()
                .open(&sealed)
                .unwrap_err()
                .kind(),
            "pinning"
        );
    }

    #[test]
    fn truncated_frames_are_refused() {
        let sealed = seal_all(&Recipients::none(), b"hello\r\n", &meta()).unwrap();
        let opener = Opener::new(vec![], &[0]).unwrap();
        for cut in [1, 5, 9, sealed.len() / 2] {
            assert!(opener.open(&sealed[..sealed.len() - cut]).is_err());
        }
    }

    #[test]
    fn debug_never_shows_contents() {
        let m = meta();
        let shown = format!("{m:?}");
        assert!(shown.contains("recipients: 1"), "{shown}");
        for secret in [
            &m.mail_from,
            &m.recipients[0].original,
            &m.client_ip,
            &m.helo,
        ] {
            assert!(!shown.contains(secret.as_str()), "{shown}");
        }
        let opened = Opened {
            meta: m,
            message: SecretVec::from_vec(b"Subject: private".to_vec()),
        };
        assert!(!format!("{opened:?}").contains("private"));
        assert!(!format!("{:?}", generate().identity).contains("AGE-SECRET"));
    }

    #[test]
    fn keypair_parses() {
        let kp = generate();
        assert!(
            kp.identity
                .expose_secret()
                .starts_with("AGE-SECRET-KEY-PQ-1")
        );
        assert!(Recipients::load(&[kp.recipient]).is_ok());
    }
}
