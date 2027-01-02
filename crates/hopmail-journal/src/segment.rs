//! Segments: writing one, and finding out what two copies of one hold.

use std::path::PathBuf;

use aws_lc_rs::digest::{Context, SHA256, digest};
use hopmail_container::{Header, Id, Key, Keyring, Opener, Purpose, Sealer, TAG_LEN, random_id};
use hopmail_core::crash;
use hopmail_core::secret::SecretVec;

use crate::disk::{Disk, Existing, Log, Points, write_whole};
use crate::error::{Error, Result};
use crate::files::{Fault, MISSING, common, header, read_both, same_inside, segment_name};
use crate::format::{
    Commit, FRAME, Head, decode_entry, decode_tail, encode_tail, finish, link, open_frame,
    seal_frame,
};
use crate::report::{Position, What};

/// The crash points of starting a segment, by copy.
pub(crate) const START: [Points; 2] = [
    [
        "journal.segment.1.written",
        "journal.segment.1.synced",
        "journal.segment.1.renamed",
        "journal.segment.1.durable",
    ],
    [
        "journal.segment.2.written",
        "journal.segment.2.synced",
        "journal.segment.2.renamed",
        "journal.segment.2.durable",
    ],
];
/// Those of adding a commit, by copy.
pub(crate) const COMMIT: [[&str; 2]; 2] = [
    ["journal.commit.1.written", "journal.commit.1.synced"],
    ["journal.commit.2.written", "journal.commit.2.synced"],
];
/// Those of closing a segment, by copy.
pub(crate) const CLOSE: [[&str; 2]; 2] = [
    ["journal.close.1.written", "journal.close.1.synced"],
    ["journal.close.2.written", "journal.close.2.synced"],
];

/// Bytes of a segment up to the end of its head, which fits in the smallest frame.
pub(crate) const HEAD: u64 = (Header::LEN + FRAME) as u64;

/// An open segment, to which commits are added.
pub(crate) struct Segment {
    copies: [Box<dyn Log>; 2],
    sealer: Sealer,
    /// Of every byte so far, for the trailer.
    hash: Context,
    /// Bytes so far.
    pub len: u64,
}

impl Segment {
    /// Starts one: its header and head, durable in both copies. The head's file id is made here.
    pub fn start(disk: &dyn Disk, dirs: &[PathBuf; 2], mut head: Head, key: &Key) -> Result<Self> {
        head.file = random_id()?;
        let (header, mut sealer) = Header::create(Purpose::Journal, key)?;
        let mut bytes = header.to_bytes().to_vec();
        seal_frame(&mut sealer, false, &head.encode()?, &mut bytes)?;
        let name = segment_name(head.segment);
        let write =
            |i: usize| write_whole(disk, &dirs[i], &name, &bytes, Existing::Keep, &START[i]);
        let copies = [write(0)?, write(1)?];
        let mut hash = Context::new(&SHA256);
        hash.update(&bytes);
        Ok(Self {
            copies,
            sealer,
            hash,
            len: bytes.len() as u64,
        })
    }

    /// Adds a commit's frames. They're durable in both copies when this returns. After an error
    /// nothing may be added any more (JRN.3), which giving back the segment only on success shows.
    pub fn add(mut self, frames: &[SecretVec]) -> Result<Self> {
        let mut bytes = Vec::new();
        for cbor in frames {
            seal_frame(&mut self.sealer, false, cbor, &mut bytes)?;
        }
        self.append(&bytes, &COMMIT)?;
        self.hash.update(&bytes);
        self.len += bytes.len() as u64;
        Ok(self)
    }

    /// Ends it with its tail and trailer.
    pub fn close(mut self, end: &Position) -> Result<()> {
        let mut bytes = Vec::new();
        seal_frame(&mut self.sealer, true, &encode_tail(end)?, &mut bytes)?;
        let mut hash = self.hash.clone();
        hash.update(&bytes);
        bytes.extend_from_slice(&finish(hash));
        self.append(&bytes, &CLOSE)
    }

    /// The first copy is durable before the second is touched. So whatever the second holds, the
    /// first held, and only the last thing written can be torn (JRN.6).
    fn append(&mut self, bytes: &[u8], points: &[[&'static str; 2]; 2]) -> Result<()> {
        for (copy, [written, synced]) in self.copies.iter_mut().zip(points) {
            copy.append(bytes)?;
            crash::point(written);
            copy.sync()?;
            crash::point(synced);
        }
        Ok(())
    }
}

/// What two copies of a segment hold together.
pub(crate) struct Found {
    pub number: u64,
    pub head: Head,
    pub commits: Vec<Commit>,
    /// Where each commit ends in the file, and where the journal stands after it.
    ends: Vec<(usize, Position)>,
    /// Where the head ends.
    head_end: usize,
    /// Whether it has its tail and trailer.
    pub closed: bool,
    /// The bytes that verify, up to the last whole commit, or with the tail, to the trailer.
    truth: Vec<u8>,
    /// Those that verify after that: frames of a commit whose last isn't there.
    unfinished: Vec<u8>,
    /// Whether both copies are of one file, as far as that can be told.
    together: bool,
    copies: [std::result::Result<Vec<u8>, &'static str>; 2],
}

/// A segment that can be read, or what's wrong with each copy of one that can't.
pub(crate) enum Loaded {
    Found(Box<Found>),
    Unreadable([&'static str; 2]),
}

/// Who may have been at work on a journal that's read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Writer {
    /// Nobody: it's as its writer left it.
    Gone,
    /// One may be at work now.
    Busy,
    /// One may have been at work while these files were copied, at different times, from others
    /// (BAK.1).
    Copied,
    /// The same, and then whoever opened that copy was stopped, perhaps by a power cut. What's damaged
    /// was ruled out before they wrote anything.
    Reopened,
}

impl Writer {
    /// Whether the files are copies, made at different times.
    pub fn copied(self) -> bool {
        matches!(self, Self::Copied | Self::Reopened)
    }
}

/// What's wrong with a copy, if anything, and whether that means commits are lost.
#[derive(Debug, Default)]
pub(crate) struct Verdict {
    pub copies: [Option<What>; 2],
    pub lost: bool,
    /// Of files that were copied: how many bytes there are of a commit that was copied halfway.
    pub cut: Option<u64>,
}

/// Reads the first `most` bytes of both copies of segment `number`, and takes each frame from either
/// in which it verifies.
pub(crate) fn load(
    disk: &dyn Disk,
    dirs: &[PathBuf; 2],
    number: u64,
    account: Id,
    keys: &Keyring,
    most: u64,
) -> Result<Loaded> {
    let mut copies = read_both(disk, dirs, &segment_name(number), most)?;
    let headers = copies.each_ref().map(|copy| match copy {
        Ok(bytes) => header(bytes, Purpose::Journal, account, keys)
            .and_then(|(header, key)| Ok((header, key.epoch(), header.opener(key.as_ref())?))),
        Err(why) => Err(Fault::Damage(why)),
    });
    // A header that says something unknown is only damaged if the rest shows whose it is.
    let alike = matches!(&copies, [Ok(a), Ok(b)] if same_inside(a, b));
    let sound = headers.iter().any(std::result::Result::is_ok);
    let mut usable = Vec::new();
    let mut why = [""; 2];
    for (i, header) in headers.into_iter().enumerate() {
        match header {
            Ok(header) => usable.push((i, header)),
            Err(Fault::Damage(reason)) => why[i] = reason,
            Err(Fault::Other(_)) if sound && alike => why[i] = "its header",
            Err(Fault::Other(e)) => return Err(e),
        }
    }

    // Both copies together, if they're of one file. If not, each alone.
    let together = match &usable[..] {
        [(_, (a, ..)), (_, (b, ..))] => a == b,
        _ => true,
    };
    let mut best: Option<Walked> = None;
    for (i, (_, epoch, opener)) in &usable {
        let part = |n: usize| match &copies[n] {
            Ok(bytes) if together || n == *i => &bytes[..],
            _ => &[],
        };
        let walk = Walk {
            copies: [part(0), part(1)],
            header: &copies[*i].as_ref().expect("its header was read")[..Header::LEN],
            opener,
            epoch: *epoch,
            number,
            account,
        };
        match walk.run() {
            Ok(walked) => {
                // The longer chain, and the first copy's if they're as long.
                if best
                    .as_ref()
                    .is_none_or(|b| b.ends.len() < walked.ends.len())
                {
                    best = Some(walked);
                }
            }
            Err(Fault::Damage(reason)) => why[*i] = reason,
            Err(Fault::Other(e)) => return Err(e),
        }
        if together {
            break;
        }
    }
    let Some(walked) = best else {
        let fallback = why.iter().copied().find(|w| !w.is_empty());
        return Ok(Loaded::Unreadable(why.map(|w| match w {
            "" => fallback.unwrap_or_default(),
            w => w,
        })));
    };
    Ok(Loaded::Found(Box::new(Found {
        number,
        head: walked.head,
        commits: walked.commits,
        ends: walked.ends,
        head_end: walked.head_end,
        closed: walked.closed,
        truth: walked.truth,
        unfinished: walked.unfinished,
        together,
        copies: copies.each_mut().map(|c| std::mem::replace(c, Ok(vec![]))),
    })))
}

struct Walk<'a> {
    /// Two copies of one file, or of which one is empty.
    copies: [&'a [u8]; 2],
    /// Its header, from a copy where it's sound.
    header: &'a [u8],
    opener: &'a Opener,
    /// The epoch of the key it's sealed under.
    epoch: u64,
    number: u64,
    account: Id,
}

struct Walked {
    head: Head,
    commits: Vec<Commit>,
    ends: Vec<(usize, Position)>,
    head_end: usize,
    closed: bool,
    truth: Vec<u8>,
    unfinished: Vec<u8>,
}

impl Walk<'_> {
    fn run(&self) -> std::result::Result<Walked, Fault> {
        let other = Fault::Other;
        let mut truth = self.header.to_vec();
        let mut numbers = 0..;
        let mut frame = |truth: &mut Vec<u8>| {
            let at = truth.len();
            let number = numbers.next()?;
            self.copies.iter().find_map(|copy| {
                let bytes = copy.get(at..)?;
                let frame = open_frame(self.opener, number, bytes)?;
                truth.extend_from_slice(&bytes[..frame.size]);
                Some(frame)
            })
        };

        let first = frame(&mut truth).filter(|frame| !frame.last);
        let first = first.ok_or(Fault::Damage("its head doesn't verify"))?;
        let head = Head::decode(first.cbor().map_err(other)?).map_err(other)?;
        if head.account != self.account {
            return Err(Fault::Damage("it belongs to another account"));
        }
        if head.segment != self.number {
            return Err(Fault::Damage("it has another number"));
        }
        if head.epoch != self.epoch {
            return Err(other(Error::Malformed("a segment's epoch isn't its key's")));
        }
        let head_end = truth.len();
        let mut walked = Walked {
            commits: Vec::new(),
            ends: Vec::new(),
            head_end,
            closed: false,
            truth: Vec::new(),
            unfinished: Vec::new(),
            head,
        };
        let mut position = walked.head.before();
        // The frames so far of a commit that isn't whole yet.
        let mut started: Option<(Commit, Vec<SecretVec>)> = None;
        let mut sound = head_end;
        while let Some(frame) = frame(&mut truth) {
            let cbor = frame.cbor().map_err(other)?;
            if frame.last {
                if started.is_some() || decode_tail(cbor).map_err(other)? != position {
                    return Err(other(Error::Malformed("a segment's tail")));
                }
                // The tail shows that nothing is missing, and what the trailer has to be.
                let trailer = digest(&SHA256, &truth);
                truth.extend_from_slice(trailer.as_ref());
                sound = truth.len();
                walked.closed = true;
                break;
            }
            let (part, more) = decode_entry(cbor).map_err(other)?;
            let mut kept = SecretVec::with_capacity(cbor.len());
            kept.extend_from_slice(cbor);
            let (commit, parts) = match started.take() {
                None => (part, vec![kept]),
                Some((mut commit, mut parts)) => {
                    if (commit.number, commit.time) != (part.number, part.time)
                        || commit.write_id != part.write_id
                    {
                        return Err(other(Error::Malformed("a commit's frames differ")));
                    }
                    commit.records.extend(part.records);
                    parts.push(kept);
                    (commit, parts)
                }
            };
            if commit.number != position.commit + 1 {
                return Err(other(Error::Malformed("a commit's number")));
            }
            if more {
                started = Some((commit, parts));
                continue;
            }
            position = Position {
                commit: commit.number,
                chain: link(&position.chain, parts.iter().map(SecretVec::as_slice)),
            };
            sound = truth.len();
            walked.commits.push(commit);
            walked.ends.push((sound, position));
        }
        walked.unfinished = truth.split_off(sound);
        walked.truth = truth;
        Ok(walked)
    }
}

impl Found {
    /// Where the journal stands after it.
    pub fn end(&self) -> Position {
        self.ends.last().map_or(self.head.before(), |&(_, p)| p)
    }

    /// Makes it end where the next segment starts, if that can be.
    ///
    /// A commit whose write failed was never acknowledged, but may be whole in the first copy. The
    /// next segment then starts in its place. That's the last commit of a segment without a tail;
    /// nothing else can be given up.
    pub fn ends_before(&mut self, next: &Position) -> bool {
        if self.end() == *next {
            return true;
        }
        let before = match &self.ends[..] {
            _ if self.closed => return false,
            [] => return false,
            [_] => self.head.before(),
            [.., (_, before), _] => *before,
        };
        if before != *next {
            return false;
        }
        self.commits.pop();
        self.ends.pop();
        let end = self.ends.last().map_or(self.head_end, |&(end, _)| end);
        self.truth.truncate(end);
        true
    }

    /// Its bytes, as both copies should have them.
    pub fn truth(&self) -> &[u8] {
        &self.truth
    }

    /// Compares the copies with what they hold together (JRN.6).
    ///
    /// `followed`: a sound segment comes next, so everything acknowledged here is known to be here.
    pub fn judge(&self, followed: bool, writer: Writer) -> Verdict {
        let truth = &self.truth[..];
        // Before the next segment was begun, this one was finished.
        let live = writer == Writer::Busy && !followed;
        let copied = writer.copied() && !followed;
        // What a crash may have kept from the second copy: the last thing written.
        let last = match &self.ends[..] {
            ends if self.closed => ends.last().map_or(self.head_end, |&(end, _)| end),
            _ if followed => truth.len(),
            [.., (before, _), _] => *before,
            [_] => self.head_end,
            [] => truth.len(),
        };
        let [first, second] = self.copies.each_ref();
        let first = first.as_deref().unwrap_or_default();
        let second = second.as_deref().unwrap_or_default();
        // The second copy is only written once the first is durable, so what's there and doesn't
        // verify in either did once. If it ends where the chain does, the rest of the first was never
        // acknowledged. If it ends before, it can't tell. Only the lengths count: a copy that's
        // damaged earlier too has lost no less.
        // A live writer can have got further with the first since the second was read.
        let behind = live && !second.is_empty() && truth.starts_with(second);
        let unsure = first.len() > truth.len() && second.len() < truth.len() && !behind;
        // Of files that were copied at two moments, the lengths tell nothing: whatever comes after
        // the chain in either has to look cut short, or it's damage.
        let after = second.len() > truth.len() || copied && first.len() > truth.len();
        let torn = writer == Writer::Reopened && second.len() == truth.len();
        let lost = !self.closed && !followed && (after || unsure);
        let cut = match first.len().checked_sub(truth.len()) {
            Some(torn_off) if lost && torn => Some(torn_off as u64),
            _ => (lost && copied).then(|| self.cut()).flatten(),
        };
        let lost = lost && cut.is_none();
        let copies = [0, 1].map(|i| {
            let bytes = match &self.copies[i] {
                Ok(bytes) => &bytes[..],
                // The first is there before the second, and the second before the first commit.
                Err(MISSING) if i == 1 && (live || !followed && self.commits.is_empty()) => {
                    return Some(What::Interrupted);
                }
                Err(MISSING) if copied => return Some(What::Interrupted),
                Err(why) => return Some(What::Damaged(why)),
            };
            if bytes == truth {
                return None;
            }
            let same = common(bytes, truth);
            if same == truth.len() {
                if self.closed {
                    return Some(What::Damaged("there's something after its end"));
                }
                if lost {
                    return Some(What::Damaged("a commit doesn't verify"));
                }
                return Some(What::Interrupted);
            }
            // Of the last thing written, the first copy may be torn while the second has none of it,
            // and then the second while the first has it all. Where a copy is checked, whoever asked
            // hears of it: one that was only read earlier has the same bytes, and fewer.
            let torn = same >= last && bytes.len() <= truth.len() && !copied;
            let behind = same == bytes.len() && (copied || live && i == 1);
            if torn && (i == 1 || second.len() == last) || behind {
                return Some(What::Interrupted);
            }
            Some(What::Damaged("it differs from the other copy"))
        });
        Verdict { copies, lost, cut }
    }

    /// Whether all that comes after the chain is the start of one commit, or of the tail, as a copy
    /// of a file that's being written to ends, and how many bytes that is. `None` if it's anything
    /// else: what was whole and doesn't verify may have been acknowledged.
    ///
    /// Damage that cut the file short looks the same.
    fn cut(&self) -> Option<u64> {
        let after = self.copies.each_ref().map(|copy| {
            let bytes = copy.as_deref().unwrap_or_default();
            bytes.get(self.truth.len()..).unwrap_or_default()
        });
        let [short, long] = match after {
            [a, b] if a.len() <= b.len() => [a, b],
            [a, b] => [b, a],
        };
        let rest = long.strip_prefix(&self.unfinished[..])?;
        let one = self.together && long.starts_with(short) && cut_short(rest);
        one.then_some(long.len() as u64)
    }
}

/// Whether `bytes` are the start of a frame, and not all of it. It says itself how long it is.
fn cut_short(bytes: &[u8]) -> bool {
    /// The most that a frame may say, and what its plaintext is a multiple of.
    const MOST: usize = 16 << 20;
    const BLOCK: usize = 256;
    let Some((n, sealed)) = bytes.split_first_chunk() else {
        return true;
    };
    let n = u32::from_be_bytes(*n) as usize;
    n > sealed.len() && (BLOCK..=MOST).contains(&n) && n % BLOCK == TAG_LEN
}
