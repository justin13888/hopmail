//! A journal that's open for writing.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;

use hopmail_container::{AccountKey, Id, Keyring};

use crate::checkpoint::{self, Stand};
use crate::disk::{Disk, Filesystem};
use crate::error::{Error, Result};
use crate::files::{Names, Place, checkpoint_name, segment_name};
use crate::format::{Base, Head, MAX_COMMIT, encode_commit, link};
use crate::record::Record;
use crate::recover::{Replay, Source, went_back};
use crate::report::{Opened, Position};
use crate::segment::{Segment, Writer};

/// How a journal is written. None of it matters to a reader.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// A segment with this many bytes gets no more commits. After a crash the last segment is
    /// written again whole, so this bounds that too.
    pub segment: u64,
    /// The records of a commit go in frames of about this many bytes. A larger record has a frame of
    /// its own.
    pub frame: usize,
}

/// Provisional until the benchmark.
impl Default for Options {
    fn default() -> Self {
        Self {
            segment: 16 << 20,
            frame: 1 << 20,
        }
    }
}

/// A journal, open for writing. Only the holder of the volume's lock may have one (UPG.1).
///
/// Dropping it is safe, and like a crash leaves the last segment without an end. Use
/// [`close`](Self::close). Everything here blocks until the disk is done.
pub struct Journal {
    disk: Box<dyn Disk>,
    dirs: [PathBuf; 2],
    account: Id,
    keys: Keyring,
    options: Options,
    /// The caller's term, its current key's epoch, and the number the next segment gets.
    base: Base,
    position: Position,
    segment: Option<Segment>,
    /// Whether starting segment `base.next` failed, so that it may be there.
    begun: bool,
    /// The newest checkpoint's commit, or 0.
    checkpoint: u64,
    /// Checkpoints that couldn't be written or read, and hold up nothing.
    unsound: BTreeSet<u64>,
}

/// What a later checkpoint has replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replaced {
    /// The file, in each copy that has it.
    pub paths: Vec<PathBuf>,
    /// When the checkpoint that replaced it was made, in milliseconds since 1970. It can be deleted
    /// 7 days or more after that (JRN.9).
    pub since: i64,
}

impl Journal {
    /// Starts a journal where there is none. `place.dir` is made if need be; the directory above it
    /// has to be there, and durable.
    ///
    /// It has nothing on disk but directories until the first commit, so after a crash before that,
    /// [`open`](Self::open) says [`Error::Missing`] and this can be called again.
    pub fn create(place: &Place, keys: &Keyring, term: u64, options: Options) -> Result<Self> {
        Self::create_on(Box::new(Filesystem), place, keys, term, options)
    }

    pub(crate) fn create_on(
        disk: Box<dyn Disk>,
        place: &Place,
        keys: &Keyring,
        term: u64,
        options: Options,
    ) -> Result<Self> {
        let dirs = place.copies();
        let names = Names::of_both(&*disk, &dirs)?;
        if names
            .iter()
            .any(|n| !n.segments.is_empty() || !n.checkpoints.is_empty())
        {
            return Err(Error::Exists);
        }
        let epoch = keys.current(place.account).ok_or(Error::NoKey)?.epoch();
        make_dirs(&*disk, &dirs, place)?;
        Ok(Self {
            disk,
            dirs,
            account: place.account,
            keys: keys.clone(),
            options,
            base: Base {
                term,
                epoch,
                next: 1,
            },
            position: Position::default(),
            segment: None,
            begun: false,
            checkpoint: 0,
            unsound: BTreeSet::new(),
        })
    }

    /// Opens a journal and gives `replay` what it holds.
    ///
    /// Both copies are the same when this returns (JRN.5). If commits that may have been
    /// acknowledged are gone from both, or a copy can't be opened for a reason other than damage,
    /// it's an error and nothing was written; what `replay` got is then to be thrown away.
    ///
    /// `term` is the caller's, no lower than any before it (UPG.2). New segments are sealed under
    /// the account's current key.
    ///
    /// This can't see that the newest files are missing from both copies, or that both are older
    /// than they were: the caller compares the position with what it knows (JRN.11).
    pub fn open(
        place: &Place,
        keys: &Keyring,
        term: u64,
        options: Options,
        replay: impl FnMut(Replay),
    ) -> Result<(Self, Opened)> {
        let disk = Box::new(Filesystem);
        Self::open_on(disk, place, keys, term, options, Writer::Gone, replay)
    }

    /// The same for a journal that was copied, perhaps while it was written to (BAK.1).
    ///
    /// The last commit may then have been copied halfway. It's cut off in both copies, and
    /// [`Opened::cut`] says so: never use this on a journal that isn't such a copy, where the same
    /// can mean that an acknowledged commit is damaged. Nothing that was found is logged.
    ///
    /// `again`: this may have been called before on the same files, and been stopped by a power cut.
    /// Then the first copy may also end in what only such a cut leaves.
    pub fn open_copy(
        place: &Place,
        keys: &Keyring,
        term: u64,
        options: Options,
        again: bool,
        replay: impl FnMut(Replay),
    ) -> Result<(Self, Opened)> {
        let disk = Box::new(Filesystem);
        Self::open_on(disk, place, keys, term, options, copied(again), replay)
    }

    pub(crate) fn open_on(
        disk: Box<dyn Disk>,
        place: &Place,
        keys: &Keyring,
        term: u64,
        options: Options,
        writer: Writer,
        mut replay: impl FnMut(Replay),
    ) -> Result<(Self, Opened)> {
        let dirs = place.copies();
        let source = Source {
            disk: &*disk,
            dirs: &dirs,
            account: place.account,
            keys,
        };
        let recovered = source.recover(writer, &mut replay)?;
        if recovered.opened.lost {
            return Err(Error::Lost {
                after: recovered.opened.position.commit,
                findings: recovered.opened.findings,
            });
        }
        let found = recovered.base;
        if term < found.term {
            return Err(Error::Term {
                given: term,
                found: found.term,
            });
        }
        // The keyring's newest, so no lower than any that opened a segment (KEY.9).
        let epoch = keys.current(place.account).ok_or(Error::NoKey)?.epoch();
        make_dirs(&*disk, &dirs, place)?;
        source.repair(&recovered)?;
        let journal = Self {
            disk,
            dirs,
            account: place.account,
            keys: keys.clone(),
            options,
            base: Base {
                term,
                epoch,
                next: found.next,
            },
            position: recovered.opened.position,
            segment: None,
            begun: false,
            checkpoint: recovered.checkpoint,
            unsound: recovered.unsound,
        };
        Ok((journal, recovered.opened))
    }

    /// Where it stands.
    pub fn position(&self) -> Position {
        self.position
    }

    /// Adds a commit. When this returns it's durable in both copies, and only then may it be
    /// acknowledged (JRN.1).
    ///
    /// After an error the journal stands where it stood and the commit can be tried again. If the
    /// process ends before another commit succeeds, the one that failed may be there after all.
    pub fn commit(
        &mut self,
        time: i64,
        write_id: Option<&[u8]>,
        records: &[Record],
    ) -> Result<Position> {
        let number = self.position.commit + 1;
        if number > MAX_COMMIT {
            return Err(Error::TooLarge("the commit number"));
        }
        let frames = encode_commit(number, time, write_id, records, self.options.frame)?;
        if self
            .segment
            .as_ref()
            .is_some_and(|s| s.len >= self.options.segment)
        {
            self.end_segment()?;
        }
        // Taken: it's only there again if everything went well (JRN.3).
        let segment = match self.segment.take() {
            Some(segment) => segment,
            None => self.start_segment(time)?,
        };
        self.segment = Some(segment.add(&frames)?);
        self.position = Position {
            commit: number,
            chain: link(
                &self.position.chain,
                frames.iter().map(hopmail_core::secret::SecretVec::as_slice),
            ),
        };
        Ok(self.position)
    }

    /// Writes the whole state to a checkpoint, so that opening starts there. `records` rebuild it as
    /// it is after the last commit, and `oldest` is the oldest commit whose tombstones are all among
    /// them.
    ///
    /// After an error the journal goes on without it.
    pub fn checkpoint(&mut self, time: i64, oldest: u64, records: &[Record]) -> Result<()> {
        let commit = self.position.commit;
        if commit == self.checkpoint {
            return Err(Error::Invalid("a checkpoint with no commit since the last"));
        }
        if !(1..=commit).contains(&oldest) {
            return Err(Error::Invalid("a checkpoint older than its tombstones"));
        }
        self.end_segment()?;
        if self.unsound.contains(&commit) {
            self.remove(&checkpoint_name(commit))?;
        }
        self.unsound.insert(commit);
        let stand = Stand {
            position: self.position,
            oldest,
            base: self.base,
            time,
        };
        let key = self.key()?;
        checkpoint::write(&*self.disk, &self.dirs, self.account, key, &stand, records)?;
        self.unsound.remove(&commit);
        self.checkpoint = commit;
        Ok(())
    }

    /// The segments, and then the checkpoints, that a later checkpoint has replaced, and when.
    /// Reads every checkpoint there is, and the heads of the segments they replaced.
    pub fn replaced(&self) -> Result<Vec<Replaced>> {
        let names = Names::of_both(&*self.disk, &self.dirs)?;
        let source = Source {
            disk: &*self.disk,
            dirs: &self.dirs,
            account: self.account,
            keys: &self.keys,
        };
        let checkpoints = &names[0].checkpoints | &names[1].checkpoints;
        let all = source.stands(checkpoints.range(..=self.checkpoint))?;
        let mut stands: Vec<_> = all
            .iter()
            .filter(|(commit, _)| names.iter().all(|n| n.checkpoints.contains(commit)))
            .map(|(_, stand)| stand)
            .collect();
        // One that opening passes over, for its term or epoch, replaced nothing. Once the files that
        // show it are gone, it may still claim segments written since the newest.
        if let Some(next) = stands.last().map(|newest| newest.base.next) {
            let segments = &names[0].segments | &names[1].segments;
            let heads = source.heads(segments.range(..next))?;
            stands.retain(|stand| {
                stand.base.next <= next && went_back(stand, &heads, &all).is_none()
            });
        }
        let mut replaced = Vec::new();
        let mut add = |of: fn(&Names) -> &BTreeSet<u64>,
                       name: fn(u64) -> String,
                       covers: fn(&Stand, u64) -> bool| {
            for &number in of(&names[0]).union(of(&names[1])) {
                let Some(by) = stands.iter().find(|stand| covers(stand, number)) else {
                    continue;
                };
                let copies = self.dirs.iter().zip(&names);
                let there = copies.filter(|(_, names)| of(names).contains(&number));
                replaced.push(Replaced {
                    paths: there.map(|(dir, _)| dir.join(name(number))).collect(),
                    since: by.time,
                });
            }
        };
        add(|n| &n.segments, segment_name, |s, n| s.base.next > n);
        add(
            |n| &n.checkpoints,
            checkpoint_name,
            |s, n| s.position.commit > n,
        );
        Ok(replaced)
    }

    /// Ends the last segment, so that the next start has nothing to repair.
    pub fn close(mut self) -> Result<()> {
        self.end_segment()
    }

    fn key(&self) -> Result<&AccountKey> {
        self.keys.current(self.account).ok_or(Error::NoKey)
    }

    fn start_segment(&mut self, time: i64) -> Result<Segment> {
        let number = self.base.next;
        if self.begun {
            // It holds no commit: none is added until both copies are there.
            self.remove(&segment_name(number))?;
        }
        self.begun = true;
        let head = Head {
            file: Id::default(),
            account: self.account,
            segment: number,
            term: self.base.term,
            epoch: self.base.epoch,
            chain: self.position.chain,
            first: self.position.commit + 1,
            started: time,
        };
        let segment = Segment::start(&*self.disk, &self.dirs, head, self.key()?.as_ref())?;
        self.begun = false;
        self.base.next += 1;
        Ok(segment)
    }

    fn end_segment(&mut self) -> Result<()> {
        match self.segment.take() {
            Some(segment) => segment.close(&self.position),
            None => Ok(()),
        }
    }

    /// Removes what a failed write left under a name that's needed again. The second copy goes
    /// first, so that it never has what the first doesn't.
    fn remove(&self, name: &str) -> Result<()> {
        for dir in self.dirs.iter().rev() {
            match self.disk.remove(&dir.join(name)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => self.disk.sync_dir(dir)?,
            }
        }
        Ok(())
    }
}

/// Makes the account's directory and the two in it, if they aren't there, and makes them durable
/// even if they are: a process killed right after making one may not have.
fn make_dirs(disk: &dyn Disk, dirs: &[PathBuf; 2], place: &Place) -> Result<()> {
    for dir in [&place.dir, &dirs[0], &dirs[1]] {
        match disk.create_dir(dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e.into()),
            _ => {}
        }
    }
    disk.sync_dir(&place.dir)?;
    if let Some(above) = place.dir.parent() {
        // A bare name's is empty, and means the working directory.
        let above = if above.as_os_str().is_empty() {
            ".".as_ref()
        } else {
            above
        };
        disk.sync_dir(above)?;
    }
    Ok(())
}

/// Reads a journal without changing anything, even while a writer is at work, and gives `replay`
/// what it holds.
///
/// This goes as far as the chain verifies. If commits that may have been acknowledged are gone,
/// [`Opened::lost`] says so.
pub fn read(place: &Place, keys: &Keyring, replay: impl FnMut(Replay)) -> Result<Opened> {
    read_on(&Filesystem, place, keys, Writer::Busy, replay)
}

/// Reads a journal as [`Journal::open_copy`] would open it, without changing anything.
pub fn read_copy(
    place: &Place,
    keys: &Keyring,
    again: bool,
    replay: impl FnMut(Replay),
) -> Result<Opened> {
    read_on(&Filesystem, place, keys, copied(again), replay)
}

fn copied(again: bool) -> Writer {
    if again {
        Writer::Reopened
    } else {
        Writer::Copied
    }
}

pub(crate) fn read_on(
    disk: &dyn Disk,
    place: &Place,
    keys: &Keyring,
    writer: Writer,
    mut replay: impl FnMut(Replay),
) -> Result<Opened> {
    let source = Source {
        disk,
        dirs: &place.copies(),
        account: place.account,
        keys,
    };
    Ok(source.recover(writer, &mut replay)?.opened)
}
