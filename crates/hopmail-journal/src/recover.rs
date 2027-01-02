//! Finding the longest valid chain across both copies, and what's wrong with each (JRN.5, JRN.6).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use hopmail_container::{Id, Keyring};

use crate::checkpoint::Stand;
use crate::disk::{Disk, Existing, Points, WHOLE, write_whole};
use crate::error::{Error, Result};
use crate::files::{Names, checkpoint_name, segment_name};
use crate::format::{Base, Commit};
use crate::record::Record;
use crate::report::{Finding, Opened, Position, What};
use crate::segment::Writer;
use crate::{checkpoint, segment};

/// The crash points of rewriting a copy.
pub(crate) const REPAIR: Points = [
    "journal.repair.written",
    "journal.repair.synced",
    "journal.repair.renamed",
    "journal.repair.durable",
];

/// What a journal holds, given in order: the state at its newest checkpoint if it has one, then each
/// commit after that.
#[derive(Debug)]
pub enum Replay {
    /// The whole state at a commit. Comes first, or not at all.
    State(Vec<Record>),
    /// The next commit.
    Commit(Commit),
}

/// Where a journal's files are and what opens them.
pub(crate) struct Source<'a> {
    pub disk: &'a dyn Disk,
    pub dirs: &'a [PathBuf; 2],
    pub account: Id,
    pub keys: &'a Keyring,
}

/// A file whose copies have to be written again.
enum Repair {
    Checkpoint(u64, [bool; 2]),
    Segment(u64, Position, [bool; 2]),
    /// The last segment, closed and the same in both copies, but perhaps never synced.
    Sync(u64),
}

/// A journal that has been read, and nothing written yet.
pub(crate) struct Recovered {
    pub opened: Opened,
    /// The highest term and key epoch, and the number the next segment gets.
    pub base: Base,
    /// The newest good checkpoint's commit, or 0.
    pub checkpoint: u64,
    /// Checkpoints that can't be read. One may be written again.
    pub unsound: BTreeSet<u64>,
    repairs: Vec<Repair>,
}

/// Collects what's found, and logs it unless the caller is to say it.
struct Findings<'a> {
    dirs: &'a [PathBuf; 2],
    log: bool,
    list: Vec<Finding>,
}

impl Findings<'_> {
    fn add(&mut self, name: &str, copies: [Option<What>; 2]) {
        for (dir, what) in self.dirs.iter().zip(copies) {
            if let Some(what) = what {
                let finding = Finding {
                    path: dir.join(name),
                    what,
                };
                if self.log {
                    finding.log();
                }
                self.list.push(finding);
            }
        }
    }
}

impl Source<'_> {
    fn segment(&self, number: u64, most: u64) -> Result<segment::Loaded> {
        segment::load(self.disk, self.dirs, number, self.account, self.keys, most)
    }

    fn checkpoint(&self, commit: u64) -> Result<checkpoint::Loaded> {
        checkpoint::load(self.disk, self.dirs, commit, self.account, self.keys)
    }

    /// Reads the journal and passes on what it holds, as far as it verifies.
    pub fn recover(&self, writer: Writer, replay: &mut dyn FnMut(Replay)) -> Result<Recovered> {
        let names = Names::of_both(self.disk, self.dirs)?;
        let union = |of: fn(&Names) -> &BTreeSet<u64>| of(&names[0]) | of(&names[1]);
        let segments = union(|n| &n.segments);
        let checkpoints = union(|n| &n.checkpoints);
        if segments.is_empty() && checkpoints.is_empty() {
            return Err(Error::Missing);
        }
        let mut findings = Findings {
            dirs: self.dirs,
            log: writer != Writer::Copied,
            list: Vec::new(),
        };
        let mut repairs = Vec::new();

        let mut unsound = BTreeSet::new();
        let mut at = Position::default();
        let (mut newest, mut oldest, mut time) = (0, 1, None);
        let mut base = Base {
            term: 0,
            epoch: 0,
            next: 1,
        };
        for &commit in checkpoints.iter().rev() {
            let found = match self.checkpoint(commit)? {
                checkpoint::Loaded::Found(found) => found,
                checkpoint::Loaded::Unreadable(why) => {
                    findings.add(
                        &checkpoint_name(commit),
                        why.map(|w| Some(What::Damaged(w))),
                    );
                    unsound.insert(commit);
                    continue;
                }
            };
            let heads = self.heads(segments.range(..found.stand.base.next))?;
            let stands = self.stands(checkpoints.range(..commit))?;
            let wrong = went_back(&found.stand, &heads, &stands);
            if wrong.is_some() {
                findings.add(&checkpoint_name(commit), [wrong; 2]);
                unsound.insert(commit);
                continue;
            }
            findings.add(&checkpoint_name(commit), found.copies);
            if found.copies.iter().any(Option::is_some) {
                repairs.push(Repair::Checkpoint(
                    commit,
                    found.copies.map(|c| c.is_some()),
                ));
            }
            replay(Replay::State(found.records()?));
            (at, oldest, base) = (found.stand.position, found.stand.oldest, found.stand.base);
            (newest, time) = (commit, Some(found.stand.time));
            break;
        }

        let (mut lost, mut cut) = (false, None);
        // The segment before the one that's read: how it ends shows only then.
        let mut before: Option<Box<segment::Found>> = None;
        // Whether something unreadable came after it.
        let mut hole = false;
        for &number in segments.range(base.next..) {
            let name = segment_name(number);
            let found = match self.segment(number, WHOLE)? {
                segment::Loaded::Found(found) => found,
                segment::Loaded::Unreadable(why) => {
                    findings.add(&name, why.map(|w| Some(What::Damaged(w))));
                    hole = true;
                    continue;
                }
            };
            let own = Base {
                term: found.head.term,
                epoch: found.head.epoch,
                next: number,
            };
            let wrong = if let Some(wrong) = own.after(base.term, base.epoch) {
                Some(wrong)
            } else if before.as_mut().map_or(at == found.head.before(), |b| {
                b.ends_before(&found.head.before())
            }) {
                None
            } else {
                Some(What::Damaged("it doesn't continue what's before it"))
            };
            if wrong.is_some() {
                findings.add(&name, [wrong; 2]);
                hole = true;
                break;
            }
            hole = false;
            (base.term, base.epoch) = (found.head.term, found.head.epoch);
            if let Some(before) = before.replace(found) {
                at = before.end();
                let verdict = before.judge(true, writer);
                findings.add(&segment_name(before.number), verdict.copies);
                if verdict.copies.iter().any(Option::is_some) {
                    let copies = verdict.copies.map(|c| c.is_some());
                    repairs.push(Repair::Segment(before.number, at, copies));
                }
                time = before.commits.last().map(|c| c.time).or(time);
                pass_on(before.commits, replay);
            }
        }
        lost |= hole;
        // A checkpoint that can't be read still says how far the journal went.
        let goes_on = |at: Position| unsound.last().is_some_and(|&commit| commit > at.commit);
        if let Some(last) = before {
            at = last.end();
            lost |= goes_on(at);
            // Nothing is cut off a journal that's damaged elsewhere.
            let writer = if lost { Writer::Gone } else { writer };
            let verdict = last.judge(false, writer);
            findings.add(&segment_name(last.number), verdict.copies);
            lost |= verdict.lost;
            cut = verdict.cut;
            // A process that was killed left writes that may not have been synced, and one whose
            // sync failed, pages that only look written. So the last segment is written again.
            repairs.push(
                if last.closed && verdict.copies.iter().all(Option::is_none) {
                    Repair::Sync(last.number)
                } else {
                    Repair::Segment(last.number, at, [true; 2])
                },
            );
            time = last.commits.last().map(|c| c.time).or(time);
            pass_on(last.commits, replay);
        }
        lost |= goes_on(at);

        let last = segments.last().copied().unwrap_or(0);
        base.next = base.next.max(last.saturating_add(1));
        Ok(Recovered {
            opened: Opened {
                position: at,
                oldest,
                term: base.term,
                time,
                lost,
                cut,
                findings: findings.list,
            },
            base,
            checkpoint: newest,
            unsound,
            repairs,
        })
    }

    /// What the heads of those of these segments say that can be read.
    pub fn heads<'n>(&self, numbers: impl Iterator<Item = &'n u64>) -> Result<BTreeMap<u64, Base>> {
        let mut heads = BTreeMap::new();
        for &number in numbers {
            if let segment::Loaded::Found(found) = self.segment(number, segment::HEAD)? {
                let base = Base {
                    term: found.head.term,
                    epoch: found.head.epoch,
                    next: number,
                };
                heads.insert(number, base);
            }
        }
        Ok(heads)
    }

    /// Where those of these checkpoints stand that can be read.
    pub fn stands<'n>(
        &self,
        commits: impl Iterator<Item = &'n u64>,
    ) -> Result<BTreeMap<u64, Stand>> {
        let mut stands = BTreeMap::new();
        for &commit in commits {
            if let checkpoint::Loaded::Found(found) = self.checkpoint(commit)? {
                stands.insert(commit, found.stand);
            }
        }
        Ok(stands)
    }

    /// Makes both copies the same, and durable.
    pub fn repair(&self, recovered: &Recovered) -> Result<()> {
        // A process killed right after naming a file in the first copy may not have synced the name.
        // The second copy must never have what the first could still lose.
        self.disk.sync_dir(&self.dirs[0])?;
        for dir in self.dirs {
            for name in self.disk.list(dir)? {
                if hopmail_container::is_temporary(&name) {
                    self.disk.remove(&dir.join(name))?;
                }
            }
        }
        for repair in &recovered.repairs {
            match repair {
                Repair::Checkpoint(commit, copies) => {
                    let checkpoint::Loaded::Found(found) = self.checkpoint(*commit)? else {
                        return Err(CHANGED);
                    };
                    self.rewrite(&checkpoint_name(*commit), found.truth(), *copies)?;
                }
                Repair::Segment(number, end, copies) => {
                    let segment::Loaded::Found(mut found) = self.segment(*number, WHOLE)? else {
                        return Err(CHANGED);
                    };
                    if !found.ends_before(end) {
                        return Err(CHANGED);
                    }
                    self.rewrite(&segment_name(*number), found.truth(), *copies)?;
                }
                Repair::Sync(number) => {
                    for dir in self.dirs {
                        self.disk.sync(&dir.join(segment_name(*number)))?;
                    }
                }
            }
        }
        for dir in self.dirs {
            self.disk.sync_dir(dir)?;
        }
        Ok(())
    }

    fn rewrite(&self, name: &str, truth: &[u8], copies: [bool; 2]) -> Result<()> {
        for (dir, _) in self.dirs.iter().zip(copies).filter(|(_, bad)| *bad) {
            write_whole(self.disk, dir, name, truth, Existing::Replace, &REPAIR)?;
        }
        Ok(())
    }
}

/// What's wrong with a checkpoint, if a file it replaced is still there and has a higher term or a
/// newer key. One of those that can't be read says no more than one that was deleted.
pub(crate) fn went_back(
    stand: &Stand,
    heads: &BTreeMap<u64, Base>,
    stands: &BTreeMap<u64, Stand>,
) -> Option<What> {
    let heads = heads.range(..stand.base.next).map(|(_, base)| base);
    let stands = stands.range(..stand.position.commit);
    heads
        .chain(stands.map(|(_, before)| &before.base))
        .find_map(|before| stand.base.after(before.term, before.epoch))
}

const CHANGED: Error = Error::Invalid("the journal changed while it was opened");

fn pass_on(commits: Vec<Commit>, replay: &mut dyn FnMut(Replay)) {
    for commit in commits {
        replay(Replay::Commit(commit));
    }
}
