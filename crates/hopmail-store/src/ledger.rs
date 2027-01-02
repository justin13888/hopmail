//! A journal and the state it adds up to.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard};

use hopmail_container::Keyring;
use hopmail_core::telemetry::kind;
use hopmail_journal::{Error as Broken, Journal, Opened, Options, Place, Position, Record, Replay};
use hopmail_model::{AccountId, Commit, Error, Result, Time, WriteId};
use tokio::sync::watch;

use crate::{error, object, time};

/// Commits after which a checkpoint is worth writing: enough to matter at a start. `journal.md` has
/// it too.
const CHECKPOINT: u64 = 1000;

/// What a journal's records add up to.
pub(crate) trait State: Send + Sync {
    /// A record, understood.
    type Change;

    fn write(change: &Self::Change) -> Record;

    /// `None` if this build can't make sense of it.
    fn read(&self, record: &Record) -> Option<Self::Change>;

    /// Makes the changes of one commit. The only way there is to change a state.
    fn apply(&mut self, commit: Commit, time: Time, changes: Vec<Self::Change>);

    /// Takes over what a checkpoint held, into an empty state.
    fn restore(&mut self, changes: Vec<Self::Change>);

    /// Told once everything was replayed: the last commit, and the newest of those whose tombstones
    /// may be gone.
    fn settle(&mut self, last: Commit, forgotten: Commit);

    /// What [`restore`](Self::restore) needs to make this state again, and the oldest commit whose
    /// tombstones are all among it.
    fn whole(&self) -> (Commit, Vec<Self::Change>);
}

/// A state, and the journal that every change to it goes through first.
pub(crate) struct Ledger<S> {
    writer: Mutex<Writer>,
    state: RwLock<S>,
    moved: watch::Sender<Commit>,
}

struct Writer {
    /// `None` once it's closed.
    journal: Option<Journal>,
    /// Commits since the last checkpoint.
    since: u64,
}

/// Whose journal, where, and how it's opened.
pub(crate) struct Whose<'a> {
    pub account: AccountId,
    pub dir: PathBuf,
    pub keys: &'a Keyring,
    pub term: u64,
}

impl Whose<'_> {
    pub fn place(&self) -> Place {
        Place {
            dir: self.dir.clone(),
            account: self.account.to_bytes(),
        }
    }
}

/// A state that a journal is replayed into.
struct Replaying<S> {
    state: S,
    /// Commits since the last checkpoint.
    since: u64,
    /// Whether this build could make sense of everything so far.
    known: bool,
}

impl<S: State> Replaying<S> {
    fn into(state: S) -> Self {
        Self {
            state,
            since: 0,
            known: true,
        }
    }

    fn take(&mut self, replay: Replay) {
        // The rest would add up to something else.
        if !self.known {
            return;
        }
        let state = &mut self.state;
        let read = |records: &[Record]| -> Option<Vec<_>> {
            records.iter().map(|record| state.read(record)).collect()
        };
        match replay {
            Replay::State(records) => match read(&records) {
                Some(changes) => state.restore(changes),
                None => self.known = false,
            },
            Replay::Commit(commit) => match read(&commit.records) {
                Some(changes) => {
                    self.since += 1;
                    state.apply(Commit(commit.number), Time(commit.time), changes);
                }
                None => self.known = false,
            },
        }
    }

    fn known(&self) -> Result<(), Broken> {
        let known = self.known.then_some(());
        known.ok_or(Broken::Malformed("a record"))
    }

    /// The state once that was all, and the commits since the last checkpoint.
    fn settled(mut self, opened: &Opened) -> (S, u64) {
        let last = Commit(opened.position.commit);
        self.state
            .settle(last, Commit(opened.oldest.saturating_sub(1)));
        (self.state, self.since)
    }
}

impl<S: State> Ledger<S> {
    /// Starts a journal where there's none, with nothing in it.
    pub fn create(whose: &Whose<'_>, state: S) -> Result<Self, Broken> {
        let journal = Journal::create(&whose.place(), whose.keys, whose.term, Options::default())?;
        Ok(Self::new(journal, 0, state))
    }

    /// Opens a journal that once stood at `recorded`, or later, and brings the empty `state` up to
    /// it.
    ///
    /// It's read before it's opened, since opening writes: one that's refused is left as it is, for
    /// whoever repairs it (JRN.6).
    pub fn open(whose: &Whose<'_>, state: S, recorded: Option<Position>) -> Result<Self, Broken> {
        let mut replaying = Replaying::into(state);
        let place = whose.place();
        let found = hopmail_journal::read(&place, whose.keys, |r| replaying.take(r))?;
        replaying.known()?;
        // What's missing from the end of both copies shows only here (JRN.11).
        if let Some(was) = recorded {
            let is = found.position;
            if is.commit < was.commit || (is.commit == was.commit && is.chain != was.chain) {
                tracing::error!(
                    kind = kind::ROLLBACK,
                    account = %whose.account,
                    at = is.commit,
                    was_at = was.commit,
                    "the journal went back in time"
                );
                return Err(Broken::Lost {
                    after: is.commit,
                    findings: found.findings,
                });
            }
        }
        let options = Options::default();
        let (journal, opened) = Journal::open(&place, whose.keys, whose.term, options, drop)?;
        // The volume's lock keeps others out, so the disk gave two answers.
        if opened.position != found.position {
            return Err(Broken::Invalid("the journal changed while it was opened"));
        }
        let (state, since) = replaying.settled(&opened);
        Ok(Self::new(journal, since, state))
    }

    /// What the journal of a backup adds up to, brought into the empty `state`, and how it was
    /// found. Nothing is written or logged. `again`: a restore of it may have been begun before.
    pub fn read_copy(whose: &Whose<'_>, state: S, again: bool) -> Result<(S, Opened), Broken> {
        let mut replaying = Replaying::into(state);
        let replay = |r| replaying.take(r);
        let found = hopmail_journal::read_copy(&whose.place(), whose.keys, again, replay)?;
        replaying.known()?;
        Ok((replaying.settled(&found).0, found))
    }

    /// Opens the journal of a backup, which [`read_copy`](Self::read_copy) found to end at `end`.
    /// What was copied halfway is cut off.
    pub fn open_copy(
        whose: &Whose<'_>,
        state: S,
        end: Position,
        again: bool,
    ) -> Result<Self, Broken> {
        let mut replaying = Replaying::into(state);
        let replay = |r| replaying.take(r);
        let options = Options::default();
        let place = whose.place();
        let (journal, opened) =
            Journal::open_copy(&place, whose.keys, whose.term, options, again, replay)?;
        replaying.known()?;
        if opened.position != end {
            return Err(Broken::Invalid("the journal changed since it was checked"));
        }
        let (state, since) = replaying.settled(&opened);
        Ok(Self::new(journal, since, state))
    }

    fn new(journal: Journal, since: u64, state: S) -> Self {
        Self {
            moved: watch::Sender::new(Commit(journal.position().commit)),
            writer: Mutex::new(Writer {
                journal: Some(journal),
                since,
            }),
            state: RwLock::new(state),
        }
    }

    /// The state, as of the last commit that's durable. Hold it briefly.
    pub fn state(&self) -> RwLockReadGuard<'_, S> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// The newest commit, and word of the next ones.
    pub fn moved(&self) -> watch::Receiver<Commit> {
        self.moved.subscribe()
    }

    fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes one commit of the changes that `plan` works out from the state and the commit's number.
    /// If there are none, there's no commit.
    ///
    /// When this returns they're durable, and seen by everyone (JRN.1). After an error nothing has
    /// changed.
    pub fn commit<T>(
        &self,
        now: Time,
        write: Option<WriteId>,
        plan: impl FnOnce(&S, Commit) -> Result<(Vec<S::Change>, T)>,
    ) -> Result<T> {
        let mut writer = self.writer();
        let journal = writer.journal.as_mut().ok_or(Error::Unavailable)?;
        let next = Commit(journal.position().commit).next();
        let (changes, answer, records) = {
            let state = self.state();
            let (changes, answer) = plan(&state, next)?;
            if changes.is_empty() {
                return Ok(answer);
            }
            let records: Vec<_> = changes.iter().map(S::write).collect();
            // Once written, a record that can't be read would keep the journal from opening again.
            if !records.iter().all(|record| state.read(record).is_some()) {
                return Err(Error::Unsupported);
            }
            (changes, answer, records)
        };
        let write = write.map(WriteId::to_bytes);
        let write = write.as_ref().map(<[u8; 16]>::as_slice);
        let written = journal.commit(now.0, write, &records);
        written.map_err(|e| error::journal(&e))?;
        writer.since += 1;
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.apply(next, now, changes);
        drop(state);
        self.moved.send_replace(next);
        Ok(answer)
    }

    /// Changes only what's remembered, not what is: forgetting what's old enough. It's gone for good
    /// with the next checkpoint.
    pub fn forget(&self, forget: impl FnOnce(&mut S)) {
        let _writer = self.writer();
        forget(&mut self.state.write().unwrap_or_else(PoisonError::into_inner));
    }

    /// Where the journal stands. `None` once it's closed.
    pub fn position(&self) -> Option<Position> {
        self.writer().journal.as_ref().map(Journal::position)
    }

    /// Writes the whole state down if that's worth it, and deletes what an earlier time replaced
    /// (JRN.9).
    pub fn tidy(&self, now: Time) -> Result<()> {
        if self.writer().since >= CHECKPOINT {
            self.checkpoint(now)?;
        }
        let writer = self.writer();
        let journal = writer.journal.as_ref().ok_or(Error::Unavailable)?;
        for old in journal.replaced().map_err(|e| error::journal(&e))? {
            if time::passed(Time(old.since), time::REPLACED, now) {
                // The second copy never has what the first doesn't.
                for path in old.paths.iter().rev() {
                    object::remove(path).map_err(|e| error::io(&e, "a journal"))?;
                }
            }
        }
        Ok(())
    }

    /// Writes the whole state down, so that the next start begins there.
    pub fn checkpoint(&self, now: Time) -> Result<()> {
        let mut writer = self.writer();
        if writer.since == 0 {
            return Ok(());
        }
        let journal = writer.journal.as_mut().ok_or(Error::Unavailable)?;
        let (oldest, records) = {
            let (oldest, changes) = self.state().whole();
            let records: Vec<_> = changes.iter().map(S::write).collect();
            (oldest, records)
        };
        let written = journal.checkpoint(now.0, oldest.0, &records);
        written.map_err(|e| error::journal(&e))?;
        writer.since = 0;
        Ok(())
    }

    /// Ends the journal. Nothing can be committed afterwards.
    pub fn close(&self) -> Result<()> {
        let journal = self.writer().journal.take();
        journal
            .map_or(Ok(()), Journal::close)
            .map_err(|e| error::journal(&e))
    }
}
