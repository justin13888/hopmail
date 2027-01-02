//! Putting a backup into use (BAK.7): first everything is checked and nothing changed, then the
//! volume gets what makes old tokens and UIDs void.
//!
//! The changes go in an order in which a process can be killed anywhere and the next one start over:
//!
//! 1. `FORMAT` says that it's being restored. No server opens the volume from here on.
//! 2. The root key is written, where the recovery key had to yield it. If that can't be done,
//!    `FORMAT` is as it was.
//! 3. Key files are mended from their other copy.
//! 4. In each account, the journal is mended, or cut, and every `UIDVALIDITY` raised.
//! 5. The same for the server's own journal, which gets a new incarnation and where each account
//!    now stands.
//! 6. `FORMAT` is as it always is.
//!
//! Each step leaves what the check accepts, so starting over does all of them again. Only where the
//! server's journal says the accounts stood can't be compared any more.

use std::fs::{self, File};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use hopmail_container::{
    Contents, Error as Sealed, Header, Id, Keyring, KeyringFile, RecoveryFile, RecoveryKey,
    Restored, RootKey, RootKeys, TwoCopies, Why, check_closed,
};
use hopmail_core::crash;
use hopmail_journal::{Opened, Position, What};
use hopmail_model::{AccountId, ByteRange, Error, Incarnation, SecretText, Time, VolumeStatus};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::account::{directory, own_keys};
use crate::directory::{Change, Directory, Volume};
use crate::error::OpenError;
use crate::ledger::{Ledger, Whose};
use crate::mail::MailState;
use crate::object::Files;
use crate::volume::{Held, SERVER_ACCOUNT, Stage, make_dir, write_small};
use crate::world::unwritten;

/// Where a test can kill the process with [`hopmail_core::crash`] between two steps of a restore,
/// beside the points that the container and the journal have within them.
pub const RESTORE_POINTS: [&str; 6] = [
    "restore.begun",
    "restore.key",
    "restore.keys",
    "restore.account",
    "restore.accounts",
    "restore.server",
];

/// How many flaws are listed by file before the rest is only counted.
const LISTED: usize = 10_000;

/// What checking a backup came to. Nothing was changed.
#[derive(Clone, Serialize, Deserialize)]
pub enum BackupCheck {
    /// There's no root key, so the recovery key is needed.
    KeyNeeded,
    /// What was typed isn't a recovery key.
    Mistyped,
    /// It's a recovery key, but another volume's.
    WrongKey,
    /// Everything was read.
    Checked(Backup),
}

/// What's in a backup.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Backup {
    /// Whether a restore of it was begun before, and not finished.
    pub resumed: bool,
    /// The server's own journal.
    pub server: Extent,
    /// Every account whose journal can be read.
    pub accounts: Vec<BackupAccount>,
    /// Everything that's wrong, by file.
    pub flaws: Vec<Flaw>,
    /// How many more files are lost than that lists: a disk that's gone may have had millions.
    pub unlisted: u64,
}

/// An account in a backup.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupAccount {
    /// Its id.
    pub id: AccountId,
    /// Its name, which is often an address.
    pub name: String,
    /// How many messages it has.
    pub messages: u64,
    /// How far its journal goes.
    pub journal: Extent,
    /// The commit that it once had reached, if that's a later one than it has.
    pub behind: Option<u64>,
}

/// How far a journal goes.
#[derive(Clone, Copy, Default, Serialize, Deserialize)]
pub struct Extent {
    /// Its last commit.
    pub commit: u64,
    /// When that was made.
    pub time: Option<Time>,
    /// How many bytes there are of another one that isn't there whole. They will be cut off.
    pub cut: Option<u64>,
}

/// Something wrong with a backup.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flaw {
    /// The file or directory, unless it's about none.
    pub path: Option<PathBuf>,
    /// What's wrong.
    pub what: String,
    /// What that means.
    pub grade: Grade,
}

/// What a flaw means.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Grade {
    /// Nothing is lost: another file has the same, and it's mended from that.
    Harmless,
    /// This one thing is lost, and the rest can be restored without it.
    Lost,
    /// Nothing can be restored.
    Fatal,
}

impl Backup {
    /// How bad the worst of it is.
    pub fn worst(&self) -> Option<Grade> {
        let unlisted = (self.unlisted > 0).then_some(Grade::Lost);
        let listed = self.flaws.iter().map(|flaw| flaw.grade);
        listed.chain(unlisted).max()
    }

    fn flaw(&mut self, grade: Grade, path: impl Into<Option<PathBuf>>, what: impl Into<String>) {
        if grade == Grade::Lost && self.flaws.len() >= LISTED {
            self.unlisted += 1;
            return;
        }
        self.flaws.push(Flaw {
            path: path.into(),
            what: what.into(),
            grade,
        });
    }

    /// Notes what was found in a journal. Writes that were cut short are in its [`Extent`].
    fn found(&mut self, opened: &Opened) {
        let grade = if opened.lost {
            Grade::Fatal
        } else {
            Grade::Harmless
        };
        for finding in &opened.findings {
            let what = match finding.what {
                What::Interrupted if opened.lost => "it's cut short",
                What::Interrupted => continue,
                What::Damaged(why) => why,
                What::TermWentBack => "its writer's term is lower than one before it",
                What::EpochWentBack => "its key is older than one before it",
                _ => "it isn't as it was written",
            };
            self.flaw(grade, finding.path.clone(), what);
        }
    }
}

/// A backup that can be restored, and all that takes.
pub(crate) struct Plan {
    /// Every root key that may seal the keyring, and the one that does.
    roots: Vec<RootKey>,
    root: RootKey,
    /// Whether that one has to be written to its mount.
    write_root: bool,
    recovery: Option<RecoveryKey>,
    /// A sealed root key whose bytes have to be written over those of its damaged copy.
    good_recovery: Option<(PathBuf, PathBuf)>,
    keyring: Keyring,
    /// Higher than any writer's so far.
    term: u64,
    server: Position,
    accounts: Vec<(AccountId, Position)>,
    /// When the newest commit was made.
    newest: Time,
    /// Whether a restore was begun before, and not finished.
    resumed: bool,
    /// Whether something can't be restored, which whoever restores has to accept.
    pub loses: bool,
}

/// Checks everything that's on the volume, without changing any of it. There's a plan if it can be
/// restored.
pub(crate) fn check(
    held: &Held,
    typed: Option<&SecretText>,
    now: Time,
) -> (BackupCheck, Option<Plan>) {
    let mut backup = Backup::default();
    let plan = match Checking::new(held, &mut backup).all(typed, now) {
        Ok(Ok(plan)) => plan,
        Ok(Err(answer)) => return (answer, None),
        Err(e) => {
            backup.flaw(Grade::Fatal, None, e.to_string());
            None
        }
    };
    let worst = backup.worst();
    let plan = plan.filter(|_| worst != Some(Grade::Fatal));
    let plan = plan.map(|plan| Plan {
        loses: worst == Some(Grade::Lost),
        ..plan
    });
    (BackupCheck::Checked(backup), plan)
}

struct Checking<'a> {
    held: &'a Held,
    backup: &'a mut Backup,
}

/// The keys, as far as there are any.
struct Keys {
    roots: Vec<RootKey>,
    recovery: Option<RecoveryKey>,
    good_recovery: Option<(PathBuf, PathBuf)>,
}

impl<'a> Checking<'a> {
    fn new(held: &'a Held, backup: &'a mut Backup) -> Self {
        Self { held, backup }
    }

    fn fatal(&mut self, path: impl Into<Option<PathBuf>>, what: impl Into<String>) {
        self.backup.flaw(Grade::Fatal, path, what);
    }

    /// The inner error is an answer that isn't about what's in the backup.
    fn all(
        mut self,
        typed: Option<&SecretText>,
        now: Time,
    ) -> Result<Result<Option<Plan>, BackupCheck>, OpenError> {
        match self.held.stage()? {
            Stage::Restoring => self.backup.resumed = true,
            Stage::Is(VolumeStatus::Ready) => {}
            Stage::Is(_) => {
                let what = "it's missing: this isn't a whole backup of a volume";
                self.fatal(self.held.dir.join("FORMAT"), what);
                return Ok(Ok(None));
            }
        }
        let path = &self.held.root_key;
        let write_root = !path.try_exists().map_err(OpenError::io(path))?;
        let keys = if write_root {
            match self.recover(typed)? {
                Ok(keys) => keys,
                Err(answer) => return Ok(Err(answer)),
            }
        } else {
            let good_recovery = self.sealed_root()?;
            Some(Keys {
                roots: vec![self.held.root()?],
                recovery: None,
                good_recovery,
            })
        };
        let Some(keys) = keys else {
            return Ok(Ok(None));
        };
        let opened = peek::<Keyring>(&self.held.dir, &keys.roots.iter().collect::<Vec<_>>())?;
        let (keyring, sealed_by) = match opened {
            Ok(peeked) => {
                self.mended(peeked.restored);
                (peeked.contents, peeked.sealed_by)
            }
            Err(e) => {
                let what = match e {
                    Sealed::OtherKey => format!("another root key than this volume's: {e}"),
                    e => e.to_string(),
                };
                self.fatal(self.held.dir.join("keyring"), what);
                return Ok(Ok(None));
            }
        };
        let root = keys.roots.iter().find(|k| k.as_ref().id() == sealed_by);
        let root = root.ok_or(OpenError::Keyring(Sealed::OtherKey))?.clone();

        let journals = self.journals(&keyring, now);
        Ok(Ok(journals.map(|journals| Plan {
            root,
            write_root,
            roots: keys.roots,
            recovery: keys.recovery,
            good_recovery: keys.good_recovery,
            keyring,
            term: journals.term + 1,
            server: journals.server,
            accounts: journals.accounts,
            newest: journals.newest,
            resumed: self.backup.resumed,
            loses: false,
        })))
    }

    /// The root keys that the recovery key yields.
    fn recover(
        &mut self,
        typed: Option<&SecretText>,
    ) -> Result<Result<Option<Keys>, BackupCheck>, OpenError> {
        let Some(typed) = typed else {
            return Ok(Err(BackupCheck::KeyNeeded));
        };
        let Ok(key) = RecoveryKey::from_written(typed.expose()) else {
            return Ok(Err(BackupCheck::Mistyped));
        };
        match peek::<RootKeys>(&self.held.dir, &[&key])? {
            Ok(peeked) => {
                self.mended(peeked.restored);
                Ok(Ok(Some(Keys {
                    roots: peeked.contents.keys().to_vec(),
                    recovery: Some(key),
                    good_recovery: None,
                })))
            }
            Err(Sealed::OtherKey) => Ok(Err(BackupCheck::WrongKey)),
            Err(e) => {
                self.fatal(self.held.dir.join("recovery"), e.to_string());
                Ok(Ok(None))
            }
        }
    }

    /// Checks the sealed root key as far as that can be done without the recovery key (BAK.4). Gives
    /// a good copy and the damaged one that it has to replace.
    fn sealed_root(&mut self) -> Result<Option<(PathBuf, PathBuf)>, OpenError> {
        let paths = RootKeys::NAMES.map(|name| self.held.dir.join(name));
        let mut bad = Vec::new();
        for (i, path) in paths.iter().enumerate() {
            let checked = File::open(path).map_err(Sealed::from);
            match checked.and_then(|file| check_closed(&file)) {
                Ok(()) => {}
                Err(Sealed::Io(e)) if !is_damage(&e) => return Err(OpenError::io(path)(e)),
                Err(e) => bad.push((i, said(&e))),
            }
        }
        let [one, other] = &paths;
        let (grade, repair) = match &bad[..] {
            [] => return Ok(None),
            [(0, _)] => (Grade::Harmless, Some((other.clone(), one.clone()))),
            [_] => (Grade::Harmless, Some((one.clone(), other.clone()))),
            _ => (Grade::Lost, None),
        };
        for (i, what) in bad {
            self.backup.flaw(grade, paths[i].clone(), what);
        }
        Ok(repair)
    }

    fn mended(&mut self, restored: Option<Restored>) {
        if let Some(Restored { path, why }) = restored {
            let what = match why {
                Why::Missing => "it's missing".to_owned(),
                Why::Older => "it's older than its other copy".to_owned(),
                Why::Damaged(e) => said(&e),
            };
            self.backup.flaw(Grade::Harmless, path, what);
        }
    }

    /// Reads every journal. `None` if it can't be told which accounts there are.
    fn journals(&mut self, keyring: &Keyring, now: Time) -> Option<Journals> {
        let whose = Whose {
            account: SERVER_ACCOUNT,
            dir: directory(&self.held.dir, SERVER_ACCOUNT),
            keys: &own_keys(keyring, SERVER_ACCOUNT),
            term: 0,
        };
        let (server, opened) =
            match Ledger::read_copy(&whose, Directory::default(), self.backup.resumed) {
                Ok(read) => read,
                Err(e) => {
                    self.fatal(whose.dir.join("journal"), e.to_string());
                    return None;
                }
            };
        self.backup.server = extent(&opened);
        self.backup.found(&opened);
        if opened.lost {
            self.fatal(whose.dir.join("journal"), gone_after(&opened));
        }
        if server.volume.is_none() {
            self.fatal(whose.dir.join("journal"), "no incarnation");
        }
        let mut journals = Journals {
            term: opened.term,
            server: opened.position,
            accounts: Vec::new(),
            newest: opened.time.map_or_default(Time),
        };
        let mut accounts: Vec<_> = server.accounts().collect();
        accounts.sort_by(|a, b| a.name.cmp(&b.name));
        for account in accounts {
            let whose = Whose {
                account: account.id,
                dir: directory(&self.held.dir, account.id),
                keys: &own_keys(keyring, account.id),
                term: 0,
            };
            let recorded = server.positions.get(&account.id).copied();
            let Some((messages, opened)) = self.account(&whose, recorded, now) else {
                continue;
            };
            // A server that started while the copy was made, after its own journal was copied, wrote
            // under a term that this one doesn't know.
            journals.term = journals.term.max(opened.term);
            journals.newest = journals.newest.max(opened.time.map_or_default(Time));
            journals.accounts.push((account.id, opened.position));
            let behind = recorded.filter(|was| was.commit > opened.position.commit);
            self.backup.accounts.push(BackupAccount {
                id: account.id,
                name: account.name.clone(),
                messages,
                journal: extent(&opened),
                behind: behind
                    .filter(|_| !self.backup.resumed)
                    .map(|was| was.commit),
            });
        }
        if journals.newest > now {
            let newest = journals.newest.0 / 1000;
            self.fatal(
                None,
                format!(
                    "this machine's clock is {} s behind the backup's newest commit: set it first",
                    newest.saturating_sub(now.0 / 1000).max(1)
                ),
            );
        }
        Some(journals)
    }

    /// Reads an account's journal and every object it names. `None` if the journal can't be read.
    fn account(
        &mut self,
        whose: &Whose<'_>,
        recorded: Option<Position>,
        now: Time,
    ) -> Option<(u64, Opened)> {
        let journal = whose.dir.join("journal");
        // Nobody sees the answers that are in it, so whose incarnation they have doesn't matter.
        let empty = MailState::new(Incarnation::random());
        let (state, opened) = match Ledger::read_copy(whose, empty, self.backup.resumed) {
            Ok(read) => read,
            Err(e) => {
                self.fatal(journal, e.to_string());
                return None;
            }
        };
        self.backup.found(&opened);
        let is = opened.position;
        if opened.lost {
            self.fatal(journal.clone(), gone_after(&opened));
        }
        // A restore that was begun before has added commits of its own.
        let other = recorded.is_some_and(|was| was.commit == is.commit && was.chain != is.chain);
        if other && !self.backup.resumed {
            self.fatal(
                journal.clone(),
                "it isn't the journal whose position the server's own has (JRN.11)",
            );
        }
        if state.renumbered(state.commit.next(), now).is_none() {
            self.fatal(journal, "there's no higher UIDVALIDITY left");
        }
        let files = Files::new(whose.account, whose.dir.clone(), whose.keys.clone());
        for (id, commitment) in state.objects() {
            if files.read(id, &commitment, ByteRange::WHOLE).is_err() {
                let name = id.to_string();
                let path = whose.dir.join("objects").join(&name[..2]).join(name);
                let what = match path.try_exists() {
                    Ok(true) => "it's damaged, or another file",
                    Ok(false) => "it's missing",
                    Err(_) => "it can't be read",
                };
                self.backup.flaw(Grade::Lost, path, what);
            }
        }
        Some((state.letters().count() as u64, opened))
    }
}

/// What the journals say, together.
struct Journals {
    /// The highest writer's term in any.
    term: u64,
    server: Position,
    accounts: Vec<(AccountId, Position)>,
    newest: Time,
}

fn extent(opened: &Opened) -> Extent {
    Extent {
        commit: opened.position.commit,
        time: opened.time.map(Time),
        cut: opened.cut,
    }
}

fn gone_after(opened: &Opened) -> String {
    let commit = opened.position.commit;
    format!("commits after {commit} are damaged or missing: copy it again, or from another backup")
}

/// What's wrong with a file, for a person.
fn said(error: &Sealed) -> String {
    match error {
        Sealed::Io(e) if e.kind() == ErrorKind::NotFound => "it's missing".to_owned(),
        e => e.to_string(),
    }
}

/// Whether reading failed for something that's wrong with the file.
fn is_damage(error: &io::Error) -> bool {
    error.kind() == ErrorKind::NotFound || error.raw_os_error() == Some(Errno::IO.raw_os_error())
}

/// A pair of key files, opened without mending either.
struct Peeked<T> {
    contents: T,
    /// The id of the key that seals the newer.
    sealed_by: Id,
    /// What mending will have to do.
    restored: Option<Restored>,
}

/// Opens a pair of key files. That mends the lesser one, so it's done to copies of both, in a
/// directory that's only there for that moment. They're as sealed as the files themselves.
fn peek<T: Contents + Clone>(
    volume: &Path,
    keys: &[&T::Opener],
) -> Result<Result<Peeked<T>, Sealed>, OpenError> {
    /// One that a killed process left is no harm to anything, and goes the next time.
    const ASIDE: &str = "restore-check";
    let aside = volume.join(ASIDE);
    let clear = || match fs::remove_dir_all(&aside) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(OpenError::io(&aside)(e)),
        _ => Ok(()),
    };
    clear()?;
    make_dir(&aside).map_err(OpenError::io(&aside))?;
    let peeked = peek_in(volume, &aside, keys);
    clear()?;
    peeked
}

fn peek_in<T: Contents + Clone>(
    volume: &Path,
    aside: &Path,
    keys: &[&T::Opener],
) -> Result<Result<Peeked<T>, Sealed>, OpenError> {
    for name in T::NAMES {
        let path = volume.join(name);
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            // What the drive can't read is damaged, and so is a file with nothing in it.
            Err(e) if is_damage(&e) => Vec::new(),
            Err(e) => return Err(OpenError::io(path)(e)),
        };
        write_small(&aside.join(name), &bytes)?;
    }
    let (opened, restored) = match TwoCopies::<T>::open(aside, keys) {
        Ok(opened) => opened,
        Err(Sealed::Io(e)) => return Err(OpenError::io(aside)(e)),
        Err(e) => return Ok(Err(e)),
    };
    let [first, _] = T::NAMES;
    let first = aside.join(first);
    let header = fs::read(&first).map_err(OpenError::io(&first))?;
    let header = Header::parse(&header).map_err(OpenError::Keyring)?;
    Ok(Ok(Peeked {
        contents: opened.contents().clone(),
        sealed_by: header.key_id(),
        restored: restored.map(|restored| Restored {
            path: match restored.path.file_name() {
                Some(name) => volume.join(name),
                None => restored.path,
            },
            ..restored
        }),
    }))
}

/// Restores what was checked. After an error past the first step, or if the process is killed there,
/// the volume has to be checked and restored again.
pub(crate) fn restore(held: &Held, plan: &Plan, now: Time) -> Result<(), OpenError> {
    // The clock was right when this was checked.
    let now = now.max(plan.newest);
    held.begin_restoring()?;
    crash::point(RESTORE_POINTS[0]);
    if plan.write_root
        && let Err(e) = held.write_root(&plan.root)
    {
        // Its mount may be read-only. Nothing else has changed yet.
        if !plan.resumed {
            held.finish()?;
        }
        return Err(e);
    }
    crash::point(RESTORE_POINTS[1]);

    let roots: Vec<_> = plan.roots.iter().collect();
    KeyringFile::open(&held.dir, &roots).map_err(OpenError::Keyring)?;
    if let Some(recovery) = &plan.recovery {
        RecoveryFile::open(&held.dir, &[recovery]).map_err(OpenError::Keyring)?;
    }
    if let Some((good, bad)) = &plan.good_recovery {
        let bytes = fs::read(good).map_err(OpenError::io(good))?;
        write_small(bad, &bytes)?;
    }
    crash::point(RESTORE_POINTS[2]);

    let incarnation = Incarnation::random();
    let mut positions = Vec::with_capacity(plan.accounts.len());
    for &(id, end) in &plan.accounts {
        let whose = Whose {
            account: id,
            dir: directory(&held.dir, id),
            keys: &own_keys(&plan.keyring, id),
            term: plan.term,
        };
        let ledger = Ledger::open_copy(&whose, MailState::new(incarnation), end, plan.resumed)?;
        let raised = ledger.commit(now, None, |state, next| {
            let changes = state.renumbered(next, now).ok_or(Error::Unsupported)?;
            Ok((changes, ()))
        });
        let position = ledger.position();
        raised
            .and_then(|()| ledger.close())
            .map_err(unwritten(&whose))?;
        positions.extend(position.map(|position| Change::Position(id, Some(position))));
        crash::point(RESTORE_POINTS[3]);
    }
    crash::point(RESTORE_POINTS[4]);

    let whose = Whose {
        account: SERVER_ACCOUNT,
        dir: directory(&held.dir, SERVER_ACCOUNT),
        keys: &own_keys(&plan.keyring, SERVER_ACCOUNT),
        term: plan.term,
    };
    let server = Ledger::open_copy(&whose, Directory::default(), plan.server, plan.resumed)?;
    let volume = Volume {
        incarnation,
        term: plan.term,
    };
    let changes = std::iter::once(Change::Volume(volume)).chain(positions);
    server
        .commit(now, None, |_, _| Ok((changes.collect(), ())))
        .and_then(|()| server.close())
        .map_err(unwritten(&whose))?;
    crash::point(RESTORE_POINTS[5]);
    held.finish()
}
