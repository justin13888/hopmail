//! Backups, copied in the order of BAK.2 or damaged since, and what a restore makes of them.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use hopmail_core::secret::ExposeSecret as _;
use hopmail_model::contract::{Desk, inbound, message, person};
use hopmail_model::memory::FakeParser;
use hopmail_model::{
    Confirmation, Delivery as _, Error, Filter, MailChange, MessageId, Protocol, Query, Role,
    SecretText, State, Time, UidValidity, VolumeStatus, Volumes as _,
};

use super::{Bench, Place};
use crate::{Backup, BackupCheck, Flaw, Found, Grade, OpenError, VolumeStore, look};

/// A store with one person signed in, whose recovery key was written down.
struct Kept {
    bench: Bench,
    recovery: SecretText,
}

impl Kept {
    async fn new() -> Self {
        let place = Place::new();
        let store = Arc::new(place.open().await.unwrap());
        let recovery = store.create_volume().await.unwrap();
        let answer = store.confirm_recovery_key(&recovery).await;
        assert_eq!(answer, Ok(Confirmation::Confirmed));
        let ada = person(&*store, "ada").await;
        let session = ada.sign_in(&*store, Protocol::Mail).await;
        let desk = Desk {
            store: store.clone(),
            ada,
            session,
        };
        let bench = Bench { place, store, desk };
        Self { bench, recovery }
    }
}

/// Every file on the volume and its bytes, but for the lock.
fn bytes(place: &Place) -> BTreeMap<PathBuf, Vec<u8>> {
    let files = place.files().into_iter();
    let files = files.filter(|path| !path.ends_with("lock"));
    files
        .map(|path| (path.clone(), fs::read(place.at(path)).unwrap()))
        .collect()
}

async fn take(place: &Place) -> VolumeStore {
    let taken = VolumeStore::take(place.settings(), Arc::new(FakeParser)).await;
    taken.unwrap_or_else(|e| panic!("{e}"))
}

/// Checks it, which mustn't change anything.
async fn check(place: &Place, store: &VolumeStore, recovery: Option<&SecretText>) -> BackupCheck {
    let before = bytes(place);
    let answer = store.check_backup(recovery).await.unwrap();
    assert!(before == bytes(place), "checking changed something");
    answer
}

/// Checks it with the root key that's there.
async fn checked(place: &Place, store: &VolumeStore) -> Backup {
    match check(place, store, None).await {
        BackupCheck::Checked(backup) => backup,
        _ => panic!("it has its root key"),
    }
}

/// Restores what has nothing wrong with it, but that a file may have been made after one of its two
/// directories was copied.
async fn restore(place: &Place) -> Backup {
    let store = take(place).await;
    let backup = checked(place, &store).await;
    for flaw in &backup.flaws {
        let missing = (&*flaw.what, flaw.grade) == ("it's missing", Grade::Harmless);
        let path = flaw.path.as_ref().unwrap().to_str().unwrap();
        assert!(missing && path.contains("/journal"), "{flaw:?}");
    }
    store.restore_backup(false).await.unwrap();
    backup
}

async fn validities(bench: &Bench) -> Vec<UidValidity> {
    let all = bench.desk.mail().mailboxes().await.unwrap().mailboxes;
    all.into_iter().map(|m| m.uid_validity).collect()
}

async fn messages(bench: &Bench) -> Vec<MessageId> {
    let all = Query::new(Filter::And(vec![]));
    bench.desk.query(&all).await.unwrap()
}

/// BAK.7: what an old client still has is void, and the mail is as it was.
#[tokio::test]
async fn old_tokens_and_uids_are_void_and_the_mail_is_not() {
    let kept = Kept::new().await;
    let bench = &kept.bench;
    let (desk, to) = (&bench.desk, [bench.desk.ada.address.clone()]);
    let mail = inbound("once", message(&["Subject: once"], "once"));
    bench.store.deliver(&mail, &to).await.remove(0).unwrap();
    desk.make_mailbox("Lists").await;
    let (had, old) = (messages(bench).await, validities(bench).await);
    let content = desk.bytes(had[0]).await;
    let backup = bench.place.copy();
    let at_backup = bench.session().state().await.unwrap();

    // All of this happens after the backup, and clients see it.
    let later = inbound("later", message(&["Subject: later"], "later"));
    bench.store.deliver(&later, &to).await.remove(0).unwrap();
    for n in 0..5 {
        desk.mark(had[0], &[&format!("k{n}")]).await;
    }
    let seen = bench.session().state().await.unwrap();

    let said = restore(&backup).await;
    assert!(!said.resumed);
    assert_eq!(said.accounts.len(), 1);
    let account = &said.accounts[0];
    assert_eq!((&*account.name, account.messages), ("ada", 1));
    assert_eq!((account.behind, account.journal.cut), (None, None));
    assert_eq!(account.journal.commit, at_backup.commit.0);
    assert!(account.journal.time.unwrap() <= Time::now());

    let again = Bench::at(backup, &desk.ada).await;
    assert_eq!(messages(&again).await, had);
    assert_eq!(again.desk.bytes(had[0]).await, content);
    let new = validities(&again).await;
    assert!(new.iter().min() > old.iter().max(), "{old:?}, {new:?}");
    let mut distinct = new.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), new.len());

    let void = async |state: State| {
        let changes = again.desk.mail().changes(state, None).await;
        assert!(matches!(changes, Err(Error::CannotCalculate)), "{state:?}");
    };
    void(at_backup).await;
    void(seen).await;
    // FLO.3: what the backup had isn't taken twice, and what it hadn't is taken.
    let answer = again.store.deliver(&mail, &to).await.remove(0);
    assert!(answer.unwrap().repeated);
    let answer = again.store.deliver(&later, &to).await.remove(0);
    assert!(!answer.unwrap().repeated);
    while again.session().state().await.unwrap().commit <= seen.commit {
        again.desk.deliver(&["Subject: more"], "more").await;
    }
    // Also once commits have the same numbers.
    void(at_backup).await;
    void(seen).await;
    // It's as good as any volume: what it says now lasts.
    let now = again.session().state().await.unwrap();
    let killed = again.killed().await;
    assert!(killed.desk.mail().changes(now, None).await.is_ok());
    assert_eq!(validities(&killed).await, new);
}

/// Every mailbox gets a higher one each time, even within one second.
#[tokio::test]
async fn a_backup_of_a_restored_volume_restores() {
    let kept = Kept::new().await;
    let place = kept.bench.place.copy();
    let mut last = validities(&kept.bench).await;
    for _ in 0..3 {
        restore(&place).await;
        let again = Bench::at(place.copy(), &kept.bench.desk.ada).await;
        let new = validities(&again).await;
        assert!(new.iter().min() > last.iter().max());
        last = new;
    }
}

/// KEY.5: the recovery key alone is enough.
#[tokio::test]
async fn the_recovery_key_yields_the_root_key() {
    let kept = Kept::new().await;
    kept.bench.desk.deliver(&["Subject: hi"], "hi").await;
    let place = kept.bench.place.copy();
    let root = fs::read(place.root_key()).unwrap();
    fs::remove_file(place.root_key()).unwrap();
    let store = take(&place).await;
    let answer = check(&place, &store, None).await;
    assert!(matches!(answer, BackupCheck::KeyNeeded));
    let answer = check(&place, &store, Some(&"nonsense".into())).await;
    assert!(matches!(answer, BackupCheck::Mistyped));
    let other = Kept::new().await.recovery;
    let answer = check(&place, &store, Some(&other)).await;
    assert!(matches!(answer, BackupCheck::WrongKey));
    // None of these can be restored.
    assert_eq!(store.restore_backup(true).await, Err(Error::NotReady));

    let answer = check(&place, &store, Some(&kept.recovery)).await;
    let BackupCheck::Checked(backup) = answer else {
        panic!("it's the right one");
    };
    assert_eq!(backup.flaws, []);
    store.restore_backup(false).await.unwrap();
    drop(store);
    assert_eq!(fs::read(place.root_key()).unwrap(), root);
    let again = Bench::at(place, &kept.bench.desk.ada).await;
    assert_eq!(messages(&again).await.len(), 1);
}

/// Its mount is often read-only.
#[tokio::test]
async fn a_root_key_that_cannot_be_written_changes_nothing() {
    let kept = Kept::new().await;
    let place = kept.bench.place.copy();
    fs::remove_file(place.root_key()).unwrap();
    let settings = crate::Settings::new(place.volume(), place.at("no such mount/root-key"));
    let store = VolumeStore::take(settings, Arc::new(FakeParser)).await;
    let store = store.unwrap();
    let before = bytes(&place);
    check(&place, &store, Some(&kept.recovery)).await;
    let restored = store.restore_backup(false).await;
    assert_eq!(restored, Err(Error::Unavailable));
    assert_eq!(before, bytes(&place));
}

/// UPG.1: on a live volume it stops before it has looked at anything.
#[tokio::test]
async fn a_volume_in_use_is_left_alone() {
    let kept = Kept::new().await;
    let bench = &kept.bench;
    let taken = VolumeStore::take(bench.place.settings(), Arc::new(FakeParser)).await;
    assert!(matches!(taken, Err(OpenError::Held)));
    let checked = bench.store.check_backup(None).await;
    assert_eq!(checked.err(), Some(Error::AlreadyExists));
    let restored = bench.store.restore_backup(true).await;
    assert_eq!(restored, Err(Error::NotReady));
    bench.desk.deliver(&["Subject: hi"], "hi").await;
}

/// UPG.5: nothing but a restore opens it, and `init` doesn't take it for a new one.
#[tokio::test]
async fn a_half_restored_volume_is_only_restored() {
    let kept = Kept::new().await;
    kept.bench.desk.deliver(&["Subject: hi"], "hi").await;
    let place = kept.bench.place.copy();
    assert_eq!(look(&place.volume()).unwrap(), Found::Free);
    let format = place.volume().join("FORMAT");
    let text = fs::read_to_string(&format).unwrap();
    fs::write(&format, format!("{text}restoring 1\n")).unwrap();
    let told = |error: OpenError| {
        let said = error.to_string();
        assert!(said.contains("`hopmail-server restore` again"), "{said}");
    };
    told(look(&place.volume()).unwrap_err());
    told(place.open().await.err().unwrap());
    let store = take(&place).await;
    assert!(store.volume().await.is_err());
    assert!(store.create_volume().await.is_err());
    let confirmed = store.confirm_recovery_key(&kept.recovery).await;
    assert!(confirmed.is_err());
    let backup = checked(&place, &store).await;
    assert!(backup.resumed);
    store.restore_backup(false).await.unwrap();
    assert_eq!(store.volume().await, Ok(VolumeStatus::Ready));
    drop(store);
    assert_eq!(fs::read_to_string(&format).unwrap(), text);
    Bench::at(place, &kept.bench.desk.ada).await;

    // One of a later version isn't restored by this build.
    let place = kept.bench.place.copy();
    let text = text.replace("schema 1", "schema 2");
    for text in [text.clone(), format!("{text}restoring 1\n")] {
        fs::write(place.volume().join("FORMAT"), text).unwrap();
        let taken = VolumeStore::take(place.settings(), Arc::new(FakeParser)).await;
        assert!(matches!(taken, Err(OpenError::Format(_))));
    }
}

/// What's wrong, without where the temporary directory is.
fn grades(place: &Place, flaws: &[Flaw]) -> Vec<(String, Grade)> {
    let path = |flaw: &Flaw| {
        let path = flaw.path.as_deref().unwrap_or(Path::new(""));
        let path = path.strip_prefix(place.volume()).unwrap_or(path);
        path.to_str().unwrap().to_owned()
    };
    flaws.iter().map(|flaw| (path(flaw), flaw.grade)).collect()
}

/// BAK.4 to BAK.6: a flipped byte in each file, and each file missing.
#[tokio::test]
async fn damage_is_reported_by_file_and_mended_from_the_other_copy() {
    let kept = Kept::new().await;
    let bench = &kept.bench;
    let id = bench.desk.deliver(&["Subject: hi"], "hi").await;
    let content = bench.desk.bytes(id).await;
    let now = Time::now();
    bench.account().ledger().checkpoint(now).unwrap();
    bench.store.world().server().checkpoint(now).unwrap();
    bench.desk.mark(id, &["work"]).await;
    person(&*bench.store, "bob").await;

    let mut tried = 0;
    for path in bench.place.files_in("volume/") {
        let name = path.strip_prefix("volume").unwrap().to_str().unwrap();
        if name == "lock" || name == "FORMAT" {
            continue;
        }
        for missing in [false, true] {
            let place = bench.place.copy();
            let file = place.at(&path);
            if missing {
                fs::remove_file(&file).unwrap();
            } else {
                let mut bytes = fs::read(&file).unwrap();
                let middle = bytes.len() / 2;
                bytes[middle] ^= 1;
                fs::write(&file, bytes).unwrap();
            }
            let store = take(&place).await;
            let found = checked(&place, &store).await;
            let what = format!("{name}, missing: {missing}: {:?}", found.flaws);
            let object = name.contains("/objects/");
            let grade = if object { Grade::Lost } else { Grade::Harmless };
            // What a checkpoint replaced isn't read any more. And the newest file may as well have
            // been begun after one of its directories was copied, or had no second copy yet.
            let directory = path.parent().unwrap().to_str().unwrap();
            let beside = bench.place.files_in(&format!("{directory}/"));
            let is = |path: &Path, kind: &str| path.extension().is_some_and(|e| e == kind);
            let last = beside.iter().rfind(|path| is(path, "seg"));
            let checkpoint = beside.iter().any(|path| is(path, "ckp"));
            let replaced = checkpoint && is(&path, "seg") && last != Some(&path);
            let begun_later = is(&path, "seg") || directory.ends_with("journal.2");
            let silent = replaced || missing && begun_later;
            let expected = (!silent).then(|| (name.to_owned(), grade));
            let expected: Vec<_> = expected.into_iter().collect();
            assert_eq!(grades(&place, &found.flaws), expected, "{what}");
            assert_eq!(found.worst(), (!silent).then_some(grade));
            if object {
                assert_eq!(store.restore_backup(false).await, Err(Error::Damaged));
                checked(&place, &store).await;
            }
            store.restore_backup(object).await.unwrap();
            drop(store);

            let store = take(&place).await;
            let left = checked(&place, &store).await;
            assert_eq!(left.flaws.len(), usize::from(object), "{what}");
            drop(store);
            let again = Bench::at(place, &bench.desk.ada).await;
            if object {
                let object = again.desk.message(id).await.object;
                let read = again.session().objects();
                let read = read.read(object, hopmail_model::ByteRange::WHOLE).await;
                assert_eq!(read, Err(Error::Damaged));
            } else {
                assert_eq!(again.desk.bytes(id).await, content, "{what}");
            }
            tried += 1;
        }
    }
    assert!(tried >= 20, "{tried}");
}

/// What can't be restored is left as it was copied, byte for byte.
#[tokio::test]
async fn what_cannot_be_restored_is_not_touched() {
    type Change<'a> = Box<dyn Fn(&Place) + 'a>;
    let kept = Kept::new().await;
    let bench = &kept.bench;
    bench.desk.deliver(&["Subject: hi"], "hi").await;
    bench.desk.deliver(&["Subject: hi"], "two").await;
    bench.store.world().tidy(Time::now());
    let account = bench.desk.ada.account.to_string();
    let flip = |path: &Path| {
        let mut bytes = fs::read(path).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 1;
        fs::write(path, bytes).unwrap();
    };
    let both = |place: &Place, part: &str, change: &dyn Fn(&Path)| {
        let files = place.files_in(part);
        assert!(files.len() >= 2, "{part}: {files:?}");
        for path in files {
            change(&place.at(path));
        }
    };
    let remove = |path: &Path| fs::remove_file(path).unwrap();
    let server = "accounts/00000000000000000000000000000000/journal";
    let of_account = format!("accounts/{account}/journal");
    let changes: [(&str, Change<'_>); 8] = [
        ("keyring", Box::new(|p| both(p, "volume/keyring", &flip))),
        ("keyring", Box::new(|p| both(p, "volume/keyring", &remove))),
        ("journal", Box::new(|p| both(p, server, &flip))),
        ("journal", Box::new(|p| both(p, server, &remove))),
        ("journal", Box::new(|p| both(p, &of_account, &flip))),
        ("journal", Box::new(|p| both(p, &of_account, &remove))),
        (
            "FORMAT",
            Box::new(|p| fs::remove_file(p.volume().join("FORMAT")).unwrap()),
        ),
        (
            "keyring",
            Box::new(|p| {
                let key = hopmail_container::RootKey::generate().unwrap();
                fs::write(p.root_key(), key.written().expose_secret()).unwrap();
            }),
        ),
    ];
    for (named, change) in changes {
        let place = bench.place.copy();
        change(&place);
        let store = take(&place).await;
        let before = bytes(&place);
        let found = checked(&place, &store).await;
        assert_eq!(found.worst(), Some(Grade::Fatal), "{named}");
        let fatal = found.flaws.iter().filter(|f| f.grade == Grade::Fatal);
        let mut paths = fatal.filter_map(|f| f.path.as_deref());
        let there = paths.any(|path| path.to_str().unwrap().contains(named));
        assert!(there, "{named}: {:?}", found.flaws);
        assert_eq!(store.restore_backup(true).await, Err(Error::NotReady));
        assert!(before == bytes(&place), "{named}");
    }
}

/// JRN.11: an older journal of an account is restored, and said to be older. Another one with as
/// many commits is refused.
#[tokio::test]
async fn an_account_that_does_not_match_the_servers_journal() {
    let kept = Kept::new().await;
    let bench = &kept.bench;
    let account = format!("accounts/{}", bench.desk.ada.account);
    let old = bench.place.copy();
    bench.desk.deliver(&["Subject: lost"], "lost").await;
    let was = bench.session().state().await.unwrap().commit.0;
    bench.store.world().tidy(Time::now());
    let swap = |from: &Place| {
        let place = bench.place.copy();
        for path in place.files_in(&account) {
            if !path.to_str().unwrap().contains("/objects/") {
                fs::remove_file(place.at(path)).unwrap();
            }
        }
        for path in from.files_in(&account) {
            fs::create_dir_all(place.at(&path).parent().unwrap()).unwrap();
            fs::copy(from.at(&path), place.at(&path)).unwrap();
        }
        place
    };
    let place = swap(&old);
    let said = restore(&place).await;
    assert_eq!(said.accounts[0].behind, Some(was));
    assert_eq!(said.accounts[0].messages, 0);
    let again = Bench::at(place, &bench.desk.ada).await;
    assert_eq!(messages(&again).await, []);

    let other = Bench::at(old.copy(), &bench.desk.ada).await;
    while other.session().state().await.unwrap().commit.0 < was {
        other.desk.deliver(&["Subject: other"], "other").await;
    }
    let place = swap(&other.place);
    let store = take(&place).await;
    let found = checked(&place, &store).await;
    assert_eq!(found.worst(), Some(Grade::Fatal), "{:?}", found.flaws);
    assert!(found.flaws[0].what.contains("JRN.11"), "{:?}", found.flaws);
}

/// A clock that's behind would give commits times before those they follow, and UIDVALIDITYs that
/// the lost time may have given already.
#[tokio::test]
async fn a_clock_that_is_behind_stops_it() {
    let kept = Kept::new().await;
    let bench = &kept.bench;
    let ledger = bench.account();
    let hour = Time(Time::now().0 + 3_600_000);
    ledger.ledger().checkpoint(hour).unwrap();
    let place = bench.place.copy();
    let store = take(&place).await;
    let found = checked(&place, &store).await;
    assert_eq!(found.worst(), Some(Grade::Fatal));
    assert!(found.flaws[0].what.contains("clock"), "{:?}", found.flaws);
}

/// Copies a file a little at a time, as a tool would that doesn't know that it's growing.
fn copy_slowly(from: &Path, to: &Path) {
    fs::create_dir_all(to.parent().unwrap()).unwrap();
    // JRN.9 and BAK.2: nothing that was listed is gone again within 7 days, but for what's only
    // there while another file is written.
    let Ok(mut from) = File::open(from) else {
        let name = from.file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with(".tmp-"), "{}", from.display());
        return;
    };
    let mut to = File::create(to).unwrap();
    let mut buffer = [0; 700];
    loop {
        let read = from.read(&mut buffer).unwrap();
        if read == 0 {
            return;
        }
        to.write_all(&buffer[..read]).unwrap();
        std::thread::yield_now();
    }
}

/// Copies what's in a directory, listed once.
fn copy_directory(from: &Path, to: &Path) {
    let Ok(listed) = fs::read_dir(from) else {
        return;
    };
    let mut paths: Vec<_> = listed.map(|entry| entry.unwrap().path()).collect();
    paths.sort();
    for path in paths {
        let to = to.join(path.file_name().unwrap());
        if path.is_dir() {
            copy_directory(&path, &to);
        } else {
            copy_slowly(&path, &to);
        }
    }
}

/// A copy in the order of BAK.2, as a person would make it with any file tool.
fn back_up(from: &Place) -> Place {
    let place = Place::new();
    let (source, target) = (from.volume(), place.volume());
    let server = "00000000000000000000000000000000";
    copy_directory(
        &source.join("accounts").join(server),
        &target.join("accounts").join(server),
    );
    let accounts = fs::read_dir(source.join("accounts")).unwrap();
    let accounts: Vec<_> = accounts.map(|entry| entry.unwrap().file_name()).collect();
    for part in ["journal", "journal.2", "objects"] {
        for account in accounts.iter().filter(|name| *name != server) {
            let inner = Path::new("accounts").join(account).join(part);
            copy_directory(&source.join(&inner), &target.join(&inner));
        }
    }
    for name in ["keyring", "keyring.2", "recovery", "recovery.2", "FORMAT"] {
        copy_slowly(&source.join(name), &target.join(name));
    }
    fs::copy(from.root_key(), place.root_key()).unwrap();
    place
}

/// Delivers mail and changes it, without pause, until `done`. `n` goes on from where it was.
async fn work(bench: &Bench, n: &mut usize, done: &AtomicBool) {
    let inbox = bench.desk.role(Role::Inbox).await;
    while !done.load(Ordering::Relaxed) {
        *n += 1;
        let (subject, body) = (format!("Subject: {n}"), "x".repeat(*n % 7 * 900));
        let id = bench.desk.deliver(&[&subject], &body).await;
        bench.desk.mark(id, &["work", &format!("k{n}")]).await;
        if n.is_multiple_of(3) {
            let out = MailChange::TakeOut {
                message: id,
                mailbox: inbox,
                unchanged_since: None,
            };
            bench.desk.write(vec![out]).await;
        }
        if n.is_multiple_of(11) {
            bench.store.world().tidy(Time::now());
            bench.account().ledger().checkpoint(Time::now()).unwrap();
        }
        if n.is_multiple_of(40) {
            person(&*bench.store, &format!("p{n}")).await;
        }
    }
}

/// BAK.1 and BAK.2: whenever it's made, a copy of a running server restores.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_copy_of_a_running_server_restores() {
    let (mut bench, mut n) = (Arc::new(Kept::new().await.bench), 0);
    let mut cuts = 0;
    for round in 1..=60 {
        if round % 15 == 0 {
            // A volume that grows for long takes long to copy.
            (bench, n) = (Arc::new(Kept::new().await.bench), 0);
        }
        // Everything that was acknowledged by now has to be there.
        let before = messages(&bench).await;
        let (source, done) = (bench.clone(), AtomicBool::new(false));
        let copying = async {
            let copied = tokio::task::spawn_blocking(move || back_up(&source.place));
            let copied = copied.await;
            done.store(true, Ordering::Relaxed);
            copied.unwrap()
        };
        let (place, ()) = tokio::join!(copying, work(&bench, &mut n, &done));
        let said = restore(&place).await;
        let ada = said.accounts.iter().find(|a| a.name == "ada").unwrap();
        assert!(ada.behind.is_none(), "round {round}");
        cuts += usize::from(ada.journal.cut.is_some());
        let again = Bench::at(place, &bench.desk.ada).await;
        let now = messages(&again).await;
        assert_eq!(now.len() as u64, ada.messages);
        for id in &now {
            assert!(again.desk.bytes(*id).await.starts_with(b"Subject: "));
        }
        for id in before {
            let gone = bench.desk.find(id).await.is_none();
            assert!(gone || now.contains(&id), "round {round}: {id} is missing");
        }
    }
    // How many end in half a commit is up to chance. The journal's own tests make every kind.
    tracing::info!(cuts, "copies that ended in half a commit");
}
