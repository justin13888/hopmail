//! Backups of a server that runs, restored on another machine by `hopmail-server restore` (BAK.7).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use serde_json::json;

use super::harness::{ADA, Server, files};
use super::jmap::Jmap;
use super::message;

const SERVER: &str = "accounts/00000000000000000000000000000000";

fn copy(from: &Path, to: &Path) {
    if from.is_dir() {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let name = entry.unwrap().file_name();
            copy(&from.join(&name), &to.join(&name));
        }
    } else {
        fs::copy(from, to).unwrap();
    }
}

/// Copies a volume in the order of BAK.2, into an empty place.
fn back_up(volume: &Path, to: &Path) {
    fs::create_dir_all(to.join("accounts")).unwrap();
    copy(&volume.join(SERVER), &to.join(SERVER));
    let accounts = fs::read_dir(volume.join("accounts")).unwrap();
    let names = accounts.map(|entry| Path::new("accounts").join(entry.unwrap().file_name()));
    let names: Vec<_> = names.filter(|name| name != Path::new(SERVER)).collect();
    for part in ["journal", "journal.2", "objects"] {
        for name in &names {
            let from = volume.join(name).join(part);
            if from.exists() {
                fs::create_dir_all(to.join(name)).unwrap();
                copy(&from, &to.join(name).join(part));
            }
        }
    }
    for name in ["keyring", "keyring.2", "recovery", "recovery.2", "FORMAT"] {
        copy(&volume.join(name), &to.join(name));
    }
}

/// The same with the commands that `docs/storage/backup.md` tells people to run.
fn back_up_as_written(volume: &Path, to: &Path) {
    let page = include_str!("../../../../docs/storage/backup.md");
    let (_, commands) = page.split_once("```sh\n").unwrap();
    let (commands, _) = commands.split_once("```").unwrap();
    let mut script = commands.to_owned();
    for (there, here) in [
        ("/backup/hopmail-$(date +%F)", to),
        ("/var/lib/hopmail", volume),
    ] {
        assert!(script.contains(there), "{there}");
        script = script.replace(there, here.to_str().unwrap());
    }
    let ran = Command::new("sh").args(["-euc", &script]).status().unwrap();
    assert!(ran.success());
}

/// What's in every file, but for the lock.
fn bytes(volume: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let name = |path: &Path| path.strip_prefix(volume).unwrap().to_owned();
    let all = files(volume).into_iter();
    let all = all.map(|path| (name(&path), fs::read(path).unwrap()));
    all.filter(|(name, _)| name != Path::new("lock")).collect()
}

fn flip(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    fs::write(path, bytes).unwrap();
}

/// Runs `restore`, with a person who types these lines. Gives what they saw.
fn restore(
    server: &Server,
    arguments: &[&str],
    env: &[(&str, &str)],
    types: &[&str],
) -> (ExitStatus, String) {
    let mut command = server.command(&["restore"]);
    command.args(arguments).envs(env.iter().copied());
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for line in types {
        // It may have ended before it asks.
        let _ = writeln!(stdin, "{line}");
    }
    drop(stdin);
    let ended = child.wait_with_output().unwrap();
    let said = [ended.stdout, ended.stderr].concat();
    let said = String::from_utf8(said).unwrap();
    println!("{said}");
    (ended.status, said)
}

/// The `UIDVALIDITY` of each mailbox.
fn validities(server: &Server) -> BTreeMap<String, u32> {
    let (mut imap, _) = server.inbox();
    let listed = imap.ok("LIST \"\" \"*\"");
    let names = listed.lines().filter(|l| l.starts_with("* LIST "));
    let names: Vec<_> = names
        .map(|line| line.rsplit_once(" \"/\" ").unwrap().1.to_owned())
        .collect();
    let mut all = BTreeMap::new();
    for name in names {
        let status = imap.ok(&format!("STATUS {name} (UIDVALIDITY)"));
        let (_, validity) = status.split_once("UIDVALIDITY ").unwrap();
        let validity = validity.split_once(')').unwrap().0.parse().unwrap();
        all.insert(name, validity);
    }
    all
}

/// Every mailbox has a higher one than before.
fn assert_higher(new: &BTreeMap<String, u32>, old: &BTreeMap<String, u32>) {
    assert!(new.keys().eq(old.keys()), "{old:?}, {new:?}");
    for (name, validity) in new {
        assert!(*validity > old[name], "{name}: {old:?}, {new:?}");
    }
}

fn content(server: &Server) -> Vec<String> {
    let all = server.messages().into_iter();
    all.map(|(_, message)| message).collect()
}

/// BAK.1, BAK.2, BAK.7 and KEY.5: the whole way, with nothing but the backup and the recovery key.
#[test]
fn a_backup_is_restored_on_another_machine() {
    let (mut server, recovery) = Server::without_account();
    server.sign_up();
    let sent = ["one", "two", "three"].map(|id| message(id, id));
    for mail in &sent {
        server.deliver(mail);
    }
    server.inbox().0.ok("CREATE Lists");
    let mut jmap = Jmap::new(&server);
    let state = |jmap: &mut Jmap| jmap.call("Email/get", json!({"ids": []}))["state"].take();
    let changes = |jmap: &mut Jmap, state: &serde_json::Value| {
        let asked = jmap.try_call("Email/changes", json!({"sinceState": state}));
        asked.unwrap()
    };
    let (old, at_backup) = (validities(&server), state(&mut jmap));
    let backup = tempfile::tempdir().unwrap();
    back_up_as_written(&server.volume(), backup.path());

    // None of this is in it, but for clients that saw it.
    let later = message("later", "Later");
    server.deliver(&later);
    let (mut imap, _) = server.inbox();
    for n in 0..5 {
        imap.ok(&format!("UID STORE 1:* +FLAGS (k{n})"));
    }
    let seen = state(&mut jmap);
    assert_eq!(changes(&mut jmap, &at_backup).0, "Email/changes");
    let listed = server.admin(&["password", "list", "ada"]);
    let id = listed.split('\t').next().unwrap();
    server.admin(&["password", "revoke", "ada", id]);
    server.stop();

    let mut other = server.elsewhere();
    copy(backup.path(), &other.volume());
    let ran = other.command(&["run"]).output().unwrap();
    assert!(!ran.status.success(), "there's no root key");
    let (restored, said) = restore(&other, &[], &[], &["a typo", &recovery, "yes"]);
    assert!(restored.success());
    for expected in [
        "typing error",
        "ada: 3 message(s), last changed 2",
        "Restored: 1 account(s), 3 message(s)",
        "revoked",
    ] {
        assert!(said.contains(expected), "{expected}");
    }
    let key = |server: &Server| fs::read(server.path("keys/root.key")).unwrap();
    assert_eq!(key(&other), key(&server));

    other.start(&[]);
    assert_eq!(content(&other), sent, "byte for byte");
    assert_higher(&validities(&other), &old);
    let mut jmap = Jmap::new(&other);
    let start_over = |jmap: &mut Jmap| {
        for state in [&at_backup, &seen] {
            let (answered, answer) = changes(jmap, state);
            assert_eq!(answered, "error");
            assert_eq!(answer["type"], "cannotCalculateChanges");
        }
    };
    start_over(&mut jmap);
    // FLO.3: an edge that still has them sends them again.
    other.deliver(&sent[1]);
    assert_eq!(content(&other), sent, "no second copy");
    other.deliver(&later);
    assert_eq!(content(&other).last(), Some(&later));
    let (mut imap, _) = other.inbox();
    for n in 0..20 {
        imap.ok(&format!("UID STORE 1:* +FLAGS (n{n})"));
    }
    // Also once as many commits were made.
    start_over(&mut jmap);
    let log = other.stop();
    assert!(!log.contains(r#""level":"ERROR""#), "{log}");
}

/// A live volume loses nothing to a person who runs it there.
#[test]
fn a_volume_in_use_is_left_as_it_is() {
    let mut server = Server::new();
    let sent = message("one", "Parcel");
    server.deliver(&sent);
    let (ran, said) = restore(&server, &["--yes"], &[], &[]);
    assert!(!ran.success() && said.contains("is running"));
    assert_eq!(content(&server), [&*sent]);
    let old = validities(&server);
    server.stop();

    let before = bytes(&server.volume());
    for types in [&[][..], &["no"], &[""]] {
        let (ran, said) = restore(&server, &[], &[], types);
        assert!(!ran.success() && said.contains("nothing was changed"));
        let same = before == bytes(&server.volume());
        assert!(same, "{types:?}");
    }
    let empty = server.elsewhere();
    let (ran, said) = restore(&empty, &["--yes"], &[], &[]);
    assert!(!ran.success() && said.contains("copy the backup there first"));
    assert!(!empty.volume().exists());

    server.start(&[]);
    assert_eq!(content(&server), [&*sent]);
    assert_eq!(validities(&server), old);
}

/// BAK.6: what's lost is listed, and the rest is restored only if it's told to.
#[test]
fn a_damaged_object_stops_it_until_it_is_accepted() {
    let mut server = Server::new();
    for id in ["one", "two"] {
        server.deliver(&message(id, id));
    }
    server.stop();
    let object = |path: &PathBuf| path.to_str().unwrap().contains("/objects/");
    let lost = files(&server.volume()).into_iter().find(object).unwrap();
    flip(&lost);
    flip(&server.volume().join("keyring"));
    let before = bytes(&server.volume());
    let (ran, said) = restore(&server, &["--yes"], &[], &[]);
    assert!(!ran.success());
    for expected in [
        lost.to_str().unwrap(),
        "volume/keyring: ",
        "--accept-damage",
    ] {
        assert!(said.contains(expected), "{expected}");
    }
    let same = before == bytes(&server.volume());
    assert!(same);
    let (ran, _) = restore(&server, &["--yes", "--accept-damage"], &[], &[]);
    assert!(ran.success());
    let (_, said) = restore(&server, &["--accept-damage"], &[], &[]);
    assert!(!said.contains("keyring"), "it was mended");
    server.start(&[]);
    let (mut imap, selected) = server.inbox();
    assert!(selected.contains("* 2 EXISTS"), "{selected}");
    let read = [1, 2].map(|n| {
        let one = imap.try_command(&format!("FETCH {n} (BODY.PEEK[])"));
        one.is_some_and(|answer| answer.contains("The parcel is at the quay."))
    });
    assert_eq!(read.iter().filter(|read| **read).count(), 1);
}

/// A machine that a backup is restored on again and again, by a process that's killed.
struct Killed<'a> {
    backup: &'a Path,
    other: Server,
    /// The root key, unless the recovery key has to yield it.
    root: Option<Vec<u8>>,
    /// What a person types each time.
    types: Vec<String>,
    accounts: usize,
}

impl Killed<'_> {
    /// Is killed at `point`, and asked again. `once_there` has to be there first. Leaves it restored.
    fn at(&self, point: &str, once_there: Option<&Path>) {
        println!("--- {point}");
        let (volume, root) = (self.other.volume(), self.other.path("keys/root.key"));
        let _ = fs::remove_dir_all(&volume);
        let _ = fs::remove_file(&root);
        copy(self.backup, &volume);
        if let Some(key) = &self.root {
            fs::create_dir_all(root.parent().unwrap()).unwrap();
            fs::write(&root, key).unwrap();
        }
        let before = bytes(&volume);
        let mut env = vec![("HOPMAIL_CRASH_AT", point)];
        env.extend(once_there.map(|path| ("HOPMAIL_CRASH_ONCE_THERE", path.to_str().unwrap())));
        let types: Vec<_> = self.types.iter().map(String::as_str).collect();
        let (ran, said) = restore(&self.other, &["--yes"], &env, &types);
        assert!(!ran.success(), "{point}: it didn't die");
        assert!(!said.contains("Restored"));

        let format = fs::read_to_string(volume.join("FORMAT")).unwrap();
        if format.contains("restoring") {
            for command in ["run", "init"] {
                let ran = self.other.command(&[command]);
                let ran = { ran }.stdin(Stdio::null()).output().unwrap();
                let said = String::from_utf8([ran.stdout, ran.stderr].concat()).unwrap();
                let why = said.contains("`hopmail-server restore` again");
                assert!(!ran.status.success() && why, "{point}, {command}: {said}");
            }
        } else {
            // Killed while it checked. What it left aside goes the next time.
            let mut after = bytes(&volume);
            after.retain(|path, _| !path.starts_with("restore-check"));
            assert!(before == after, "{point}: it changed something");
        }
        let (ran, said) = restore(&self.other, &["--yes"], &[], &types);
        assert!(ran.success(), "{point}");
        let accounts = self.accounts;
        let accounts = format!("Restored: {accounts} account(s), {accounts} message(s)");
        assert!(said.contains(&accounts), "{point}");
        let after = bytes(&volume);
        assert!(!after.keys().any(|path| path.starts_with("restore-check")));
        assert_eq!(after[Path::new("FORMAT")], before[Path::new("FORMAT")]);
        // Whoever looks again finds nothing wrong.
        let (_, said) = restore(&self.other, &[], &[], &[]);
        let sound = !said.contains("mended") && said.contains("nothing was changed");
        assert!(sound, "{point}");
    }
}

const JOURNAL: [&str; 20] = [
    "journal.repair.written",
    "journal.repair.synced",
    "journal.repair.renamed",
    "journal.repair.durable",
    "journal.segment.1.written",
    "journal.segment.1.synced",
    "journal.segment.1.renamed",
    "journal.segment.1.durable",
    "journal.segment.2.written",
    "journal.segment.2.synced",
    "journal.segment.2.renamed",
    "journal.segment.2.durable",
    "journal.commit.1.written",
    "journal.commit.1.synced",
    "journal.commit.2.written",
    "journal.commit.2.synced",
    "journal.close.1.written",
    "journal.close.1.synced",
    "journal.close.2.written",
    "journal.close.2.synced",
];

/// UPG.5: killed at each step and asked again, it ends the same, and no server starts in between.
#[test]
fn killed_while_it_restores_an_account() {
    let (mut server, recovery) = Server::without_account();
    server.sign_up();
    let sent = message("one", "Parcel");
    server.deliver(&sent);
    let old = validities(&server);
    let backup = tempfile::tempdir().unwrap();
    back_up(&server.volume(), backup.path());
    // So that there's something to mend.
    flip(&backup.path().join("keyring.2"));
    flip(&backup.path().join("recovery"));
    let root = fs::read(server.path("keys/root.key")).unwrap();
    server.stop();

    let mut killed = Killed {
        backup: backup.path(),
        other: server.elsewhere(),
        root: Some(root),
        types: Vec::new(),
        accounts: 1,
    };
    let other = |killed: &mut Killed<'_>| {
        killed.other.start(&[]);
        assert_eq!(content(&killed.other), [&*sent]);
        assert_higher(&validities(&killed.other), &old);
        killed.other.stop();
    };
    for point in JOURNAL.iter().chain(&hopmail_store::RESTORE_POINTS) {
        killed.at(point, None);
        other(&mut killed);
    }
    // With only the recovery key. The key files are mended after the root key is there.
    (killed.root, killed.types) = (None, vec![recovery]);
    let key = killed.other.path("keys/root.key");
    for point in hopmail_store::RESTORE_POINTS {
        killed.at(point, None);
    }
    for step in ["written", "synced", "renamed", "durable"] {
        for once_there in [None, Some(&*key)] {
            killed.at(&format!("container.{step}"), once_there);
        }
    }
    other(&mut killed);
}

/// Without an account the server's own journal is the first that's written.
#[test]
fn killed_while_it_restores_the_servers_journal() {
    let (mut server, _) = Server::without_account();
    let backup = tempfile::tempdir().unwrap();
    back_up(&server.volume(), backup.path());
    // So that there's something to mend.
    let segments = files(&backup.path().join(SERVER).join("journal.2"));
    flip(segments.iter().max().unwrap());
    let root = fs::read(server.path("keys/root.key")).unwrap();
    server.stop();
    let mut killed = Killed {
        backup: backup.path(),
        other: server.elsewhere(),
        root: Some(root),
        types: Vec::new(),
        accounts: 0,
    };
    for point in JOURNAL {
        killed.at(point, None);
    }
    killed.other.start(&[]);
    killed.other.admin(&["account", "add", "ada", ADA]);
    killed.other.stop();
}
