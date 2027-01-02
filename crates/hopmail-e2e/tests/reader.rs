//! Volumes that the server's crates wrote, read by `hopmail-reader`, which shares no code with them.
//! Every byte has to come out the same.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hopmail_container::{KeyringFile, RootKey};
use hopmail_journal::{Journal, Options, Record, Replay};
use hopmail_model::contract::{Desk, keyword, person};
use hopmail_model::{
    Accounts, ByteRange, Confirmation, MailChange, MessageUpdate, Protocol, SetChange, Volumes,
};
use hopmail_parse::MessageReader;
use hopmail_reader::{Key, Report, extract, verify};
use hopmail_store::{Settings, VolumeStore};

/// Files by their path.
type Tree = BTreeMap<String, Vec<u8>>;

fn load(dir: &Path) -> Tree {
    let mut out = Tree::new();
    let mut left = vec![dir.to_owned()];
    while let Some(at) = left.pop() {
        for entry in fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                left.push(path);
            } else {
                let name = path.strip_prefix(dir).unwrap().to_str().unwrap();
                out.insert(name.to_owned(), fs::read(&path).unwrap());
            }
        }
    }
    out
}

fn save(tree: &Tree, dir: &Path) {
    for (path, file) in tree {
        let path = dir.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, file).unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        write!(out, "{b:02x}").unwrap();
        out
    })
}

/// A volume, and what has to come out of it.
struct Volume {
    dir: tempfile::TempDir,
    recovery: String,
    account: [u8; 16],
    /// Messages and uploads, by where the reader puts them.
    expected: Tree,
    /// Mailbox, UID, keywords and whether it's marked, as the store shows them.
    facts: BTreeSet<(String, u64, Vec<String>, bool)>,
}

impl Volume {
    fn path(&self) -> PathBuf {
        self.dir.path().join("volume")
    }

    fn root_key(&self) -> PathBuf {
        self.dir.path().join("root-key")
    }

    fn key(&self) -> Key {
        Key::from_written(&self.recovery).unwrap()
    }

    /// Writes one through the store: mail that compresses and mail that doesn't, in several
    /// mailboxes, with keywords, a removed message and an upload. `closed` says whether the store
    /// was closed or its files copied as it ran.
    async fn write(closed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (volume, live) = (dir.path().join("volume"), dir.path().join("live"));
        fs::create_dir(&live).unwrap();
        let settings = Settings::new(&live, dir.path().join("root-key"));
        let store = VolumeStore::open(settings, Arc::new(MessageReader::new()));
        let store = Arc::new(store.await.unwrap());
        let recovery = store.create_volume().await.unwrap();
        let confirmed = store.confirm_recovery_key(&recovery).await.unwrap();
        assert_eq!(confirmed, Confirmation::Confirmed);
        let ada = person(&*store, "ada").await;
        let session = ada.sign_in(&*store, Protocol::Mail).await;
        let desk = Desk {
            store: store.clone(),
            ada,
            session,
        };

        let plain = desk.deliver(&["Subject: Plain"], "Hello.").await;
        let long = desk
            .deliver(&["Subject: Long"], &"The same line again.\r\n".repeat(9000))
            .await;
        // Letters that don't compress to less than a segment.
        let mut seed = 1_u32;
        let noise = std::iter::repeat_with(|| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            char::from(b'!' + u8::try_from((seed >> 16) % 90).unwrap())
        });
        let noise: String = noise.take(150_000).collect();
        desk.deliver(&["Subject: Noise"], &noise).await;
        let gone = desk.deliver(&["Subject: Gone"], "Bye.").await;
        let work = desk.make_mailbox("Work").await;
        let raw = b"Subject: \xff\x00 not text\n\nbare line ends\n".to_vec();
        desk.append(work, raw).await;
        let upload = desk.upload(b"never used".to_vec()).await;

        let mut update = MessageUpdate::new(plain);
        update.keywords = SetChange::Replace([keyword("$seen"), keyword("blue")].into());
        let inbox = desk.role(hopmail_model::Role::Inbox).await;
        update.deleted = Some((inbox, true));
        desk.changed_message(MailChange::UpdateMessage(update))
            .await;
        let mut update = MessageUpdate::new(long);
        update.mailboxes = SetChange::Replace([inbox, work].into());
        desk.changed_message(MailChange::UpdateMessage(update))
            .await;
        let removed = desk.message(gone).await.object;
        let remove = MailChange::RemoveMessage {
            message: gone,
            unchanged_since: None,
        };
        desk.change(remove).await.unwrap();
        // A second account, with nothing in it.
        person(&*store, "bob").await;
        assert_eq!(store.accounts().await.unwrap().len(), 2);

        let mut expected = Tree::new();
        let mut facts = BTreeSet::new();
        for mailbox in desk.mail().mailboxes().await.unwrap().mailboxes {
            let name = mailbox.name.as_str();
            let listed = desk.mail().list(mailbox.id, None, 100).await.unwrap();
            for placed in listed.messages {
                let uid = placed.uid.get();
                let message = desk.message(placed.message).await;
                let objects = desk.session.objects();
                let bytes = objects
                    .read(message.object, ByteRange::WHOLE)
                    .await
                    .unwrap();
                let bytes: &[u8] = &bytes;
                expected.insert(format!("ada/mail/{name}/{uid}.eml"), bytes.to_vec());
                let keywords = message.keywords.iter().map(|k| k.as_str().to_owned());
                let deleted = message.places[&mailbox.id].deleted;
                facts.insert((name.to_owned(), uid.into(), keywords.collect(), deleted));
            }
        }
        assert_eq!(expected.len(), 5);
        for (object, bytes) in [
            (upload, b"never used".as_slice()),
            (removed, b"Subject: Gone\r\n\r\nBye.\r\n"),
        ] {
            let name = hex(&object.to_bytes());
            expected.insert(format!("ada/uploads/{name}.bin"), bytes.to_vec());
        }

        let account = desk.ada.account.to_bytes();
        if closed {
            drop(desk);
            store.close().await.unwrap();
        }
        save(&load(&live), &volume);
        Self {
            dir,
            recovery: recovery.expose().to_owned(),
            account,
            expected,
            facts,
        }
    }

    /// Checks that everything comes out of `tree`, a changed copy of the volume.
    #[track_caller]
    fn whole(&self, tree: &Tree, why: &str) -> Report {
        let (out, report) = self.read(tree);
        let bodies = |tree: &Tree| tree.keys().cloned().collect::<Vec<_>>();
        assert!(
            out == self.expected,
            "{why}: {:?}, {:#?}",
            bodies(&out),
            report.findings
        );
        report
    }

    /// What comes out of a changed copy, without what's written beside it.
    fn read(&self, tree: &Tree) -> (Tree, Report) {
        let dir = tempfile::tempdir().unwrap();
        let (volume, out) = (dir.path().join("volume"), dir.path().join("out"));
        save(tree, &volume);
        let (report, _) = extract(&volume, &self.key(), &out).unwrap();
        assert!(load(&volume) == *tree, "the volume was written to");
        let mut out = load(&out);
        out.retain(|path, _| !path.ends_with("account.json") && !path.ends_with("messages.json"));
        (out, report)
    }

    fn journal(&self, copy: &str) -> String {
        format!("accounts/{}/{copy}/", hex(&self.account))
    }
}

/// Nothing at all to say of a volume that's sound.
#[track_caller]
fn silent(report: &Report) {
    assert!(report.findings.is_empty(), "{:#?}", report.findings);
}

#[tokio::test]
async fn what_the_store_wrote_comes_out_byte_for_byte() {
    for closed in [true, false] {
        let volume = Volume::write(closed).await;
        let tree = load(&volume.path());
        silent(&volume.whole(&tree, "a sound volume"));
        silent(&verify(&volume.path(), Some(&volume.key())).unwrap());
        let root = fs::read_to_string(volume.root_key()).unwrap();
        let root = Key::from_written(&root).unwrap();
        silent(&verify(&volume.path(), Some(&root)).unwrap());
        assert!(!verify(&volume.path(), None).unwrap().damaged());

        let out = volume.dir.path().join("out");
        extract(&volume.path(), &volume.key(), &out).unwrap();
        let mut facts = BTreeSet::new();
        for name in ["Inbox", "Work"] {
            let listed = fs::read(out.join("ada/mail").join(name).join("messages.json"));
            let listed: serde_json::Value = serde_json::from_slice(&listed.unwrap()).unwrap();
            for entry in listed.as_array().unwrap() {
                let keywords = entry["keywords"].as_array().unwrap().iter();
                let keywords = keywords.map(|k| k.as_str().unwrap().to_owned());
                let uid = entry["uid"].as_u64().unwrap();
                let deleted = entry["deleted"].as_bool().unwrap();
                facts.insert((name.to_owned(), uid, keywords.collect(), deleted));
            }
        }
        assert_eq!(facts, volume.facts);
        let bob = fs::read(out.join("bob/account.json")).unwrap();
        let bob: serde_json::Value = serde_json::from_slice(&bob).unwrap();
        assert_eq!(bob["addresses"], serde_json::json!(["bob@example.org"]));
    }
}

#[tokio::test]
async fn files_around_the_least_padding_are_sound() {
    let dir = tempfile::tempdir().unwrap();
    let (live, root) = (dir.path().join("live"), dir.path().join("root-key"));
    fs::create_dir(&live).unwrap();
    let store = VolumeStore::open(Settings::new(&live, &root), Arc::new(MessageReader::new()));
    let store = Arc::new(store.await.unwrap());
    let desk = Desk::new(store.clone()).await;
    let objects = live
        .join("accounts")
        .join(hex(&desk.ada.account.to_bytes()))
        .join("objects");
    // Stores a body that doesn't compress, and gives the size of its file.
    let stored = async |len: usize| {
        let mut seed = 1_u32;
        let noise = std::iter::repeat_with(|| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed.to_be_bytes()[0]
        });
        let name = hex(&desk.upload(noise.take(len).collect()).await.to_bytes());
        let file = objects.join(&name[..2]).join(name);
        fs::metadata(file).unwrap().len()
    };

    // The first body that no longer fits in the smallest file. With what's before it, which is as
    // long for every body tried here, it comes to 3953 bytes.
    let (mut fits, mut first) = (3000, 3953);
    while first - fits > 1 {
        let len = usize::midpoint(fits, first);
        if stored(len).await == 4096 {
            fits = len;
        } else {
            first = len;
        }
    }
    for (content, size) in [(3840, 4096), (3841, 4096), (3952, 4096), (3953, 4112)] {
        assert_eq!(stored(first + content - 3953).await, size, "{content}");
    }

    drop(desk);
    store.close().await.unwrap();
    let root = Key::from_written(&fs::read_to_string(root).unwrap()).unwrap();
    silent(&verify(&live, Some(&root)).unwrap());
}

#[tokio::test]
async fn a_checkpoint_and_commits_of_many_frames_read_the_same() {
    let volume = Volume::write(true).await;
    let root = fs::read_to_string(volume.root_key()).unwrap();
    let root = RootKey::from_written(&root).unwrap();
    let (keyring, _) = KeyringFile::open(&volume.path(), &[&root]).unwrap();
    let keys = keyring.contents();
    let place = hopmail_journal::Place {
        dir: volume.path().join("accounts").join(hex(&volume.account)),
        account: volume.account,
    };
    let options = Options {
        frame: 300,
        ..Options::default()
    };
    let mut state: BTreeMap<(u64, Vec<u8>), Record> = BTreeMap::new();
    let (mut journal, _) = Journal::open(&place, keys, 1 << 20, options, |replay| {
        let records = match replay {
            Replay::State(records) => records,
            Replay::Commit(commit) => commit.records,
        };
        let keyed = records.into_iter().map(|r| ((r.kind, r.key.clone()), r));
        state.extend(keyed);
    })
    .unwrap();
    let records: Vec<Record> = state.into_values().collect();
    journal.checkpoint(1, 1, &records).unwrap();
    // The same again, in many frames: nothing changes.
    journal.commit(2, Some(&[7; 16]), &records).unwrap();
    journal.commit(3, None, &records[..1]).unwrap();
    journal.close().unwrap();

    let tree = load(&volume.path());
    assert!(tree.keys().any(|path| path.contains(".ckp")));
    silent(&volume.whole(&tree, "a checkpoint"));
    // And once what it replaced is gone.
    let mut later = tree.clone();
    later.retain(|path, _| !path.contains(&hex(&volume.account)) || !path.ends_with("/1.seg"));
    assert!(later.len() < tree.len());
    silent(&volume.whole(&later, "a checkpoint alone"));
}

#[tokio::test]
async fn either_copy_of_everything_is_enough() {
    let volume = Volume::write(true).await;
    let whole = load(&volume.path());
    for (why, lost) in [
        ("first", ["/journal/", "keyring", "recovery"]),
        ("second", ["/journal.2/", "keyring.2", "recovery.2"]),
    ] {
        let mut tree = whole.clone();
        tree.retain(|path, _| !path.contains(lost[0]) && !lost.contains(&path.as_str()));
        assert!(tree.len() < whole.len());
        let report = volume.whole(&tree, why);
        assert!(report.damaged());
    }
}

#[tokio::test]
async fn a_flipped_byte_in_any_file_is_found() {
    let volume = Volume::write(true).await;
    let whole = load(&volume.path());
    // `lock` is empty. In `FORMAT`, nothing vouches for the comments, so only the rest is tried.
    let format = &whole["FORMAT"];
    let comments = format.iter().rposition(|b| *b == b'#').unwrap();
    let lines = format[comments..].iter().position(|b| *b == b'\n').unwrap();
    for at in comments + lines + 1..format.len() {
        let mut tree = whole.clone();
        // Not 1, which makes other white space of a line's end, and that says the same.
        tree.get_mut("FORMAT").unwrap()[at] ^= 0x10;
        let report = volume.whole(&tree, "FORMAT");
        assert!(report.damages().any(|f| f.place == "FORMAT"), "at {at}");
    }
    for (path, file) in whole
        .iter()
        .filter(|(p, _)| !["FORMAT", "lock"].contains(&p.as_str()))
    {
        for at in [9, 70, file.len() / 2, file.len() - 1] {
            let mut tree = whole.clone();
            tree.get_mut(path).unwrap()[at] ^= 1;
            let dir = tempfile::tempdir().unwrap();
            save(&tree, dir.path());
            let report = verify(dir.path(), Some(&volume.key())).unwrap();
            assert!(
                report.findings.iter().any(|f| f.place == *path),
                "{path} at {at}: {:#?}",
                report.findings
            );
            // These are all closed, so their trailers alone show it.
            let report = verify(dir.path(), None).unwrap();
            assert!(report.damages().any(|f| f.place == *path), "{path} at {at}");
            if !path.contains("/objects/") {
                volume.whole(&tree, path);
            }
        }
    }
}

#[tokio::test]
async fn a_journal_cut_at_any_frame_loses_no_message() {
    let volume = Volume::write(false).await;
    let whole = load(&volume.path());
    let [first, second] = ["journal", "journal.2"].map(|c| volume.journal(c) + "1.seg");
    let file = &whole[&first];
    let mut ends = vec![];
    let mut at = 96;
    while let Some(n) = file.get(at..at + 4) {
        at += 4 + usize::try_from(u32::from_be_bytes(n.try_into().unwrap())).unwrap();
        ends.push(at);
    }
    assert_eq!(at, file.len());
    assert!(ends.len() > 8);

    let messages: BTreeSet<&Vec<u8>> = volume.expected.values().collect();
    for end in ends {
        // In both, messages without a journal entry still come out, apart from the rest (JRN.10).
        let mut tree = whole.clone();
        for copy in [&first, &second] {
            tree.get_mut(copy).unwrap().truncate(end);
        }
        let (out, _) = volume.read(&tree);
        let out: BTreeSet<&Vec<u8>> = out.values().collect();
        assert!(out == messages, "cut at {end}");

        // In one, nothing is missing.
        for copy in [&first, &second] {
            let mut tree = whole.clone();
            tree.get_mut(copy).unwrap().truncate(end);
            volume.whole(&tree, copy);
        }
    }
}
