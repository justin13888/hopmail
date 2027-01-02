//! Whole journals: crashes, failing disks, damage, and the bytes of a segment.

mod copied;
mod crash;
mod damage;
mod files;
mod inside;
mod sim;

use std::collections::BTreeMap;
use std::path::PathBuf;

use ciborium::Value;
use hopmail_container::Keyring;
use hopmail_container::cbor::Document;

use self::sim::Sim;
use crate::disk::Disk;
use crate::segment::Writer;
use crate::{Journal, Opened, Options, Place, Record, Replay, Result};

const ACCOUNT: [u8; 16] = *b"the account's id";
const TERM: u64 = 3;

fn place() -> Place {
    Place {
        dir: "/accounts/a".into(),
        account: ACCOUNT,
    }
}

fn disk() -> Sim {
    Sim::new("/accounts".as_ref())
}

fn keys() -> Keyring {
    let mut keys = Keyring::default();
    keys.add(ACCOUNT, 0).unwrap();
    keys
}

/// Small enough that a few commits fill a segment, and a large one spans frames.
const SMALL: Options = Options {
    segment: 3000,
    frame: 300,
};

/// What the records add up to: a value or tombstone for each key.
type Contents = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

fn record(key: &str, value: &[u8]) -> Record {
    let value = Value::Map(vec![(0.into(), Value::Bytes(value.to_vec()))]);
    Record::set(2, key, Document::new(value))
}

fn apply(contents: &mut Contents, records: &[Record]) {
    for record in records {
        let value = record.value.as_ref().map(|value| {
            let (_, value) = &value.value().as_map().unwrap()[0];
            value.as_bytes().unwrap().clone()
        });
        contents.insert(record.key.clone(), value);
    }
}

fn whole(contents: &Contents) -> Vec<Record> {
    let records = contents.iter().map(|(key, value)| match value {
        Some(value) => record(std::str::from_utf8(key).unwrap(), value),
        None => Record::removed(2, key.clone()),
    });
    records.collect()
}

/// A journal's contents and every commit's number, as they're given.
#[derive(Default)]
struct Replayed {
    contents: Contents,
    commits: Vec<u64>,
}

impl Replayed {
    fn take(&mut self, replay: Replay) {
        match replay {
            Replay::State(records) => {
                assert!(self.contents.is_empty() && self.commits.is_empty());
                apply(&mut self.contents, &records);
            }
            Replay::Commit(commit) => {
                apply(&mut self.contents, &commit.records);
                self.commits.push(commit.number);
            }
        }
    }
}

fn open(disk: &Sim, keys: &Keyring) -> Result<(Journal, Opened, Replayed)> {
    open_as(disk, keys, Writer::Gone)
}

fn open_as(disk: &Sim, keys: &Keyring, writer: Writer) -> Result<(Journal, Opened, Replayed)> {
    let mut replayed = Replayed::default();
    let (disk, take) = (Box::new(disk.clone()), |r| replayed.take(r));
    let (journal, opened) = Journal::open_on(disk, &place(), keys, TERM, SMALL, writer, take)?;
    assert!(!opened.lost);
    Ok((journal, opened, replayed))
}

fn read(disk: &Sim, keys: &Keyring) -> Result<(Opened, Replayed)> {
    read_as(disk, keys, Writer::Busy)
}

fn read_as(disk: &Sim, keys: &Keyring, writer: Writer) -> Result<(Opened, Replayed)> {
    let before = (disk.files(), disk.steps());
    let mut replayed = Replayed::default();
    let opened = crate::journal::read_on(disk, &place(), keys, writer, |r| {
        replayed.take(r);
    })?;
    assert!(before == (disk.files(), disk.steps()), "reading wrote");
    Ok((opened, replayed))
}

fn create(disk: &Sim, keys: &Keyring) -> Result<Journal> {
    Journal::create_on(Box::new(disk.clone()), &place(), keys, TERM, SMALL)
}

fn path(copy: usize, name: &str) -> PathBuf {
    place().copies()[copy].join(name)
}

/// Both copies hold the same files, with the same bytes.
fn assert_same(disk: &Sim) {
    let files = disk.files();
    let [first, second] = place().copies().map(|dir| {
        let names = disk.list(&dir).unwrap().into_iter();
        names
            .map(|name| (name.clone(), files[&dir.join(name)].clone()))
            .collect::<Vec<_>>()
    });
    assert!(first == second, "the copies differ");
}
