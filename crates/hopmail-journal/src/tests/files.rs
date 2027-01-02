//! Real files, and the bytes of one, opened with nothing of this crate but `docs/storage/`.

use aws_lc_rs::digest::{SHA256, digest};
use hopmail_container::Header;
use hopmail_container::cbor;

use super::*;
use crate::{Error, Replaced};

fn temporary() -> (tempfile::TempDir, Place) {
    let dir = tempfile::tempdir().unwrap();
    let place = Place {
        dir: dir.path().join("a"),
        account: ACCOUNT,
    };
    (dir, place)
}

#[test]
fn a_journal_lives_in_real_files() {
    let (_dir, place) = temporary();
    let keys = keys();
    let missing = Journal::open(&place, &keys, 1, SMALL, |_| {});
    assert!(matches!(missing, Err(Error::Missing)));
    let mut journal = Journal::create(&place, &keys, 1, SMALL).unwrap();
    for n in 0..5 {
        journal.commit(n, None, &[record("a", &[1; 900])]).unwrap();
    }
    journal.checkpoint(9, 2, &[record("a", b"now")]).unwrap();
    journal
        .commit(10, Some(b"id"), &[record("b", b"")])
        .unwrap();
    let position = journal.position();
    drop(journal);
    assert!(matches!(
        Journal::create(&place, &keys, 1, SMALL),
        Err(Error::Exists)
    ));

    let mut seen = Replayed::default();
    let opened = crate::read(&place, &keys, |r| seen.take(r)).unwrap();
    assert_eq!((opened.position, opened.oldest), (position, 2));
    assert_eq!(seen.commits, [6]);
    assert_eq!(seen.contents[&b"a"[..]].as_deref(), Some(&b"now"[..]));
    // A crash leaves one of these, and a copy that's gone is made again.
    std::fs::write(place.dir.join("journal/.tmp-0"), b"half").unwrap();
    std::fs::remove_dir_all(place.dir.join("journal.2")).unwrap();
    let (journal, _) = Journal::open(&place, &keys, 1, SMALL, |_| {}).unwrap();
    assert_eq!(journal.position(), position);
    assert!(!place.dir.join("journal/.tmp-0").exists());
    let second = std::fs::read_dir(place.dir.join("journal.2")).unwrap();
    let second: Vec<_> = second.map(|entry| entry.unwrap().path()).collect();
    assert_eq!(second.len(), 2, "the checkpoint and what follows");
    for path in second {
        let first = place.dir.join("journal").join(path.file_name().unwrap());
        assert_eq!(std::fs::read(path).unwrap(), std::fs::read(first).unwrap());
    }
    journal.close().unwrap();
}

#[test]
fn what_is_replaced_says_since_when() {
    let (disk, keys) = (disk(), keys());
    let mut journal = create(&disk, &keys).unwrap();
    let commit = |journal: &mut Journal| journal.commit(0, None, &[]).unwrap();
    commit(&mut journal);
    assert_eq!(journal.replaced().unwrap(), []);
    journal.checkpoint(100, 1, &[]).unwrap();
    commit(&mut journal);
    journal.checkpoint(200, 1, &[]).unwrap();
    commit(&mut journal);
    let replaced = |names: &[(&str, i64)]| {
        let one = |&(name, since): &(&str, i64)| Replaced {
            paths: vec![path(0, name), path(1, name)],
            since,
        };
        names.iter().map(one).collect::<Vec<_>>()
    };
    let expected = replaced(&[("1.seg", 100), ("2.seg", 200), ("1.ckp", 200)]);
    assert_eq!(journal.replaced().unwrap(), expected);
    // Nothing needs them.
    for file in &expected {
        for path in &file.paths {
            disk.delete(path);
        }
    }
    drop(journal);
    let (journal, opened, _) = open(&disk, &keys).unwrap();
    assert_eq!((opened.position.commit, opened.findings.len()), (3, 0));
    assert_eq!(journal.replaced().unwrap(), []);
}

#[test]
fn what_makes_no_sense_is_refused_and_writes_nothing() {
    let (disk, keys) = (disk(), keys());
    let none = create(&disk, &Keyring::default());
    assert!(matches!(none, Err(Error::NoKey)));
    let mut journal = create(&disk, &keys).unwrap();
    let steps = disk.steps();
    assert!(matches!(
        journal.checkpoint(0, 1, &[]),
        Err(Error::Invalid(_))
    ));
    let bad = Record::set(1, b"", Document::new(Value::Null));
    assert!(journal.commit(0, None, &[bad]).is_err());
    assert_eq!(disk.steps(), steps);
    journal.commit(0, None, &[]).unwrap();
    for oldest in [0, 2] {
        assert!(matches!(
            journal.checkpoint(0, oldest, &[]),
            Err(Error::Invalid(_))
        ));
    }
    journal.checkpoint(0, 1, &[]).unwrap();
    assert!(matches!(
        journal.checkpoint(0, 1, &[]),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn a_record_that_could_not_be_read_back_is_refused() {
    let with = |value| Record::set(1, b"", Document::new(Value::Map(vec![(0.into(), value)])));
    let nested = |depth| with((0..depth).fold(Value::Null, |v, _| Value::Array(vec![v])));
    let (disk, keys) = (disk(), keys());
    let mut journal = create(&disk, &keys).unwrap();
    // As deep as it goes, and deeper: first where the value alone would still be read.
    let deepest = (0..300)
        .take_while(|&depth| journal.commit(0, None, &[nested(depth)]).is_ok())
        .last()
        .unwrap();
    let alone = nested(deepest + 1).value.clone().unwrap();
    cbor::decode(&cbor::encode(alone).unwrap()).unwrap();
    // A number in the form of those too large for one.
    let number = Value::Tag(2, Box::new(Value::Bytes(vec![1])));
    let bad = [nested(deepest + 1), nested(deepest + 50), with(number)];

    let (position, steps) = (journal.position(), disk.steps());
    for bad in &bad {
        let refused = journal.commit(0, None, std::slice::from_ref(bad));
        assert!(matches!(refused, Err(Error::Invalid(_))));
    }
    assert_eq!((journal.position(), disk.steps()), (position, steps));
    for bad in bad {
        let refused = journal.checkpoint(0, 1, &[bad]);
        assert!(matches!(refused, Err(Error::Invalid(_))));
    }
    let extension = |path: &PathBuf| path.extension().unwrap().to_owned();
    assert!(disk.files().keys().all(|path| extension(path) == "seg"));

    // What was taken is read back, from commits and from a checkpoint.
    drop(journal);
    let reopen = || {
        let on = Box::new(disk.clone());
        Journal::open_on(on, &place(), &keys, TERM, SMALL, Writer::Gone, |_| {}).unwrap()
    };
    let (mut journal, opened) = reopen();
    assert_eq!((opened.position, opened.findings.len()), (position, 0));
    journal.checkpoint(0, 1, &[nested(deepest)]).unwrap();
    drop(journal);
    assert_eq!(reopen().1.position, position);
}

#[test]
fn a_segment_is_laid_out_as_the_page_says() {
    let (disk, keys) = (disk(), keys());
    let mut journal = create(&disk, &keys).unwrap();
    let large: Vec<_> = ["x", "y", "z"].map(|k| record(k, &[5; 290])).into();
    journal.commit(7, Some(b"w"), &large).unwrap();
    let end = journal.commit(8, None, &[]).unwrap();
    journal.close().unwrap();
    assert_same(&disk);
    let file = disk.files().remove(&path(1, "1.seg")).unwrap();

    let (sealed, trailer) = file.split_at(file.len() - 32);
    assert_eq!(digest(&SHA256, sealed).as_ref(), trailer);
    assert_eq!((file[12], file[13]), (0, 2), "segment size and purpose");
    let opener = Header::parse(&file).unwrap();
    let opener = opener
        .opener(keys.current(ACCOUNT).unwrap().as_ref())
        .unwrap();
    let mut frames = Vec::new();
    let mut rest = &sealed[96..];
    while let Some((n, after)) = rest.split_first_chunk::<4>() {
        let (frame, after) = after.split_at(u32::from_be_bytes(*n) as usize);
        rest = after;
        let mut frame = frame.to_vec();
        let number = u32::try_from(frames.len()).unwrap();
        let plain = opener.open(number, rest.is_empty(), n, &mut frame).unwrap();
        assert_eq!(plain.len() % 256, 0);
        let (length, plain) = plain.split_first_chunk::<4>().unwrap();
        let (cbor, padding) = plain.split_at(u32::from_be_bytes(*length) as usize);
        assert!(padding.len() < 256 && padding.iter().all(|&b| b == 0));
        frames.push(cbor.to_vec());
    }
    let fields = |cbor: &[u8]| {
        cbor::decode(cbor)
            .unwrap()
            .value()
            .as_map()
            .unwrap()
            .clone()
    };
    assert_eq!(frames.len(), 1 + 3 + 1 + 1);

    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let head = fields(&frames[0]);
    let id = head[1].1.clone();
    assert_eq!(id.as_bytes().unwrap().len(), 16);
    let expected = [
        1.into(),
        id,
        bytes(&ACCOUNT),
        1.into(),
        TERM.into(),
        1.into(),
        bytes(&[0; 32]),
        1.into(),
        7.into(),
    ];
    let numbered = |values: &[Value]| -> Vec<(Value, Value)> {
        (0u64..)
            .map(Value::from)
            .zip(values.iter().cloned())
            .collect()
    };
    assert_eq!(head, numbered(&expected));
    for (i, frame) in frames[1..4].iter().enumerate() {
        let frame = fields(frame);
        assert_eq!(frame[..3], numbered(&[1.into(), 7.into(), bytes(b"w")])[..]);
        assert_eq!(frame[3].1.as_array().unwrap().len(), 1);
        let more = (i < 2).then_some((4.into(), true.into()));
        assert_eq!(frame.get(4), more.as_ref());
    }
    // chain(k) = SHA-256(chain(k-1) ‖ the CBOR of commit k).
    let first = digest(&SHA256, &[&[0; 32], &frames[1..4].concat()[..]].concat());
    let second = digest(&SHA256, &[first.as_ref(), &frames[4]].concat());
    assert_eq!(second.as_ref(), end.chain);
    assert_eq!(fields(&frames[5]), numbered(&[2.into(), bytes(&end.chain)]));
}
