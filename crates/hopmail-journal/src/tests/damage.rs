//! Copies that differ for other reasons than a crash: what's still in either is found, and what's in
//! neither is never passed over.

use proptest::prelude::*;
use rustix::io::Errno;

use super::*;
use crate::checkpoint::{self, Stand};
use crate::format::Base;
use crate::{Error, Position, What};

/// A journal of three closed segments and an open one, and the contents after each commit.
struct Made {
    disk: Sim,
    keys: Keyring,
    states: Vec<Contents>,
}

fn state(n: u64) -> Vec<Record> {
    vec![
        record(&format!("{}", n % 5), &[u8::try_from(n).unwrap(); 200]),
        record("same", &n.to_be_bytes()),
    ]
}

const COMMITS: u64 = 12;

fn made_with(keys: Keyring, checkpoint_at: Option<u64>) -> Made {
    let disk = disk();
    let mut journal = create(&disk, &keys).unwrap();
    let mut states = vec![Contents::new()];
    for n in 1..=COMMITS {
        let records = state(n);
        journal.commit(1000, None, &records).unwrap();
        let mut next = states.last().unwrap().clone();
        apply(&mut next, &records);
        states.push(next);
        if checkpoint_at == Some(n) {
            let all = whole(states.last().unwrap());
            journal.checkpoint(5000, 1, &all).unwrap();
        } else if n % 4 == 0 && n < COMMITS {
            drop(journal);
            journal = open(&disk, &keys).unwrap().0;
        }
    }
    drop(journal);
    Made { disk, keys, states }
}

fn made() -> Made {
    made_with(keys(), None)
}

impl Made {
    fn bytes(&self, copy: usize, name: &str) -> Vec<u8> {
        self.disk.files().remove(&path(copy, name)).unwrap()
    }

    fn put(&self, copy: usize, name: &str, bytes: Vec<u8>) {
        self.disk.put(&path(copy, name), bytes);
    }

    fn change(&self, copy: usize, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let mut bytes = self.bytes(copy, name);
        change(&mut bytes);
        self.put(copy, name, bytes);
    }

    /// It opens with every commit, says that `damaged` is, and leaves the copies the same.
    fn assert_mended(&self, damaged: &[(usize, &str)]) {
        let (read, _) = read(&self.disk, &self.keys).unwrap();
        assert!(!read.lost);
        let (_, opened, replayed) = open(&self.disk, &self.keys).unwrap();
        assert_eq!(opened.position.commit, COMMITS);
        assert_eq!(read.position, opened.position);
        assert_eq!(replayed.contents, *self.states.last().unwrap());
        let expected: Vec<_> = damaged
            .iter()
            .map(|&(copy, name)| path(copy, name))
            .collect();
        for (found, live) in [(read, true), (opened, false)] {
            let paths: Vec<_> = found.findings.iter().map(|f| f.path.clone()).collect();
            assert_eq!(paths, expected);
            for f in found.findings {
                // To a reader, a writer may just not have got to the second copy.
                let behind = live && f.path == path(1, "3.seg");
                assert!(
                    matches!(f.what, What::Damaged(_)) || behind && f.what == What::Interrupted,
                    "{f:?}"
                );
            }
        }
        assert_same(&self.disk);
        let (_, opened, _) = open(&self.disk, &self.keys).unwrap();
        assert_eq!(opened.findings, []);
    }

    /// It won't open for writing and nothing is written. What can be read ends after `commit`.
    fn assert_lost(&self, commit: u64) -> Vec<What> {
        let before = (self.disk.files(), self.disk.steps());
        let Err(Error::Lost { after, findings }) = open(&self.disk, &self.keys) else {
            panic!("it opened");
        };
        assert_eq!(before, (self.disk.files(), self.disk.steps()));
        assert_eq!(after, commit);
        let (opened, replayed) = read(&self.disk, &self.keys).unwrap();
        assert!(opened.lost);
        assert_eq!(opened.findings.len(), findings.len());
        assert_eq!(opened.position.commit, commit);
        assert_eq!(
            replayed.contents,
            self.states[usize::try_from(commit).unwrap()]
        );
        findings.into_iter().map(|f| f.what).collect()
    }
}

const ALL: [&str; 3] = ["1.seg", "2.seg", "3.seg"];

#[test]
fn a_missing_copy_is_written_again() {
    for copy in 0..2 {
        for name in ALL {
            let made = made();
            made.disk.delete(&path(copy, name));
            made.assert_mended(&[(copy, name)]);
        }
        let made = made();
        made.disk.delete(&place().copies()[copy]);
        made.assert_mended(&ALL.map(|name| (copy, name)));
    }
}

#[test]
fn a_short_copy_is_written_again() {
    for copy in 0..2 {
        for len in [0, 50, 96, 97, 400, 800] {
            let made = made();
            made.change(copy, "2.seg", |b| b.truncate(len));
            made.assert_mended(&[(copy, "2.seg")]);
        }
    }
}

#[test]
fn a_changed_byte_anywhere_in_either_copy_is_mended() {
    let len = made().bytes(0, "3.seg").len();
    for copy in 0..2 {
        for name in ["2.seg", "3.seg"] {
            for at in (0..120).chain((120..len).step_by(37)) {
                let made = made();
                made.change(copy, name, |b| b[at] ^= 1);
                let open = open(&made.disk, &made.keys);
                let (_, opened, replayed) = open.unwrap_or_else(|e| panic!("{at}: {e}"));
                assert_eq!(opened.position.commit, COMMITS, "{at}");
                assert_eq!(replayed.contents, made.states[12]);
                assert_eq!(opened.findings.len(), 1, "{at}");
                assert_eq!(opened.findings[0].path, path(copy, name));
                assert_same(&made.disk);
            }
        }
    }
}

#[test]
fn damage_in_different_places_of_both_copies_is_mended() {
    let made = made();
    made.change(0, "1.seg", |b| b[500] ^= 1);
    made.change(1, "1.seg", |b| {
        b[10] ^= 1;
        let end = b.len() - 100;
        b[end] ^= 1;
    });
    made.assert_mended(&[(0, "1.seg"), (1, "1.seg")]);
}

/// Where the frames of a segment start.
fn frames(bytes: &[u8]) -> Vec<usize> {
    let mut at = 96;
    let mut frames = Vec::new();
    while let Some(n) = bytes.get(at..).and_then(|b| b.first_chunk()) {
        frames.push(at);
        at += 4 + u32::from_be_bytes(*n) as usize;
    }
    frames
}

#[test]
fn a_commit_damaged_in_both_copies_is_never_taken_for_a_torn_one() {
    // In frame order: the head, then commits 9 to 12.
    for (frame, last) in [(1, 8), (2, 9), (4, 11)] {
        let made = made();
        for copy in 0..2 {
            made.change(copy, "3.seg", |b| {
                let at = frames(b)[frame] + 20 + copy;
                b[at] ^= 1;
            });
        }
        let found = made.assert_lost(last);
        assert!(
            found.iter().all(|w| matches!(w, What::Damaged(_))),
            "{found:?}"
        );
    }
    // In a segment with another after it.
    let made = made();
    for copy in 0..2 {
        made.change(copy, "2.seg", |b| {
            let at = frames(b)[3] + 20;
            b[at] ^= 1;
        });
    }
    made.assert_lost(6);
}

#[test]
fn a_torn_copy_beside_one_that_is_gone_may_be_a_loss() {
    let made = made();
    made.disk.delete(&path(1, "3.seg"));
    made.change(0, "3.seg", |b| b.truncate(b.len() - 10));
    made.assert_lost(11);
}

/// Changes a byte in each of these frames of the last segment: the head, then commits 9 to 12.
fn change_frames(made: &Made, copy: usize, which: &[usize]) {
    made.change(copy, "3.seg", |b| {
        let at = frames(b);
        for &frame in which {
            b[at[frame] + 20] ^= 1;
        }
    });
}

#[test]
fn a_copy_that_goes_on_after_the_chain_is_a_loss_wherever_else_it_is_damaged() {
    // The second, with its header damaged too.
    let made = made();
    made.change(0, "3.seg", |b| b.truncate(96));
    made.change(1, "3.seg", |b| {
        b[372] ^= 1;
        b[0] ^= 1;
    });
    made.assert_lost(8);

    // The first, while the second doesn't reach the chain's end.
    let made = self::made();
    change_frames(&made, 0, &[1, 4]);
    change_frames(&made, 1, &[2]);
    made.change(1, "3.seg", |b| b.truncate(frames(b)[3] + 50));
    made.assert_lost(11);

    // To a reader, a writer may just not have got further with the second. When nobody else
    // writes, it's a loss.
    let made = self::made();
    change_frames(&made, 0, &[1, 4]);
    made.change(1, "3.seg", |b| b.truncate(frames(b)[3] + 50));
    assert!(!read(&made.disk, &made.keys).unwrap().0.lost);
    let refused = open(&made.disk, &made.keys);
    assert!(matches!(refused, Err(Error::Lost { after: 11, .. })));
}

#[test]
fn a_write_that_was_cut_is_no_loss_beside_earlier_damage() {
    // Cut in the first copy and not begun in the second, then whole in the first and not begun or
    // cut in the second.
    for (missing, begun, commit) in [(10, 0, 11), (0, 0, 12), (0, 10, 12)] {
        let made = made();
        let last = frames(&made.bytes(0, "3.seg"))[4];
        change_frames(&made, 0, &[1]);
        made.change(0, "3.seg", |b| b.truncate(b.len() - missing));
        made.change(1, "3.seg", |b| b.truncate(last + begun));
        assert!(!read(&made.disk, &made.keys).unwrap().0.lost);
        let (_, opened, replayed) = open(&made.disk, &made.keys).unwrap();
        assert_eq!(opened.position.commit, commit);
        assert_eq!(
            replayed.contents,
            made.states[usize::try_from(commit).unwrap()]
        );
        assert_same(&made.disk);
    }
}

#[test]
fn a_segment_missing_from_both_copies_shows() {
    for (name, left) in [("1.seg", 0), ("2.seg", 4)] {
        let made = made();
        for copy in 0..2 {
            made.disk.delete(&path(copy, name));
        }
        made.assert_lost(left);
    }
}

#[test]
fn reordered_segments_show() {
    let made = made();
    for copy in 0..2 {
        let (one, two) = (made.bytes(copy, "1.seg"), made.bytes(copy, "2.seg"));
        made.put(copy, "1.seg", two);
        made.put(copy, "2.seg", one);
        if copy == 0 {
            // One copy is enough.
            let (_, opened, _) = open(&made.disk.copy(), &made.keys).unwrap();
            assert_eq!(opened.position.commit, COMMITS);
        }
    }
    made.assert_lost(0);
}

#[test]
fn a_segment_of_another_account_or_journal_shows() {
    let mut keys = keys();
    keys.add(*b"some other accou", 0).unwrap();
    let theirs = disk();
    let other = Place {
        account: *b"some other accou",
        ..place()
    };
    let mut journal =
        Journal::create_on(Box::new(theirs.clone()), &other, &keys, TERM, SMALL).unwrap();
    for n in 1..=4 {
        journal.commit(0, None, &state(n)).unwrap();
    }
    drop(journal);
    let same_account = disk();
    let mut journal = create(&same_account, &keys).unwrap();
    for n in 2..=5 {
        journal.commit(0, None, &state(n)).unwrap();
    }
    drop(journal);

    for source in [theirs, same_account] {
        let foreign = source.files().remove(&path(0, "1.seg")).unwrap();
        let made = made_with(keys.clone(), None);
        made.put(0, "1.seg", foreign.clone());
        made.put(1, "1.seg", foreign);
        let (Err(Error::Lost { .. }), Ok((opened, _))) =
            (open(&made.disk, &made.keys), read(&made.disk, &made.keys))
        else {
            panic!("it opened");
        };
        assert!(opened.lost);
    }
}

#[test]
fn a_copy_that_cannot_be_opened_for_another_reason_is_left_alone() {
    // A key that isn't there, and a later version.
    let made = made();
    let before = made.disk.files();
    let other = open(&made.disk, &super::keys());
    assert!(matches!(other, Err(Error::Container(_))));
    for copy in 0..2 {
        made.change(copy, "3.seg", |b| b[9] = 2);
    }
    let later = open(&made.disk, &made.keys);
    assert!(matches!(
        later,
        Err(Error::Container(hopmail_container::Error::Version(2)))
    ));
    made.put(0, "3.seg", before[&path(0, "3.seg")].clone());
    made.put(1, "3.seg", before[&path(1, "3.seg")].clone());
    assert_eq!(made.disk.files(), before);
    open(&made.disk, &made.keys).unwrap();
}

#[test]
fn a_checkpoint_is_mended_from_its_other_copy() {
    for copy in 0..2 {
        for at in [0, 9, 20, 100, 2000, 4090] {
            let made = made_with(keys(), Some(10));
            made.change(copy, "10.ckp", |b| b[at] ^= 1);
            made.assert_mended(&[(copy, "10.ckp")]);
        }
    }
    let made = made_with(keys(), Some(10));
    made.disk.delete(&path(0, "10.ckp"));
    made.assert_mended(&[(0, "10.ckp")]);
}

#[test]
fn without_its_checkpoint_a_journal_opens_from_what_came_before() {
    let made = made_with(keys(), Some(10));
    for copy in 0..2 {
        made.change(copy, "10.ckp", |b| b[1000] ^= 1);
    }
    let (mut journal, opened, replayed) = open(&made.disk, &made.keys).unwrap();
    assert_eq!(opened.findings.len(), 2);
    assert_eq!(opened.position.commit, COMMITS);
    assert_eq!(replayed.contents, made.states[12]);
    assert_eq!(replayed.commits, (1..=COMMITS).collect::<Vec<_>>());
    // The next checkpoint puts an end to it.
    journal
        .checkpoint(0, 1, &whole(&replayed.contents))
        .unwrap();
    drop(journal);
    let (_, opened, _) = open(&made.disk, &made.keys).unwrap();
    assert_eq!(opened.findings, []);

    // Once those are gone too, it shows.
    let made = made_with(keys(), Some(10));
    for copy in 0..2 {
        made.change(copy, "10.ckp", |b| b[1000] ^= 1);
        made.disk.delete(&path(copy, "1.seg"));
    }
    made.assert_lost(0);
}

#[test]
fn an_unreadable_checkpoint_at_the_end_can_be_written_again() {
    let made = made_with(keys(), Some(COMMITS));
    for copy in 0..2 {
        made.change(copy, "12.ckp", |b| b[1000] ^= 1);
    }
    let (mut journal, _, replayed) = open(&made.disk, &made.keys).unwrap();
    journal
        .checkpoint(0, 1, &whole(&replayed.contents))
        .unwrap();
    drop(journal);
    made.assert_mended(&[]);

    // It also says how far the journal went.
    for copy in 0..2 {
        made.change(copy, "12.ckp", |b| b[1000] ^= 1);
        made.disk.delete(&path(copy, "3.seg"));
    }
    made.assert_lost(8);
}

/// Opens it with this key and term, adds an empty commit, and stops without closing it.
fn go_on(disk: &Sim, keys: &Keyring, term: u64) -> Result<()> {
    let on = Box::new(disk.clone());
    let (mut journal, _) = Journal::open_on(on, &place(), keys, term, SMALL, Writer::Gone, |_| {})?;
    journal.commit(0, None, &[])?;
    Ok(())
}

/// Two histories that start alike: `go_on` twice as `first` says, and the third segment of one where
/// it's done as `second` says. The commits are the same, so the chain shows nothing.
fn split(keys: &Keyring, first: (&Keyring, u64), second: (&Keyring, u64)) -> Sim {
    let disk = disk();
    create(&disk, keys)
        .unwrap()
        .commit(0, None, &state(1))
        .unwrap();
    let other = disk.copy();
    go_on(&disk, first.0, first.1).unwrap();
    go_on(&other, second.0, second.1).unwrap();
    go_on(&other, second.0, second.1).unwrap();
    for copy in 0..2 {
        let third = other.files().remove(&path(copy, "3.seg")).unwrap();
        disk.put(&path(copy, "3.seg"), third);
    }
    disk
}

fn assert_ends_at_2(disk: &Sim, keys: &Keyring, what: What) {
    let (opened, _) = read(disk, keys).unwrap();
    assert!(opened.lost);
    assert_eq!(opened.position.commit, 2);
    let found: Vec<_> = opened.findings.iter().map(|f| f.what).collect();
    assert_eq!(found, [what; 2]);
    let refused = open(disk, keys);
    assert!(matches!(refused, Err(Error::Lost { after: 2, .. })));
}

#[test]
fn a_term_never_goes_down() {
    let keys = keys();
    let disk = disk();
    let mut journal = create(&disk, &keys).unwrap();
    journal.commit(0, None, &state(1)).unwrap();
    drop(journal);
    go_on(&disk, &keys, TERM + 1).unwrap();
    let refused = go_on(&disk, &keys, TERM);
    assert!(matches!(refused, Err(Error::Term { given: 3, found: 4 })));

    // The checkpoint keeps it, whatever segments are gone.
    let on = Box::new(disk.clone());
    let (mut journal, _) =
        Journal::open_on(on, &place(), &keys, 7, SMALL, Writer::Gone, |_| {}).unwrap();
    journal.checkpoint(0, 1, &state(2)).unwrap();
    for copy in 0..2 {
        disk.delete(&path(copy, "1.seg"));
        disk.delete(&path(copy, "2.seg"));
    }
    let refused = go_on(&disk, &keys, 6);
    assert!(matches!(refused, Err(Error::Term { given: 6, found: 7 })));
    go_on(&disk, &keys, 7).unwrap();

    // Two writers at once.
    let disk = split(&keys, (&keys, 9), (&keys, 8));
    assert_ends_at_2(&disk, &keys, What::TermWentBack);
    assert!(open(&split(&keys, (&keys, 3), (&keys, 3)), &keys).is_ok());
}

#[test]
fn a_key_epoch_never_goes_down() {
    let old = keys();
    let mut new = old.clone();
    new.add(ACCOUNT, 0).unwrap();
    // What someone with the old key could write.
    let disk = split(&old, (&new, TERM), (&old, TERM));
    assert_ends_at_2(&disk, &new, What::EpochWentBack);

    // Nor can it be written here.
    let disk = super::disk();
    create(&disk, &new).unwrap().commit(0, None, &[]).unwrap();
    let mut erased = new.clone();
    erased.erase(ACCOUNT);
    assert!(matches!(
        go_on(&disk, &erased, TERM),
        Err(Error::Container(hopmail_container::Error::OtherKey))
    ));
}

/// Writes a checkpoint of nothing that says it replaces the segments before `next`.
fn forge(disk: &Sim, keys: &Keyring, commit: u64, term: u64, next: u64) {
    let key = keys.current(ACCOUNT).unwrap();
    let stand = Stand {
        position: Position {
            commit,
            chain: [7; 32],
        },
        oldest: 1,
        base: Base {
            term,
            epoch: key.epoch(),
            next,
        },
        time: 0,
    };
    checkpoint::write(disk, &place().copies(), ACCOUNT, key, &stand, &[]).unwrap();
}

#[test]
fn a_checkpoint_from_an_older_term_or_key_replaces_nothing() {
    let old = keys();
    let mut new = old.clone();
    new.add(ACCOUNT, 0).unwrap();
    for checkpointed in [false, true] {
        for (keys, term, what) in [
            (&old, TERM, What::EpochWentBack),
            (&new, TERM - 1, What::TermWentBack),
        ] {
            let made = made_with(new.clone(), checkpointed.then_some(COMMITS));
            if checkpointed {
                // Only the checkpoint before it is left to compare it with.
                for copy in 0..2 {
                    for name in ALL {
                        made.disk.delete(&path(copy, name));
                    }
                }
            }
            forge(&made.disk, keys, 50, term, 40);
            // It may be all that's left of commits up to 50, so the journal isn't written to.
            assert_eq!(made.assert_lost(COMMITS), [what; 2]);
        }
    }

    // With nothing newer before it, it's as good as any.
    let disk = disk();
    create(&disk, &new).unwrap();
    forge(&disk, &new, 50, TERM, 40);
    forge(&disk, &new, 60, TERM, 40);
    assert_eq!(open(&disk, &new).unwrap().1.position.commit, 60);
}

#[test]
fn a_journal_that_went_on_past_such_a_checkpoint_opens_without_it() {
    let old = keys();
    let mut new = old.clone();
    new.add(ACCOUNT, 0).unwrap();
    for (keys, term, what) in [
        (&old, TERM, What::EpochWentBack),
        (&new, TERM - 1, What::TermWentBack),
    ] {
        // It claims segments that aren't there yet, or as many as the good one after it.
        for next in [40, 4] {
            let made = made_with(new.clone(), None);
            forge(&made.disk, keys, 10, term, next);
            let (mut journal, opened, replayed) = open(&made.disk, &made.keys).unwrap();
            let found: Vec<_> = opened.findings.iter().map(|f| f.what).collect();
            assert_eq!(found, [what; 2]);
            assert_eq!(opened.position.commit, COMMITS);
            assert_eq!(replayed.contents, made.states[12]);
            // Nor is anything to be deleted while it's the only one.
            assert_eq!(journal.replaced().unwrap(), []);

            journal
                .checkpoint(9, 1, &whole(&replayed.contents))
                .unwrap();
            journal.commit(0, None, &[]).unwrap();
            drop(journal);
            let (journal, opened, _) = open(&made.disk, &made.keys).unwrap();
            assert_eq!(opened.findings, []);
            // What it says it replaced, only the good one did.
            let replaced = journal.replaced().unwrap();
            let names: Vec<_> = replaced.iter().map(|r| r.paths[0].clone()).collect();
            let expected = ["1.seg", "2.seg", "3.seg", "10.ckp"].map(|name| path(0, name));
            assert_eq!(names, expected);
            assert!(replaced.iter().all(|r| r.since == 9), "{what:?}, {next}");

            // Deleting those stopped before it, so that nothing shows it went back anymore.
            for copy in 0..2 {
                for name in ALL {
                    made.disk.delete(&path(copy, name));
                }
                assert!(made.disk.files().contains_key(&path(copy, "4.seg")));
            }
            let replaced = journal.replaced().unwrap();
            let found: Vec<_> = replaced.iter().map(|r| (&r.paths, r.since)).collect();
            let paths = [0, 1].map(|copy| path(copy, "10.ckp")).to_vec();
            assert_eq!(found, [(&paths, 9)], "{what:?}, {next}");
        }
    }
}

#[test]
fn a_file_the_drive_cannot_read_is_mended() {
    for name in ["1.seg", "3.seg", "10.ckp"] {
        for copy in 0..2 {
            let checkpoint = name.ends_with("ckp").then_some(10);
            let made = made_with(keys(), checkpoint);
            made.disk.fail_reading(&path(copy, name), Errno::IO);
            let (opened, _) = read(&made.disk, &made.keys).unwrap();
            let found: Vec<_> = opened.findings.iter().map(|f| f.what).collect();
            assert_eq!(found, [What::Damaged("the drive can't read it")]);
            made.assert_mended(&[(copy, name)]);
        }
    }
    // In neither copy.
    let made = made();
    for copy in 0..2 {
        made.disk.fail_reading(&path(copy, "2.seg"), Errno::IO);
    }
    made.assert_lost(4);
}

#[test]
fn a_file_that_cannot_be_read_for_another_reason_stops_the_opening() {
    for name in ["1.seg", "3.seg", "10.ckp"] {
        for copy in 0..2 {
            for error in [Errno::ACCESS, Errno::MFILE] {
                // The first segment is one the checkpoint replaced, which is looked at too.
                let made = made_with(keys(), Some(10));
                // Something to repair, if it got that far.
                made.change(1 - copy, "3.seg", |b| b.truncate(500));
                let before = (made.disk.files(), made.disk.steps());
                made.disk.fail_reading(&path(copy, name), error);
                let Err(Error::Io(e)) = open(&made.disk, &made.keys) else {
                    panic!("{name} opened");
                };
                assert_eq!(e.raw_os_error(), Some(error.raw_os_error()));
                assert!(before == (made.disk.files(), made.disk.steps()), "{name}");
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, failure_persistence: None, ..Default::default() })]
    /// Whatever happens to both copies: it opens with all there was, or says it can't.
    #[test]
    fn any_damage_is_mended_or_shows(
        damage in prop::collection::vec(
            (0usize..2, 0usize..3, 0usize..4000, prop::option::of(1u8..)),
            1..5,
        ),
    ) {
        let made = made();
        for (copy, name, at, flip) in damage {
            made.change(copy, ALL[name], |b| {
                // Cut off at, or changed there. The last segment has no end, so that one which
                // is cut between two commits in both copies can't be told from a shorter one.
                let at = at % b.len().max(1);
                match flip {
                    None if name < 2 || copy == 0 => b.truncate(at),
                    None => {}
                    Some(flip) => if let Some(b) = b.get_mut(at) { *b ^= flip },
                }
            });
        }
        match open(&made.disk, &made.keys) {
            Ok((_, opened, replayed)) => {
                prop_assert_eq!(opened.position.commit, COMMITS);
                prop_assert!(replayed.contents == made.states[12]);
                assert_same(&made.disk);
            }
            Err(Error::Lost { after, .. }) => {
                let (opened, replayed) = read(&made.disk, &made.keys).unwrap();
                prop_assert!(opened.lost);
                prop_assert_eq!(opened.position.commit, after);
                prop_assert!(replayed.contents == made.states[usize::try_from(after).unwrap()]);
            }
            // A header that now names something unknown, in the only copy whose rest can be read.
            Err(Error::Container(_)) => {}
            Err(e) => prop_assert!(false, "{}", e),
        }
    }
}
