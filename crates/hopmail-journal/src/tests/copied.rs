//! Journals that were copied while they were written to (BAK.1), each of the two copies at a moment
//! of its own.

use proptest::prelude::*;
use proptest::sample::Index;

use super::sim::{Left, Sim};
use super::*;
use crate::{Error, What};

/// What a file grew to, whole, and the lengths at which something was done: a frame, a commit, the
/// tail, the trailer.
struct Grown {
    keys: Keyring,
    disk: Sim,
    name: &'static str,
    bytes: Vec<u8>,
    /// Where each commit ends, from the head's end on.
    ends: Vec<usize>,
    states: Vec<Contents>,
}

/// A closed segment, and then one with two commits, of which the second spans frames, and its tail.
fn grown() -> Grown {
    let (keys, disk) = (keys(), disk());
    let (name, mut states) = ("2.seg", vec![Contents::new()]);
    let mut ends = Vec::new();
    let length = |name| disk.files()[&path(0, name)].len();
    let commits = [
        vec![record("a", &[1; 10])],
        vec![record("b", &[2; 10])],
        vec![
            record("a", &[3; 280]),
            record("c", &[4; 280]),
            record("d", &[5; 10]),
        ],
    ];
    let mut journal = create(&disk, &keys).unwrap();
    for (n, records) in commits.iter().enumerate() {
        if n == 1 {
            journal.close().unwrap();
            journal = open(&disk, &keys).unwrap().0;
            // Its head, which has the size of the smallest frame.
            ends.push(usize::try_from(crate::segment::HEAD).unwrap());
        }
        journal.commit(1000, None, records).unwrap();
        let mut state = states.last().unwrap().clone();
        apply(&mut state, records);
        states.push(state);
        if n > 0 {
            ends.push(length(name));
        }
    }
    journal.close().unwrap();
    let bytes = disk.files()[&path(0, name)].clone();
    Grown {
        keys,
        disk,
        name,
        bytes,
        ends,
        states,
    }
}

impl Grown {
    /// A copy whose two files were read when they were this long.
    fn copied(&self, lengths: [usize; 2]) -> Sim {
        let disk = self.disk.copy();
        for (copy, length) in lengths.into_iter().enumerate() {
            disk.put(&path(copy, self.name), self.bytes[..length].to_vec());
        }
        disk
    }

    /// The last commit in that many bytes of the file.
    fn commit(&self, length: usize) -> usize {
        self.ends.iter().filter(|end| **end <= length).count()
    }

    /// Whether that many bytes have the whole tail, which says what the trailer has to be.
    fn tail_is_whole(&self, length: usize) -> bool {
        length >= self.bytes.len() - 32
    }

    /// Where each frame starts, from the head's end on, and where the last one ends.
    fn frames(&self) -> Vec<usize> {
        let mut at = vec![self.ends[0]];
        while let Some(&start) = at.last().filter(|start| !self.tail_is_whole(**start)) {
            let n = self.bytes[start..].first_chunk().unwrap();
            at.push(start + 4 + u32::from_be_bytes(*n) as usize);
        }
        at
    }

    /// Lengths worth a look: around each place where something ends, and in between.
    fn lengths(&self) -> Vec<usize> {
        let mut at = self.frames();
        at.push(self.bytes.len());
        let around = |at| {
            [
                at - 20,
                at - 1,
                at,
                at + 1,
                at + 3,
                at + 4,
                at + 5,
                at + 100,
            ]
        };
        let mut all: Vec<_> = at.into_iter().flat_map(around).collect();
        // A file has its name only once its head is there.
        all.retain(|n| (self.ends[0]..=self.bytes.len()).contains(n));
        all.sort_unstable();
        all.dedup();
        all
    }

    /// It opens as a copy, with every whole commit, and goes on.
    fn assert_opens(&self, disk: &Sim, commit: usize, what: &str) {
        let (read, replayed) = read_as(disk, &self.keys, Writer::Copied).unwrap();
        assert!(!read.lost, "{what}: {read:?}");
        assert_eq!(read.position.commit, commit as u64, "{what}");
        assert_eq!(replayed.contents, self.states[commit], "{what}");
        for finding in &read.findings {
            assert_eq!(finding.what, What::Interrupted, "{what}: {finding:?}");
        }
        let (mut journal, opened, replayed) =
            open_as(disk, &self.keys, Writer::Copied).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(opened.position, read.position, "{what}");
        assert_eq!((opened.cut, opened.time), (read.cut, Some(1000)), "{what}");
        assert_eq!(replayed.contents, self.states[commit], "{what}");
        assert_same(disk);
        journal
            .commit(2000, None, &[record("next", b"next")])
            .unwrap();
        journal.close().unwrap();
        assert_same(disk);
        // From now on it's as good as any.
        let (_, opened, _) = open(disk, &self.keys).unwrap();
        assert_eq!(opened.position.commit, commit as u64 + 1, "{what}");
        assert_eq!((opened.findings, opened.time), (vec![], Some(2000)));
    }
}

/// BAK.1: whenever each of the two was read.
#[test]
fn any_two_moments_of_a_growing_segment_open() {
    let grown = grown();
    let lengths = grown.lengths();
    assert!(lengths.len() > 30);
    let mut cuts = 0;
    for &first in &lengths {
        for &second in &lengths {
            let (disk, what) = (
                grown.copied([first, second]),
                format!("{first} and {second}"),
            );
            let longest = first.max(second);
            let commit = grown.commit(longest);
            // As it is, a server mustn't open it unless a crash could have left it.
            let strict = open(&grown.copied([first, second]), &grown.keys);
            let (read, _) = read_as(&disk, &grown.keys, Writer::Copied).unwrap();
            let bytes = if grown.tail_is_whole(longest) {
                0
            } else {
                longest - grown.ends[commit - 1]
            };
            assert_eq!(read.cut, (bytes > 0).then_some(bytes as u64), "{what}");
            // The first copy may have been torn by a crash, if the second ends where the chain does.
            let torn = second == grown.ends[commit - 1];
            assert_eq!(strict.is_ok(), bytes == 0 || torn, "{what}");
            cuts += usize::from(bytes > 0);
            grown.assert_opens(&disk, commit, &what);
        }
    }
    assert!(cuts > 100, "{cuts}");
}

/// A segment that was begun after the first copy's directory was read.
#[test]
fn a_segment_that_only_the_second_copy_has_opens() {
    let grown = grown();
    for length in grown.lengths() {
        for of_first in [300, usize::MAX] {
            let disk = grown.copied([length, length]);
            disk.delete(&path(0, grown.name));
            let before = disk.files()[&path(0, "1.seg")].clone();
            let kept = of_first.min(before.len());
            disk.put(&path(0, "1.seg"), before[..kept].to_vec());
            let (opened, replayed) = {
                let (_, opened, replayed) = open_as(&disk, &grown.keys, Writer::Copied).unwrap();
                (opened, replayed)
            };
            let commit = grown.commit(length);
            assert_eq!(opened.position.commit, commit as u64);
            assert_eq!(replayed.contents, grown.states[commit]);
            assert_same(&disk);
        }
    }
}

/// Killed at any step and done again, it ends the same way.
#[test]
fn a_crash_while_a_copy_is_opened_changes_nothing() {
    let grown = grown();
    let (one, two) = (grown.ends[1], grown.ends[2]);
    // In the second frame of the last commit, and in its first.
    for lengths in [
        [one + 50, one + 400],
        [one + 400, one + 50],
        [one - 10, two - 5],
        [two - 5, one - 10],
        [one, one + 7],
    ] {
        for step in 0.. {
            let disk = grown.copied(lengths);
            disk.crash_at(step);
            if open_as(&disk, &grown.keys, Writer::Copied).is_ok() {
                assert!(step > 8, "{step}");
                break;
            }
            assert!(disk.crashed());
            let left = [Left::Nothing, Left::Everything, Left::Some(0x2545_f491)];
            disk.power_cycle(left[step % 3]);
            grown.assert_opens(&disk, 2, &format!("{lengths:?}, step {step}"));
        }
    }
}

/// Nor does a power cut, whatever it leaves of what was written after that.
#[test]
fn a_power_cut_after_a_copy_was_opened_loses_nothing() {
    let grown = grown();
    let one = grown.ends[1];
    let big = [record("z", &[9; 600])];
    let mut strict = 0;
    for step in 0.. {
        let mut finished = false;
        for seed in 1..40 {
            let disk = grown.copied([one + 400, one + 50]);
            disk.crash_at(step);
            let wrote = open_as(&disk, &grown.keys, Writer::Copied)
                .and_then(|(mut journal, ..)| journal.commit(1000, None, &big));
            finished = wrote.is_ok();
            disk.power_cycle(Left::Some(seed * 0x2545_f491));
            let as_if_new = read_as(&disk, &grown.keys, Writer::Copied);
            strict += usize::from(as_if_new.is_ok_and(|(read, _)| read.lost));
            let what = format!("step {step}, seed {seed}");
            let (read, replayed) = read_as(&disk, &grown.keys, Writer::Reopened).unwrap();
            assert!(!read.lost, "{what}: {read:?}");
            let commit = read.position.commit;
            assert!(commit == 2 || commit == 3 && step > 8, "{what}");
            if commit == 2 {
                assert_eq!(replayed.contents, grown.states[2], "{what}");
            }
            let (_, opened, _) = open_as(&disk, &grown.keys, Writer::Reopened).unwrap();
            assert_eq!((opened.position, opened.cut), (read.position, read.cut));
            assert_same(&disk);
        }
        if finished {
            break;
        }
    }
    assert!(strict > 0, "nothing was left that only a power cut leaves");
}

/// What was whole may have been acknowledged, so it's never cut off.
#[test]
fn what_does_not_look_cut_short_stays_lost() {
    let grown = grown();
    let (one, two) = (grown.ends[1], grown.ends[2]);
    let lost = |disk: &Sim, what: &str| {
        let (read, _) = read_as(disk, &grown.keys, Writer::Copied).unwrap();
        assert!(read.lost && read.cut.is_none(), "{what}: {read:?}");
        let before = (disk.files(), disk.steps());
        let opened = open_as(disk, &grown.keys, Writer::Copied);
        assert!(matches!(opened, Err(Error::Lost { .. })), "{what}");
        assert!(before == (disk.files(), disk.steps()), "{what}: it wrote");
    };
    let changed = |copies: &[usize], length: usize, change: &dyn Fn(&mut Vec<u8>)| {
        let disk = grown.copied([length, length]);
        for &copy in copies {
            let mut bytes = grown.bytes[..length].to_vec();
            change(&mut bytes);
            disk.put(&path(copy, grown.name), bytes);
        }
        disk
    };
    let flipped = changed(&[0, 1], two, &|b| b[one + 30] ^= 1);
    lost(&flipped, "a whole frame that doesn't verify");
    let flipped = changed(&[0, 1], two, &|b| b[one - 30] ^= 1);
    lost(&flipped, "one in the middle");
    for (at, what) in [(one, "far too long"), (one + 3, "no length a frame has")] {
        let disk = changed(&[0, 1], one + 200, &|b| b[at] ^= 2);
        lost(&disk, what);
    }
    let zeros = changed(&[0, 1], one + 200, &|b| b[one..].fill(0));
    lost(&zeros, "a page that never got there");
    let disk = changed(&[1], one + 200, &|b| b[one + 100] ^= 1);
    lost(&disk, "two ends that differ");

    // The next one goes on from a commit that isn't there.
    let disk = grown.disk.copy();
    let first = disk.files()[&path(0, "1.seg")].clone();
    for copy in 0..2 {
        disk.put(&path(copy, "1.seg"), first[..first.len() - 400].to_vec());
    }
    lost(&disk, "a hole");

    // A checkpoint says that there was more.
    let disk = grown.copied([one + 200, one + 200]);
    for copy in 0..2 {
        disk.put(&path(copy, "3.ckp"), b"not a checkpoint".to_vec());
    }
    lost(&disk, "a checkpoint after it");
}

/// A copy whose two files were read at these lengths, with one bit of `copy` flipped at `at`. Whatever
/// comes after the chain in either is an error, or a cut that's reported (JRN.6).
fn assert_nothing_is_silent(grown: &Grown, lengths: [usize; 2], copy: usize, at: usize, bit: u8) {
    let what = format!("{lengths:?}, bit {bit} of byte {at} in copy {copy}");
    let disk = grown.copied(lengths);
    let name = path(copy, grown.name);
    let mut bytes = disk.files()[&name].clone();
    bytes[at] ^= 1 << bit;
    disk.put(&name, bytes);

    // The chain goes on as long as either copy has the next frame whole and as it was.
    let frames = grown.frames();
    let whole = |copy: usize, start: usize, end: usize| {
        lengths[copy] >= end
            && disk.files()[&path(copy, grown.name)][start..end] == grown.bytes[start..end]
    };
    let follows = frames.windows(2);
    let chain = follows.take_while(|f| (0..2).any(|copy| whole(copy, f[0], f[1])));
    let verified = chain.last().map_or(frames[0], |f| f[1]);
    let closed = grown.tail_is_whole(verified);
    let commit = grown.commit(verified);
    let end = if closed {
        grown.bytes.len()
    } else {
        grown.ends[commit - 1]
    };

    let (read, replayed) = read_as(&disk, &grown.keys, Writer::Copied).unwrap();
    assert_eq!(read.position.commit, commit as u64, "{what}");
    assert_eq!(replayed.contents, grown.states[commit], "{what}");
    let after = lengths[0].max(lengths[1]).saturating_sub(end);
    if after > 0 {
        assert!(
            read.lost != (read.cut == Some(after as u64)),
            "{what}: {read:?}"
        );
    } else {
        assert!(!read.lost && read.cut.is_none(), "{what}: {read:?}");
        // Mended from the other copy, and said to be.
        let damaged = |f: &crate::Finding| f.path == name && matches!(f.what, What::Damaged(_));
        assert!(read.findings.iter().any(damaged), "{what}: {read:?}");
    }
    // A frame that's all there but for its length can't pass for one that was cut short.
    let all_there = frames
        .windows(2)
        .any(|f| f[0] == verified && at >= f[0] + 4 && lengths[copy] >= f[1]);
    assert!(read.lost || !all_there, "{what}: {read:?}");

    let before = (disk.files(), disk.steps());
    match open_as(&disk, &grown.keys, Writer::Copied) {
        Ok((_, opened, _)) => {
            assert!(!read.lost, "{what}");
            assert_eq!(
                (opened.position, opened.cut),
                (read.position, read.cut),
                "{what}"
            );
            assert_same(&disk);
        }
        Err(Error::Lost { .. }) => {
            assert!(read.lost, "{what}");
            assert!(before == (disk.files(), disk.steps()), "{what}: it wrote");
        }
        Err(e) => panic!("{what}: {e}"),
    }
}

/// Each place where either copy may end, with a byte flipped in each part of each frame.
#[test]
fn a_flipped_byte_after_the_chain_is_never_cut_without_a_word() {
    let grown = grown();
    let frames = grown.frames();
    let mut lengths: Vec<_> = frames.iter().flat_map(|&f| [f, f + 2, f + 30]).collect();
    lengths.push(grown.bytes.len());
    let mut places: Vec<_> = frames
        .iter()
        .flat_map(|&f| [f + 2, f + 3, f + 20])
        .collect();
    places.push(grown.bytes.len() - 1);
    for &first in &lengths {
        for &second in &lengths {
            for copy in 0..2 {
                let length = [first, second][copy];
                for &at in places.iter().filter(|at| **at < length) {
                    assert_nothing_is_silent(&grown, [first, second], copy, at, 0);
                }
            }
        }
    }
}

/// The same for any length, any byte and any bit.
#[test]
fn any_flipped_bit_after_the_head_is_an_error_or_reported() {
    let grown = grown();
    let (head, end) = (grown.ends[0], grown.bytes.len());
    let any = (head..=end, head..=end, 0..2_usize, any::<Index>(), 0..8_u8);
    proptest!(ProptestConfig::with_cases(4096), |((first, second, copy, at, bit) in any)| {
        let length = [first, second][copy];
        prop_assume!(length > head);
        let at = head + at.index(length - head);
        assert_nothing_is_silent(&grown, [first, second], copy, at, bit);
    });
}

/// JRN.3: a segment that takes the place of one that wasn't copied has another salt, and so another
/// key: no nonce is used twice.
#[test]
fn a_segment_number_used_again_has_another_key() {
    let grown = grown();
    let disk = grown.disk.copy();
    for copy in 0..2 {
        disk.delete(&path(copy, grown.name));
    }
    let (mut journal, ..) = open_as(&disk, &grown.keys, Writer::Copied).unwrap();
    journal
        .commit(1000, None, &[record("b", &[2; 10])])
        .unwrap();
    let again = disk.files()[&path(0, grown.name)].clone();
    let salt = 32..64;
    assert_ne!(again[salt.clone()], grown.bytes[salt]);
}
