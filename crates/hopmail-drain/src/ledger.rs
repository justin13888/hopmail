//! The drain's side of the ledger ([`hopmail_core::link::Seq`]): which numbers it received, so
//! that a status from the relay shows any that went missing.
//!
//! A number is recorded in the same transaction that takes the message into custody, so before
//! the drain answers `durable`. The relay closes a number only after hearing `durable`, or voids
//! it; so on a [`Status`], a number in the current epoch below `next` that's neither open, void
//! nor recorded here is **lost**: an accepted message that neither side has. In an earlier epoch
//! the relay may have crashed while handing it over, before the sender heard 250: such a gap is
//! **unconfirmed**.
//!
//! Each epoch keeps a floor below which every number is settled; rows below it are deleted, so
//! the ledger stays small. A drain that has never seen a status starts from the first one: what
//! came before it can't be checked.

use std::collections::HashMap;

use hopmail_core::link::{Seq, Status};
use redb::{ReadableTable as _, TableDefinition, WriteTransaction};
use serde::{Deserialize, Serialize};

use crate::custody::CustodyError;

/// `(epoch, n)` → what became of it.
pub(crate) const LEDGER: TableDefinition<(u64, u64), u8> = TableDefinition::new("ledger");
/// Epoch → [`EpochRec`] (JSON).
pub(crate) const EPOCHS: TableDefinition<u64, &[u8]> = TableDefinition::new("epochs");
/// `baseline` → the epoch of the first status.
pub(crate) const LEDGER_META: TableDefinition<&str, u64> = TableDefinition::new("ledger_meta");

const RECEIVED: u8 = 1;
const VOID: u8 = 2;
const LOST: u8 = 3;
const UNCONFIRMED: u8 = 4;

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct EpochRec {
    /// Every number up to here was covered by a status.
    covered: u64,
    /// The highest number received.
    max_seen: u64,
    /// Every number up to here is settled.
    floor: u64,
}

/// Gaps found by [`reconcile`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gaps {
    /// Accepted, and neither side has it.
    pub lost: Vec<Seq>,
    /// Handed out in an epoch that ended in a crash, and never received: the sender most likely
    /// got no 250 and retried.
    pub unconfirmed: Vec<Seq>,
}

type Result<T> = std::result::Result<T, CustodyError>;

/// Creates the tables.
pub(crate) fn create(tx: &WriteTransaction) -> Result<()> {
    tx.open_table(LEDGER)?;
    tx.open_table(EPOCHS)?;
    tx.open_table(LEDGER_META)?;
    Ok(())
}

fn get_epoch(tx: &WriteTransaction, e: u64) -> Result<Option<EpochRec>> {
    Ok(tx
        .open_table(EPOCHS)?
        .get(e)?
        .map(|v| serde_json::from_slice(v.value()))
        .transpose()?)
}

fn put_epoch(tx: &WriteTransaction, e: u64, r: &EpochRec) -> Result<()> {
    tx.open_table(EPOCHS)?
        .insert(e, serde_json::to_vec(r)?.as_slice())?;
    Ok(())
}

/// Whether `s` was received already: a repeated offer.
pub(crate) fn received(tx: &WriteTransaction, s: Seq) -> Result<bool> {
    Ok(tx
        .open_table(LEDGER)?
        .get((s.epoch, s.n))?
        .is_some_and(|v| v.value() == RECEIVED))
}

/// Records `s` as received, inside the custody transaction.
pub(crate) fn record(tx: &WriteTransaction, s: Seq) -> Result<()> {
    tx.open_table(LEDGER)?.insert((s.epoch, s.n), RECEIVED)?;
    let mut r = get_epoch(tx, s.epoch)?.unwrap_or_default();
    if s.n > r.max_seen {
        r.max_seen = s.n;
        put_epoch(tx, s.epoch, &r)?;
    }
    Ok(())
}

/// Open runs by epoch, sorted, for lookups.
struct Open(HashMap<u64, Vec<(u64, u64)>>);

impl Open {
    fn new(status: &Status) -> Self {
        let mut m: HashMap<u64, Vec<(u64, u64)>> = HashMap::new();
        for &(e, from, to) in &status.open {
            m.entry(e).or_default().push((from, to));
        }
        for v in m.values_mut() {
            v.sort_unstable();
        }
        Self(m)
    }

    fn contains(&self, s: Seq) -> bool {
        self.0.get(&s.epoch).is_some_and(|runs| {
            let i = runs.partition_point(|&(from, _)| from <= s.n);
            i > 0 && runs[i - 1].1 >= s.n
        })
    }
}

/// Checks the drain's records against a status from the relay, inside one transaction.
pub(crate) fn reconcile(tx: &WriteTransaction, status: &Status) -> Result<Gaps> {
    let open = Open::new(status);
    let last = status.next.saturating_sub(1);
    let baseline = {
        let mut meta = tx.open_table(LEDGER_META)?;
        let b = meta.get("baseline")?.map(|v| v.value());
        if let Some(b) = b {
            b
        } else {
            meta.insert("baseline", status.epoch)?;
            // The first status: nothing before it can be checked.
            let mut r = get_epoch(tx, status.epoch)?.unwrap_or_default();
            r.floor = r.floor.max(last);
            r.covered = r.covered.max(last);
            put_epoch(tx, status.epoch, &r)?;
            status.epoch
        }
    };
    if get_epoch(tx, status.epoch)?.is_none() {
        put_epoch(tx, status.epoch, &EpochRec::default())?;
    }
    {
        let mut t = tx.open_table(LEDGER)?;
        for v in &status.void {
            if v.epoch >= baseline && t.get((v.epoch, v.n))?.is_none() {
                t.insert((v.epoch, v.n), VOID)?;
            }
        }
    }
    let epochs: Vec<u64> = tx
        .open_table(EPOCHS)?
        .range(baseline..=status.epoch)?
        .map(|r| r.map(|(k, _)| k.value()))
        .collect::<std::result::Result<_, _>>()?;
    let mut gaps = Gaps::default();
    for e in epochs {
        let Some(mut r) = get_epoch(tx, e)? else {
            continue;
        };
        let current = e == status.epoch;
        if current {
            r.covered = r.covered.max(last);
        }
        let end = if current {
            r.covered
        } else {
            r.covered.max(r.max_seen)
        };
        let mut t = tx.open_table(LEDGER)?;
        for n in r.floor + 1..=end {
            let s = Seq { epoch: e, n };
            if open.contains(s) || t.get((e, n))?.is_some() {
                continue;
            }
            if current {
                t.insert((e, n), LOST)?;
                gaps.lost.push(s);
            } else {
                t.insert((e, n), UNCONFIRMED)?;
                gaps.unconfirmed.push(s);
            }
        }
        // Everything up to `end` is now settled or open; rows that aren't open can go. Rows of
        // open numbers stay, so a repeated offer is still recognised.
        r.floor = r.floor.max(end);
        let stale: Vec<u64> = t
            .range((e, 0)..=(e, r.floor))?
            .map(|x| x.map(|(k, _)| k.value().1))
            .collect::<std::result::Result<_, _>>()?;
        for n in stale {
            if !open.contains(Seq { epoch: e, n }) {
                t.remove((e, n))?;
            }
        }
        drop(t);
        put_epoch(tx, e, &r)?;
    }
    Ok(gaps)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use redb::{Database, ReadableDatabase as _};

    fn s(epoch: u64, n: u64) -> Seq {
        Seq { epoch, n }
    }

    fn db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::create(dir.path().join("l.redb")).unwrap();
        let tx = db.begin_write().unwrap();
        create(&tx).unwrap();
        tx.commit().unwrap();
        (dir, db)
    }

    fn receive(db: &Database, seq: Seq) {
        let tx = db.begin_write().unwrap();
        record(&tx, seq).unwrap();
        tx.commit().unwrap();
    }

    fn status(db: &Database, st: &Status) -> Gaps {
        let tx = db.begin_write().unwrap();
        let g = reconcile(&tx, st).unwrap();
        tx.commit().unwrap();
        g
    }

    fn st(epoch: u64, next: u64, open: &[Seq], void: &[Seq]) -> Status {
        Status {
            epoch,
            next,
            open: Status::runs(open.iter().copied()),
            void: void.to_vec(),
        }
    }

    #[test]
    fn the_first_status_is_the_baseline() {
        let (_d, db) = db();
        assert_eq!(status(&db, &st(5, 40, &[], &[])), Gaps::default());
        receive(&db, s(5, 40));
        receive(&db, s(5, 42));
        // 41 was neither received, open nor void.
        let g = status(&db, &st(5, 43, &[], &[]));
        assert_eq!(g.lost, vec![s(5, 41)]);
        // Reported once.
        assert_eq!(status(&db, &st(5, 43, &[], &[])), Gaps::default());
    }

    #[test]
    fn open_and_void_numbers_are_not_gaps() {
        let (_d, db) = db();
        status(&db, &st(1, 1, &[], &[]));
        receive(&db, s(1, 1));
        receive(&db, s(1, 4));
        let g = status(&db, &st(1, 6, &[s(1, 2), s(1, 5)], &[s(1, 3)]));
        assert_eq!(g, Gaps::default());
        // 2 arrives later; 5 is voided.
        receive(&db, s(1, 2));
        let g = status(&db, &st(1, 6, &[], &[s(1, 5)]));
        assert_eq!(g, Gaps::default());
    }

    #[test]
    fn a_crashed_epoch_leaves_unconfirmed_gaps() {
        let (_d, db) = db();
        status(&db, &st(1, 1, &[], &[]));
        receive(&db, s(1, 1));
        status(&db, &st(1, 2, &[], &[]));
        // Handed out 2 and 3, 3 arrived, then the relay crashed; 4 isn't known to exist.
        receive(&db, s(1, 3));
        let g = status(&db, &st(2, 1, &[], &[]));
        assert_eq!(g.unconfirmed, vec![s(1, 2)]);
        assert_eq!(g.lost, vec![]);
    }

    #[test]
    fn a_spooled_message_from_an_old_epoch_stays_open() {
        let (_d, db) = db();
        status(&db, &st(1, 1, &[], &[]));
        let g = status(&db, &st(2, 1, &[s(1, 1)], &[]));
        assert_eq!(g, Gaps::default());
        receive(&db, s(1, 1));
        let tx = db.begin_write().unwrap();
        assert!(received(&tx, s(1, 1)).unwrap(), "a repeat is recognised");
        drop(tx);
        assert_eq!(status(&db, &st(2, 1, &[], &[])), Gaps::default());
    }

    #[test]
    fn settled_rows_are_compacted() {
        let (_d, db) = db();
        status(&db, &st(1, 1, &[], &[]));
        for n in 1..=100 {
            receive(&db, s(1, n));
        }
        status(&db, &st(1, 101, &[s(1, 50)], &[]));
        let tx = db.begin_read().unwrap();
        let t = tx.open_table(LEDGER).unwrap();
        let left: Vec<u64> = t.iter().unwrap().map(|r| r.unwrap().0.value().1).collect();
        assert_eq!(left, vec![50], "only the open number's row is kept");
    }
}
