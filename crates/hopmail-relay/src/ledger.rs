//! The relay's side of the ledger: every accepted message gets the next number in the current
//! epoch, without gaps, so the drain can tell when one went missing.
//!
//! A number is *open* from the moment it's handed out until the drain answers `durable` for its
//! message: straight away at the end of DATA, or later from the spool. Spooled messages keep
//! their number in their index row, so the open set survives a restart. A number whose message
//! was neither taken nor spooled (the sender got a 4xx) is *void*; voids are kept in the state
//! database until the drain acknowledges a status that carried them.
//!
//! The drain answers `durable` only after recording the number, and the relay closes it only
//! after hearing that, so a number below `next` that's neither open nor void must be in the
//! drain's ledger. [`Ledger::status`] is that snapshot.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use hopmail_core::link::{Seq, Status};
use hopmail_core::telemetry::kind;

use crate::store::{Store, StoreError};

/// See the module docs.
#[derive(Debug)]
pub struct Ledger {
    epoch: u64,
    next: AtomicU64,
    sets: Mutex<Sets>,
    store: Store,
}

#[derive(Debug, Default)]
struct Sets {
    open: BTreeSet<Seq>,
    void: BTreeSet<Seq>,
}

impl Ledger {
    /// Starts a new epoch. `spooled` are the numbers of the messages in the spool.
    pub fn open(store: Store, spooled: impl IntoIterator<Item = Seq>) -> Result<Self, StoreError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let epoch = store.next_epoch(now)?;
        let void = store.voids()?.into_iter().collect();
        Ok(Self {
            epoch,
            next: AtomicU64::new(1),
            sets: Mutex::new(Sets {
                open: spooled.into_iter().collect(),
                void,
            }),
            store,
        })
    }

    fn sets(&self) -> std::sync::MutexGuard<'_, Sets> {
        self.sets.lock().expect("ledger lock is never poisoned")
    }

    /// The current epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Hands out the next number, open.
    pub fn assign(&self) -> Seq {
        let mut sets = self.sets();
        let s = Seq {
            epoch: self.epoch,
            n: self.next.fetch_add(1, Ordering::AcqRel),
        };
        sets.open.insert(s);
        s
    }

    /// The drain has the message.
    pub fn settled(&self, s: Seq) {
        self.sets().open.remove(&s);
    }

    /// The message is gone without the drain having it: the sender got a 4xx.
    pub async fn void(&self, s: Seq) {
        let r = self.store.run(move |st| st.put_void(s)).await;
        if let Err(e) = r {
            // Lost on a restart before the next status; the drain then reports a false `lost`.
            tracing::warn!(kind = kind::STATE_DB, seq = %s, error = %e, "couldn't record a voided ledger number");
        }
        let mut sets = self.sets();
        sets.void.insert(s);
        sets.open.remove(&s);
    }

    /// The snapshot to send the drain.
    pub fn status(&self) -> Status {
        let sets = self.sets();
        Status {
            epoch: self.epoch,
            next: self.next.load(Ordering::Acquire),
            open: Status::runs(sets.open.iter().copied()),
            void: sets.void.iter().copied().collect(),
        }
    }

    /// The drain recorded a status carrying these voids.
    pub async fn acknowledged(&self, void: Vec<Seq>) {
        if void.is_empty() {
            return;
        }
        {
            let mut sets = self.sets();
            for s in &void {
                sets.void.remove(s);
            }
        }
        if let Err(e) = self.store.run(move |st| st.remove_voids(&void)).await {
            tracing::warn!(kind = kind::STATE_DB, error = %e, "couldn't forget acknowledged voids; they'll be sent again");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[tokio::test]
    async fn numbers_open_settle_and_void() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("s.redb"),
            hopmail_core::hash::HashKey::generate(),
        )
        .unwrap();
        let l = Ledger::open(store.clone(), []).unwrap();
        let (a, b, c) = (l.assign(), l.assign(), l.assign());
        assert_eq!((a.n, b.n, c.n), (1, 2, 3));
        l.settled(a);
        l.void(c).await;
        let st = l.status();
        assert_eq!(st.next, 4);
        assert_eq!(st.open, vec![(l.epoch(), 2, 2)]);
        assert_eq!(st.void, vec![c]);

        // A restart starts a later epoch and remembers the unacknowledged void.
        let l2 = Ledger::open(store.clone(), [b]).unwrap();
        assert!(l2.epoch() > l.epoch());
        let st = l2.status();
        assert_eq!((st.next, st.void.clone()), (1, vec![c]));
        assert!(st.is_open(b));
        l2.acknowledged(st.void).await;
        assert_eq!(l2.status().void, vec![]);
        assert_eq!(store.voids().unwrap(), vec![]);
    }
}
