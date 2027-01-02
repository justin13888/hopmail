//! What one account has running, over all its connections. An account without any is forgotten.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hopmail_model::AccountId;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::Limits;

/// A turn. Dropping it lets the next one go.
pub(crate) type Turn = OwnedSemaphorePermit;

/// Turns for requests that no connection can take alone. A connection that can't get rid of its
/// answers, like a phone's on a bad link, must not keep the account's other devices waiting.
const SPARE: usize = 2;

/// Turns of one kind.
#[derive(Clone)]
pub(crate) struct Turns {
    free: Arc<Semaphore>,
    all: u32,
    patience: Duration,
}

impl Turns {
    pub(crate) fn new(all: usize, patience: Duration) -> Self {
        let all = all.clamp(1, Semaphore::MAX_PERMITS).try_into();
        let all: u32 = all.unwrap_or(u32::MAX >> 4);
        Self {
            free: Arc::new(Semaphore::new(all as usize)),
            all,
            patience,
        }
    }

    /// Waits for `many` turns at once, but not forever. What needs more than there are needs all.
    pub(crate) async fn take(&self, many: u32) -> Option<Turn> {
        let turn = self.free.clone().acquire_many_owned(many.min(self.all));
        timeout(self.patience, turn).await.ok()?.ok()
    }

    /// Room for `bytes`, of turns that are a kibibyte each.
    pub(crate) async fn room(&self, bytes: u64) -> Option<Turn> {
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX);
        self.take(kib).await
    }

    /// The same if it's there at once. What needs more than all gets none.
    pub(crate) fn room_now(&self, bytes: u64) -> Option<Turn> {
        let kib = u32::try_from(bytes.div_ceil(1024)).ok()?;
        self.free.clone().try_acquire_many_owned(kib).ok()
    }
}

/// One account's turns.
pub(crate) struct Share {
    pub(crate) connections: Turns,
    pub(crate) requests: Turns,
    pub(crate) uploads: Turns,
    pub(crate) event_sources: Turns,
    /// Bytes of answers that requests have left behind, in kibibytes.
    pub(crate) unread: Turns,
    /// Bytes of files held, in kibibytes.
    pub(crate) held: Turns,
}

/// Every account's that is here.
#[derive(Clone, Default)]
pub(crate) struct Load(Arc<Mutex<HashMap<AccountId, Weak<Share>>>>);

impl Load {
    /// What `account` shares between its connections, for as long as anyone holds it.
    pub(crate) fn share(&self, account: AccountId, limits: &Limits) -> Arc<Share> {
        // Nothing here panics while holding it.
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(share) = all.get(&account).and_then(Weak::upgrade) {
            return share;
        }
        all.retain(|_, share| share.strong_count() > 0);
        let turns = |all| Turns::new(all, limits.patience);
        let share = Arc::new(Share {
            connections: turns(limits.connections),
            requests: turns(limits.requests.saturating_add(SPARE)),
            uploads: turns(limits.uploads),
            event_sources: turns(limits.event_sources),
            unread: turns(limits.unread_kib as usize),
            held: turns(limits.held_kib as usize),
        });
        all.insert(account, Arc::downgrade(&share));
        share
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_turn_is_waited_for_but_not_forever() {
        let turns = Turns::new(2, Duration::from_secs(5));
        let first = turns.take(1).await.unwrap();
        let _second = turns.take(1).await.unwrap();
        assert!(turns.take(1).await.is_none());
        let later = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            drop(first);
        });
        assert!(turns.take(1).await.is_some());
        later.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn what_needs_more_than_all_waits_for_all() {
        let held = Turns::new(4, Duration::from_secs(5));
        let all = held.room(1 << 40).await.unwrap();
        assert!(held.room(1).await.is_none());
        drop(all);
        let some = held.room(1025).await.unwrap();
        assert!(held.room(2048).await.is_some());
        assert!(held.room(2049).await.is_none());
        assert!(held.room_now(2048).is_some());
        assert!(held.room_now(2049).is_none());
        drop(some);
        assert!(held.room_now(4097).is_none());
    }

    #[test]
    fn an_account_is_forgotten_with_its_last_connection() {
        let (load, limits) = (Load::default(), Limits::new(1));
        let (one, other) = (AccountId::random(), AccountId::random());
        let share = load.share(one, &limits);
        assert!(Arc::ptr_eq(&share, &load.share(one, &limits)));
        assert!(!Arc::ptr_eq(&share, &load.share(other, &limits)));
        drop(share);
        load.share(other, &limits);
        assert_eq!(load.0.lock().unwrap().len(), 1);
    }
}
