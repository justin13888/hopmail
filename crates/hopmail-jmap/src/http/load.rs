//! What one account has running, over all its connections. An account without any is forgotten.
//!
//! Nothing here can be counted and forgotten at once. What's counted is a [`Turn`], a turn holds the
//! [`Share`] or the [`Presence`] it was taken from, and only these two give any. So both last until
//! the last turn is given back, whatever became of the sign-in, the stream or the connection it was
//! taken by, and until then whoever comes back finds the same ones.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use hopmail_model::{AccountId, Parser};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;

use crate::Limits;

/// Turns for requests that no connection can take alone. A connection that can't get rid of its
/// answers, like a phone's on a bad link, must not keep the account's other devices waiting.
const SPARE: usize = 2;

/// Turns that were taken, until this is dropped.
pub(crate) struct Turn<T = Share> {
    permits: OwnedSemaphorePermit,
    /// What they're turns of. Given up after them.
    of: Arc<T>,
}

impl<T> Turn<T> {
    /// Takes the room for `bytes` out of this, or all there is if that's less.
    pub(crate) fn split(&mut self, bytes: u64) -> Option<Self> {
        let many = usize::try_from(bytes.div_ceil(1024)).unwrap_or(usize::MAX);
        let many = many.min(self.permits.num_permits());
        Some(Self {
            permits: self.permits.split(many)?,
            of: self.of.clone(),
        })
    }
}

/// Turns of one kind.
struct Turns {
    free: Arc<Semaphore>,
    all: u32,
    patience: Duration,
}

impl Turns {
    fn new(all: usize, patience: Duration) -> Self {
        let all = all.clamp(1, Semaphore::MAX_PERMITS).try_into();
        let all: u32 = all.unwrap_or(u32::MAX >> 4);
        Self {
            free: Arc::new(Semaphore::new(all as usize)),
            all,
            patience,
        }
    }

    /// Waits for `many` turns of `of` at once, but not forever. What needs more than there are
    /// needs all.
    async fn take<T>(&self, of: &Arc<T>, many: u32) -> Option<Turn<T>> {
        let permits = self.free.clone().acquire_many_owned(many.min(self.all));
        Some(Turn {
            permits: timeout(self.patience, permits).await.ok()?.ok()?,
            of: of.clone(),
        })
    }

    /// Room for `bytes`, of turns that are a kibibyte each.
    async fn room<T>(&self, of: &Arc<T>, bytes: u64) -> Option<Turn<T>> {
        let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX);
        self.take(of, kib).await
    }

    /// The same if it's there at once. What needs more than all gets none.
    fn room_now<T>(&self, of: &Arc<T>, bytes: u64) -> Option<Turn<T>> {
        let kib = u32::try_from(bytes.div_ceil(1024)).ok()?;
        Some(Turn {
            permits: self.free.clone().try_acquire_many_owned(kib).ok()?,
            of: of.clone(),
        })
    }

    #[cfg(test)]
    fn are_free(&self) -> bool {
        self.free.available_permits() == self.all as usize
    }
}

/// One account's turns.
pub(crate) struct Share {
    connections: Turns,
    requests: Turns,
    uploads: Turns,
    event_sources: Turns,
    /// Bytes of answers that requests have left behind, in kibibytes.
    unread: Turns,
    /// Bytes of files held, in kibibytes.
    held: Turns,
}

impl Share {
    fn new(limits: &Limits) -> Self {
        let turns = |all| Turns::new(all, limits.patience);
        Self {
            connections: turns(limits.connections),
            requests: turns(limits.requests.saturating_add(SPARE)),
            uploads: turns(limits.uploads),
            event_sources: turns(limits.event_sources),
            unread: turns(limits.unread_kib as usize),
            held: turns(limits.held_kib as usize),
        }
    }

    pub(crate) async fn upload(self: &Arc<Self>) -> Option<Turn> {
        self.uploads.take(self, 1).await
    }

    pub(crate) async fn event_source(self: &Arc<Self>) -> Option<Turn> {
        self.event_sources.take(self, 1).await
    }

    /// Room for so many bytes of a file.
    pub(crate) async fn hold(self: &Arc<Self>, bytes: u64) -> Option<Turn> {
        self.held.room(self, bytes).await
    }

    /// Whether the account has nothing running, and nothing unread that takes room.
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        let all = [
            &self.requests,
            &self.uploads,
            &self.event_sources,
            &self.unread,
            &self.held,
        ];
        all.into_iter().all(Turns::are_free)
    }
}

/// One account on one connection, however often it signed in there. It's one of the account's
/// connections for as long as anything of the account is left on it.
pub(crate) struct Presence {
    /// Of the account's turns, those for this connection.
    requests: Turns,
    /// Its own (ARC.12).
    pub(crate) parser: Arc<dyn Parser>,
    connection: Turn,
}

/// A request that's running, or whose answer is unread and found no room.
pub(crate) struct Running {
    account: Turn,
    _connection: Turn<Presence>,
}

impl Presence {
    /// `None` if the account has too many connections.
    pub(crate) async fn new(
        share: &Arc<Share>,
        limits: &Limits,
        parser: Arc<dyn Parser>,
    ) -> Option<Self> {
        Some(Self {
            requests: Turns::new(limits.requests, limits.patience),
            parser,
            connection: share.connections.take(share, 1).await?,
        })
    }

    pub(crate) fn share(&self) -> &Arc<Share> {
        &self.connection.of
    }

    /// A turn for a request, of this connection's and of the account's.
    pub(crate) async fn request(self: &Arc<Self>) -> Option<Running> {
        let connection = self.requests.take(self, 1).await?;
        let share = self.share();
        Some(Running {
            account: share.requests.take(share, 1).await?,
            _connection: connection,
        })
    }
}

impl Running {
    /// Room for so many bytes of an answer, if it's there at once.
    pub(crate) fn unread(&self, bytes: u64) -> Option<Turn> {
        let share = &self.account.of;
        share.unread.room_now(share, bytes)
    }
}

/// What there is for each account, for as long as anyone holds it.
pub(crate) struct Kept<T>(HashMap<AccountId, Weak<T>>);

impl<T> Default for Kept<T> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<T> Kept<T> {
    pub(crate) fn get(&self, account: AccountId) -> Option<Arc<T>> {
        self.0.get(&account)?.upgrade()
    }

    /// Keeps `new`, and forgets what nobody holds any more.
    pub(crate) fn keep(&mut self, account: AccountId, new: T) -> Arc<T> {
        self.0.retain(|_, one| one.strong_count() > 0);
        let new = Arc::new(new);
        self.0.insert(account, Arc::downgrade(&new));
        new
    }
}

/// Every account's share that is here.
#[derive(Clone, Default)]
pub(crate) struct Load(Arc<Mutex<Kept<Share>>>);

impl Load {
    /// What `account` shares between its connections.
    pub(crate) fn share(&self, account: AccountId, limits: &Limits) -> Arc<Share> {
        // Nothing here panics while holding it.
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.get(account)
            .unwrap_or_else(|| all.keep(account, Share::new(limits)))
    }

    /// The same, if anything holds it.
    #[cfg(test)]
    pub(crate) fn find(&self, account: AccountId) -> Option<Arc<Share>> {
        self.0.lock().unwrap().get(account)
    }
}

#[cfg(test)]
mod tests {
    use hopmail_model::Parsers as _;
    use hopmail_parse::MessageReader;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_turn_is_waited_for_but_not_forever() {
        let (turns, of) = (Turns::new(2, Duration::from_secs(5)), Arc::new(()));
        let first = turns.take(&of, 1).await.unwrap();
        let _second = turns.take(&of, 1).await.unwrap();
        assert!(turns.take(&of, 1).await.is_none());
        let later = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            drop(first);
        });
        assert!(turns.take(&of, 1).await.is_some());
        later.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn what_needs_more_than_all_waits_for_all() {
        let (held, of) = (Turns::new(4, Duration::from_secs(5)), Arc::new(()));
        let all = held.room(&of, 1 << 40).await.unwrap();
        assert!(held.room(&of, 1).await.is_none());
        drop(all);
        let some = held.room(&of, 1025).await.unwrap();
        assert!(held.room(&of, 2048).await.is_some());
        assert!(held.room(&of, 2049).await.is_none());
        assert!(held.room_now(&of, 2048).is_some());
        assert!(held.room_now(&of, 2049).is_none());
        drop(some);
        assert!(held.room_now(&of, 4097).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn room_is_split_without_making_any() {
        let (held, of) = (Turns::new(4, Duration::from_secs(5)), Arc::new(()));
        let mut all = held.room(&of, 4096).await.unwrap();
        let some = all.split(1025).unwrap();
        assert!(held.room_now(&of, 1).is_none());
        drop(all);
        assert!(held.room_now(&of, 2049).is_none());
        assert!(held.room_now(&of, 2048).is_some());
        let mut some = some;
        let more = some.split(1 << 40).unwrap();
        drop(some);
        assert!(held.room_now(&of, 2049).is_none());
        drop(more);
        assert!(held.are_free());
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
        assert_eq!(load.0.lock().unwrap().0.len(), 1);
    }

    /// Any one turn is enough to find the same share again, and the last one gives it up.
    #[tokio::test(start_paused = true)]
    async fn an_account_is_remembered_by_each_turn_it_has() {
        let (load, limits) = (Load::default(), Limits::new(1));
        let account = AccountId::random();
        for kind in 0..6 {
            let share = load.share(account, &limits);
            let parser = MessageReader::new().parser();
            let presence = Presence::new(&share, &limits, parser).await.unwrap();
            let presence = Arc::new(presence);
            let running = presence.request().await.unwrap();
            let mut room = running.unread(2048);
            let mut all: [Option<Box<dyn Send>>; 6] = [
                Some(Box::new(share.upload().await.unwrap())),
                Some(Box::new(share.event_source().await.unwrap())),
                Some(Box::new(share.hold(1).await.unwrap())),
                Some(Box::new(room.as_mut().unwrap().split(1).unwrap())),
                Some(Box::new(running)),
                Some(Box::new(presence)),
            ];
            let turn = all[kind].take();
            let same = Arc::as_ptr(&share);
            drop((share, room, all));
            let found = load.find(account).map(|share| Arc::as_ptr(&share));
            assert_eq!(found, Some(same), "{kind}");
            drop(turn);
            assert!(load.find(account).is_none(), "{kind}");
        }
    }
}
