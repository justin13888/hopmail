//! The store's side of a socket.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use hopmail_core::secret::SecretVec;
use hopmail_model::{AccountId, Ended, Error, Mail, Result, Session, SignIn, Store};
use serde::Serialize;

use super::{Access, Request, Restores, SPEAKS, SessionId, SessionRequest};
use crate::wire::{self, Service, Stream, WireError, encode};

/// Sessions one peer may have open.
const SESSIONS: usize = 1 << 16;

/// Sessions of one account that one peer may have open: a few devices with a few connections each.
/// One that loops doesn't take everybody's connections. `docs/mail/access.md` publishes it.
const PER_ACCOUNT: usize = 32;

/// The longest answer but for an object's bytes and what's short: a list of everything.
const LIST: usize = 16 << 20;

/// Serves one peer until it goes away. Its sessions end with the socket.
pub async fn serve<S: Stream>(
    stream: S,
    store: Arc<dyn Store>,
    access: Access,
    max: usize,
) -> Result<(), WireError> {
    serve_restores(stream, store, None, access, max).await
}

/// [`serve`], where an administrator may also restore a backup, if there are `restores`.
pub async fn serve_restores<S: Stream>(
    stream: S,
    store: Arc<dyn Store>,
    restores: Option<Arc<dyn Restores>>,
    access: Access,
    max: usize,
) -> Result<(), WireError> {
    let parts = Parts {
        sign_in: store.clone(),
        store,
    };
    let peer = Peer {
        restores,
        ..Peer::new(parts, access)
    };
    wire::serve(stream, SPEAKS, max, Arc::new(peer)).await
}

/// The store, and who signs people in. They're apart only for a test.
pub(super) struct Parts {
    pub sign_in: Arc<dyn SignIn>,
    pub store: Arc<dyn Store>,
}

#[cfg(test)]
pub(super) async fn serve_parts<S: Stream>(
    stream: S,
    parts: Parts,
    access: Access,
    max: usize,
) -> Result<(), WireError> {
    let peer = Peer::new(parts, access);
    wire::serve(stream, SPEAKS, max, Arc::new(peer)).await
}

struct Peer {
    parts: Parts,
    /// What restores a backup, in a store that only does that or makes a volume.
    restores: Option<Arc<dyn Restores>>,
    access: Access,
    sessions: Mutex<HashMap<SessionId, Open>>,
    next: AtomicU64,
}

/// A session, and whose it is.
struct Open {
    account: AccountId,
    session: Arc<dyn Session>,
}

/// What the peer wasn't given.
fn refuse() -> SecretVec {
    encode(&Err::<(), _>(Error::Unsupported))
}

impl Peer {
    fn new(parts: Parts, access: Access) -> Self {
        Self {
            parts,
            restores: None,
            access,
            sessions: Mutex::default(),
            next: AtomicU64::new(1),
        }
    }

    fn sessions(&self) -> MutexGuard<'_, HashMap<SessionId, Open>> {
        // Nothing here panics while holding it.
        let sessions = self.sessions.lock();
        sessions.unwrap_or_else(PoisonError::into_inner)
    }

    fn session(&self, id: SessionId) -> Option<Arc<dyn Session>> {
        self.sessions().get(&id).map(|open| open.session.clone())
    }

    async fn open(&self, session: Arc<dyn Session>) -> Result<SessionId> {
        let account = session.profile().await?.account;
        let mut sessions = self.sessions();
        if sessions.len() >= SESSIONS {
            return Err(Error::Unavailable);
        }
        let own = sessions.values().filter(|open| open.account == account);
        if own.count() >= PER_ACCOUNT {
            let max = PER_ACCOUNT as u64;
            return Err(Error::TooLarge { max });
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        sessions.insert(id, Open { account, session });
        Ok(id)
    }

    async fn restore(&self, request: Request) -> SecretVec {
        let Some(restores) = &self.restores else {
            return refuse();
        };
        match request {
            Request::CheckBackup(typed) => encode(&restores.check_backup(typed.as_ref()).await),
            Request::RestoreBackup(loss) => encode(&restores.restore_backup(loss).await),
            _ => refuse(),
        }
    }

    async fn administer(&self, request: Request) -> SecretVec {
        let store = &self.parts.store;
        match request {
            Request::Volume => encode(&store.volume().await),
            Request::CreateVolume => encode(&store.create_volume().await),
            Request::ConfirmRecoveryKey(typed) => encode(&store.confirm_recovery_key(&typed).await),
            Request::CreateAccount(new) => encode(&store.create_account(&new).await),
            Request::Accounts => encode(&store.accounts().await),
            Request::SetAddresses(id, all) => encode(&store.set_addresses(id, &all).await),
            Request::SetSuspended(id, yes) => encode(&store.set_suspended(id, yes).await),
            Request::CreateAppPassword(id, new) => {
                encode(&store.create_app_password(id, &new).await)
            }
            Request::AppPasswords(id) => encode(&store.app_passwords(id).await),
            Request::RevokeAppPassword(id, password) => {
                encode(&store.revoke_app_password(id, &password).await)
            }
            Request::StartEdgeCheck(edge) => encode(&store.start_edge_check(&edge).await),
            _ => refuse(),
        }
    }

    async fn deliver(&self, request: Request) -> SecretVec {
        let store = &self.parts.store;
        match request {
            Request::RecipientExists(address) => encode(&store.recipient_exists(&address).await),
            // Wrapped like every other answer, so a refusal of the whole looks the same.
            Request::Deliver(mail, to) => encode(&Ok::<_, Error>(store.deliver(&mail, &to).await)),
            Request::CompleteEdgeCheck(edge, token, clean) => {
                encode(&store.complete_edge_check(&edge, &token, clean).await)
            }
            _ => refuse(),
        }
    }
}

#[async_trait]
impl Service for Peer {
    type Request = Request;

    fn waits(request: &Request) -> bool {
        use SessionRequest::{Changed, Ended};
        matches!(request, Request::In(_, Ended | Changed(_)))
    }

    /// So many lists are made at a time, at least.
    const ANSWERS: usize = 16 * LIST;

    async fn room(&self, request: &Request) -> usize {
        use SessionRequest as R;
        /// The answer's own form around the bytes.
        const FORM: u64 = 64;
        match request {
            Request::Volume
            | Request::CreateVolume
            | Request::ConfirmRecoveryKey(_)
            | Request::RestoreBackup(_)
            | Request::CreateAccount(_)
            | Request::SetAddresses(..)
            | Request::SetSuspended(..)
            | Request::CreateAppPassword(..)
            | Request::RevokeAppPassword(..)
            | Request::StartEdgeCheck(_)
            | Request::CompleteEdgeCheck(..)
            | Request::EdgeCheck(_)
            | Request::RecipientExists(_)
            | Request::SignIn(..)
            | Request::SignOut(_)
            | Request::In(_, R::Ended | R::State | R::Changed(_) | R::Upload(..) | R::Info(_)) => 0,
            Request::In(id, R::Read(object, range)) => {
                let session = self.session(*id);
                let Some(session) = session else { return 0 };
                // Without one there's nothing to read either.
                let Ok(info) = session.objects().info(*object).await else {
                    return 0;
                };
                let length = info.size.saturating_sub(range.start).min(range.len);
                usize::try_from(length.saturating_add(FORM)).unwrap_or(usize::MAX)
            }
            Request::CheckBackup(_)
            | Request::Accounts
            | Request::AppPasswords(_)
            | Request::Deliver(..)
            | Request::In(
                _,
                R::Profile
                | R::Mailboxes
                | R::List(..)
                | R::Messages(_)
                | R::Summaries(_)
                | R::Threads(_)
                | R::Holding(_)
                | R::Delivery(_)
                | R::Changes(..)
                | R::Query(_)
                | R::Snippets(..)
                | R::Write(_),
            ) => LIST,
        }
    }

    async fn answer(&self, request: Request) -> SecretVec {
        match request {
            Request::Volume
            | Request::CreateVolume
            | Request::ConfirmRecoveryKey(_)
            | Request::CreateAccount(_)
            | Request::Accounts
            | Request::SetAddresses(..)
            | Request::SetSuspended(..)
            | Request::CreateAppPassword(..)
            | Request::AppPasswords(_)
            | Request::RevokeAppPassword(..)
            | Request::StartEdgeCheck(_)
                if self.access.administer =>
            {
                self.administer(request).await
            }
            Request::CheckBackup(_) | Request::RestoreBackup(_) if self.access.administer => {
                self.restore(request).await
            }
            Request::EdgeCheck(edge) if self.access.administer || self.access.deliver => {
                encode(&self.parts.store.edge_check(&edge).await)
            }
            Request::RecipientExists(_) | Request::Deliver(..) | Request::CompleteEdgeCheck(..)
                if self.access.deliver =>
            {
                self.deliver(request).await
            }
            Request::SignIn(credential, protocol, client)
                if self.access.sign_in.contains(&protocol) =>
            {
                let sign_in = &self.parts.sign_in;
                let session = sign_in.sign_in(&credential, protocol, &client).await;
                let opened = match session {
                    Ok(session) => self.open(session).await,
                    Err(e) => Err(e),
                };
                encode(&opened)
            }
            Request::SignOut(id) => {
                self.sessions().remove(&id);
                encode(&Ok::<_, Error>(()))
            }
            Request::In(id, request) => {
                let session = self.session(id);
                match session {
                    Some(session) => in_session(&*session, request).await,
                    None => encode(&Err::<(), _>(Error::SessionEnded(Ended::Closed))),
                }
            }
            _ => refuse(),
        }
    }
}

/// What `ask` answers, or that this session has no mail.
async fn in_mail<'s, A: Serialize, F: Future<Output = Result<A>>>(
    session: &'s dyn Session,
    ask: impl FnOnce(&'s dyn Mail) -> F,
) -> SecretVec {
    match session.mail() {
        Ok(mail) => encode(&ask(mail).await),
        Err(e) => encode(&Err::<(), _>(e)),
    }
}

async fn in_session(session: &dyn Session, request: SessionRequest) -> SecretVec {
    use SessionRequest as R;
    let objects = session.objects();
    match request {
        R::Profile => encode(&session.profile().await),
        R::Ended => encode(&Ok::<_, Error>(session.ended().await)),
        R::State => encode(&session.state().await),
        R::Changed(after) => encode(&session.changed(after).await),
        R::Upload(id, bytes) => encode(&objects.upload(id, bytes).await),
        R::Info(object) => encode(&objects.info(object).await),
        R::Read(object, range) => encode(&objects.read(object, range).await),
        R::Mailboxes => in_mail(session, Mail::mailboxes).await,
        R::List(mailbox, after, limit) => in_mail(session, |m| m.list(mailbox, after, limit)).await,
        R::Messages(ids) => in_mail(session, |m| m.messages(&ids)).await,
        R::Summaries(ids) => in_mail(session, |m| m.summaries(&ids)).await,
        R::Threads(ids) => in_mail(session, |m| m.threads(&ids)).await,
        R::Holding(objects) => in_mail(session, |m| m.holding(&objects)).await,
        R::Delivery(message) => in_mail(session, |m| m.delivery(message)).await,
        R::Changes(since, limit) => in_mail(session, |m| m.changes(since, limit)).await,
        R::Query(query) => in_mail(session, |m| m.query(&query)).await,
        R::Snippets(filter, messages) => in_mail(session, |m| m.snippets(&filter, &messages)).await,
        R::Write(write) => in_mail(session, |m| m.write(&write)).await,
    }
}

#[cfg(test)]
mod tests {
    use hopmail_model::contract::{Desk, person};
    use hopmail_model::memory::{FakeParser, MemoryStore};
    use hopmail_model::{ByteRange, ObjectId, Protocol, WriteId};

    use super::*;

    fn peer(store: &Arc<dyn Store>) -> Peer {
        let parts = Parts {
            sign_in: store.clone(),
            store: store.clone(),
        };
        Peer::new(parts, Access::sign_in([Protocol::Mail]))
    }

    #[tokio::test]
    async fn one_account_takes_only_its_share_of_the_sessions() {
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new(Arc::new(FakeParser)));
        let desk = Desk::new(store.clone()).await;
        let bob = person(&*store, "bob").await;
        let other = bob.sign_in(&*store, Protocol::Mail).await;
        let peer = peer(&store);
        let mut open = Vec::new();
        for _ in 0..PER_ACCOUNT {
            open.push(peer.open(desk.session.clone()).await.unwrap());
        }
        let max = PER_ACCOUNT as u64;
        let one_more = peer.open(desk.session.clone()).await;
        assert_eq!(one_more, Err(Error::TooLarge { max }));
        assert!(peer.open(other).await.is_ok(), "the others don't notice");
        peer.answer(Request::SignOut(open[0])).await;
        assert!(peer.open(desk.session.clone()).await.is_ok());
    }

    /// As many unread answers as fit are as much memory as they are long, so a read says its length
    /// first.
    #[tokio::test]
    async fn a_read_takes_the_room_of_what_it_reads() {
        const SIZE: usize = 100_000;
        let store: Arc<dyn Store> = Arc::new(MemoryStore::new(Arc::new(FakeParser)));
        let desk = Desk::new(store.clone()).await;
        let bytes = vec![7; SIZE].into();
        let uploaded = desk.session.objects().upload(WriteId::random(), bytes);
        let object = uploaded.await.unwrap().id;
        let peer = peer(&store);
        let session = peer.open(desk.session.clone()).await.unwrap();
        let read = |object: ObjectId, start, len| {
            Request::In(
                session,
                SessionRequest::Read(object, ByteRange { start, len }),
            )
        };
        for (start, len, expected) in [
            (0, u64::MAX, SIZE),
            (SIZE as u64 - 10, u64::MAX, 10),
            (10, 1000, 1000),
            (u64::MAX, 1, 0),
        ] {
            let room = peer.room(&read(object, start, len)).await;
            let answer = peer.answer(read(object, start, len)).await;
            assert!((expected..expected + 100).contains(&room), "{room}");
            assert!(
                (expected..=room).contains(&answer.len()),
                "{}",
                answer.len()
            );
        }
        let list = Request::In(session, SessionRequest::Mailboxes);
        assert_eq!(peer.room(&list).await, LIST);
        let elsewhere = Request::In(session + 1, SessionRequest::Read(object, ByteRange::WHOLE));
        assert_eq!(peer.room(&elsewhere).await, 0);
    }
}
