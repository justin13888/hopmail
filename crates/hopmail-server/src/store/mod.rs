//! The store contract between processes: [`StoreClient`] on one side of a socket, [`serve`] and the
//! store on the other.
//!
//! A sign-in gives the peer a number for its session, and every call about an account goes through
//! such a number. No request but an administrator's names an account (ARC.11), and what a peer may
//! ask at all was decided by the supervisor when it made the socket: [`Access`].

mod client;
mod server;

use async_trait::async_trait;
use hopmail_model::{
    AccountId, Address, ByteRange, CheckToken, Commit, Credential, EdgeName, Filter, Inbound,
    MailWrite, MailboxId, MessageId, NewAccount, NewAppPassword, ObjectId, Plaintext, Protocol,
    Query, SecretText, State, ThreadId, Uid, WriteId,
};
use hopmail_store::{BackupCheck, VolumeStore};
use serde::{Deserialize, Serialize};

use crate::wire::Speaks;

pub use client::{Link, StoreClient};
pub use server::{serve, serve_restores};

/// Raise the version with any change to `Request` or to a type in it or in an answer.
pub const SPEAKS: Speaks = Speaks {
    service: b'S',
    version: 2,
};

/// Putting a backup into use (BAK.7). It's no part of the store's contract: only a volume on a disk
/// can be restored, and only by a store that serves nobody yet.
#[async_trait]
pub trait Restores: Send + Sync {
    /// Checks everything, and changes nothing. Needs the recovery key if there's no root key.
    async fn check_backup(
        &self,
        recovery_key: Option<&SecretText>,
    ) -> hopmail_model::Result<BackupCheck>;
    /// Restores what was last checked. If not all of it can be read, only with `accept_loss`.
    async fn restore_backup(&self, accept_loss: bool) -> hopmail_model::Result<()>;
}

#[async_trait]
impl Restores for VolumeStore {
    async fn check_backup(
        &self,
        recovery_key: Option<&SecretText>,
    ) -> hopmail_model::Result<BackupCheck> {
        Self::check_backup(self, recovery_key).await
    }

    async fn restore_backup(&self, accept_loss: bool) -> hopmail_model::Result<()> {
        Self::restore_backup(self, accept_loss).await
    }
}

/// The longest request or answer, for messages of at most `message` bytes. An answer can be longer
/// than the message it's about: what was read from it, or a list of everything.
pub const fn max_frame(message: u64) -> usize {
    let max = message.saturating_mul(4).saturating_add(16 << 20);
    // A frame's length is 32 bits.
    if max > u32::MAX as u64 {
        u32::MAX as usize
    } else {
        #[allow(clippy::cast_possible_truncation, reason = "it fits in 32 bits")]
        {
            max as usize
        }
    }
}

/// What one peer of the store may ask for. Anything else is
/// [`Unsupported`](hopmail_model::Error::Unsupported).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// The volume, accounts, app passwords and starting an edge's check.
    pub administer: bool,
    /// Delivering, and completing an edge's check.
    pub deliver: bool,
    /// Signing people in, for these protocols.
    pub sign_in: Vec<Protocol>,
}

impl Access {
    /// The administrator's commands.
    pub fn administrator() -> Self {
        Self {
            administer: true,
            deliver: false,
            sign_in: Vec::new(),
        }
    }

    /// The LMTP front end.
    pub fn delivery() -> Self {
        Self {
            administer: false,
            deliver: true,
            sign_in: Vec::new(),
        }
    }

    /// A front end people sign in to.
    pub fn sign_in(protocols: impl IntoIterator<Item = Protocol>) -> Self {
        Self {
            administer: false,
            deliver: false,
            sign_in: protocols.into_iter().collect(),
        }
    }
}

/// A session of one peer.
type SessionId = u64;

#[derive(Serialize, Deserialize)]
enum Request {
    Volume,
    CreateVolume,
    ConfirmRecoveryKey(SecretText),
    CheckBackup(Option<SecretText>),
    RestoreBackup(bool),
    CreateAccount(NewAccount),
    Accounts,
    SetAddresses(AccountId, Vec<Address>),
    SetSuspended(AccountId, bool),
    CreateAppPassword(AccountId, NewAppPassword),
    AppPasswords(AccountId),
    RevokeAppPassword(AccountId, String),
    StartEdgeCheck(EdgeName),
    CompleteEdgeCheck(EdgeName, CheckToken, bool),
    EdgeCheck(EdgeName),
    RecipientExists(Address),
    Deliver(Inbound, Vec<Address>),
    SignIn(Credential, Protocol, hopmail_model::Client),
    SignOut(SessionId),
    In(SessionId, SessionRequest),
}

#[derive(Serialize, Deserialize)]
enum SessionRequest {
    Profile,
    Ended,
    State,
    Changed(Commit),
    Upload(WriteId, Plaintext),
    Info(ObjectId),
    Read(ObjectId, ByteRange),
    Mailboxes,
    List(MailboxId, Option<Uid>, usize),
    Messages(Vec<MessageId>),
    Summaries(Vec<MessageId>),
    Threads(Vec<ThreadId>),
    Holding(Vec<ObjectId>),
    Delivery(MessageId),
    Changes(State, Option<usize>),
    Query(Query),
    Snippets(Filter, Vec<MessageId>),
    Write(MailWrite),
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hopmail_model::contract::{Desk, address, inbound, message, person, ready};
    use hopmail_model::memory::{FakeParser, MemoryStore};
    use hopmail_model::{
        Accounts as _, Client, Delivery as _, EdgeChecks as _, Ended, Error, NewAccount, SignIn,
        Store, Volumes as _,
    };

    use super::*;

    const MAX: usize = max_frame(1 << 20);

    fn everything() -> Access {
        use Protocol::{Calendars, Contacts, Mail, Sending};
        Access {
            administer: true,
            deliver: true,
            sign_in: vec![Mail, Sending, Calendars, Contacts],
        }
    }

    async fn through_a_pipe(store: Arc<dyn Store>, access: Access) -> StoreClient {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(theirs, store, access, MAX));
        let link = Link::default();
        link.connect(ours, MAX).await.unwrap();
        StoreClient::new(link)
    }

    fn memory() -> Arc<dyn Store> {
        Arc::new(MemoryStore::new(Arc::new(FakeParser)))
    }

    async fn empty() -> Arc<dyn Store> {
        Arc::new(through_a_pipe(memory(), everything()).await)
    }

    hopmail_model::contract_tests!(empty);

    /// ARC.11: what a front end that's been taken over can ask for.
    #[tokio::test]
    async fn a_peer_may_ask_only_for_what_it_was_given() {
        let store = memory();
        ready(&*store).await;
        let ada = person(&*store, "ada").await;
        let edge = EdgeName("mx".into());
        let credential = ada.credential();
        let no = Error::Unsupported;
        let to = [ada.address.clone()];

        let lmtp = through_a_pipe(store.clone(), Access::delivery()).await;
        assert_eq!(lmtp.recipient_exists(&ada.address).await, Ok(true));
        assert!(lmtp.edge_check(&edge).await.is_ok());
        assert_eq!(lmtp.start_edge_check(&edge).await, Err(no.clone()));
        assert_eq!(lmtp.accounts().await, Err(no.clone()));
        assert_eq!(lmtp.volume().await, Err(no.clone()));
        let client = Client::default();
        let session = lmtp.sign_in(&credential, Protocol::Mail, &client);
        assert_eq!(session.await.err(), Some(no.clone()));

        let imap = through_a_pipe(store.clone(), Access::sign_in([Protocol::Mail])).await;
        let mail = inbound("1", message(&["Subject: hi"], "hi"));
        assert_eq!(imap.deliver(&mail, &to).await, [Err(no.clone())]);
        assert_eq!(imap.recipient_exists(&to[0]).await, Err(no.clone()));
        let new = NewAccount::new("eve", [address("eve@example.org")]);
        assert_eq!(imap.create_account(&new).await, Err(no.clone()));
        let contacts = imap.sign_in(&credential, Protocol::Contacts, &client);
        assert_eq!(contacts.await.err(), Some(no.clone()));
        let session = imap.sign_in(&credential, Protocol::Mail, &client);
        assert!(session.await.is_ok());

        let admin = through_a_pipe(store, Access::administrator()).await;
        assert_eq!(admin.accounts().await.unwrap().len(), 1);
        assert_eq!(admin.deliver(&mail, &to).await, [Err(no.clone())]);
        let session = admin.sign_in(&credential, Protocol::Mail, &client);
        assert_eq!(session.await.err(), Some(no));
    }

    /// BAK.7: only a store that serves nobody restores, and only for an administrator.
    #[tokio::test]
    async fn a_backup_is_restored_only_where_that_was_asked_for() {
        struct Always;
        #[async_trait]
        impl Restores for Always {
            async fn check_backup(
                &self,
                recovery_key: Option<&SecretText>,
            ) -> Result<BackupCheck, Error> {
                assert_eq!(recovery_key.unwrap().expose(), "typed");
                Ok(BackupCheck::WrongKey)
            }
            async fn restore_backup(&self, accept_loss: bool) -> Result<(), Error> {
                if accept_loss {
                    Ok(())
                } else {
                    Err(Error::Damaged)
                }
            }
        }
        let typed = "typed".into();
        for (access, restores, allowed) in [
            (Access::administrator(), true, true),
            (Access::administrator(), false, false),
            (Access::delivery(), true, false),
            (Access::sign_in([Protocol::Mail]), true, false),
        ] {
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let restores = restores.then(|| Arc::new(Always) as Arc<dyn Restores>);
            tokio::spawn(serve_restores(theirs, memory(), restores, access, MAX));
            let link = Link::default();
            link.connect(ours, MAX).await.unwrap();
            let client = StoreClient::new(link);
            let checked = client.check_backup(Some(&typed)).await;
            let restored = client.restore_backup(true).await;
            if allowed {
                assert!(matches!(checked, Ok(BackupCheck::WrongKey)));
                assert_eq!(restored, Ok(()));
                assert_eq!(client.restore_backup(false).await, Err(Error::Damaged));
            } else {
                assert_eq!(checked.err(), Some(Error::Unsupported));
                assert_eq!(restored, Err(Error::Unsupported));
            }
        }
    }

    /// A session belongs to the socket it was opened on, whatever number another one tries.
    #[tokio::test]
    async fn a_session_cannot_be_used_from_another_socket() {
        let store = memory();
        ready(&*store).await;
        let ada = person(&*store, "ada").await;
        let one = through_a_pipe(store.clone(), everything()).await;
        let session = ada.sign_in(&one, Protocol::Mail).await;
        assert!(session.state().await.is_ok());

        let (ours, theirs) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(theirs, store, everything(), MAX));
        let other = crate::wire::Client::connect(ours, SPEAKS, MAX).await;
        let other = other.unwrap();
        for id in 0..10 {
            let asked = Request::In(id, SessionRequest::State);
            let answer: Result<State, Error> = other.call(&asked).await.unwrap();
            assert_eq!(answer, Err(Error::SessionEnded(Ended::Closed)));
        }
    }

    /// A store that starts again is a new socket: old sessions are over, and new ones work.
    #[tokio::test]
    async fn a_client_moves_to_a_new_socket() {
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let store = memory();
        let first = tokio::spawn(serve(theirs, store.clone(), everything(), MAX));
        let link = Link::default();
        let client = StoreClient::new(link.clone());
        assert_eq!(client.volume().await, Err(Error::Unavailable), "none yet");
        link.connect(ours, MAX).await.unwrap();

        let desk = Desk::new(Arc::new(client)).await;
        let waiting = tokio::spawn({
            let session = desk.session.clone();
            async move { session.ended().await }
        });
        let state = desk.session.state().await.unwrap();
        first.abort();
        assert_eq!(waiting.await.unwrap(), Ended::Closed);
        let over = Error::SessionEnded(Ended::Closed);
        assert_eq!(desk.session.state().await, Err(over.clone()));
        assert_eq!(desk.session.changed(state.commit).await, Err(over));
        assert_eq!(desk.store.volume().await, Err(Error::Unavailable));
        let mail = inbound("1", message(&["Subject: hi"], "hi"));
        let to = [desk.ada.address.clone(), address("bob@example.org")];
        let lost = desk.store.deliver(&mail, &to).await;
        assert_eq!(lost, [Err(Error::Unavailable), Err(Error::Unavailable)]);

        let (ours, theirs) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(theirs, store, everything(), MAX));
        link.connect(ours, MAX).await.unwrap();
        let again = desk.ada.sign_in(&*desk.store, Protocol::Mail).await;
        assert!(again.state().await.is_ok());
    }

    #[test]
    fn a_frame_has_room_for_what_was_read_from_a_message() {
        assert_eq!(max_frame(0), 16 << 20);
        assert_eq!(max_frame(50 << 20), 216 << 20);
        assert_eq!(max_frame(u64::MAX), u32::MAX as usize);
    }

    /// Dropping a session signs out, so its number is free of use and the store forgets it.
    #[tokio::test]
    async fn dropping_a_session_signs_out() {
        #[derive(Clone)]
        struct Counted(
            Arc<dyn Store>,
            Arc<std::sync::Mutex<Vec<std::sync::Weak<()>>>>,
        );
        struct Held(Arc<dyn hopmail_model::Session>, #[allow(dead_code)] Arc<()>);

        #[async_trait::async_trait]
        impl hopmail_model::Session for Held {
            fn protocol(&self) -> Protocol {
                self.0.protocol()
            }
            async fn profile(&self) -> hopmail_model::Result<hopmail_model::Profile> {
                self.0.profile().await
            }
            async fn ended(&self) -> Ended {
                self.0.ended().await
            }
            async fn state(&self) -> hopmail_model::Result<State> {
                self.0.state().await
            }
            async fn changed(&self, after: Commit) -> hopmail_model::Result<Commit> {
                self.0.changed(after).await
            }
            fn objects(&self) -> &dyn hopmail_model::Objects {
                self.0.objects()
            }
        }

        #[async_trait::async_trait]
        impl SignIn for Counted {
            async fn sign_in(
                &self,
                credential: &Credential,
                protocol: Protocol,
                client: &Client,
            ) -> hopmail_model::Result<Arc<dyn hopmail_model::Session>> {
                let session = self.0.sign_in(credential, protocol, client).await?;
                let held = Arc::new(());
                self.1.lock().unwrap().push(Arc::downgrade(&held));
                Ok(Arc::new(Held(session, held)))
            }
        }

        let store = memory();
        ready(&*store).await;
        let ada = person(&*store, "ada").await;
        let counted = Counted(store.clone(), Arc::default());
        let (ours, theirs) = tokio::io::duplex(1 << 16);
        let parts = server::Parts {
            sign_in: Arc::new(counted.clone()),
            store,
        };
        tokio::spawn(server::serve_parts(theirs, parts, everything(), MAX));
        let link = Link::default();
        link.connect(ours, MAX).await.unwrap();
        let client = StoreClient::new(link);
        for _ in 0..3 {
            let session = ada.sign_in(&client, Protocol::Mail).await;
            session.state().await.unwrap();
        }
        // A sign-in nobody waits for any more is signed out too.
        let credential = ada.credential();
        let nobody = Client::default();
        let dropped = client.sign_in(&credential, Protocol::Mail, &nobody);
        tokio::time::timeout(std::time::Duration::ZERO, dropped)
            .await
            .ok();
        // Calls are read in order, so a few more round trips let those before them be done.
        while counted
            .1
            .lock()
            .unwrap()
            .iter()
            .any(|w| w.strong_count() > 0)
        {
            client.volume().await.unwrap();
        }
    }
}
