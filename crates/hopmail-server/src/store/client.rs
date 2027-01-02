//! The store as the other processes see it.

use std::sync::Arc;

use async_trait::async_trait;
use hopmail_model::{
    AccountId, AccountInfo, Accounts, Address, AppPasswordInfo, ByteRange, CheckToken, Client,
    Commit, Confirmation, Credential, Delivered, Delivery, DeliveryFacts, EdgeCheck, EdgeChecks,
    EdgeName, Ended, Error, Filter, Inbound, Listing, Mail, MailChanges, MailWrite, MailboxId,
    Mailboxes, Message, MessageId, NewAccount, NewAppPassword, NewPassword, ObjectId, ObjectInfo,
    Objects, Plaintext, Profile, Protocol, Query, QueryAnswer, Result, SecretText, Session, SignIn,
    Snippet, State, Summary, Thread, ThreadId, Uid, VolumeStatus, Volumes, WriteId, Written,
};
use hopmail_store::BackupCheck;
use serde::de::DeserializeOwned;
use tokio::sync::watch;

use super::{Request, Restores, SPEAKS, SessionId, SessionRequest};
use crate::wire::{self, CallError, Stream, WireError};

/// Where the store is reached now. It changes when the store starts again; clones see that.
#[derive(Clone, Debug)]
pub struct Link(Arc<watch::Sender<Option<wire::Client>>>);

impl std::fmt::Debug for wire::Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Client(lost: {})", self.is_lost())
    }
}

impl Default for Link {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(None)))
    }
}

impl Link {
    /// Uses `stream` from now on. Sessions opened over the one before are over once that breaks.
    pub async fn connect<S: Stream>(&self, stream: S, max: usize) -> Result<(), WireError> {
        let client = wire::Client::connect(stream, SPEAKS, max).await?;
        self.0.send_replace(Some(client));
        Ok(())
    }

    fn now(&self) -> Result<wire::Client> {
        let client = self.0.borrow().clone();
        client.filter(|c| !c.is_lost()).ok_or(Error::Unavailable)
    }
}

fn refused(e: CallError) -> Error {
    match e {
        CallError::Lost => Error::Unavailable,
        CallError::TooLarge(max) => Error::TooLarge { max },
    }
}

/// The whole contract, over a [`Link`]. What the peer isn't allowed is refused by the store.
#[derive(Clone, Debug)]
pub struct StoreClient {
    link: Link,
}

impl StoreClient {
    /// The store at the other end of `link`.
    pub fn new(link: Link) -> Self {
        Self { link }
    }

    async fn ask<A: DeserializeOwned>(&self, request: Request) -> Result<A> {
        let client = self.link.now()?;
        client.call(&request).await.map_err(refused)?
    }
}

#[async_trait]
impl Restores for StoreClient {
    async fn check_backup(&self, recovery_key: Option<&SecretText>) -> Result<BackupCheck> {
        self.ask(Request::CheckBackup(recovery_key.cloned())).await
    }

    async fn restore_backup(&self, accept_loss: bool) -> Result<()> {
        self.ask(Request::RestoreBackup(accept_loss)).await
    }
}

#[async_trait]
impl Volumes for StoreClient {
    async fn volume(&self) -> Result<VolumeStatus> {
        self.ask(Request::Volume).await
    }

    async fn create_volume(&self) -> Result<SecretText> {
        self.ask(Request::CreateVolume).await
    }

    async fn confirm_recovery_key(&self, typed: &SecretText) -> Result<Confirmation> {
        self.ask(Request::ConfirmRecoveryKey(typed.clone())).await
    }
}

#[async_trait]
impl Accounts for StoreClient {
    async fn create_account(&self, account: &NewAccount) -> Result<AccountId> {
        self.ask(Request::CreateAccount(account.clone())).await
    }

    async fn accounts(&self) -> Result<Vec<AccountInfo>> {
        self.ask(Request::Accounts).await
    }

    async fn set_addresses(&self, account: AccountId, addresses: &[Address]) -> Result<()> {
        let request = Request::SetAddresses(account, addresses.to_vec());
        self.ask(request).await
    }

    async fn set_suspended(&self, account: AccountId, suspended: bool) -> Result<()> {
        self.ask(Request::SetSuspended(account, suspended)).await
    }

    async fn create_app_password(
        &self,
        account: AccountId,
        password: &NewAppPassword,
    ) -> Result<NewPassword> {
        let request = Request::CreateAppPassword(account, password.clone());
        self.ask(request).await
    }

    async fn app_passwords(&self, account: AccountId) -> Result<Vec<AppPasswordInfo>> {
        self.ask(Request::AppPasswords(account)).await
    }

    async fn revoke_app_password(&self, account: AccountId, id: &str) -> Result<()> {
        let request = Request::RevokeAppPassword(account, id.to_owned());
        self.ask(request).await
    }
}

#[async_trait]
impl EdgeChecks for StoreClient {
    async fn start_edge_check(&self, edge: &EdgeName) -> Result<CheckToken> {
        self.ask(Request::StartEdgeCheck(edge.clone())).await
    }

    async fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
    ) -> Result<EdgeCheck> {
        let request = Request::CompleteEdgeCheck(edge.clone(), token.clone(), clean);
        self.ask(request).await
    }

    async fn edge_check(&self, edge: &EdgeName) -> Result<EdgeCheck> {
        self.ask(Request::EdgeCheck(edge.clone())).await
    }
}

#[async_trait]
impl Delivery for StoreClient {
    async fn recipient_exists(&self, address: &Address) -> Result<bool> {
        self.ask(Request::RecipientExists(address.clone())).await
    }

    async fn deliver(&self, mail: &Inbound, recipients: &[Address]) -> Vec<Result<Delivered>> {
        let everyone = |e: &Error| recipients.iter().map(|_| Err(e.clone())).collect();
        let request = Request::Deliver(mail.clone(), recipients.to_vec());
        match self.ask::<Vec<Result<Delivered>>>(request).await {
            Ok(answers) if answers.len() == recipients.len() => answers,
            Ok(_) => everyone(&Error::Unavailable),
            Err(e) => everyone(&e),
        }
    }
}

#[async_trait]
impl SignIn for StoreClient {
    async fn sign_in(
        &self,
        credential: &Credential,
        protocol: Protocol,
        client: &Client,
    ) -> Result<Arc<dyn Session>> {
        let link = self.link.now()?;
        let request = Request::SignIn(credential.clone(), protocol, client.clone());
        // On its own, so that a session made for someone who's gone by then is still signed out.
        let opened = tokio::spawn(async move {
            let id = link.call::<_, Result<SessionId>>(&request);
            let id = id.await.map_err(refused)??;
            Ok(RemoteSession { link, id, protocol })
        });
        let session = opened.await.map_err(|_| Error::Unavailable)??;
        Ok(Arc::new(session))
    }
}

/// A session the store holds for us, by its number on this socket.
struct RemoteSession {
    link: wire::Client,
    id: SessionId,
    protocol: Protocol,
}

impl Drop for RemoteSession {
    fn drop(&mut self) {
        self.link.tell(&Request::SignOut(self.id));
    }
}

impl RemoteSession {
    async fn ask<A: DeserializeOwned>(&self, request: SessionRequest) -> Result<A> {
        if self.link.is_lost() {
            return Err(Error::SessionEnded(Ended::Closed));
        }
        let request = Request::In(self.id, request);
        self.link.call(&request).await.map_err(refused)?
    }
}

#[async_trait]
impl Session for RemoteSession {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    async fn profile(&self) -> Result<Profile> {
        self.ask(SessionRequest::Profile).await
    }

    async fn ended(&self) -> Ended {
        // The only error is that the store can't be reached any more.
        let ended = self.ask::<Ended>(SessionRequest::Ended).await;
        ended.unwrap_or(Ended::Closed)
    }

    async fn state(&self) -> Result<State> {
        self.ask(SessionRequest::State).await
    }

    async fn changed(&self, after: Commit) -> Result<Commit> {
        self.ask(SessionRequest::Changed(after)).await
    }

    fn objects(&self) -> &dyn Objects {
        self
    }

    fn mail(&self) -> Result<&dyn Mail> {
        match self.protocol {
            Protocol::Mail => Ok(self),
            _ => Err(Error::Unsupported),
        }
    }
}

#[async_trait]
impl Objects for RemoteSession {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        self.ask(SessionRequest::Upload(id, bytes)).await
    }

    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        self.ask(SessionRequest::Info(object)).await
    }

    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        self.ask(SessionRequest::Read(object, range)).await
    }
}

#[async_trait]
impl Mail for RemoteSession {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        self.ask(SessionRequest::Mailboxes).await
    }

    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        self.ask(SessionRequest::List(mailbox, after, limit)).await
    }

    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        self.ask(SessionRequest::Messages(ids.to_vec())).await
    }

    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        self.ask(SessionRequest::Summaries(ids.to_vec())).await
    }

    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        self.ask(SessionRequest::Threads(ids.to_vec())).await
    }

    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        self.ask(SessionRequest::Holding(objects.to_vec())).await
    }

    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        self.ask(SessionRequest::Delivery(message)).await
    }

    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        self.ask(SessionRequest::Changes(since, limit)).await
    }

    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        // Checked by the store too; nested deeper, it wouldn't get there.
        query.filter.check()?;
        self.ask(SessionRequest::Query(query.clone())).await
    }

    async fn snippets(
        &self,
        filter: &Filter,
        messages: &[MessageId],
    ) -> Result<Vec<Option<Snippet>>> {
        filter.check()?;
        let request = SessionRequest::Snippets(filter.clone(), messages.to_vec());
        self.ask(request).await
    }

    async fn write(&self, write: &MailWrite) -> Result<Written> {
        self.ask(SessionRequest::Write(write.clone())).await
    }
}
