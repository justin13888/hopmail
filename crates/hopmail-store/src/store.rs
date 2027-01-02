//! The store, as the contract has it.

use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use async_trait::async_trait;
use hopmail_core::telemetry::kind;
use hopmail_model::{
    AccountId, AccountInfo, Accounts, Address, AppPasswordInfo, CheckToken, Client, Confirmation,
    Credential, Delivered, Delivery, DeliveryFacts, EdgeCheck, EdgeChecks, EdgeName, Error,
    Inbound, MessageHash, NewAccount, NewAppPassword, NewPassword, Parsers, Protocol, Result,
    SecretText, Session, SignIn, Time, VolumeStatus, Volumes,
};

use crate::account::delivery_key;
use crate::error::OpenError;
use crate::restore::{self, BackupCheck, Plan};
use crate::session::{AccountSession, blocking};
use crate::time::ROUND;
use crate::volume::Held;
use crate::world::World;

/// Where the volume and the root key are.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Settings {
    /// The volume's directory, which has to be there.
    pub volume: PathBuf,
    /// The root key's file, never on the volume (KEY.1). Made with the volume unless it's there.
    pub root_key: PathBuf,
}

impl Settings {
    /// These.
    pub fn new(volume: impl Into<PathBuf>, root_key: impl Into<PathBuf>) -> Self {
        Self {
            volume: volume.into(),
            root_key: root_key.into(),
        }
    }
}

/// The store on a volume. It holds the volume's lock until it and every session of it are dropped
/// (UPG.1).
pub struct VolumeStore {
    shared: Arc<Shared>,
}

struct Shared {
    held: Arc<Held>,
    parsers: Arc<dyn Parsers>,
    /// `None` until the volume is ready.
    world: RwLock<Option<Arc<World>>>,
    /// Held while the volume is made.
    making: std::sync::Mutex<()>,
    /// A backup that was checked and can be restored.
    plan: std::sync::Mutex<Option<Plan>>,
}

impl VolumeStore {
    /// Takes the volume, and opens it if it's ready. Otherwise only [`Volumes`] is of use, which
    /// makes it. Messages are read with `parsers` (ARC.12).
    ///
    /// From then on it tidies up after itself once an hour, on the runtime this is called on.
    pub async fn open(settings: Settings, parsers: Arc<dyn Parsers>) -> Result<Self, OpenError> {
        let opened = tokio::task::spawn_blocking(move || -> Result<_, OpenError> {
            let held = Arc::new(Held::take(settings.volume, settings.root_key)?);
            let world = match held.status()? {
                VolumeStatus::Ready => {
                    Some(World::open(held.clone(), parsers.clone(), Time::now())?)
                }
                VolumeStatus::Absent | VolumeStatus::Unconfirmed => None,
            };
            Ok(Shared::new(held, parsers, world))
        });
        let opened = opened.await;
        let opened = opened.map_err(|e| OpenError::io("")(std::io::Error::other(e)))?;
        let shared = Arc::new(opened?);
        let weak = Arc::downgrade(&shared);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(ROUND).await;
                let Some(shared) = weak.upgrade() else {
                    return;
                };
                if let Ok(world) = shared.world() {
                    let tidied = blocking(move || {
                        world.tidy(Time::now());
                        Ok(())
                    });
                    let _ = tidied.await;
                }
            }
        });
        Ok(Self { shared })
    }

    /// Takes the volume as it is, to make one or to restore a backup. Nothing on one that's made is
    /// opened: only [`Volumes`] and the two methods below are of use.
    pub async fn take(settings: Settings, parsers: Arc<dyn Parsers>) -> Result<Self, OpenError> {
        let taken = tokio::task::spawn_blocking(move || -> Result<_, OpenError> {
            let held = Held::take(settings.volume, settings.root_key)?;
            // One of a later version is neither made nor restored here.
            held.stage()?;
            Ok(Shared::new(Arc::new(held), parsers, None))
        });
        let taken = taken.await;
        let taken = taken.map_err(|e| OpenError::io("")(std::io::Error::other(e)))?;
        Ok(Self {
            shared: Arc::new(taken?),
        })
    }

    /// Checks everything in a backup that was copied to the volume, and changes nothing (BAK.7).
    /// Needs the recovery key if there's no root key. A volume in use is
    /// [`AlreadyExists`](Error::AlreadyExists).
    pub async fn check_backup(&self, recovery_key: Option<&SecretText>) -> Result<BackupCheck> {
        let (shared, typed) = (self.shared.clone(), recovery_key.cloned());
        blocking(move || {
            if shared.world().is_ok() {
                return Err(Error::AlreadyExists);
            }
            let mut plan = shared.plan.lock().unwrap_or_else(PoisonError::into_inner);
            let (answer, made) = restore::check(&shared.held, typed.as_ref(), Time::now());
            *plan = made;
            Ok(answer)
        })
        .await
    }

    /// Restores the backup that was last checked: old tokens and UIDs are void from then on. If not
    /// all of it can be read, only with `accept_loss`. After an error it's to be checked again.
    pub async fn restore_backup(&self, accept_loss: bool) -> Result<()> {
        let shared = self.shared.clone();
        blocking(move || {
            let mut plan = shared.plan.lock().unwrap_or_else(PoisonError::into_inner);
            let plan = plan.take().ok_or(Error::NotReady)?;
            if plan.loses && !accept_loss {
                return Err(Error::Damaged);
            }
            restore::restore(&shared.held, &plan, Time::now()).map_err(logged)
        })
        .await
    }

    /// Ends every session and closes every journal, so that the next start has nothing to repair.
    /// Nothing can be written afterwards. Dropping the store without this is like a crash: safe.
    pub async fn close(&self) -> Result<()> {
        match self.shared.world() {
            Ok(world) => blocking(move || world.close(Time::now())).await,
            Err(_) => Ok(()),
        }
    }

    /// Does something that blocks with a volume that's ready.
    async fn with<T: Send + 'static>(
        &self,
        work: impl FnOnce(&World) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let world = self.shared.world()?;
        blocking(move || work(&world)).await
    }

    async fn deliver_one(
        world: &Arc<World>,
        mail: &Arc<Inbound>,
        hash: MessageHash,
        recipient: &Address,
    ) -> Result<Delivered> {
        let account = world.recipient(recipient)?;
        let key = delivery_key(mail, &recipient.lookup_key(), hash);
        if key.is_some_and(|key| account.ledger().state().delivered(key)) {
            return Ok(Delivered { repeated: true });
        }
        let parsed = account.parse(mail.message.clone()).await;
        let facts = DeliveryFacts {
            edge: mail.edge.clone(),
            edge_id: mail.edge_id.clone(),
            sender: mail.sender.clone(),
            recipient: recipient.clone(),
            results: mail.results.clone(),
            tls: mail.tls.clone(),
            internationalized: mail.internationalized,
        };
        let mail = mail.clone();
        let repeated =
            blocking(move || account.deliver(&mail, &facts, key, &parsed, Time::now())).await?;
        Ok(Delivered { repeated })
    }

    /// The volume in use, for tests that look closer.
    #[cfg(test)]
    pub(crate) fn world(&self) -> Arc<World> {
        self.shared.world().unwrap()
    }
}

impl Shared {
    fn new(held: Arc<Held>, parsers: Arc<dyn Parsers>, world: Option<World>) -> Self {
        Self {
            held,
            parsers,
            world: RwLock::new(world.map(Arc::new)),
            making: std::sync::Mutex::new(()),
            plan: std::sync::Mutex::new(None),
        }
    }

    fn world(&self) -> Result<Arc<World>> {
        let world = self.world.read().unwrap_or_else(PoisonError::into_inner);
        world.clone().ok_or(Error::NotReady)
    }

    fn create(&self) -> Result<SecretText> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        if self.held.status().map_err(logged)? == VolumeStatus::Ready {
            return Err(Error::AlreadyExists);
        }
        self.held.create(Time::now()).map_err(logged)
    }

    fn confirm(&self, typed: &SecretText) -> Result<Confirmation> {
        let _making = self.making.lock().unwrap_or_else(PoisonError::into_inner);
        let status = self.held.status().map_err(logged)?;
        if status == VolumeStatus::Absent {
            return Err(Error::NotReady);
        }
        let answer = self.held.check(typed).map_err(logged)?;
        if status == VolumeStatus::Ready || answer != Confirmation::Confirmed {
            return Ok(answer);
        }
        let now = Time::now();
        let made = World::begin(&self.held, now).and_then(|()| {
            self.held.finish()?;
            World::open(self.held.clone(), self.parsers.clone(), now)
        });
        let made = made.map_err(logged)?;
        let mut world = self.world.write().unwrap_or_else(PoisonError::into_inner);
        *world = Some(Arc::new(made));
        Ok(answer)
    }
}

/// Logs why the volume can't be made or opened: the caller is told only that.
#[allow(clippy::needless_pass_by_value, reason = "it's what `map_err` gives")]
fn logged(error: OpenError) -> Error {
    tracing::error!(kind = kind::STATE_DB, %error, "the volume");
    match error {
        OpenError::Accounts => Error::Damaged,
        _ => Error::Unavailable,
    }
}

#[async_trait]
impl Volumes for VolumeStore {
    async fn volume(&self) -> Result<VolumeStatus> {
        let shared = self.shared.clone();
        blocking(move || shared.held.status().map_err(logged)).await
    }

    async fn create_volume(&self) -> Result<SecretText> {
        let shared = self.shared.clone();
        blocking(move || shared.create()).await
    }

    async fn confirm_recovery_key(&self, typed: &SecretText) -> Result<Confirmation> {
        let (shared, typed) = (self.shared.clone(), typed.clone());
        blocking(move || shared.confirm(&typed)).await
    }
}

#[async_trait]
impl Accounts for VolumeStore {
    async fn create_account(&self, new: &NewAccount) -> Result<AccountId> {
        let new = new.clone();
        self.with(move |world| world.create_account(&new, Time::now()))
            .await
    }

    async fn accounts(&self) -> Result<Vec<AccountInfo>> {
        Ok(self.shared.world()?.accounts())
    }

    async fn set_addresses(&self, account: AccountId, addresses: &[Address]) -> Result<()> {
        let addresses = addresses.to_vec();
        self.with(move |world| world.set_addresses(account, &addresses, Time::now()))
            .await
    }

    async fn set_suspended(&self, account: AccountId, suspended: bool) -> Result<()> {
        self.with(move |world| world.set_suspended(account, suspended, Time::now()))
            .await
    }

    async fn create_app_password(
        &self,
        account: AccountId,
        new: &NewAppPassword,
    ) -> Result<NewPassword> {
        let new = new.clone();
        self.with(move |world| world.create_app_password(account, &new, Time::now()))
            .await
    }

    async fn app_passwords(&self, account: AccountId) -> Result<Vec<AppPasswordInfo>> {
        self.shared.world()?.app_passwords(account)
    }

    async fn revoke_app_password(&self, account: AccountId, id: &str) -> Result<()> {
        let id = id.to_owned();
        self.with(move |world| world.revoke_app_password(account, &id, Time::now()))
            .await
    }
}

#[async_trait]
impl EdgeChecks for VolumeStore {
    async fn start_edge_check(&self, edge: &EdgeName) -> Result<CheckToken> {
        let edge = edge.clone();
        self.with(move |world| world.start_edge_check(&edge, Time::now()))
            .await
    }

    async fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
    ) -> Result<EdgeCheck> {
        let (edge, token) = (edge.clone(), token.clone());
        self.with(move |world| world.complete_edge_check(&edge, &token, clean, Time::now()))
            .await
    }

    async fn edge_check(&self, edge: &EdgeName) -> Result<EdgeCheck> {
        Ok(self.shared.world()?.edge_check(edge))
    }
}

#[async_trait]
impl Delivery for VolumeStore {
    async fn recipient_exists(&self, address: &Address) -> Result<bool> {
        Ok(self.shared.world()?.has_recipient(address))
    }

    async fn deliver(&self, mail: &Inbound, recipients: &[Address]) -> Vec<Result<Delivered>> {
        let message = mail.message.clone();
        let ready = match self.shared.world() {
            Ok(world) => blocking(move || Ok(MessageHash::of(&message)))
                .await
                .map(|hash| (world, hash)),
            Err(e) => Err(e),
        };
        let (world, hash) = match ready {
            Ok(ready) => ready,
            Err(e) => return vec![Err(e); recipients.len()],
        };
        let mail = Arc::new(mail.clone());
        let mut answers = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            // One at a time, each on its own (FLO.2).
            answers.push(Self::deliver_one(&world, &mail, hash, recipient).await);
        }
        answers
    }
}

#[async_trait]
impl SignIn for VolumeStore {
    async fn sign_in(
        &self,
        credential: &Credential,
        protocol: Protocol,
        client: &Client,
    ) -> Result<Arc<dyn Session>> {
        let Credential::AppPassword { user, password } = credential else {
            return Err(Error::Denied);
        };
        let world = self.shared.world()?;
        let opened = world.sign_in(user, password.expose(), protocol, client, Time::now())?;
        Ok(Arc::new(AccountSession::new(world, opened, protocol)))
    }
}
