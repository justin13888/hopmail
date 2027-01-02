//! A volume in use: the server's own journal, every account, and who's signed in. What's here
//! blocks.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use hopmail_container::KeyringFile;
use hopmail_core::telemetry::kind;
use hopmail_model::{
    AccountId, AccountInfo, Address, AppPasswordInfo, CheckToken, Client, EdgeCheck, EdgeName,
    Ended, Error, Incarnation, LastUse, NewAccount, NewAppPassword, NewPassword, Parsers, Password,
    Protocol, Result, Time, WriteId,
};
use tokio::sync::watch;

use crate::account::{Account, directory, own_keys};
use crate::directory::{AppPassword, Change, Checked, Directory, Volume};
use crate::error::{self, OpenError};
use crate::ledger::{Ledger, Whose};
use crate::password::{Guesses, Prover};
use crate::volume::{Held, SERVER_ACCOUNT, make_dir};

/// Tells the sessions of one app password that they're over.
type Ending = watch::Sender<Option<Ended>>;

pub(crate) struct World {
    incarnation: Incarnation,
    term: u64,
    parsers: Arc<dyn Parsers>,
    server: Ledger<Directory>,
    /// `None` for one whose journal can't be opened: nothing is written to it.
    accounts: RwLock<BTreeMap<AccountId, Option<Arc<Account>>>>,
    keyring: Mutex<KeyringFile>,
    root: hopmail_container::RootKey,
    prover: Prover,
    guesses: Mutex<Guesses>,
    /// By app password.
    sessions: Mutex<BTreeMap<String, Ending>>,
    /// Last uses that aren't in the journal yet.
    uses: Mutex<BTreeMap<String, LastUse>>,
    /// Last, so that the lock is let go of after everything that writes.
    held: Arc<Held>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Who signed in.
pub(crate) struct Opened {
    pub account: Arc<Account>,
    pub ended: watch::Receiver<Option<Ended>>,
}

impl World {
    /// Writes the server's journal for a volume that never had one. What an attempt that was cut
    /// short left there says the same.
    pub fn begin(held: &Held, now: Time) -> Result<(), OpenError> {
        let (_, keyring) = held.keys()?;
        let mut whose = Whose {
            account: SERVER_ACCOUNT,
            dir: directory(&held.dir, SERVER_ACCOUNT),
            keys: &own_keys(keyring.contents(), SERVER_ACCOUNT),
            term: 1,
        };
        let server = match Ledger::create(&whose, Directory::default()) {
            Err(hopmail_journal::Error::Exists) => {
                whose.term = next_term(&whose)?;
                Ledger::open(&whose, Directory::default(), None)?
            }
            created => created?,
        };
        let volume = Volume {
            incarnation: Incarnation::random(),
            term: whose.term,
        };
        let begun = server.commit(now, None, |_, _| Ok((vec![Change::Volume(volume)], ())));
        begun
            .and_then(|()| server.close())
            .map_err(unwritten(&whose))
    }

    /// Opens a volume that's ready, and every account on it.
    pub fn open(held: Arc<Held>, parsers: Arc<dyn Parsers>, now: Time) -> Result<Self, OpenError> {
        let (root, keyring) = held.keys()?;
        let prover = Prover::new(keyring.contents(), &root).map_err(OpenError::Keyring)?;
        let mut whose = Whose {
            account: SERVER_ACCOUNT,
            dir: directory(&held.dir, SERVER_ACCOUNT),
            keys: &own_keys(keyring.contents(), SERVER_ACCOUNT),
            term: 0,
        };
        whose.term = next_term(&whose)?;
        let server = Ledger::open(&whose, Directory::default(), None)?;
        let volume = server.state().volume;
        let volume = volume.ok_or(hopmail_journal::Error::Malformed("no incarnation"))?;
        let term = whose.term;
        let volume = Volume { term, ..volume };
        let taken = server.commit(now, None, |_, _| Ok((vec![Change::Volume(volume)], ())));
        taken.map_err(unwritten(&whose))?;

        let accounts: Vec<_> = server.state().accounts().map(|a| a.id).collect();
        let opened = accounts.iter().map(|&id| {
            let whose = Whose {
                account: id,
                dir: directory(&held.dir, id),
                keys: &own_keys(keyring.contents(), id),
                term,
            };
            let recorded = server.state().positions.get(&id).copied();
            let account = Account::open(
                &whose,
                volume.incarnation,
                parsers.parser(),
                recorded,
                held.clone(),
            );
            let account = account.inspect_err(|error| {
                tracing::error!(
                    kind = kind::DAMAGE,
                    account = %id,
                    %error,
                    "an account can't be opened: its mail is deferred until it's repaired"
                );
            });
            (id, account.ok().map(Arc::new))
        });
        let opened = opened.collect();
        let strangers = held.accounts()?;
        let strangers = strangers.iter().filter(|id| !accounts.contains(id)).count();
        if strangers > 0 {
            tracing::warn!(
                kind = kind::DAMAGE,
                strangers,
                "directories of accounts nobody has are kept: making one was cut short"
            );
        }
        Ok(Self {
            incarnation: volume.incarnation,
            term,
            parsers,
            server,
            accounts: RwLock::new(opened),
            keyring: Mutex::new(keyring),
            root,
            prover,
            guesses: Mutex::default(),
            sessions: Mutex::default(),
            uses: Mutex::default(),
            held,
        })
    }

    /// An account that the server's journal has. One that couldn't be opened is damaged.
    fn account(&self, id: AccountId) -> Result<Arc<Account>> {
        let accounts = self.accounts.read().unwrap_or_else(PoisonError::into_inner);
        accounts.get(&id).cloned().flatten().ok_or(Error::Damaged)
    }

    fn open_accounts(&self) -> Vec<Arc<Account>> {
        let accounts = self.accounts.read().unwrap_or_else(PoisonError::into_inner);
        accounts.values().flatten().cloned().collect()
    }

    // ---- accounts

    /// See [`Accounts`](hopmail_model::Accounts), here and below.
    pub fn create_account(&self, new: &NewAccount, now: Time) -> Result<AccountId> {
        if new.name.trim().is_empty() {
            return Err(Error::Invalid("an account needs a name".into()));
        }
        let id = AccountId::random();
        let made = self.server.commit(now, None, |state, _| {
            let name = new.name.to_lowercase();
            if state.accounts().any(|a| a.name.to_lowercase() == name) {
                return Err(Error::AlreadyExists);
            }
            addresses_free(state, &new.addresses, id)?;
            // Its key is durable before it seals anything (KEY.8), and its journal before anyone
            // hears of it.
            let keys = {
                let mut keyring = lock(&self.keyring);
                let mut next = keyring.contents().clone();
                let added = next.add(id.to_bytes(), now.0).map(|_| ());
                let added = added.and_then(|()| keyring.replace(next, &self.root, now.0));
                added.map_err(|e| error::sealed(&e, "the keyring"))?;
                own_keys(keyring.contents(), id)
            };
            let whose = Whose {
                account: id,
                dir: directory(&self.held.dir, id),
                keys: &keys,
                term: self.term,
            };
            make_dir(&whose.dir).map_err(|e| error::io(&e, "an account's directory"))?;
            let account = Account::create(
                &whose,
                self.incarnation,
                self.parsers.parser(),
                now,
                self.held.clone(),
            )?;
            let info = AccountInfo {
                id,
                name: new.name.clone(),
                addresses: new.addresses.clone(),
                suspended: false,
                created: now,
            };
            let mut accounts = self
                .accounts
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            accounts.insert(id, Some(Arc::new(account)));
            Ok((vec![Change::Account(id, Some(info))], id))
        });
        if made.is_err() {
            let mut accounts = self
                .accounts
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            accounts.remove(&id);
        }
        made
    }

    pub fn accounts(&self) -> Vec<AccountInfo> {
        let mut all: Vec<_> = self.server.state().accounts().cloned().collect();
        all.sort_by(|a, b| a.name.cmp(&b.name));
        all
    }

    /// An account, as the administrator and its owner see it.
    pub fn info(&self, id: AccountId) -> Result<AccountInfo> {
        let found = self.server.state().account(id).cloned();
        found.ok_or(Error::NotFound)
    }

    fn change_account(
        &self,
        id: AccountId,
        now: Time,
        change: impl FnOnce(&Directory, &mut AccountInfo) -> Result<()>,
    ) -> Result<()> {
        self.server.commit(now, None, |state, _| {
            let old = state.account(id).ok_or(Error::NotFound)?;
            let mut new = old.clone();
            change(state, &mut new)?;
            let changed = (new != *old).then_some(Change::Account(id, Some(new)));
            Ok((changed.into_iter().collect(), ()))
        })
    }

    pub fn set_addresses(&self, id: AccountId, addresses: &[Address], now: Time) -> Result<()> {
        self.change_account(id, now, |state, account| {
            addresses_free(state, addresses, id)?;
            account.addresses = addresses.to_vec();
            Ok(())
        })
    }

    pub fn set_suspended(&self, id: AccountId, suspended: bool, now: Time) -> Result<()> {
        self.change_account(id, now, |_, account| {
            account.suspended = suspended;
            Ok(())
        })?;
        if suspended {
            let passwords = self.server.state();
            let passwords = passwords.passwords(id);
            let mut sessions = lock(&self.sessions);
            for password in passwords {
                end(&mut sessions, &password.info.id, Ended::Suspended);
            }
        }
        Ok(())
    }

    // ---- app passwords

    pub fn create_app_password(
        &self,
        account: AccountId,
        new: &NewAppPassword,
        now: Time,
    ) -> Result<NewPassword> {
        if new.protocols.is_empty() {
            return Err(Error::Invalid("an app password needs a protocol".into()));
        }
        let password = Password::generate()?;
        let proof = self.prover.prove(&password).ok_or(Error::Unavailable)?;
        self.server.commit(now, None, |state, _| {
            if state.account(account).is_none() {
                return Err(Error::NotFound);
            }
            // They're listed in this order, so no two of an account's have the same time.
            let newest = state.passwords(account).last().map(|p| p.info.created.0);
            let info = AppPasswordInfo {
                id: password.id().to_owned(),
                name: new.name.clone(),
                protocols: new.protocols.clone(),
                created: Time(newest.map_or(now.0, |newest| now.0.max(newest + 1))),
                last_use: None,
            };
            let kept = AppPassword {
                account,
                proof,
                info: info.clone(),
            };
            let change = Change::Password(info.id.clone(), Some(kept));
            let password = password.to_text();
            Ok((vec![change], NewPassword { info, password }))
        })
    }

    pub fn app_passwords(&self, account: AccountId) -> Result<Vec<AppPasswordInfo>> {
        let state = self.server.state();
        state.account(account).ok_or(Error::NotFound)?;
        let uses = lock(&self.uses);
        let all = state.passwords(account).into_iter().map(|p| {
            let mut info = p.info.clone();
            if let Some(last) = uses.get(&info.id) {
                info.last_use = Some(last.clone());
            }
            info
        });
        Ok(all.collect())
    }

    pub fn revoke_app_password(&self, account: AccountId, id: &str, now: Time) -> Result<()> {
        self.server.commit(now, None, |state, _| {
            let found = state.password(id).filter(|p| p.account == account);
            found.ok_or(Error::NotFound)?;
            Ok((vec![Change::Password(id.to_owned(), None)], ()))
        })?;
        lock(&self.uses).remove(id);
        end(&mut lock(&self.sessions), id, Ended::Revoked);
        Ok(())
    }

    /// Checks an app password, and whose it is (ARC.11).
    pub fn sign_in(
        &self,
        user: &str,
        typed: &str,
        protocol: Protocol,
        client: &Client,
        now: Time,
    ) -> Result<Opened> {
        let typed = typed.parse::<Password>().ok();
        let id = typed.as_ref().map(Password::id);
        // Held until the session listens for its end: whoever revokes or suspends changes this
        // first and ends the sessions after.
        let state = self.server.state();
        let found = id.and_then(|id| state.password(id));
        let proof = found.map(|p| &p.proof);
        let right = typed
            .as_ref()
            .is_some_and(|typed| self.prover.check(typed, proof));
        let Some(password) = found.filter(|_| right) else {
            // Only now: the right secret never has to wait (PWD.9).
            let wait = lock(&self.guesses).wrong(id, client, now);
            return Err(
                wait.map_or(Error::Denied, |retry_after_ms| Error::SlowDown {
                    retry_after_ms,
                }),
            );
        };
        let account = state.account(password.account).ok_or(Error::Denied)?;
        let info = &password.info;
        if account.suspended || !info.protocols.contains(&protocol) || !state.is_user(account, user)
        {
            return Err(Error::Denied);
        }
        let account = self.account(account.id)?;
        let ending = lock(&self.sessions)
            .entry(info.id.clone())
            .or_default()
            .subscribe();
        let last = LastUse {
            at: now,
            network: client.coarse_network(),
        };
        lock(&self.uses).insert(info.id.clone(), last);
        Ok(Opened {
            account,
            ended: ending,
        })
    }

    // ---- edges

    pub fn start_edge_check(&self, edge: &EdgeName, now: Time) -> Result<CheckToken> {
        let token = CheckToken(WriteId::random().to_string());
        self.server.commit(now, None, |_, _| {
            let checked = Checked {
                check: EdgeCheck::Waiting { since: now },
                token: Some(token.clone()),
            };
            Ok((vec![Change::Edge(edge.clone(), Some(checked))], token))
        })
    }

    pub fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
        now: Time,
    ) -> Result<EdgeCheck> {
        self.server.commit(now, None, |state, _| {
            let waiting = state.edge(edge).and_then(|e| e.token.as_ref());
            if waiting != Some(token) {
                return Err(Error::NotFound);
            }
            let check = if clean {
                EdgeCheck::Passed { at: now }
            } else {
                EdgeCheck::Failed { at: now }
            };
            let checked = Checked { check, token: None };
            Ok((vec![Change::Edge(edge.clone(), Some(checked))], check))
        })
    }

    pub fn edge_check(&self, edge: &EdgeName) -> EdgeCheck {
        self.server.state().edge(edge).map_or_default(|e| e.check)
    }

    // ---- delivery

    pub fn has_recipient(&self, address: &Address) -> bool {
        self.server.state().owner(address).is_some()
    }

    /// Whose mail this is.
    pub fn recipient(&self, address: &Address) -> Result<Arc<Account>> {
        let owner = self.server.state().owner(address);
        self.account(owner.ok_or(Error::UnknownRecipient)?)
    }

    // ---- now and then

    /// Lets go of what's been kept for long enough, and records where every account stands (JRN.11).
    /// One account's trouble, which has been logged, is no other's.
    pub fn tidy(&self, now: Time) {
        for account in self.open_accounts() {
            let _ = account.tidy(now);
        }
        let _ = self.record(now).and_then(|()| self.server.tidy(now));
    }

    /// Puts in the server's journal where every other stands, and who signed in last.
    fn record(&self, now: Time) -> Result<()> {
        let accounts = self.open_accounts();
        let positions: Vec<_> = accounts
            .iter()
            .filter_map(|account| Some((account.id(), account.ledger().position()?)))
            .collect();
        let uses = lock(&self.uses).clone();
        self.server.commit(now, None, |state, _| {
            let moved = positions.iter();
            let moved = moved.filter(|(id, p)| state.positions.get(id) != Some(p));
            let moved = moved.map(|(id, position)| Change::Position(*id, Some(*position)));
            let used = uses.iter().filter_map(|(id, last)| {
                let mut password = state.password(id)?.clone();
                password.info.last_use = Some(last.clone());
                Some(Change::Password(id.clone(), Some(password)))
            });
            Ok((moved.chain(used).collect(), ()))
        })?;
        // Those that came in meanwhile wait for the next time.
        lock(&self.uses).retain(|id, last| uses.get(id) != Some(last));
        Ok(())
    }

    /// Ends every session and every journal. Nothing can be written afterwards.
    pub fn close(&self, now: Time) -> Result<()> {
        {
            let mut sessions = lock(&self.sessions);
            for (_, ending) in std::mem::take(&mut *sessions) {
                ending.send_replace(Some(Ended::Closed));
            }
        }
        let recorded = self.record(now);
        let accounts = self.open_accounts();
        let closed = accounts.iter().map(|account| account.ledger().close());
        // All of them, whatever becomes of one.
        let closed: Vec<_> = closed.chain([self.server.close()]).collect();
        closed.into_iter().fold(recorded, Result::and)
    }

    /// The accounts, for tests that look closer.
    #[cfg(test)]
    pub fn of(&self, id: AccountId) -> Arc<Account> {
        self.account(id).unwrap()
    }

    /// The server's journal, likewise.
    #[cfg(test)]
    pub fn server(&self) -> &Ledger<Directory> {
        &self.server
    }
}

/// That a journal can't be written. Why has been logged.
pub(crate) fn unwritten(whose: &Whose<'_>) -> impl FnOnce(Error) -> OpenError {
    let dir = whose.dir.clone();
    move |error| OpenError::io(dir)(std::io::Error::other(error))
}

/// A term higher than that of whoever wrote the server's journal last. It has to be known before
/// anything is written under it (UPG.2), and every holder writes here before anywhere else.
fn next_term(whose: &Whose<'_>) -> Result<u64, OpenError> {
    let last = hopmail_journal::read(&whose.place(), whose.keys, drop)?;
    Ok(last.term + 1)
}

fn addresses_free(state: &Directory, addresses: &[Address], but: AccountId) -> Result<()> {
    let mut owners = addresses.iter().filter_map(|a| state.owner(a));
    if owners.any(|owner| owner != but) {
        return Err(Error::AlreadyExists);
    }
    Ok(())
}

/// Ends the sessions of an app password. Those opened later have their own end.
fn end(sessions: &mut BTreeMap<String, Ending>, id: &str, why: Ended) {
    if let Some(ending) = sessions.remove(id) {
        ending.send_replace(Some(why));
    }
}
