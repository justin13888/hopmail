//! The relay's state database (`state.redb`): users, aliases, tokens, sessions and the spool
//! index. One file, ACID, fsynced on every commit.
//!
//! Aliases are keyed by an HMAC of the address under the directory key, which lives outside
//! `data_dir`, and rows don't hold the address: a copy of the database lists how many aliases
//! each user has and their states, but not what they are.
//!
//! Methods are synchronous and fast (a commit is one fsync). Async callers go through
//! [`Store::run`], which moves the call to the blocking pool.

use std::path::Path;
use std::sync::Arc;

use hopmail_core::hash::HashKey;
use hopmail_core::id::MessageId;
use hopmail_core::link::Seq;
use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::model::{
    AccountKey, Alias, Delegation, Millis, PendingLogin, Queued, Session, Token, User,
};

const USERS: TableDefinition<&str, &[u8]> = TableDefinition::new("users");
/// Directory key (see [`Store::key_of`]) → alias.
const ALIASES: TableDefinition<&str, &[u8]> = TableDefinition::new("aliases");
/// Alias id → directory key.
const ALIAS_IDS: TableDefinition<&str, &str> = TableDefinition::new("alias_ids");
/// Owner → how many [`Alias::chosen`] aliases they hold, deleted ones included. Kept by each
/// insert, so the limit check reads one row: an alias's owner and `chosen` never change, and its
/// row is never removed.
const CHOSEN: TableDefinition<&str, u64> = TableDefinition::new("chosen_counts");
/// Owner → the sequence number of the last change to their aliases: their JMAP `state`. One per
/// owner, so nobody's state shows how busy anyone else is. An owner without a row starts from
/// `META`'s `modseq`, the one counter every owner shared before.
const OWNER_SEQ: TableDefinition<&str, u64> = TableDefinition::new("owner_seq");
/// `(owner, delegate)` → [`Delegation`].
const DELEGATES: TableDefinition<(&str, &str), &[u8]> = TableDefinition::new("delegates");
const TOKENS: TableDefinition<&str, &[u8]> = TableDefinition::new("tokens");
/// `(user, key id)` → a history key, sealed to the user's account key (see [`crate::history`]).
const HISTORY_KEYS: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("history_keys");
/// `(user, seq)` → key id (8 bytes, big-endian), then a sealed history record.
const HISTORY: TableDefinition<(&str, u64), &[u8]> = TableDefinition::new("history");
/// User id → [`AccountKey`].
const ACCOUNT_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("account_keys");
const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
const LOGINS: TableDefinition<&str, &[u8]> = TableDefinition::new("logins");
const SPOOL: TableDefinition<u128, &[u8]> = TableDefinition::new("spool");
/// Ledger number → message id: the spool in arrival order, since ids are random.
const SPOOL_ORDER: TableDefinition<(u64, u64), u128> = TableDefinition::new("spool_order");
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
/// Ledger numbers voided and not yet acknowledged by the drain: `(epoch, n)`.
const VOIDS: TableDefinition<(u64, u64), ()> = TableDefinition::new("voids");

/// This code's `state.redb` schema version: 1 plus the number of `MIGRATIONS`.
pub const SCHEMA_VERSION: u64 = 1 + MIGRATIONS.len() as u64;

/// Migration `i` takes the database from version `i + 1` to `i + 2`. Append only.
const MIGRATIONS: &[fn(&redb::WriteTransaction, Migrating) -> Result<()>] =
    &[give_users_a_chosen_alias_limit, keep_older_relays_out];

/// What a migration may need from the config.
#[derive(Clone, Copy, Debug)]
struct Migrating {
    /// `relay.chosen_alias_limit`.
    chosen_alias_limit: u32,
}

/// 1 → 2: every user gets `relay.chosen_alias_limit` as their own limit, so
/// [`User::chosen_alias_limit`] is never missing. `CHOSEN` starts empty: no version 1 alias is
/// [`Alias::chosen`].
fn give_users_a_chosen_alias_limit(tx: &redb::WriteTransaction, m: Migrating) -> Result<()> {
    let mut users = tx.open_table(USERS)?;
    let rows: Vec<(String, serde_json::Value)> = users
        .iter()?
        .map(|r| {
            let (k, v) = r?;
            Ok((k.value().to_owned(), dec(v.value())?))
        })
        .collect::<Result<_>>()?;
    for (id, mut v) in rows {
        if let Some(o) = v.as_object_mut() {
            o.entry("chosen_alias_limit")
                .or_insert(m.chosen_alias_limit.into());
        }
        users.insert(id.as_str(), enc(&v)?.as_slice())?;
    }
    Ok(())
}

/// 2 → 3: nothing to change. An older relay would open the database and rewrite an alias without
/// the fields it doesn't know ([`Alias::extra_sealed_targets`], [`Alias::delegate_emails`]) on
/// its next message, losing inboxes for good; the version makes it refuse instead.
#[allow(clippy::unnecessary_wraps, reason = "a migration's signature")]
fn keep_older_relays_out(_: &redb::WriteTransaction, _: Migrating) -> Result<()> {
    Ok(())
}

/// Why a state operation failed.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The database failed.
    #[error("state database: {0}")]
    Db(String),
    /// A record didn't decode.
    #[error("state record: {0}")]
    Decode(#[from] serde_json::Error),
    /// The database is from a newer hopmail.
    #[error("{0}")]
    Schema(String),
    /// The directory key isn't the one the database was made with.
    #[error(
        "relay.directory_key_file isn't the key this state database was made with; every alias would be unknown"
    )]
    DirectoryKey,
    /// The blocking task panicked or was cancelled.
    #[error("state task: {0}")]
    Join(String),
}

macro_rules! db_err {
    ($($t:ty),*) => {$(
        impl From<$t> for StoreError {
            fn from(e: $t) -> Self {
                Self::Db(e.to_string())
            }
        }
    )*};
}
db_err!(
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

type Result<T> = std::result::Result<T, StoreError>;

/// A sealed history record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryRow {
    /// Sequence number, increasing.
    pub seq: u64,
    /// The id of the history key it's sealed with.
    pub key: u64,
    /// Nonce (24 bytes), then ciphertext.
    pub data: Vec<u8>,
}

/// What [`Store::put_account_key`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PutKey {
    /// Stored.
    Stored,
    /// No such user.
    NoUser,
    /// The user already has a key with a different public half.
    Different,
}

/// What [`Store::insert_alias_within`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// Stored.
    Yes,
    /// The address exists, in some state (deleted included).
    Taken,
    /// The owner already holds this many chosen aliases, their limit.
    OverLimit(u32),
    /// The delegate it was made by isn't one of the owner's any more.
    NotDelegate,
}

/// The open state database.
#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
    directory: Arc<HashKey>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Store")
    }
}

fn enc<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}

fn dec<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    Ok(serde_json::from_slice(b)?)
}

impl Store {
    /// [`Store::open_with`] with the default `relay.chosen_alias_limit`.
    pub fn open(path: &Path, directory: HashKey) -> Result<Self> {
        Self::open_with(
            path,
            directory,
            hopmail_core::config::DEFAULT_CHOSEN_ALIAS_LIMIT,
        )
    }

    /// Opens or creates `path`, and makes sure every table exists. `directory` keys the alias
    /// directory; with a different key every alias is unknown. `chosen_alias_limit` is what a
    /// migration gives users from before the limit existed.
    pub fn open_with(path: &Path, directory: HashKey, chosen_alias_limit: u32) -> Result<Self> {
        let migrating = Migrating { chosen_alias_limit };
        #[allow(clippy::cast_possible_truncation, reason = "32 MiB")]
        let db = redb::Builder::new()
            .set_cache_size(hopmail_core::memory::RELAY_DB_CACHE as usize)
            .create(path)?;
        let tx = db.begin_write()?;
        tx.open_table(USERS)?;
        tx.open_table(ALIASES)?;
        tx.open_table(ALIAS_IDS)?;
        tx.open_table(CHOSEN)?;
        tx.open_table(OWNER_SEQ)?;
        tx.open_table(DELEGATES)?;
        tx.open_table(TOKENS)?;
        tx.open_table(ACCOUNT_KEYS)?;
        tx.open_table(HISTORY_KEYS)?;
        tx.open_table(HISTORY)?;
        tx.open_table(SESSIONS)?;
        tx.open_table(LOGINS)?;
        tx.open_table(SPOOL)?;
        tx.open_table(SPOOL_ORDER)?;
        tx.open_table(META)?;
        tx.open_table(VOIDS)?;
        {
            let meta = tx.open_table(META)?;
            let stored = meta.get("schema_version")?.map(|v| v.value());
            let steps = hopmail_core::schema::steps(stored, SCHEMA_VERSION, "state.redb")
                .map_err(StoreError::Schema)?;
            drop(meta);
            for v in steps {
                let i = usize::try_from(v - 2).expect("small");
                MIGRATIONS[i](&tx, migrating)?;
                tracing::info!(version = v, "migrated state.redb");
            }
            tx.open_table(META)?
                .insert("schema_version", SCHEMA_VERSION)?;
        }
        {
            // A different directory key makes every alias unknown, so every message 550s: refuse
            // to start instead.
            let check = u64::from_str_radix(&directory.hash("directory-check", "")[..16], 16)
                .unwrap_or_default();
            let mut meta = tx.open_table(META)?;
            let stored = meta.get("directory_check")?.map(|v| v.value());
            match stored {
                Some(c) if c != check => return Err(StoreError::DirectoryKey),
                Some(_) => {}
                None => {
                    meta.insert("directory_check", check)?;
                }
            }
        }
        tx.commit()?;
        Ok(Self {
            db: Arc::new(db),
            directory: Arc::new(directory),
        })
    }

    /// The directory key of an address (case-insensitive).
    pub fn key_of(&self, email: &str) -> String {
        self.directory.hash("directory", email)
    }

    /// Runs `f` on the blocking pool.
    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let this = self.clone();
        tokio::task::spawn_blocking(move || f(&this))
            .await
            .map_err(|e| StoreError::Join(e.to_string()))?
    }

    // --- users ---------------------------------------------------------------------------------

    /// A user by id.
    pub fn user(&self, id: &str) -> Result<Option<User>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(USERS)?;
        t.get(id)?.map(|v| dec(v.value())).transpose()
    }

    /// Creates or replaces a user.
    pub fn put_user(&self, user: &User) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(USERS)?
            .insert(user.id.as_str(), enc(user)?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Every user.
    pub fn users(&self) -> Result<Vec<User>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(USERS)?;
        t.iter()?.map(|r| dec(r?.1.value())).collect()
    }

    /// Removes a user and their tokens. Their aliases are moved to `deleted`, so the addresses
    /// are never reissued.
    pub fn delete_user(&self, id: &str) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let existed = tx.open_table(USERS)?.remove(id)?.is_some();
        tx.open_table(ACCOUNT_KEYS)?.remove(id)?;
        for table in [HISTORY_KEYS, HISTORY] {
            let mut t = tx.open_table(table)?;
            let keys: Vec<u64> = t
                .range((id, 0)..=(id, u64::MAX))?
                .filter_map(std::result::Result::ok)
                .map(|(k, _)| k.value().1)
                .collect();
            for k in keys {
                t.remove((id, k))?;
            }
        }
        {
            let mut tokens = tx.open_table(TOKENS)?;
            let doomed: Vec<String> = tokens
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter(|(_, v)| dec::<Token>(v.value()).is_ok_and(|t| t.owner == id))
                .map(|(k, _)| k.value().to_owned())
                .collect();
            for k in doomed {
                tokens.remove(k.as_str())?;
            }
        }
        {
            let mut aliases = tx.open_table(ALIASES)?;
            let owned: Vec<(String, Alias)> = aliases
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter_map(|(k, v)| {
                    dec::<Alias>(v.value())
                        .ok()
                        .map(|a| (k.value().to_owned(), a))
                })
                .filter(|(_, a)| a.owner == id && a.state != crate::model::AliasState::Deleted)
                .collect();
            for (k, mut a) in owned {
                a.state = crate::model::AliasState::Deleted;
                a.modseq = bump_seq(&tx, id)?;
                aliases.insert(k.as_str(), enc(&a)?.as_slice())?;
            }
        }
        {
            let doomed: Vec<(String, String)> = tx
                .open_table(DELEGATES)?
                .iter()?
                .map(|r| {
                    let (k, _) = r?;
                    let (owner, delegate) = k.value();
                    Ok((owner.to_owned(), delegate.to_owned()))
                })
                .filter(|r: &Result<_>| r.as_ref().map_or(true, |(o, d)| o == id || d == id))
                .collect::<Result<_>>()?;
            for (owner, delegate) in doomed {
                end_delegation(&tx, &owner, &delegate)?;
            }
        }
        tx.commit()?;
        Ok(existed)
    }

    /// A user's account key.
    pub fn account_key(&self, user: &str) -> Result<Option<AccountKey>> {
        let tx = self.db.begin_read()?;
        tx.open_table(ACCOUNT_KEYS)?
            .get(user)?
            .map(|v| dec(v.value()))
            .transpose()
    }

    /// Stores a user's account key, and its public half on the user. A key with a different
    /// public half than the stored one is refused: what was sealed to the old one would be lost.
    pub fn put_account_key(&self, user: &str, key: &AccountKey) -> Result<PutKey> {
        let tx = self.db.begin_write()?;
        {
            let mut users = tx.open_table(USERS)?;
            let Some(mut u) = users
                .get(user)?
                .map(|v| dec::<User>(v.value()))
                .transpose()?
            else {
                return Ok(PutKey::NoUser);
            };
            let mut keys = tx.open_table(ACCOUNT_KEYS)?;
            let mut key = key.clone();
            if let Some(old) = keys
                .get(user)?
                .map(|v| dec::<AccountKey>(v.value()))
                .transpose()?
            {
                if old.public != key.public {
                    return Ok(PutKey::Different);
                }
                key.created_at = old.created_at;
            }
            keys.insert(user, enc(&key)?.as_slice())?;
            u.account_public = Some(key.public.clone());
            users.insert(user, enc(&u)?.as_slice())?;
        }
        tx.commit()?;
        Ok(PutKey::Stored)
    }

    // --- history -------------------------------------------------------------------------------

    /// Stores a sealed history key and returns its id. In the same commit it deletes all but the
    /// user's newest `keep` keys (this one included, and at least one), and the records sealed
    /// with the deleted keys.
    pub fn put_history_key(&self, user: &str, sealed: &[u8], keep: u32) -> Result<u64> {
        let tx = self.db.begin_write()?;
        let id = {
            let mut meta = tx.open_table(META)?;
            let id = meta.get("history_key")?.map_or(0, |v| v.value()) + 1;
            meta.insert("history_key", id)?;
            id
        };
        let oldest_kept = {
            let mut keys = tx.open_table(HISTORY_KEYS)?;
            keys.insert((user, id), sealed)?;
            let keep = usize::try_from(keep.max(1)).unwrap_or(usize::MAX);
            let doomed: Vec<u64> = keys
                .range((user, 0)..=(user, u64::MAX))?
                .rev()
                .skip(keep)
                .map(|r| r.map(|(k, _)| k.value().1))
                .collect::<std::result::Result<_, _>>()?;
            for k in &doomed {
                keys.remove((user, *k))?;
            }
            doomed.first().map(|newest_doomed| newest_doomed + 1)
        };
        if let Some(oldest_kept) = oldest_kept {
            // Key ids only grow, so a record's key is older than `oldest_kept` exactly when it
            // was deleted above.
            let mut t = tx.open_table(HISTORY)?;
            let mut doomed = Vec::new();
            for r in t.range((user, 0)..=(user, u64::MAX))? {
                let (k, v) = r?;
                let v = v.value();
                let key = v
                    .get(..8)
                    .map_or(0, |b| u64::from_be_bytes(b.try_into().expect("8 bytes")));
                if key < oldest_kept {
                    doomed.push(k.value().1);
                }
            }
            for seq in doomed {
                t.remove((user, seq))?;
            }
        }
        tx.commit()?;
        Ok(id)
    }

    /// A sealed history key.
    pub fn history_key(&self, user: &str, id: u64) -> Result<Option<Vec<u8>>> {
        let tx = self.db.begin_read()?;
        Ok(tx
            .open_table(HISTORY_KEYS)?
            .get((user, id))?
            .map(|v| v.value().to_vec()))
    }

    /// Appends a sealed record; returns its sequence number.
    pub fn append_history(&self, user: &str, key: u64, sealed: &[u8]) -> Result<u64> {
        let tx = self.db.begin_write()?;
        let seq = {
            let mut meta = tx.open_table(META)?;
            let seq = meta.get("history_seq")?.map_or(0, |v| v.value()) + 1;
            meta.insert("history_seq", seq)?;
            seq
        };
        let mut row = Vec::with_capacity(8 + sealed.len());
        row.extend_from_slice(&key.to_be_bytes());
        row.extend_from_slice(sealed);
        tx.open_table(HISTORY)?
            .insert((user, seq), row.as_slice())?;
        tx.commit()?;
        Ok(seq)
    }

    /// Up to `limit` of a user's records before `before` (all when `None`), oldest first.
    pub fn history(
        &self,
        user: &str,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<HistoryRow>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(HISTORY)?;
        let end = before.unwrap_or(u64::MAX);
        let mut out = Vec::new();
        for r in t.range((user, 0)..(user, end))?.rev().take(limit) {
            let (k, v) = r?;
            let v = v.value();
            if v.len() < 8 {
                continue;
            }
            let (key, data) = v.split_at(8);
            out.push(HistoryRow {
                seq: k.value().1,
                key: u64::from_be_bytes(key.try_into().expect("8 bytes")),
                data: data.to_vec(),
            });
        }
        out.reverse();
        Ok(out)
    }

    // --- aliases -------------------------------------------------------------------------------

    /// An alias by address (case-insensitive). The returned alias carries the address.
    pub fn alias(&self, email: &str) -> Result<Option<Alias>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(ALIASES)?;
        let a: Option<Alias> = t
            .get(self.key_of(email).as_str())?
            .map(|v| dec(v.value()))
            .transpose()?;
        Ok(a.map(|mut a| {
            a.email = email.to_ascii_lowercase();
            a
        }))
    }

    fn alias_key(tx: &redb::ReadTransaction, id: &str) -> Result<Option<String>> {
        Ok(tx
            .open_table(ALIAS_IDS)?
            .get(id)?
            .map(|v| v.value().to_owned()))
    }

    /// An alias by id. Its `email` is empty: the directory doesn't hold addresses.
    pub fn alias_by_id(&self, id: &str) -> Result<Option<Alias>> {
        let tx = self.db.begin_read()?;
        let Some(key) = Self::alias_key(&tx, id)? else {
            return Ok(None);
        };
        tx.open_table(ALIASES)?
            .get(key.as_str())?
            .map(|v| dec(v.value()))
            .transpose()
    }

    /// Inserts a new alias. Returns false (and changes nothing) if the address exists, in any
    /// state.
    pub fn insert_alias(&self, alias: &mut Alias) -> Result<bool> {
        Ok(self.insert_alias_within(alias, false, None)? == Inserted::Yes)
    }

    /// Inserts a new alias, refusing (and changing nothing) if the address exists in any state,
    /// or, with `limited`, if the alias is [`Alias::chosen`] and its owner already has
    /// [`User::chosen_alias_limit`] chosen aliases, deleted ones included. The count and the
    /// insert are one transaction, so concurrent creations can't pass the limit together. An
    /// owner with no user record has a limit of 0. With `delegate`, that user must be the owner's
    /// delegate in that same transaction, so nothing is made after the delegation has ended.
    pub fn insert_alias_within(
        &self,
        alias: &mut Alias,
        limited: bool,
        delegate: Option<&str>,
    ) -> Result<Inserted> {
        alias.email = alias.email.to_ascii_lowercase();
        let key = self.key_of(&alias.email);
        let tx = self.db.begin_write()?;
        if !may_act(&tx, &alias.owner, delegate)? {
            return Ok(Inserted::NotDelegate);
        }
        {
            let mut t = tx.open_table(ALIASES)?;
            if t.get(key.as_str())?.is_some() {
                return Ok(Inserted::Taken);
            }
            if alias.chosen {
                let mut chosen = tx.open_table(CHOSEN)?;
                let held = chosen.get(alias.owner.as_str())?.map_or(0, |v| v.value());
                if limited {
                    let limit = tx
                        .open_table(USERS)?
                        .get(alias.owner.as_str())?
                        .map(|v| dec::<User>(v.value()))
                        .transpose()?
                        .map_or(0, |u| u.chosen_alias_limit);
                    if held >= u64::from(limit) {
                        return Ok(Inserted::OverLimit(limit));
                    }
                }
                chosen.insert(alias.owner.as_str(), held + 1)?;
            }
            {
                // A delegation may have ended since the copies were sealed.
                let delegates = tx.open_table(DELEGATES)?;
                let owner = alias.owner.as_str();
                let mut ended = Vec::new();
                for d in alias.delegate_emails.keys() {
                    if delegates.get((owner, d.as_str()))?.is_none() {
                        ended.push(d.clone());
                    }
                }
                for d in ended {
                    alias.delegate_emails.remove(&d);
                }
            }
            let seq = bump_seq(&tx, &alias.owner)?;
            alias.modseq = seq;
            alias.created_seq = seq;
            t.insert(key.as_str(), enc(alias)?.as_slice())?;
            tx.open_table(ALIAS_IDS)?
                .insert(alias.id.as_str(), key.as_str())?;
        }
        tx.commit()?;
        Ok(Inserted::Yes)
    }

    /// How many chosen aliases each user holds, deleted ones included.
    pub fn chosen_counts(&self) -> Result<std::collections::HashMap<String, u64>> {
        let tx = self.db.begin_read()?;
        tx.open_table(CHOSEN)?
            .iter()?
            .map(|r| {
                let (k, v) = r?;
                Ok((k.value().to_owned(), v.value()))
            })
            .collect()
    }

    /// How many chosen aliases `owner` holds, deleted ones included.
    pub fn chosen_count(&self, owner: &str) -> Result<u64> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(CHOSEN)?.get(owner)?.map_or(0, |v| v.value()))
    }

    /// Sets a user's chosen-address limit. Returns the user, or `None` if there's no such user.
    pub fn set_chosen_alias_limit(&self, id: &str, limit: u32) -> Result<Option<User>> {
        let tx = self.db.begin_write()?;
        let user = {
            let mut users = tx.open_table(USERS)?;
            let Some(mut u) = users.get(id)?.map(|v| dec::<User>(v.value())).transpose()? else {
                return Ok(None);
            };
            u.chosen_alias_limit = limit;
            users.insert(id, enc(&u)?.as_slice())?;
            u
        };
        tx.commit()?;
        Ok(Some(user))
    }

    /// Applies `f` to the alias with this address and saves it with a new modseq. Returns the
    /// updated alias, or `None` if it doesn't exist. `f` returning false leaves it unchanged.
    pub fn update_alias(
        &self,
        email: &str,
        f: impl FnOnce(&mut Alias) -> bool,
    ) -> Result<Option<Alias>> {
        let r = self.update_alias_key(&self.key_of(email), None, f)?;
        Ok(r.map(|mut a| {
            a.email = email.to_ascii_lowercase();
            a
        }))
    }

    /// [`Store::update_alias`] by alias id. With `delegate`, also `None` when that user isn't the
    /// owner's delegate, checked in the same transaction as the change.
    pub fn update_alias_by_id(
        &self,
        id: &str,
        delegate: Option<&str>,
        f: impl FnOnce(&mut Alias) -> bool,
    ) -> Result<Option<Alias>> {
        let key = {
            let tx = self.db.begin_read()?;
            Self::alias_key(&tx, id)?
        };
        match key {
            Some(k) => self.update_alias_key(&k, delegate, f),
            None => Ok(None),
        }
    }

    fn update_alias_key(
        &self,
        key: &str,
        delegate: Option<&str>,
        f: impl FnOnce(&mut Alias) -> bool,
    ) -> Result<Option<Alias>> {
        let tx = self.db.begin_write()?;
        let updated = {
            let mut t = tx.open_table(ALIASES)?;
            let Some(mut a) = t.get(key)?.map(|v| dec::<Alias>(v.value())).transpose()? else {
                return Ok(None);
            };
            if !may_act(&tx, &a.owner, delegate)? {
                return Ok(None);
            }
            if !f(&mut a) {
                return Ok(Some(a));
            }
            a.modseq = bump_seq(&tx, &a.owner)?;
            t.insert(key, enc(&a)?.as_slice())?;
            a
        };
        tx.commit()?;
        Ok(Some(updated))
    }

    /// Aliases, optionally only one owner's.
    pub fn aliases(&self, owner: Option<&str>) -> Result<Vec<Alias>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(ALIASES)?;
        let mut out = Vec::new();
        for r in t.iter()? {
            let a: Alias = dec(r?.1.value())?;
            if owner.is_none_or(|o| o == a.owner) {
                out.push(a);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(out)
    }

    /// The sequence number of the last change to `owner`'s aliases: the JMAP `state` string.
    pub fn modseq(&self, owner: &str) -> Result<u64> {
        let tx = self.db.begin_read()?;
        if let Some(v) = tx.open_table(OWNER_SEQ)?.get(owner)? {
            return Ok(v.value());
        }
        Ok(tx.open_table(META)?.get("modseq")?.map_or(0, |v| v.value()))
    }

    // --- delegates -----------------------------------------------------------------------------

    /// Lets `d.delegate` manage `d.owner`'s aliases. False, changing nothing, if either user
    /// doesn't exist, or they're the same one. A delegation that exists stays as it was.
    pub fn put_delegation(&self, d: &Delegation) -> Result<bool> {
        let tx = self.db.begin_write()?;
        {
            let users = tx.open_table(USERS)?;
            if d.owner == d.delegate
                || users.get(d.owner.as_str())?.is_none()
                || users.get(d.delegate.as_str())?.is_none()
            {
                return Ok(false);
            }
            let mut t = tx.open_table(DELEGATES)?;
            let key = (d.owner.as_str(), d.delegate.as_str());
            if t.get(key)?.is_none() {
                t.insert(key, enc(d)?.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// Ends a delegation, and deletes the delegate's copies of the owner's addresses. False if
    /// there was none.
    pub fn delete_delegation(&self, owner: &str, delegate: &str) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let existed = end_delegation(&tx, owner, delegate)?;
        tx.commit()?;
        Ok(existed)
    }

    /// Every delegation.
    pub fn delegations(&self) -> Result<Vec<Delegation>> {
        let tx = self.db.begin_read()?;
        tx.open_table(DELEGATES)?
            .iter()?
            .map(|r| dec(r?.1.value()))
            .collect()
    }

    /// Moves `pending` aliases created before `before` to `deleted`. Returns how many.
    pub fn expire_pending(&self, before: Millis) -> Result<usize> {
        let tx = self.db.begin_write()?;
        let n = {
            let mut t = tx.open_table(ALIASES)?;
            let stale: Vec<(String, Alias)> = t
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter_map(|(k, v)| {
                    dec::<Alias>(v.value())
                        .ok()
                        .map(|a| (k.value().to_owned(), a))
                })
                .filter(|(_, a)| {
                    a.state == crate::model::AliasState::Pending && a.created_at < before
                })
                .collect();
            for (k, mut a) in stale.iter().cloned() {
                a.state = crate::model::AliasState::Deleted;
                a.modseq = bump_seq(&tx, &a.owner)?;
                t.insert(k.as_str(), enc(&a)?.as_slice())?;
            }
            stale.len()
        };
        tx.commit()?;
        Ok(n)
    }

    // --- tokens --------------------------------------------------------------------------------

    /// Stores a token under its digest.
    pub fn put_token(&self, digest: &str, token: &Token) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(TOKENS)?
            .insert(digest, enc(token)?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Records that a token was used. Does nothing if it's been revoked since it was read, so a
    /// revocation is never undone.
    pub fn touch_token(&self, digest: &str, now: Millis) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(TOKENS)?;
            let Some(mut token) = t
                .get(digest)?
                .map(|v| dec::<Token>(v.value()))
                .transpose()?
            else {
                return Ok(());
            };
            token.last_used_at = Some(now);
            t.insert(digest, enc(&token)?.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// A token by digest.
    pub fn token(&self, digest: &str) -> Result<Option<Token>> {
        let tx = self.db.begin_read()?;
        tx.open_table(TOKENS)?
            .get(digest)?
            .map(|v| dec(v.value()))
            .transpose()
    }

    /// Tokens, optionally only one owner's.
    pub fn tokens(&self, owner: Option<&str>) -> Result<Vec<Token>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(TOKENS)?;
        let mut out = Vec::new();
        for r in t.iter()? {
            let tok: Token = dec(r?.1.value())?;
            if owner.is_none_or(|o| o == tok.owner) {
                out.push(tok);
            }
        }
        out.sort_by_key(|t| t.created_at);
        Ok(out)
    }

    /// Revokes a token by its public id, if `owner` (when given) owns it.
    pub fn revoke_token(&self, id: &str, owner: Option<&str>) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let found = {
            let mut t = tx.open_table(TOKENS)?;
            let key = t
                .iter()?
                .filter_map(std::result::Result::ok)
                .find(|(_, v)| {
                    dec::<Token>(v.value())
                        .is_ok_and(|tok| tok.id == id && owner.is_none_or(|o| o == tok.owner))
                })
                .map(|(k, _)| k.value().to_owned());
            match key {
                Some(k) => t.remove(k.as_str())?.is_some(),
                None => false,
            }
        };
        tx.commit()?;
        Ok(found)
    }

    // --- sessions and sign-ins -----------------------------------------------------------------

    /// Stores a session under its digest.
    pub fn put_session(&self, digest: &str, s: &Session) -> Result<()> {
        put(&self.db, SESSIONS, digest, s)
    }

    /// A session by digest.
    pub fn session(&self, digest: &str) -> Result<Option<Session>> {
        get(&self.db, SESSIONS, digest)
    }

    /// Ends a session.
    pub fn delete_session(&self, digest: &str) -> Result<()> {
        del(&self.db, SESSIONS, digest)
    }

    /// Stores a sign-in in progress under its `state`.
    pub fn put_login(&self, state: &str, l: &PendingLogin) -> Result<()> {
        put(&self.db, LOGINS, state, l)
    }

    /// Takes (reads and deletes) a sign-in in progress.
    pub fn take_login(&self, state: &str) -> Result<Option<PendingLogin>> {
        let tx = self.db.begin_write()?;
        let v = tx
            .open_table(LOGINS)?
            .remove(state)?
            .map(|v| dec(v.value()))
            .transpose()?;
        tx.commit()?;
        Ok(v)
    }

    /// Drops expired sessions and sign-ins.
    pub fn purge_expired(&self, now: Millis) -> Result<usize> {
        let tx = self.db.begin_write()?;
        let mut n = 0;
        {
            let mut t = tx.open_table(SESSIONS)?;
            let dead: Vec<String> = t
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter(|(_, v)| dec::<Session>(v.value()).map_or(true, |s| s.expires_at < now))
                .map(|(k, _)| k.value().to_owned())
                .collect();
            for k in &dead {
                t.remove(k.as_str())?;
            }
            n += dead.len();
        }
        {
            let mut t = tx.open_table(LOGINS)?;
            let dead: Vec<String> = t
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter(|(_, v)| {
                    dec::<PendingLogin>(v.value()).map_or(true, |s| s.expires_at < now)
                })
                .map(|(k, _)| k.value().to_owned())
                .collect();
            for k in &dead {
                t.remove(k.as_str())?;
            }
            n += dead.len();
        }
        tx.commit()?;
        Ok(n)
    }

    // --- fields sealed for the drain -----------------------------------------------------------

    /// A fingerprint of the `seal.recipients` every stored target and note is sealed to, once
    /// the relay has seen them all sealed to one set. `None` in a database that never recorded
    /// one.
    pub fn sealed_to(&self) -> Result<Option<u64>> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(META)?.get("sealed_to")?.map(|v| v.value()))
    }

    /// Records that every stored target and note is sealed to the set `fingerprint` names.
    pub fn set_sealed_to(&self, fingerprint: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(META)?.insert("sealed_to", fingerprint)?;
        tx.commit()?;
        Ok(())
    }

    /// Every distinct field sealed for the drain: users' and aliases' targets, and alias notes,
    /// deleted aliases included.
    pub fn sealed_fields(&self) -> Result<Vec<String>> {
        let tx = self.db.begin_read()?;
        let mut out = std::collections::BTreeSet::new();
        for r in tx.open_table(USERS)?.iter()? {
            let u: User = dec(r?.1.value())?;
            out.extend(u.sealed_target);
        }
        for r in tx.open_table(ALIASES)?.iter()? {
            let a: Alias = dec(r?.1.value())?;
            out.extend(a.sealed_target);
            out.extend(a.extra_sealed_targets);
            out.extend(a.sealed_note);
        }
        Ok(out.into_iter().collect())
    }

    /// Replaces each sealed field that still holds a key of `resealed` with its value, in one
    /// transaction. A field changed since it was read keeps its newer value. The alias
    /// modification sequence doesn't move: what the field says is unchanged. Returns how many
    /// fields were replaced.
    pub fn replace_sealed(
        &self,
        resealed: &std::collections::HashMap<String, String>,
    ) -> Result<usize> {
        let swap_one = |f: &mut String| -> bool {
            match resealed.get(f) {
                Some(new) => {
                    f.clone_from(new);
                    true
                }
                None => false,
            }
        };
        let swap = |f: &mut Option<String>| f.as_mut().is_some_and(swap_one);
        let tx = self.db.begin_write()?;
        let mut replaced = 0;
        {
            let mut t = tx.open_table(USERS)?;
            let mut changed = Vec::new();
            for r in t.iter()? {
                let (k, v) = r?;
                let mut u: User = dec(v.value())?;
                if swap(&mut u.sealed_target) {
                    changed.push((k.value().to_owned(), enc(&u)?));
                }
            }
            replaced += changed.len();
            for (k, v) in changed {
                t.insert(k.as_str(), v.as_slice())?;
            }
        }
        {
            let mut t = tx.open_table(ALIASES)?;
            let mut changed = Vec::new();
            for r in t.iter()? {
                let (k, v) = r?;
                let mut a: Alias = dec(v.value())?;
                let target = swap(&mut a.sealed_target);
                let note = swap(&mut a.sealed_note);
                let extra = a
                    .extra_sealed_targets
                    .iter_mut()
                    .map(swap_one)
                    .filter(|swapped| *swapped)
                    .count();
                let fields = usize::from(target) + usize::from(note) + extra;
                if fields > 0 {
                    replaced += fields;
                    changed.push((k.value().to_owned(), enc(&a)?));
                }
            }
            for (k, v) in changed {
                t.insert(k.as_str(), v.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(replaced)
    }

    // --- ledger --------------------------------------------------------------------------------

    /// Starts a new epoch: above the last one, and at least the current Unix time in seconds, so
    /// epochs keep rising even if this database is replaced.
    pub fn next_epoch(&self, now_secs: u64) -> Result<u64> {
        let tx = self.db.begin_write()?;
        let epoch = {
            let mut t = tx.open_table(META)?;
            let last = t.get("epoch")?.map_or(0, |v| v.value());
            let epoch = (last + 1).max(now_secs);
            t.insert("epoch", epoch)?;
            epoch
        };
        tx.commit()?;
        Ok(epoch)
    }

    /// Records a voided ledger number.
    pub fn put_void(&self, s: Seq) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(VOIDS)?.insert((s.epoch, s.n), ())?;
        tx.commit()?;
        Ok(())
    }

    /// Voided numbers not yet acknowledged.
    pub fn voids(&self) -> Result<Vec<Seq>> {
        let tx = self.db.begin_read()?;
        tx.open_table(VOIDS)?
            .iter()?
            .map(|r| {
                let (k, _) = r?;
                let (epoch, n) = k.value();
                Ok(Seq { epoch, n })
            })
            .collect()
    }

    /// Forgets voided numbers the drain acknowledged.
    pub fn remove_voids(&self, seqs: &[Seq]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(VOIDS)?;
            for s in seqs {
                t.remove((s.epoch, s.n))?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    // --- spool index ---------------------------------------------------------------------------

    /// Indexes a message whose sealed file is already durable. After this commits, the queue
    /// may answer 250.
    pub fn insert_queued(&self, id: MessageId, q: &Queued) -> Result<()> {
        let tx = self.db.begin_write()?;
        let key = u128::from_be_bytes(id.to_bytes());
        tx.open_table(SPOOL)?.insert(key, enc(q)?.as_slice())?;
        tx.open_table(SPOOL_ORDER)?.insert(order_key(id, q), key)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a message from the index.
    pub fn remove_queued(&self, id: MessageId) -> Result<Option<Queued>> {
        let tx = self.db.begin_write()?;
        let v: Option<Queued> = tx
            .open_table(SPOOL)?
            .remove(u128::from_be_bytes(id.to_bytes()))?
            .map(|v| dec(v.value()))
            .transpose()?;
        if let Some(q) = &v {
            tx.open_table(SPOOL_ORDER)?.remove(order_key(id, q))?;
        }
        tx.commit()?;
        Ok(v)
    }

    /// One indexed message.
    pub fn queued(&self, id: MessageId) -> Result<Option<Queued>> {
        let tx = self.db.begin_read()?;
        tx.open_table(SPOOL)?
            .get(u128::from_be_bytes(id.to_bytes()))?
            .map(|v| dec(v.value()))
            .transpose()
    }

    /// Every indexed message, oldest first.
    pub fn all_queued(&self) -> Result<Vec<(MessageId, Queued)>> {
        let tx = self.db.begin_read()?;
        let order = tx.open_table(SPOOL_ORDER)?;
        let t = tx.open_table(SPOOL)?;
        let mut out = Vec::new();
        for r in order.iter()? {
            let (_, k) = r?;
            let k = k.value();
            if let Some(v) = t.get(k)? {
                out.push((MessageId::from_bytes(k.to_be_bytes()), dec(v.value())?));
            }
        }
        Ok(out)
    }

    /// Leases up to `n` messages that aren't leased (or whose lease expired), oldest first.
    pub fn lease(
        &self,
        n: usize,
        now: Millis,
        ttl_ms: i64,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<(MessageId, Queued)>> {
        let tx = self.db.begin_write()?;
        let mut out = Vec::new();
        {
            let mut t = tx.open_table(SPOOL)?;
            let order = tx.open_table(SPOOL_ORDER)?;
            let mut candidates: Vec<(u128, Queued)> = Vec::new();
            for r in order.iter()? {
                if candidates.len() >= n {
                    break;
                }
                let k = r?.1.value();
                let Some(q) = t.get(k)?.and_then(|v| dec::<Queued>(v.value()).ok()) else {
                    continue;
                };
                if q.lease.as_ref().is_none_or(|l| l.expires_at <= now) {
                    candidates.push((k, q));
                }
            }
            for (k, mut q) in candidates {
                q.lease = Some(crate::model::Lease {
                    id: new_id(),
                    expires_at: now + ttl_ms,
                });
                q.attempts += 1;
                t.insert(k, enc(&q)?.as_slice())?;
                out.push((MessageId::from_bytes(k.to_be_bytes()), q));
            }
        }
        tx.commit()?;
        Ok(out)
    }

    /// Clears every lease, e.g. at startup when no offer can be in flight.
    pub fn release_all(&self) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(SPOOL)?;
            let leased: Vec<(u128, Queued)> = t
                .iter()?
                .filter_map(std::result::Result::ok)
                .filter_map(|(k, v)| dec::<Queued>(v.value()).ok().map(|q| (k.value(), q)))
                .filter(|(_, q)| q.lease.is_some())
                .collect();
            for (k, mut q) in leased {
                q.lease = None;
                t.insert(k, enc(&q)?.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Holds a leased message back until `until`, e.g. after the drain couldn't deliver it.
    pub fn defer(&self, id: MessageId, until: Millis) -> Result<bool> {
        self.set_lease(id, |q| {
            if let Some(l) = q.lease.as_mut() {
                l.expires_at = until;
            }
        })
    }

    /// Clears a lease so the message is offered again now.
    pub fn release(&self, id: MessageId) -> Result<bool> {
        self.set_lease(id, |q| q.lease = None)
    }

    fn set_lease(&self, id: MessageId, f: impl FnOnce(&mut Queued)) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let found = {
            let mut t = tx.open_table(SPOOL)?;
            let key = u128::from_be_bytes(id.to_bytes());
            let q = t.get(key)?.map(|v| dec::<Queued>(v.value())).transpose()?;
            match q {
                Some(mut q) => {
                    f(&mut q);
                    t.insert(key, enc(&q)?.as_slice())?;
                    true
                }
                None => false,
            }
        };
        tx.commit()?;
        Ok(found)
    }
}

/// Where a message sits in [`SPOOL_ORDER`]: its ledger number.
fn order_key(id: MessageId, q: &Queued) -> (u64, u64) {
    q.seq.map_or_else(
        || {
            let b = id.to_bytes();
            (
                0,
                u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            )
        },
        |s| (s.epoch, s.n),
    )
}

/// The next sequence number for a change to one of `owner`'s aliases, recorded as their state.
fn bump_seq(tx: &redb::WriteTransaction, owner: &str) -> Result<u64> {
    let shared = tx.open_table(META)?.get("modseq")?.map_or(0, |v| v.value());
    let mut t = tx.open_table(OWNER_SEQ)?;
    let seq = t.get(owner)?.map_or(shared, |v| v.value()) + 1;
    t.insert(owner, seq)?;
    Ok(seq)
}

/// Whether a change to `owner`'s aliases may go ahead: always for the owner (`delegate` is
/// `None`), and for a delegate while the delegation stands.
fn may_act(tx: &redb::WriteTransaction, owner: &str, delegate: Option<&str>) -> Result<bool> {
    Ok(match delegate {
        None => true,
        Some(d) => tx.open_table(DELEGATES)?.get((owner, d))?.is_some(),
    })
}

/// Removes a delegation and the delegate's copies of the owner's addresses. The owner sees no
/// change to the aliases themselves, so their state doesn't move.
fn end_delegation(tx: &redb::WriteTransaction, owner: &str, delegate: &str) -> Result<bool> {
    let existed = tx
        .open_table(DELEGATES)?
        .remove((owner, delegate))?
        .is_some();
    let mut t = tx.open_table(ALIASES)?;
    let mut changed = Vec::new();
    for r in t.iter()? {
        let (k, v) = r?;
        let mut a: Alias = dec(v.value())?;
        if a.owner == owner && a.delegate_emails.remove(delegate).is_some() {
            changed.push((k.value().to_owned(), enc(&a)?));
        }
    }
    for (k, v) in changed {
        t.insert(k.as_str(), v.as_slice())?;
    }
    Ok(existed)
}

fn put<T: Serialize>(
    db: &Database,
    table: TableDefinition<&str, &[u8]>,
    k: &str,
    v: &T,
) -> Result<()> {
    let tx = db.begin_write()?;
    tx.open_table(table)?.insert(k, enc(v)?.as_slice())?;
    tx.commit()?;
    Ok(())
}

fn get<T: DeserializeOwned>(
    db: &Database,
    table: TableDefinition<&str, &[u8]>,
    k: &str,
) -> Result<Option<T>> {
    let tx = db.begin_read()?;
    tx.open_table(table)?
        .get(k)?
        .map(|v| dec(v.value()))
        .transpose()
}

fn del(db: &Database, table: TableDefinition<&str, &[u8]>, k: &str) -> Result<()> {
    let tx = db.begin_write()?;
    tx.open_table(table)?.remove(k)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AliasState, now_ms};

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("state.redb"), HashKey::generate()).unwrap();
        (dir, s)
    }

    pub(crate) fn alias(email: &str, owner: &str) -> Alias {
        Alias {
            id: ulid::Ulid::generate().to_string(),
            email: email.into(),
            sealed_email: None,
            delegate_emails: std::collections::BTreeMap::new(),
            owner: owner.into(),
            class: "direct".into(),
            state: AliasState::Pending,
            created_at: now_ms(),
            created_by: "cli".into(),
            chosen: false,
            last_message_at: None,
            expires_at: None,
            max_messages: None,
            message_count: 0,
            rate: None,
            sealed_target: None,
            extra_sealed_targets: Vec::new(),
            sealed_note: None,
            modseq: 0,
            created_seq: 0,
        }
    }

    #[test]
    fn aliases_are_unique_case_insensitive_and_versioned() {
        let (_d, s) = store();
        let mut a = alias("Quiet-Otter@Example.org", "local:me");
        assert!(s.insert_alias(&mut a).unwrap());
        assert!(
            !s.insert_alias(&mut alias("quiet-otter@example.org", "local:you"))
                .unwrap()
        );
        assert_eq!(
            s.alias("QUIET-otter@example.org").unwrap().unwrap().id,
            a.id
        );
        // By id, the address isn't known: the directory doesn't hold it.
        assert_eq!(s.alias_by_id(&a.id).unwrap().unwrap().email, "");
        let before = s.modseq("local:me").unwrap();
        let u = s
            .update_alias(&a.email, |a| {
                a.state = AliasState::Enabled;
                true
            })
            .unwrap()
            .unwrap();
        assert_eq!(u.modseq, before + 1);
        assert_eq!(s.modseq("local:me").unwrap(), before + 1);
    }

    #[test]
    fn sealed_fields_are_replaced_only_while_unchanged() {
        let (_d, s) = store();
        assert_eq!(s.sealed_to().unwrap(), None);
        s.set_sealed_to(7).unwrap();
        assert_eq!(s.sealed_to().unwrap(), Some(7));
        s.put_user(&User {
            id: "local:me".into(),
            name: "me".into(),
            sealed_target: Some("user-old".into()),
            account_public: None,
            admin: false,
            chosen_alias_limit: 10,
            created_at: now_ms(),
        })
        .unwrap();
        let mut a = alias("quiet-otter@example.org", "local:me");
        a.sealed_target = Some("target-old".into());
        a.sealed_note = Some("note-old".into());
        assert!(s.insert_alias(&mut a).unwrap());
        assert_eq!(
            s.sealed_fields().unwrap(),
            ["note-old", "target-old", "user-old"]
        );
        // The note changes after it was read: its newer value stays.
        s.update_alias(&a.email, |a| {
            a.sealed_note = Some("note-newer".into());
            true
        })
        .unwrap();
        let before = s.modseq("local:me").unwrap();
        let map = [
            ("user-old", "user-new"),
            ("target-old", "target-new"),
            ("note-old", "note-new"),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .into();
        assert_eq!(s.replace_sealed(&map).unwrap(), 2);
        let got = s.alias_by_id(&a.id).unwrap().unwrap();
        assert_eq!(got.sealed_target.as_deref(), Some("target-new"));
        assert_eq!(got.sealed_note.as_deref(), Some("note-newer"));
        assert_eq!(
            s.user("local:me")
                .unwrap()
                .unwrap()
                .sealed_target
                .as_deref(),
            Some("user-new")
        );
        assert_eq!(
            s.modseq("local:me").unwrap(),
            before,
            "re-sealing isn't a change"
        );
    }

    #[test]
    fn a_database_from_a_newer_hopmail_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let key = HashKey::generate();
        {
            let s = Store::open(&path, HashKey::from_hex(&key.to_hex()).unwrap()).unwrap();
            let tx = s.db.begin_write().unwrap();
            tx.open_table(META)
                .unwrap()
                .insert("schema_version", SCHEMA_VERSION + 1)
                .unwrap();
            tx.commit().unwrap();
        }
        assert!(matches!(
            Store::open(&path, key),
            Err(StoreError::Schema(_))
        ));
    }

    #[test]
    fn users_from_version_1_get_the_configured_chosen_alias_limit_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let key = HashKey::generate();
        let reopen = |limit| {
            Store::open_with(&path, HashKey::from_hex(&key.to_hex()).unwrap(), limit).unwrap()
        };
        {
            // A version 1 database: users as 0.1 wrote them, without a limit.
            let s = reopen(99);
            let tx = s.db.begin_write().unwrap();
            {
                let mut users = tx.open_table(USERS).unwrap();
                let old = r#"{"id":"local:me","name":"me","admin":false,"created_at":5}"#;
                users.insert("local:me", old.as_bytes()).unwrap();
            }
            tx.open_table(META)
                .unwrap()
                .insert("schema_version", 1)
                .unwrap();
            tx.commit().unwrap();
        }
        let s = reopen(7);
        let me = s.user("local:me").unwrap().unwrap();
        assert_eq!((me.chosen_alias_limit, me.created_at), (7, 5));
        let version = {
            let tx = s.db.begin_read().unwrap();
            let meta = tx.open_table(META).unwrap();
            meta.get("schema_version").unwrap().map(|v| v.value())
        };
        assert_eq!(version, Some(SCHEMA_VERSION));
        drop(s);
        // Once: a later start with another default leaves it.
        assert_eq!(
            reopen(3)
                .user("local:me")
                .unwrap()
                .unwrap()
                .chosen_alias_limit,
            7
        );
    }

    #[test]
    fn the_database_holds_no_address_and_needs_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.redb");
        let key = HashKey::generate();
        {
            let s = Store::open(&path, HashKey::from_hex(&key.to_hex()).unwrap()).unwrap();
            s.insert_alias(&mut alias("secret-otter@example.org", "local:me"))
                .unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        assert!(
            !raw.windows(12).any(|w| w == b"secret-otter"),
            "the address is on disk"
        );
        assert!(matches!(
            Store::open(&path, HashKey::generate()),
            Err(StoreError::DirectoryKey)
        ));
        let s = Store::open(&path, key).unwrap();
        assert!(s.alias("secret-otter@example.org").unwrap().is_some());
    }

    #[test]
    fn pending_expiry_and_user_deletion_keep_addresses_reserved() {
        let (_d, s) = store();
        let mut old = alias("old@example.org", "local:me");
        old.created_at = 0;
        s.insert_alias(&mut old).unwrap();
        s.insert_alias(&mut alias("new@example.org", "local:me"))
            .unwrap();
        assert_eq!(s.expire_pending(1_000).unwrap(), 1);
        assert_eq!(
            s.alias("old@example.org").unwrap().unwrap().state,
            AliasState::Deleted
        );
        s.delete_user("local:me").unwrap();
        assert!(
            s.aliases(Some("local:me"))
                .unwrap()
                .iter()
                .all(|a| a.state == AliasState::Deleted)
        );
    }

    fn n_seq(id: MessageId, ids: &[MessageId]) -> u64 {
        ids.iter().position(|i| *i == id).unwrap() as u64 + 1
    }

    #[test]
    fn leases_expire_and_release() {
        let (_d, s) = store();
        let ids: Vec<_> = (0..3).map(|_| MessageId::new()).collect();
        for id in &ids {
            let q = Queued {
                seq: Some(Seq {
                    epoch: 1,
                    n: n_seq(*id, &ids),
                }),
                size: 10,
                arrived_at: 0,
                lease: None,
                attempts: 0,
            };
            s.insert_queued(*id, &q).unwrap();
        }
        let mut n = 0;
        let got = s
            .lease(2, 1_000, 500, || {
                n += 1;
                format!("l{n}")
            })
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, ids[0]);
        // Only the unleased one is offered while the leases live.
        assert_eq!(s.lease(5, 1_200, 500, || "x".into()).unwrap().len(), 1);
        // Deferring holds one back past the other's expiry.
        assert!(s.defer(ids[1], 5_000).unwrap());
        assert_eq!(s.lease(5, 1_600, 500, || "y".into()).unwrap().len(), 1);
        assert_eq!(s.lease(5, 5_000, 500, || "z".into()).unwrap().len(), 3);
        assert!(s.release(ids[0]).unwrap());
        assert!(s.remove_queued(ids[0]).unwrap().is_some());
        assert_eq!(s.all_queued().unwrap().len(), 2);
    }

    #[test]
    fn tokens_revoke_only_for_owner() {
        let (_d, s) = store();
        let t = Token {
            id: "t1".into(),
            owner: "local:me".into(),
            scope: crate::model::Scope::Create,
            name: "bw".into(),
            created_at: 0,
            last_used_at: None,
        };
        s.put_token("digest", &t).unwrap();
        assert!(!s.revoke_token("t1", Some("local:you")).unwrap());
        assert!(s.revoke_token("t1", Some("local:me")).unwrap());
        assert!(s.token("digest").unwrap().is_none());
    }

    #[test]
    fn a_new_history_key_drops_all_but_the_newest() {
        let (_d, s) = store();
        let mut ids = Vec::new();
        for day in 0..4u8 {
            let k = s.put_history_key("local:me", &[day], 2).unwrap();
            s.append_history("local:me", k, &[day, 1]).unwrap();
            s.append_history("local:me", k, &[day, 2]).unwrap();
            ids.push(k);
        }
        let other = s.put_history_key("local:you", b"y", 2).unwrap();
        s.append_history("local:you", other, b"yy").unwrap();
        // A fifth key for me leaves my two newest and someone else's alone.
        let k = s.put_history_key("local:me", b"5", 2).unwrap();

        assert!(s.history_key("local:me", ids[2]).unwrap().is_none());
        assert!(s.history_key("local:me", ids[3]).unwrap().is_some());
        assert!(s.history_key("local:me", k).unwrap().is_some());
        let left: Vec<u64> = s
            .history("local:me", None, 100)
            .unwrap()
            .iter()
            .map(|r| r.key)
            .collect();
        assert_eq!(left, [ids[3], ids[3]]);
        assert_eq!(s.history("local:you", None, 100).unwrap().len(), 1);
        assert!(s.history_key("local:you", other).unwrap().is_some());

        // Zero keeps the newest key, since it's the one being written with.
        let k = s.put_history_key("local:me", b"6", 0).unwrap();
        assert_eq!(s.history("local:me", None, 100).unwrap(), []);
        assert!(s.history_key("local:me", k).unwrap().is_some());
    }
}
