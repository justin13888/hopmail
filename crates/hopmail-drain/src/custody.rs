//! Custody: the messages the drain has taken from the relay and not yet delivered, still sealed.
//!
//! A message is in custody once its sealed file is fsynced (file, then directory) and its row
//! committed in `custody.redb`. Only then does the drain answer `durable`, and only then does the
//! relay delete its copy. It's opened only to deliver, and deleted once every recipient has it.
//!
//! Which recipients already have it is recorded as each one succeeds, so a restart mid-message
//! doesn't deliver to them again.
//!
//! At startup: an unfinished receive (in `tmp/`) is deleted, since the relay never heard
//! `durable` and offers it again; a file without a row is deleted for the same reason; a row
//! without a file is a lost message, logged as an error of kind `lost` and dropped.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hopmail_core::link::{Seq, Status};
use hopmail_core::telemetry::kind;

use crate::ledger::{self, Gaps};
use redb::{Database, ReadableDatabase as _, ReadableTable as _, TableDefinition};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;
use tokio::io::AsyncWriteExt as _;

/// Message id → [`Entry`] (JSON).
const MESSAGES: TableDefinition<&str, &[u8]> = TableDefinition::new("messages");
/// `id` + `/` + hex SHA-256 of a recipient → nothing: recipients already delivered.
const DONE: TableDefinition<&str, ()> = TableDefinition::new("done");
/// `schema_version`.
const META: TableDefinition<&str, u64> = TableDefinition::new("meta");

/// This code's `custody.redb` schema version: 1 plus the number of `MIGRATIONS`.
pub const SCHEMA_VERSION: u64 = 1 + MIGRATIONS.len() as u64;

/// Migration `i` takes the database from version `i + 1` to `i + 2`. Append only.
const MIGRATIONS: &[fn(&redb::WriteTransaction) -> Result<()>] = &[];

/// Milliseconds since the Unix epoch.
pub type Millis = i64;

/// The current time in [`Millis`].
#[must_use]
pub fn now_ms() -> Millis {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Where a message in custody stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// Waiting for its next attempt.
    #[default]
    Pending,
    /// Downstream refused it permanently; retried rarely, and alerted on.
    Refused,
    /// It couldn't be opened; retried rarely (a key may be added), and alerted on.
    Unopenable,
}

/// One message's row.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    /// Sealed size in bytes.
    pub size: u64,
    /// When the drain took custody.
    pub received_at: Millis,
    /// Delivery attempts so far.
    pub attempts: u32,
    /// Not before this.
    pub next_attempt: Millis,
    /// See [`State`].
    pub state: State,
}

/// Why custody failed.
#[derive(Debug, thiserror::Error)]
pub enum CustodyError {
    /// Filesystem trouble.
    #[error("custody I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Database trouble.
    #[error("custody database: {0}")]
    Db(String),
    /// A row didn't decode.
    #[error("custody record: {0}")]
    Decode(#[from] serde_json::Error),
    /// The id isn't one the relay would make.
    #[error("bad message id `{0}`")]
    BadId(String),
}

macro_rules! db_err {
    ($($t:ty),*) => {$(
        impl From<$t> for CustodyError {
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

type Result<T> = std::result::Result<T, CustodyError>;

/// Counts for metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// Messages in custody.
    pub messages: u64,
    /// Their sealed bytes.
    pub bytes: u64,
    /// When the oldest arrived.
    pub oldest: Option<Millis>,
}

/// The custody directory and its database.
#[derive(Clone)]
pub struct Custody {
    dir: PathBuf,
    tmp: PathBuf,
    db: Arc<Database>,
    added: Arc<tokio::sync::Notify>,
    /// Serializes receives of one id, so two offers of it can't both write.
    receiving: Arc<Mutex<HashSet<String>>>,
}

impl std::fmt::Debug for Custody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Custody")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Ids are the relay's message ids: ULID characters only, so they're safe as file names.
fn check_id(id: &str) -> Result<()> {
    if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(CustodyError::BadId(id.chars().take(64).collect()))
    }
}

fn done_key(id: &str, recipient: &str) -> String {
    format!("{id}/{}", hex::encode(sha2::Sha256::digest(recipient)))
}

impl Custody {
    /// Opens `data_dir/custody` and `data_dir/custody.redb`, and reconciles them.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("custody");
        let tmp = dir.join("tmp");
        hopmail_core::cli::create_private_dir(&tmp)?;
        for e in std::fs::read_dir(&tmp)? {
            std::fs::remove_file(e?.path())?;
        }
        #[allow(clippy::cast_possible_truncation, reason = "16 MiB")]
        let db = redb::Builder::new()
            .set_cache_size(hopmail_core::memory::DRAIN_DB_CACHE as usize)
            .create(data_dir.join("custody.redb"))?;
        let tx = db.begin_write()?;
        tx.open_table(MESSAGES)?;
        tx.open_table(DONE)?;
        ledger::create(&tx)?;
        {
            let meta = tx.open_table(META)?;
            let stored = meta.get("schema_version")?.map(|v| v.value());
            let steps = hopmail_core::schema::steps(stored, SCHEMA_VERSION, "custody.redb")
                .map_err(CustodyError::Db)?;
            drop(meta);
            for v in steps {
                let i = usize::try_from(v - 2).expect("small");
                MIGRATIONS[i](&tx)?;
                tracing::info!(version = v, "migrated custody.redb");
            }
            tx.open_table(META)?
                .insert("schema_version", SCHEMA_VERSION)?;
        }
        tx.commit()?;
        let this = Self {
            dir,
            tmp,
            db: Arc::new(db),
            added: Arc::new(tokio::sync::Notify::new()),
            receiving: Arc::default(),
        };
        this.reconcile()?;
        Ok(this)
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.hop"))
    }

    fn reconcile(&self) -> Result<()> {
        let mut files: HashSet<String> = std::fs::read_dir(&self.dir)?
            .filter_map(std::result::Result::ok)
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".hop"))
                    .map(str::to_owned)
            })
            .collect();
        let rows: Vec<String> = self.all()?.into_iter().map(|(id, _)| id).collect();
        for id in rows {
            if !files.remove(&id) {
                tracing::error!(kind = kind::LOST, msg = %id, "a message in custody has no file; it is lost");
                self.forget(&id)?;
            }
        }
        for orphan in files {
            tracing::warn!(msg = %orphan, "deleting a received file that was never committed; the relay still has it");
            std::fs::remove_file(self.path(&orphan))?;
        }
        Ok(())
    }

    /// Every row, oldest id first.
    pub fn all(&self) -> Result<Vec<(String, Entry)>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(MESSAGES)?;
        t.iter()?
            .map(|r| {
                let (k, v) = r?;
                Ok((k.value().to_owned(), serde_json::from_slice(v.value())?))
            })
            .collect()
    }

    /// Whether `id` is in custody.
    pub fn contains(&self, id: &str) -> Result<bool> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(MESSAGES)?.get(id)?.is_some())
    }

    /// Takes custody of a sealed message: writes, fsyncs, renames, fsyncs the directory, then
    /// commits the row and its ledger number together. Returns once it's durable. Receiving an id
    /// in custody, or a number already received (the message may be delivered and gone), does
    /// nothing, so a repeated offer is harmless.
    pub async fn receive(&self, id: &str, seq: Option<Seq>, sealed: &[u8]) -> Result<()> {
        check_id(id)?;
        if !self
            .receiving
            .lock()
            .expect("receiving lock is never poisoned")
            .insert(id.to_owned())
        {
            return Err(CustodyError::Io(std::io::Error::other(
                "this message is being received already",
            )));
        }
        let r = self.receive_inner(id, seq, sealed).await;
        self.receiving
            .lock()
            .expect("receiving lock is never poisoned")
            .remove(id);
        r
    }

    async fn receive_inner(&self, id: &str, seq: Option<Seq>, sealed: &[u8]) -> Result<()> {
        let this = self.clone();
        let id2 = id.to_owned();
        if tokio::task::spawn_blocking(move || this.has(&id2, seq))
            .await
            .map_err(|e| CustodyError::Io(std::io::Error::other(e)))??
        {
            return Ok(());
        }
        let tmp = self.tmp.join(id);
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp).await?;
        f.write_all(sealed).await?;
        f.flush().await?;
        f.sync_all().await?;
        drop(f);
        tokio::fs::rename(&tmp, self.path(id)).await?;
        sync_dir(&self.dir).await?;
        let entry = Entry {
            size: sealed.len() as u64,
            received_at: now_ms(),
            ..Entry::default()
        };
        let (this, id2) = (self.clone(), id.to_owned());
        tokio::task::spawn_blocking(move || this.insert(&id2, seq, &entry))
            .await
            .map_err(|e| CustodyError::Io(std::io::Error::other(e)))??;
        self.added.notify_one();
        Ok(())
    }

    /// Whether a message is here already, or its number was received.
    fn has(&self, id: &str, seq: Option<Seq>) -> Result<bool> {
        if self.contains(id)? {
            return Ok(true);
        }
        let Some(seq) = seq else { return Ok(false) };
        let tx = self.db.begin_write()?;
        let r = ledger::received(&tx, seq)?;
        tx.abort()?;
        Ok(r)
    }

    fn insert(&self, id: &str, seq: Option<Seq>, e: &Entry) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(MESSAGES)?
            .insert(id, serde_json::to_vec(e)?.as_slice())?;
        if let Some(seq) = seq {
            ledger::record(&tx, seq)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// The relay epoch of the first status this drain recorded, if it has had one.
    pub fn ledger_baseline(&self) -> Result<Option<u64>> {
        let tx = self.db.begin_read()?;
        Ok(tx
            .open_table(ledger::LEDGER_META)?
            .get("baseline")?
            .map(|v| v.value()))
    }

    /// Checks the ledger against the relay's status; see [`crate::ledger`].
    pub fn reconcile_ledger(&self, status: &Status) -> Result<Gaps> {
        let tx = self.db.begin_write()?;
        let g = ledger::reconcile(&tx, status)?;
        tx.commit()?;
        Ok(g)
    }

    fn put(&self, id: &str, e: &Entry) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(MESSAGES)?
            .insert(id, serde_json::to_vec(e)?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    /// Updates a row (after an attempt).
    pub fn update(&self, id: &str, e: &Entry) -> Result<()> {
        self.put(id, e)
    }

    /// Reads a sealed message.
    pub async fn read(&self, id: &str) -> Result<Vec<u8>> {
        check_id(id)?;
        Ok(tokio::fs::read(self.path(id)).await?)
    }

    /// Recipients of `id` already delivered, as their keys.
    pub fn delivered(&self, id: &str) -> Result<HashSet<String>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(DONE)?;
        let prefix = format!("{id}/");
        let mut out = HashSet::new();
        for r in t.range(prefix.as_str()..)? {
            let (k, _) = r?;
            let k = k.value();
            if !k.starts_with(&prefix) {
                break;
            }
            out.insert(k.to_owned());
        }
        Ok(out)
    }

    /// The key [`Custody::delivered`] returns for `recipient` of `id`.
    #[must_use]
    pub fn recipient_key(id: &str, recipient: &str) -> String {
        done_key(id, recipient)
    }

    /// Records that each of `recipients` of `id` has it, together.
    pub fn mark_delivered(&self, id: &str, recipients: &[impl AsRef<str>]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(DONE)?;
            for r in recipients {
                t.insert(done_key(id, r.as_ref()).as_str(), ())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Deletes a delivered message: file, then rows.
    pub async fn remove(&self, id: &str) -> Result<()> {
        check_id(id)?;
        match tokio::fs::remove_file(self.path(id)).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        sync_dir(&self.dir).await?;
        let (this, id) = (self.clone(), id.to_owned());
        tokio::task::spawn_blocking(move || this.forget(&id))
            .await
            .map_err(|e| CustodyError::Io(std::io::Error::other(e)))?
    }

    fn forget(&self, id: &str) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            tx.open_table(MESSAGES)?.remove(id)?;
            let mut done = tx.open_table(DONE)?;
            let prefix = format!("{id}/");
            let keys: Vec<String> = done
                .range(prefix.as_str()..)?
                .filter_map(std::result::Result::ok)
                .map(|(k, _)| k.value().to_owned())
                .take_while(|k| k.starts_with(&prefix))
                .collect();
            for k in keys {
                done.remove(k.as_str())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Current counts.
    pub fn usage(&self) -> Result<Usage> {
        let mut u = Usage::default();
        for (_, e) in self.all()? {
            u.messages += 1;
            u.bytes += e.size;
            u.oldest = Some(u.oldest.map_or(e.received_at, |o| o.min(e.received_at)));
        }
        Ok(u)
    }

    /// Returns once a message has been received since the last call returned.
    pub async fn added(&self) {
        self.added.notified().await;
    }
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    tokio::fs::File::open(dir).await?.sync_all().await?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[tokio::test]
    async fn receive_deliver_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let c = Custody::open(dir.path()).unwrap();
        let seq = |n| Some(Seq { epoch: 1, n });
        c.receive("01A", seq(1), b"sealed-a").await.unwrap();
        c.receive("01A", seq(1), b"again").await.unwrap();
        assert_eq!(
            c.read("01A").await.unwrap(),
            b"sealed-a",
            "a repeat is ignored"
        );
        c.receive("01B", seq(2), b"sealed-b").await.unwrap();
        assert_eq!(c.usage().unwrap().messages, 2);

        c.mark_delivered("01A", &["a@x\0b@y"]).unwrap();
        let done = c.delivered("01A").unwrap();
        assert!(done.contains(&Custody::recipient_key("01A", "a@x\0b@y")));
        assert!(c.delivered("01B").unwrap().is_empty());

        c.remove("01A").await.unwrap();
        assert!(c.delivered("01A").unwrap().is_empty());
        assert!(!c.contains("01A").unwrap());
        // Offered again after delivery (the answer was lost): recognised by its number.
        c.receive("01A", seq(1), b"sealed-a").await.unwrap();
        assert!(!c.contains("01A").unwrap(), "not delivered twice");

        // Leftovers of an interrupted receive go; a row without a file is dropped.
        std::fs::write(dir.path().join("custody/tmp/01C"), b"x").unwrap();
        std::fs::write(dir.path().join("custody/01D.hop"), b"x").unwrap();
        std::fs::remove_file(dir.path().join("custody/01B.hop")).unwrap();
        drop(c);
        let c = Custody::open(dir.path()).unwrap();
        assert_eq!(c.usage().unwrap().messages, 0);
        assert!(!dir.path().join("custody/01D.hop").exists());
        assert!(!dir.path().join("custody/tmp/01C").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custody_files_and_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        let c = Custody::open(dir.path()).unwrap();
        c.receive("01A", None, b"sealed").await.unwrap();
        assert_eq!(mode(&dir.path().join("custody")), 0o700);
        assert_eq!(mode(&dir.path().join("custody/tmp")), 0o700);
        assert_eq!(mode(&dir.path().join("custody/01A.hop")), 0o600);
    }

    #[tokio::test]
    async fn ids_must_be_plain() {
        let dir = tempfile::tempdir().unwrap();
        let c = Custody::open(dir.path()).unwrap();
        assert!(c.receive("../x", None, b"x").await.is_err());
        assert!(c.receive("", None, b"x").await.is_err());
    }
}
