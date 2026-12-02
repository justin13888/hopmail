//! The spool: one sealed file per message, plus its row in the state index.
//!
//! A message becomes durable in this order, and the queue answers 250 only after the last step:
//!
//! 1. ciphertext streams into `spool/tmp/<id>`;
//! 2. the file is fsynced, renamed to `spool/<id>.hop`, and the directory fsynced;
//! 3. the index row commits (redb fsyncs).
//!
//! A crash before step 3 leaves at most an unindexed file, which startup deletes: the sender got
//! no 250 and will retry. Deleting goes the other way: file first, then the row, so a crash leaves
//! a row without a file, which startup drops with an error log (the drain had already acked it).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use hopmail_core::config::Limits;
use hopmail_core::id::MessageId;
use tokio::io::AsyncWriteExt as _;

use crate::model::{Millis, Queued, now_ms};
use crate::store::{Store, StoreError};

/// Why the spool refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    /// Filesystem trouble.
    #[error("spool I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Index trouble.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Whether a new message may be accepted, and if not, why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Go ahead.
    Ok,
    /// Above the high-water mark (452 4.3.1).
    Full,
    /// This recipient holds its share of the queue (452 4.2.2).
    RecipientShare,
    /// This sending domain holds its share of the queue (452 4.3.1).
    SenderShare,
}

#[derive(Debug, Default)]
struct Stats {
    bytes: u64,
    messages: u64,
    per_rcpt: HashMap<String, u64>,
    per_sender: HashMap<String, u64>,
    refusing: bool,
}

impl Stats {
    fn add(&mut self, q: &Queued) {
        self.bytes += q.size;
        self.messages += 1;
        for h in &q.rcpt_hashes {
            *self.per_rcpt.entry(h.clone()).or_default() += q.size;
        }
        *self
            .per_sender
            .entry(q.sender_domain_hash.clone())
            .or_default() += q.size;
    }

    fn sub(&mut self, q: &Queued) {
        self.bytes = self.bytes.saturating_sub(q.size);
        self.messages = self.messages.saturating_sub(1);
        for h in &q.rcpt_hashes {
            if let Some(v) = self.per_rcpt.get_mut(h) {
                *v = v.saturating_sub(q.size);
                if *v == 0 {
                    self.per_rcpt.remove(h);
                }
            }
        }
        if let Some(v) = self.per_sender.get_mut(&q.sender_domain_hash) {
            *v = v.saturating_sub(q.size);
            if *v == 0 {
                self.per_sender.remove(&q.sender_domain_hash);
            }
        }
    }
}

/// A snapshot for metrics, readiness and the admin UI.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Usage {
    /// Sealed bytes on disk.
    pub bytes: u64,
    /// Messages queued.
    pub messages: u64,
    /// `max_bytes`.
    pub max_bytes: u64,
    /// `max_messages`.
    pub max_messages: u64,
    /// True while above the high-water mark (refusing new mail).
    pub refusing: bool,
    /// Arrival of the oldest message.
    pub oldest_arrival: Option<Millis>,
}

/// The spool directory and its index.
#[derive(Clone, Debug)]
pub struct Spool {
    dir: PathBuf,
    tmp: PathBuf,
    store: Store,
    limits: Arc<Limits>,
    stats: Arc<Mutex<Stats>>,
}

/// A message being written.
#[derive(Debug)]
pub struct Draft {
    id: MessageId,
    path: PathBuf,
    file: tokio::fs::File,
    written: u64,
}

impl Draft {
    /// The message's id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Appends ciphertext.
    pub async fn write(&mut self, buf: &[u8]) -> Result<(), SpoolError> {
        self.file.write_all(buf).await?;
        self.written += buf.len() as u64;
        Ok(())
    }

    /// Bytes written so far.
    pub fn len(&self) -> u64 {
        self.written
    }

    /// True if nothing was written.
    pub fn is_empty(&self) -> bool {
        self.written == 0
    }

    /// Path of the temporary file, for the proxy path to stream from.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Flushes and fsyncs the temporary file, for the proxy path to read it back.
    pub async fn sync(&mut self) -> Result<(), SpoolError> {
        self.file.flush().await?;
        self.file.sync_all().await?;
        Ok(())
    }

    /// Deletes the temporary file.
    pub async fn abort(self) {
        drop(self.file);
        if let Err(e) = tokio::fs::remove_file(&self.path).await {
            tracing::warn!(kind = hopmail_core::telemetry::kind::SPOOL_IO, error = %e, "removing an aborted draft");
        }
    }
}

impl Spool {
    /// Opens `data_dir/spool`, deletes leftovers of interrupted writes, reconciles the index with
    /// the files, and counts usage.
    pub fn open(data_dir: &Path, store: Store, limits: Arc<Limits>) -> Result<Self, SpoolError> {
        let dir = data_dir.join("spool");
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&tmp)?;
        for e in std::fs::read_dir(&tmp)? {
            std::fs::remove_file(e?.path())?;
        }
        let indexed = store.all_queued()?;
        let mut on_disk: std::collections::HashSet<String> = std::fs::read_dir(&dir)?
            .filter_map(Result::ok)
            .filter_map(|e| {
                e.file_name()
                    .to_str()
                    .and_then(|n| n.strip_suffix(".hop"))
                    .map(str::to_owned)
            })
            .collect();
        let mut stats = Stats::default();
        for (id, q) in indexed {
            if on_disk.remove(&id.to_string()) {
                stats.add(&q);
            } else {
                tracing::error!(kind = hopmail_core::telemetry::kind::SPOOL_IO, msg = %id, "indexed message has no file; dropping the row");
                store.remove_queued(id)?;
            }
        }
        for orphan in on_disk {
            tracing::warn!(msg = %orphan, "unindexed spool file from an interrupted write; deleting (the sender got no 250)");
            std::fs::remove_file(dir.join(format!("{orphan}.hop")))?;
        }
        let this = Self {
            dir,
            tmp,
            store,
            limits,
            stats: Arc::new(Mutex::new(stats)),
        };
        this.update_refusing();
        Ok(this)
    }

    fn path(&self, id: MessageId) -> PathBuf {
        self.dir.join(format!("{id}.hop"))
    }

    /// Where a queued message's sealed file is.
    pub fn path_of(&self, id: MessageId) -> PathBuf {
        self.path(id)
    }

    /// Starts writing a new message.
    pub async fn begin(&self) -> Result<Draft, SpoolError> {
        let id = MessageId::new();
        let path = self.tmp.join(id.to_string());
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await?;
        Ok(Draft {
            id,
            path,
            file,
            written: 0,
        })
    }

    /// Makes a draft durable and indexes it. On success the queue may answer 250.
    pub async fn commit(
        &self,
        mut draft: Draft,
        rcpt_hashes: Vec<String>,
        sender_domain_hash: String,
    ) -> Result<MessageId, SpoolError> {
        draft.file.flush().await?;
        draft.file.sync_all().await?;
        drop(draft.file);
        let dest = self.path(draft.id);
        tokio::fs::rename(&draft.path, &dest).await?;
        sync_dir(&self.dir).await?;
        let q = Queued {
            size: draft.written,
            arrived_at: i64::try_from(draft.id.timestamp_ms()).unwrap_or_else(|_| now_ms()),
            rcpt_hashes,
            sender_domain_hash,
            lease: None,
            attempts: 0,
        };
        let id = draft.id;
        let q2 = q.clone();
        if let Err(e) = self.store.run(move |s| s.insert_queued(id, &q2)).await {
            let _ = tokio::fs::remove_file(&dest).await;
            return Err(e.into());
        }
        self.stats
            .lock()
            .expect("stats lock is never poisoned")
            .add(&q);
        self.update_refusing();
        Ok(id)
    }

    /// Deletes a delivered message: file, then index row.
    pub async fn remove(&self, id: MessageId) -> Result<(), SpoolError> {
        match tokio::fs::remove_file(self.path(id)).await {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        sync_dir(&self.dir).await?;
        if let Some(q) = self.store.run(move |s| s.remove_queued(id)).await? {
            self.stats
                .lock()
                .expect("stats lock is never poisoned")
                .sub(&q);
            self.update_refusing();
        }
        Ok(())
    }

    /// Opens a queued message's sealed file.
    pub async fn open_message(&self, id: MessageId) -> Result<tokio::fs::File, SpoolError> {
        Ok(tokio::fs::File::open(self.path(id)).await?)
    }

    /// The index.
    pub fn store(&self) -> &Store {
        &self.store
    }

    fn update_refusing(&self) {
        let l = &self.limits;
        let mut s = self.stats.lock().expect("stats lock is never poisoned");
        #[allow(clippy::cast_precision_loss)]
        let frac = (s.bytes as f64 / l.max_bytes.bytes().max(1) as f64)
            .max(s.messages as f64 / l.max_messages.max(1) as f64);
        let was = s.refusing;
        if !s.refusing && frac >= l.high_water {
            s.refusing = true;
        } else if s.refusing && frac < l.low_water {
            s.refusing = false;
        }
        if s.refusing != was {
            if s.refusing {
                tracing::error!(
                    kind = hopmail_core::telemetry::kind::QUEUE_FULL,
                    bytes = s.bytes,
                    messages = s.messages,
                    "queue above high water; refusing new mail with 452"
                );
            } else {
                tracing::info!(
                    bytes = s.bytes,
                    messages = s.messages,
                    "queue below low water; accepting again"
                );
            }
        }
    }

    /// Whether a message of `size` bytes for these recipients from this sending domain fits.
    /// `size` is the declared or (at end of DATA) actual size.
    pub fn admit(&self, rcpt_hashes: &[String], sender_domain_hash: &str, size: u64) -> Admission {
        let l = &self.limits;
        let s = self.stats.lock().expect("stats lock is never poisoned");
        if s.refusing || s.bytes + size > l.max_bytes.bytes() || s.messages >= l.max_messages {
            return Admission::Full;
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let cap = |frac: f64| (l.max_bytes.bytes() as f64 * frac) as u64;
        let rcap = cap(l.share.per_recipient);
        if rcpt_hashes
            .iter()
            .any(|h| s.per_rcpt.get(h).copied().unwrap_or(0) + size > rcap)
        {
            return Admission::RecipientShare;
        }
        if s.per_sender.get(sender_domain_hash).copied().unwrap_or(0) + size
            > cap(l.share.per_sender_domain)
        {
            return Admission::SenderShare;
        }
        Admission::Ok
    }

    /// Current usage.
    pub fn usage(&self) -> Usage {
        let s = self.stats.lock().expect("stats lock is never poisoned");
        Usage {
            bytes: s.bytes,
            messages: s.messages,
            max_bytes: self.limits.max_bytes.bytes(),
            max_messages: self.limits.max_messages,
            refusing: s.refusing,
            oldest_arrival: None,
        }
    }

    /// Usage including the oldest message's age (reads the index).
    pub async fn usage_with_oldest(&self) -> Result<Usage, SpoolError> {
        let mut u = self.usage();
        u.oldest_arrival = self
            .store
            .run(|s| Ok(s.all_queued()?.first().map(|(_, q)| q.arrived_at)))
            .await?;
        Ok(u)
    }
}

async fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let d = tokio::fs::File::open(dir).await?;
        d.sync_all().await?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopmail_core::units::ByteSize;

    fn spool(limits: Limits) -> (tempfile::TempDir, Spool) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.redb")).unwrap();
        let s = Spool::open(dir.path(), store, Arc::new(limits)).unwrap();
        (dir, s)
    }

    async fn put(s: &Spool, bytes: usize, rcpt: &str, sender: &str) -> MessageId {
        let mut d = s.begin().await.unwrap();
        d.write(&vec![b'x'; bytes]).await.unwrap();
        s.commit(d, vec![rcpt.into()], sender.into()).await.unwrap()
    }

    #[tokio::test]
    async fn commit_remove_and_reopen() {
        let (dir, s) = spool(Limits::default());
        let a = put(&s, 100, "r1", "d1").await;
        let b = put(&s, 50, "r2", "d1").await;
        assert_eq!(s.usage().messages, 2);
        assert_eq!(s.usage().bytes, 150);
        s.remove(a).await.unwrap();
        assert_eq!(s.usage().bytes, 50);

        // An interrupted write and an unindexed file are cleaned up on reopen.
        std::fs::write(dir.path().join("spool/tmp/garbage"), b"x").unwrap();
        std::fs::write(
            dir.path().join(format!("spool/{}.hop", MessageId::new())),
            b"x",
        )
        .unwrap();
        let store = s.store().clone();
        drop(s);
        let s = Spool::open(dir.path(), store, Arc::new(Limits::default())).unwrap();
        assert_eq!(s.usage().messages, 1);
        assert_eq!(
            std::fs::read_dir(dir.path().join("spool")).unwrap().count(),
            2,
            "b.hop and tmp/"
        );
        assert!(s.open_message(b).await.is_ok());
    }

    #[tokio::test]
    async fn watermarks_have_hysteresis() {
        let limits = Limits {
            max_bytes: ByteSize(1_000),
            max_message_size: ByteSize(1_000),
            high_water: 0.5,
            low_water: 0.3,
            share: hopmail_core::config::Share {
                per_recipient: 1.0,
                per_sender_domain: 1.0,
            },
            ..Limits::default()
        };
        let (_d, s) = spool(limits);
        let a = put(&s, 300, "r", "d").await;
        assert_eq!(s.admit(&[], "", 10), Admission::Ok);
        let b = put(&s, 250, "r", "d").await;
        assert_eq!(
            s.admit(&[], "", 10),
            Admission::Full,
            "550 >= high water 500"
        );
        s.remove(b).await.unwrap();
        assert_eq!(
            s.admit(&[], "", 10),
            Admission::Full,
            "300 is above low water"
        );
        s.remove(a).await.unwrap();
        assert_eq!(s.admit(&[], "", 10), Admission::Ok);
    }

    #[tokio::test]
    async fn shares_cap_one_recipient_and_one_sender() {
        let limits = Limits {
            max_bytes: ByteSize(1_000),
            max_message_size: ByteSize(1_000),
            ..Limits::default()
        };
        let (_d, s) = spool(limits);
        put(&s, 200, "r1", "d1").await;
        assert_eq!(
            s.admit(&["r1".into()], "d2", 100),
            Admission::RecipientShare
        );
        assert_eq!(s.admit(&["r2".into()], "d1", 100), Admission::SenderShare);
        assert_eq!(s.admit(&["r2".into()], "d2", 100), Admission::Ok);
    }
}
