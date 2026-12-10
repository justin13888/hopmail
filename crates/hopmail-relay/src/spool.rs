//! The spool: one sealed file per message, plus its row in the state index.
//!
//! A message is sealed into a [`Draft`] held in memory, within the `limits.inflight_memory`
//! budget; a message that doesn't fit goes to `spool/tmp/<id>` instead, unsynced. Most drafts are
//! handed straight to the drain and never touch the disk. One that isn't is spilled: it becomes
//! durable in this order, and the relay answers 250 only after the last step:
//!
//! 1. the ciphertext is in `spool/tmp/<id>`;
//! 2. the file is fsynced, renamed to `spool/<id>.hop`, and the directory fsynced;
//! 3. the index row commits (redb fsyncs).
//!
//! A crash before step 3 leaves at most an unindexed file, which startup deletes: the sender got
//! no 250 and will retry. Deleting goes the other way: file first, then the row, so a crash leaves
//! a row without a file, which startup drops with an error log (the drain had already acked it).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hopmail_core::link::Seq;

use crate::ledger::Ledger;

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
    /// Above the high-water mark, or the disk is nearly full (452 4.3.1).
    Full,
    /// This recipient holds its share of the queue (452 4.2.2).
    RecipientShare,
    /// This sending domain holds its share of the queue (452 4.3.1).
    SenderShare,
}

/// Spool totals, each recipient's and sending domain's share, and each alias's pending count. The
/// shares and counts are kept in memory only, so the disk doesn't link messages to recipients;
/// after a restart they count from zero.
#[derive(Debug, Default)]
struct Stats {
    bytes: u64,
    messages: u64,
    per_rcpt: HashMap<String, u64>,
    per_sender: HashMap<String, u64>,
    /// Messages spooled since start and not yet acked, by alias id.
    per_alias: HashMap<String, u64>,
    /// Who each message spooled since start counts against.
    shares: HashMap<MessageId, Share>,
    refusing: bool,
}

/// Who one spooled message counts against.
#[derive(Debug)]
struct Share {
    rcpts: Vec<String>,
    sender: String,
    aliases: Vec<String>,
}

fn sub_share(m: &mut HashMap<String, u64>, k: &str, size: u64) {
    if let Some(v) = m.get_mut(k) {
        *v = v.saturating_sub(size);
        if *v == 0 {
            m.remove(k);
        }
    }
}

impl Stats {
    fn add(&mut self, size: u64) {
        self.bytes += size;
        self.messages += 1;
    }

    fn add_shares(&mut self, id: MessageId, size: u64, share: Share) {
        for h in &share.rcpts {
            *self.per_rcpt.entry(h.clone()).or_default() += size;
        }
        *self.per_sender.entry(share.sender.clone()).or_default() += size;
        for a in &share.aliases {
            *self.per_alias.entry(a.clone()).or_default() += 1;
        }
        self.shares.insert(id, share);
    }

    fn sub(&mut self, id: MessageId, size: u64) {
        self.bytes = self.bytes.saturating_sub(size);
        self.messages = self.messages.saturating_sub(1);
        if let Some(share) = self.shares.remove(&id) {
            for h in &share.rcpts {
                sub_share(&mut self.per_rcpt, h, size);
            }
            sub_share(&mut self.per_sender, &share.sender, size);
            for a in &share.aliases {
                sub_share(&mut self.per_alias, a, 1);
            }
        }
    }
}

/// `ms` rounded down to the minute: what the spool records of an arrival.
fn coarse(ms: i64) -> i64 {
    ms - ms.rem_euclid(60_000)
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
    added: Arc<tokio::sync::Notify>,
    memory: Arc<Budget>,
    ledger: Arc<Ledger>,
    /// Bytes drafts have written to `tmp/`.
    drafting: Arc<AtomicU64>,
    /// When the spool was opened: pending counts start here.
    since: Millis,
}

/// The memory drafts may hold, all together.
#[derive(Debug)]
struct Budget {
    used: AtomicU64,
    max: u64,
}

impl Budget {
    /// Reserves `n` bytes if they fit.
    fn take(&self, n: u64) -> bool {
        let mut cur = self.used.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(n).filter(|t| *t <= self.max) else {
                return false;
            };
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    fn give(&self, n: u64) {
        self.used.fetch_sub(n, Ordering::AcqRel);
    }
}

/// Where a draft's ciphertext is.
#[derive(Debug)]
enum Body {
    Memory(Vec<u8>),
    File(tokio::fs::File),
}

/// A message being written: in memory while it fits the budget, else in `spool/tmp/`.
#[derive(Debug)]
pub struct Draft {
    id: MessageId,
    path: PathBuf,
    body: Body,
    written: u64,
    memory: Arc<Budget>,
    /// Bytes of `memory` this draft holds.
    reserved: u64,
    drafting: Arc<AtomicU64>,
    /// Bytes of `drafting` this draft holds.
    on_disk: u64,
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.memory.give(self.reserved);
        self.drafting.fetch_sub(self.on_disk, Ordering::AcqRel);
    }
}

impl Draft {
    /// The message's id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Appends ciphertext. Moves the draft to a file when the memory budget runs out, or when it
    /// grows past a quarter of the budget (one large message shouldn't starve the rest).
    pub async fn write(&mut self, buf: &[u8]) -> Result<(), SpoolError> {
        let n = buf.len() as u64;
        if let Body::Memory(v) = &mut self.body {
            if self.reserved + n <= self.memory.max / 4 && self.memory.take(n) {
                self.reserved += n;
                v.extend_from_slice(buf);
                self.written += n;
                return Ok(());
            }
            self.move_to_file().await?;
        }
        if let Body::File(f) = &mut self.body {
            f.write_all(buf).await?;
            self.on_disk += n;
            self.drafting.fetch_add(n, Ordering::AcqRel);
        }
        self.written += n;
        Ok(())
    }

    async fn move_to_file(&mut self) -> Result<(), SpoolError> {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&self.path).await?;
        if let Body::Memory(v) = &self.body {
            f.write_all(v).await?;
            let n = v.len() as u64;
            self.on_disk += n;
            self.drafting.fetch_add(n, Ordering::AcqRel);
        }
        self.body = Body::File(f);
        self.memory.give(self.reserved);
        self.reserved = 0;
        Ok(())
    }

    /// The ciphertext, if it's all in memory.
    pub fn in_memory(&self) -> Option<&[u8]> {
        match &self.body {
            Body::Memory(v) => Some(v),
            Body::File(_) => None,
        }
    }

    /// Bytes written so far.
    pub fn len(&self) -> u64 {
        self.written
    }

    /// True if nothing was written.
    pub fn is_empty(&self) -> bool {
        self.written == 0
    }

    /// Discards the draft: frees its memory, or deletes its temporary file.
    pub async fn abort(self) {
        if matches!(self.body, Body::File(_))
            && let Err(e) = tokio::fs::remove_file(&self.path).await
        {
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
        hopmail_core::cli::create_private_dir(&tmp)?;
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
        let mut spooled = Vec::new();
        for (id, q) in indexed {
            if on_disk.remove(&id.to_string()) {
                stats.add(q.size);
                spooled.extend(q.seq);
            } else {
                tracing::error!(kind = hopmail_core::telemetry::kind::LOST, msg = %id, seq = ?q.seq, "an accepted message's file is gone; dropping the row");
                store.remove_queued(id)?;
            }
        }
        for orphan in on_disk {
            tracing::warn!(msg = %orphan, "unindexed spool file from an interrupted write; deleting (the sender got no 250)");
            std::fs::remove_file(dir.join(format!("{orphan}.hop")))?;
        }
        let memory_max = limits.inflight_memory.bytes();
        let ledger = Arc::new(Ledger::open(store.clone(), spooled)?);
        let this = Self {
            dir,
            tmp,
            store,
            limits,
            stats: Arc::new(Mutex::new(stats)),
            added: Arc::new(tokio::sync::Notify::new()),
            memory: Arc::new(Budget {
                used: AtomicU64::new(0),
                max: memory_max,
            }),
            ledger,
            drafting: Arc::new(AtomicU64::new(0)),
            since: now_ms(),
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

    /// Starts a new message, in memory.
    pub fn begin(&self) -> Draft {
        let id = MessageId::new();
        Draft {
            id,
            path: self.tmp.join(id.to_string()),
            body: Body::Memory(Vec::new()),
            written: 0,
            memory: Arc::clone(&self.memory),
            reserved: 0,
            drafting: Arc::clone(&self.drafting),
            on_disk: 0,
        }
    }

    /// Bytes of ciphertext drafts hold in memory now.
    pub fn inflight_memory(&self) -> u64 {
        self.memory.used.load(Ordering::Acquire)
    }

    /// The ledger.
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Makes a draft durable and indexes it under `seq`. On success the relay may answer 250;
    /// on failure `seq` is voided. The message counts as pending for each of `alias_ids` (once
    /// each) until [`Self::remove`].
    pub async fn commit(
        &self,
        draft: Draft,
        seq: Seq,
        rcpt_hashes: Vec<String>,
        sender_domain_hash: String,
        alias_ids: Vec<String>,
    ) -> Result<MessageId, SpoolError> {
        let mut aliases = alias_ids;
        aliases.sort_unstable();
        aliases.dedup();
        let share = Share {
            rcpts: rcpt_hashes,
            sender: sender_domain_hash,
            aliases,
        };
        let r = self.commit_inner(draft, seq, share).await;
        if r.is_err() {
            self.ledger.void(seq).await;
        }
        r
    }

    async fn commit_inner(
        &self,
        mut draft: Draft,
        seq: Seq,
        share: Share,
    ) -> Result<MessageId, SpoolError> {
        if matches!(draft.body, Body::Memory(_)) {
            draft.move_to_file().await?;
        }
        let arrived_at = coarse(now_ms());
        if let Body::File(mut f) = std::mem::replace(&mut draft.body, Body::Memory(Vec::new())) {
            f.flush().await?;
            let f = f.into_std().await;
            // The file's times say no more than the row; ctime can't be changed (see the README).
            let t = std::time::UNIX_EPOCH
                + std::time::Duration::from_millis(u64::try_from(arrived_at).unwrap_or(0));
            tokio::task::spawn_blocking(move || {
                f.set_times(std::fs::FileTimes::new().set_accessed(t).set_modified(t))?;
                hopmail_core::crash::point("relay.spill");
                f.sync_all()
            })
            .await
            .map_err(std::io::Error::other)??;
        }
        let dest = self.path(draft.id);
        tokio::fs::rename(&draft.path, &dest).await?;
        sync_dir(&self.dir).await?;
        let q = Queued {
            size: draft.written,
            arrived_at,
            lease: None,
            attempts: 0,
            seq: Some(seq),
        };
        let id = draft.id;
        let q2 = q.clone();
        if let Err(e) = self.store.run(move |s| s.insert_queued(id, &q2)).await {
            let _ = tokio::fs::remove_file(&dest).await;
            return Err(e.into());
        }
        {
            let mut s = self.stats.lock().expect("stats lock is never poisoned");
            s.add(q.size);
            s.add_shares(id, q.size, share);
        }
        self.update_refusing();
        self.added.notify_one();
        Ok(id)
    }

    /// Returns once a message has been committed since the last call returned (at once if one
    /// was committed in between).
    pub async fn added(&self) {
        self.added.notified().await;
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
            if let Some(seq) = q.seq {
                self.ledger.settled(seq);
            }
            self.stats
                .lock()
                .expect("stats lock is never poisoned")
                .sub(id, q.size);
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
                    "spool above high water; refusing new mail with 452"
                );
            } else {
                tracing::info!(
                    bytes = s.bytes,
                    messages = s.messages,
                    "spool below low water; accepting again"
                );
            }
        }
    }

    /// Whether a message of `size` bytes for these recipients from this sending domain fits.
    /// `size` is the declared or (at end of DATA) actual size.
    pub fn admit(&self, rcpt_hashes: &[String], sender_domain_hash: &str, size: u64) -> Admission {
        let l = &self.limits;
        // Messages still arriving count too: each may yet be spooled.
        let arriving = self.inflight_memory() + self.drafting.load(Ordering::Acquire);
        if self.disk_short(size) {
            return Admission::Full;
        }
        let s = self.stats.lock().expect("stats lock is never poisoned");
        if s.refusing
            || s.bytes + arriving + size > l.max_bytes.bytes()
            || s.messages >= l.max_messages
        {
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

    /// Messages for `alias_id` spooled since [`Self::pending_since`] and not yet acked by the
    /// drain. Messages already spooled when the relay started aren't counted: the disk doesn't
    /// say whose they are.
    pub fn pending(&self, alias_id: &str) -> u64 {
        let s = self.stats.lock().expect("stats lock is never poisoned");
        s.per_alias.get(alias_id).copied().unwrap_or(0)
    }

    /// When pending counts started: the spool's opening.
    pub fn pending_since(&self) -> Millis {
        self.since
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

    /// Whether writing `size` more bytes would leave the disk with less than `min_free`. An
    /// unreadable filesystem counts as having room: writing will tell.
    fn disk_short(&self, size: u64) -> bool {
        hopmail_core::disk::available(&self.dir)
            .is_ok_and(|free| free < self.limits.min_free.bytes().saturating_add(size))
    }

    /// Free bytes on the spool's filesystem.
    pub fn disk_free(&self) -> std::io::Result<u64> {
        hopmail_core::disk::available(&self.dir)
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
        let store = Store::open(
            &dir.path().join("state.redb"),
            hopmail_core::hash::HashKey::generate(),
        )
        .unwrap();
        let s = Spool::open(dir.path(), store, Arc::new(limits)).unwrap();
        (dir, s)
    }

    async fn put(s: &Spool, bytes: usize, rcpt: &str, sender: &str) -> MessageId {
        let mut d = s.begin();
        d.write(&vec![b'x'; bytes]).await.unwrap();
        let seq = s.ledger().assign();
        s.commit(d, seq, vec![rcpt.into()], sender.into(), vec![])
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn pending_counts_each_alias_once_until_acked() {
        let (_dir, s) = spool(Limits::default());
        let before = now_ms();
        let commit = |aliases: Vec<String>| {
            let s = s.clone();
            async move {
                let mut d = s.begin();
                d.write(b"sealed").await.unwrap();
                let seq = s.ledger().assign();
                s.commit(d, seq, vec![], String::new(), aliases)
                    .await
                    .unwrap()
            }
        };
        let a = commit(vec!["al1".into(), "al2".into(), "al1".into()]).await;
        let b = commit(vec!["al1".into()]).await;
        assert_eq!(s.pending("al1"), 2, "counted once per message");
        assert_eq!(s.pending("al2"), 1);
        assert_eq!(s.pending("other"), 0);
        assert!(s.pending_since() <= before);
        s.remove(a).await.unwrap();
        assert_eq!(s.pending("al1"), 1);
        assert_eq!(s.pending("al2"), 0);
        s.remove(b).await.unwrap();
        assert!(s.stats.lock().unwrap().per_alias.is_empty());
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

    #[cfg(unix)]
    #[tokio::test]
    async fn spool_files_and_directories_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let (dir, s) = spool(Limits::default());
        let id = put(&s, 100, "r1", "d1").await;
        assert_eq!(mode(&dir.path().join("spool")), 0o700);
        assert_eq!(mode(&dir.path().join("spool/tmp")), 0o700);
        assert_eq!(mode(&s.path(id)), 0o600);
    }

    #[tokio::test]
    async fn the_disk_holds_no_recipients_and_only_the_minute() {
        let (dir, s) = spool(Limits::default());
        let mut d = s.begin();
        d.write(b"sealed").await.unwrap();
        let seq = s.ledger().assign();
        let id = s
            .commit(
                d,
                seq,
                vec!["rcpt-hash".into()],
                "sender-hash".into(),
                vec!["alias-id".into()],
            )
            .await
            .unwrap();
        let (_, q) = s.store().all_queued().unwrap().pop().unwrap();
        assert_eq!(q.arrived_at % 60_000, 0);
        let row = serde_json::to_string(&q).unwrap();
        assert!(!row.contains("hash") && !row.contains("alias"), "{row}");
        let mtime = std::fs::metadata(s.path_of(id))
            .unwrap()
            .modified()
            .unwrap();
        let ms = mtime
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis();
        assert_eq!(ms % 60_000, 0, "mtime rounded");
        assert_eq!(
            s.stats.lock().unwrap().per_rcpt["rcpt-hash"],
            6,
            "counted in memory"
        );
        s.remove(id).await.unwrap();
        assert!(s.stats.lock().unwrap().per_rcpt.is_empty());
        drop(dir);
    }

    #[tokio::test]
    async fn drafts_stay_in_memory_within_the_budget() {
        let limits = Limits {
            inflight_memory: ByteSize(4_000),
            ..Limits::default()
        };
        let (dir, s) = spool(limits);
        let mut small = s.begin();
        small.write(&[1; 500]).await.unwrap();
        assert!(small.in_memory().is_some());
        assert_eq!(s.inflight_memory(), 500);

        // Past a quarter of the budget, a draft moves to tmp/ and gives its memory back.
        let mut big = s.begin();
        big.write(&[2; 900]).await.unwrap();
        big.write(&[3; 200]).await.unwrap();
        assert!(big.in_memory().is_none());
        assert_eq!(s.inflight_memory(), 500);
        assert!(dir.path().join(format!("spool/tmp/{}", big.id())).exists());

        let seq = s.ledger().assign();
        let id = s
            .commit(big, seq, vec![], String::new(), vec![])
            .await
            .unwrap();
        assert_eq!(std::fs::read(s.path_of(id)).unwrap().len(), 1_100);
        small.abort().await;
        assert_eq!(s.inflight_memory(), 0, "freed on abort");
    }

    #[tokio::test]
    async fn arriving_messages_and_the_disk_count() {
        let (_dir, s) = spool(Limits {
            max_bytes: ByteSize(10_000),
            inflight_memory: ByteSize(40_000),
            ..Limits::default()
        });
        let mut d = s.begin();
        d.write(&[0; 9_000]).await.unwrap();
        assert_eq!(s.admit(&[], "", 2_000), Admission::Full, "the draft counts");
        d.abort().await;
        assert_eq!(s.admit(&[], "", 2_000), Admission::Ok);

        let (_dir, s) = spool(Limits {
            min_free: ByteSize(u64::MAX / 2),
            ..Limits::default()
        });
        assert_eq!(s.admit(&[], "", 1), Admission::Full, "no disk left");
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
