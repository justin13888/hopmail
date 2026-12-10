//! The relay's end of the link ([`hopmail_core::link`]): accepts the drain's connection, hands
//! it each new message at the end of DATA ([`Link::hand_over`]), and offers it every spooled
//! message, oldest first, one stream each.
//!
//! At the end of DATA the session waits up to `handoff_timeout` for the drain's `durable`, and
//! then answers 250 having written nothing. Without a link, or without an answer in time, the
//! message is spilled to the spool and offered later; a late `durable` makes that later offer a
//! repeat the drain recognises.
//!
//! A message is deleted only when the drain answers `durable`: it's fsynced in the drain's
//! custody. Any other answer holds it back for `retry_interval`. A broken link offers it again as
//! soon as a drain is connected; no answer within `timeout` holds it back like a deferral. The
//! lease in the index keeps two offers of one message from overlapping.

use std::sync::Arc;
use std::time::Duration;

use hopmail_core::config::RelayLink;
use hopmail_core::id::MessageId;
use hopmail_core::link::{self, Offer, Outcome, Request, Seq, StatusAck, Verdict};
use hopmail_core::seal::Recipients;
use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, debug, info, warn};

use crate::metrics::{RelayMetrics, inc};
use crate::model::now_ms;
use crate::spool::Spool;

/// Messages offered at once. The drain grants as many streams as it handles at once
/// (`drain.concurrency`); offers beyond that wait for a stream.
const IN_FLIGHT: usize = 16;

/// How often held-back messages are checked for being due again, at most.
const TICK: Duration = Duration::from_secs(15);

/// How often the relay tells the drain which ledger numbers are still open.
pub const STATUS_EVERY: Duration = Duration::from_secs(30);

/// Loads the link key and builds the QUIC server config. Fails before anything listens.
pub fn prepare(cfg: &RelayLink) -> Result<quinn::ServerConfig, String> {
    let key = link::LinkKey::load(&cfg.key).map_err(|e| format!("relay.link.key: {e}"))?;
    link::server_config(
        &key,
        cfg.drain_key,
        link::Tuning {
            initial_mtu: cfg.initial_mtu,
            streams: 0,
        },
    )
    .map_err(|e| e.to_string())
}

/// The connection to the drain, if one is up, shared by the sessions and the offer loop.
#[derive(Clone, Debug)]
pub struct Link {
    current: watch::Sender<Option<quinn::Connection>>,
    cfg: Arc<RelayLink>,
    metrics: RelayMetrics,
}

impl Link {
    /// No drain connected yet.
    #[must_use]
    pub fn new(cfg: RelayLink, metrics: RelayMetrics) -> Self {
        Self {
            current: watch::Sender::new(None),
            cfg: Arc::new(cfg),
            metrics,
        }
    }

    /// Hands a sealed message to the drain and waits up to `handoff_timeout` for `durable`.
    /// `Err` names why not, for `hopmail_relay_spills_total{reason}`; the caller spills it.
    ///
    /// Logs the start and the outcome at info, within the caller's `message` span.
    pub async fn hand_over(
        &self,
        id: MessageId,
        seq: Seq,
        sealed: &[u8],
    ) -> Result<(), &'static str> {
        let Some(conn) = self.current.borrow().clone() else {
            return Err("link_down");
        };
        info!(size = sealed.len(), "handing over to the drain");
        let start = std::time::Instant::now();
        let res = tokio::time::timeout(
            self.cfg.handoff_timeout.get(),
            exchange(
                &conn,
                id,
                Some(seq),
                sealed.len() as u64,
                Source::Bytes(sealed),
            ),
        )
        .await;
        let elapsed = start.elapsed();
        self.metrics.handoff_seconds.observe(elapsed.as_secs_f64());
        match res {
            Ok(Ok(v)) if v.outcome == Outcome::Durable => {
                inc(&self.metrics.handoff, &[("result", "durable")]);
                info!(?elapsed, "the drain has it");
                Ok(())
            }
            Ok(Ok(v)) => {
                info!(?elapsed, outcome = ?v.outcome, detail = %v.detail, "the drain didn't take it at once");
                Err("deferred")
            }
            Ok(Err(e)) => {
                info!(?elapsed, error = %e, "handing over failed");
                Err("link_error")
            }
            Err(_) => {
                info!(
                    ?elapsed,
                    "the drain didn't answer within relay.link.handoff_timeout"
                );
                Err("timeout")
            }
        }
    }
}

/// Listens for the drain and offers it spooled mail until `shutdown`. When `seal` isn't the key
/// set the stored targets and notes are sealed to, has the drain seal them again
/// ([`link::Reseal`]).
pub async fn serve(
    link: Link,
    server: quinn::ServerConfig,
    spool: Spool,
    seal: Recipients,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let (cfg, metrics) = (Arc::clone(&link.cfg), link.metrics.clone());
    let endpoint = quinn::Endpoint::server(server, cfg.listen)
        .map_err(|e| format!("link listener {}: {e}", cfg.listen))?;
    info!(addr = %cfg.listen, "link listening");
    // Leases left by a previous run belong to offers that no longer exist.
    spool
        .store()
        .run(crate::store::Store::release_all)
        .await
        .map_err(|e| format!("clearing old leases: {e}"))?;
    let conn = link.current.subscribe();
    let acceptor = tokio::spawn(accept(
        endpoint.clone(),
        link.current.clone(),
        metrics.clone(),
    ));
    let statuses = tokio::spawn(status_loop(link.current.subscribe(), spool.clone()));
    let reseals = tokio::spawn(reseal_loop(
        link.current.subscribe(),
        spool.store().clone(),
        seal,
        metrics.clone(),
    ));
    offer_loop(conn, cfg, &spool, &metrics, &mut shutdown).await;
    acceptor.abort();
    statuses.abort();
    reseals.abort();
    endpoint.close(0u32.into(), b"relay stopping");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    Ok(())
}

/// Accepts connections; the newest drain replaces any older one.
async fn accept(
    endpoint: quinn::Endpoint,
    current: watch::Sender<Option<quinn::Connection>>,
    metrics: RelayMetrics,
) {
    while let Some(incoming) = endpoint.accept().await {
        let (current, metrics) = (current.clone(), metrics.clone());
        tokio::spawn(async move {
            let remote = incoming.remote_address();
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    // Anyone can send a UDP packet here; only the pinned drain gets further.
                    debug!(%remote, error = %e, "link handshake failed");
                    return;
                }
            };
            info!(%remote, "drain connected");
            if let Some(old) = current.send_replace(Some(conn.clone())) {
                old.close(0u32.into(), b"replaced by a newer connection");
            }
            metrics.link_up.set(1);
            let why = conn.closed().await;
            current.send_if_modified(|c| {
                let ours = c
                    .as_ref()
                    .is_some_and(|c| c.stable_id() == conn.stable_id());
                if ours {
                    *c = None;
                    metrics.link_up.set(0);
                }
                ours
            });
            warn!(kind = kind::HANDOFF, %remote, reason = %why, "drain disconnected");
        });
    }
}

/// Sends the drain the ledger's status on connecting and every [`STATUS_EVERY`] after.
async fn status_loop(mut conn: watch::Receiver<Option<quinn::Connection>>, spool: Spool) {
    loop {
        let current = conn.borrow_and_update().clone();
        if let Some(c) = current {
            let status = spool.ledger().status();
            let void = status.void.clone();
            let sent = async {
                let (mut send, mut recv) = c.open_bi().await.map_err(|e| e.to_string())?;
                link::write_frame(&mut send, &Request::Status(status)).await?;
                send.finish().map_err(|e| e.to_string())?;
                link::read_frame::<StatusAck>(&mut recv).await
            };
            match tokio::time::timeout(STATUS_EVERY, sent).await {
                Ok(Ok(StatusAck {})) => spool.ledger().acknowledged(void).await,
                Ok(Err(e)) => debug!(error = %e, "sending the ledger status failed"),
                Err(_) => debug!("the drain didn't acknowledge the ledger status"),
            }
        }
        tokio::select! {
            r = conn.changed() => if r.is_err() { return },
            () = tokio::time::sleep(STATUS_EVERY) => {}
        }
    }
}

/// How long a failed re-seal waits before it's tried again.
const RESEAL_RETRY: Duration = Duration::from_secs(300);

/// How long the drain gets to answer one [`link::Reseal`].
const RESEAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Identifies a key set: the first 8 bytes of SHA-256 over its sorted keys.
fn fingerprint(seal: &Recipients) -> u64 {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(seal.keys().join("\n"));
    let mut b = [0u8; 8];
    b.copy_from_slice(&digest[..8]);
    u64::from_be_bytes(b)
}

/// Brings every stored target and note to the current `seal.recipients`. The relay can't open
/// them, so the drain does: when the key set differs from the one recorded in `state.redb`, each
/// field goes to the drain ([`link::Reseal`]) and comes back sealed to `drain.seal_recipients`,
/// which must be the same keys. Done once per change of keys; retried until it succeeds.
async fn reseal_loop(
    mut conn: watch::Receiver<Option<quinn::Connection>>,
    store: crate::store::Store,
    seal: Recipients,
    metrics: RelayMetrics,
) {
    if seal.is_empty() {
        return;
    }
    let fp = fingerprint(&seal);
    if !reseal_needed(&store, fp, &metrics).await {
        return;
    }
    info!("seal.recipients changed: stored targets and notes will be sealed again by the drain");
    loop {
        let current = conn.borrow_and_update().clone();
        if let Some(c) = current {
            let ask = |req| ask_drain(c.clone(), req);
            if reseal_pass(&store, &seal, fp, ask, &metrics).await {
                return;
            }
            tokio::select! {
                r = conn.changed() => if r.is_err() { return },
                () = tokio::time::sleep(RESEAL_RETRY) => {}
            }
        } else if conn.changed().await.is_err() {
            return;
        }
    }
}

/// Whether stored fields need sealing again to the key set `fp` names. A database that never
/// recorded a key set predates re-sealing: what it holds was sealed to the current set, which is
/// recorded now, so the next change of keys is noticed.
async fn reseal_needed(store: &crate::store::Store, fp: u64, metrics: &RelayMetrics) -> bool {
    match store.run(crate::store::Store::sealed_to).await {
        Ok(Some(have)) => have != fp,
        Ok(None) => {
            if let Err(e) = store.run(move |s| s.set_sealed_to(fp)).await {
                metrics.error(kind::STATE_DB);
                warn!(kind = kind::STATE_DB, error = %e, "recording the seal key set");
            }
            false
        }
        Err(e) => {
            metrics.error(kind::STATE_DB);
            warn!(kind = kind::STATE_DB, error = %e, "reading the seal key set");
            false
        }
    }
}

/// One attempt at [`reseal_all`], recording the key set `fp` names only once every field is
/// sealed to it. Returns whether it was recorded.
async fn reseal_pass<F, Fut>(
    store: &crate::store::Store,
    seal: &Recipients,
    fp: u64,
    ask: F,
    metrics: &RelayMetrics,
) -> bool
where
    F: FnMut(link::Reseal) -> Fut,
    Fut: Future<Output = Result<link::Resealed, String>>,
{
    match reseal_all(store, seal, ask).await {
        Ok(n) => {
            if let Err(e) = store.run(move |s| s.set_sealed_to(fp)).await {
                metrics.error(kind::STATE_DB);
                warn!(kind = kind::STATE_DB, error = %e, "recording the seal key set");
                false
            } else {
                info!(
                    fields = n,
                    "every stored target and note is sealed to the current seal.recipients"
                );
                true
            }
        }
        Err(e) => {
            metrics.error(kind::SEAL);
            warn!(kind = kind::SEAL, error = %e, retry_in = ?RESEAL_RETRY, "stored targets and notes aren't all sealed to the current seal.recipients yet");
            false
        }
    }
}

/// Sends one [`link::Reseal`] to the drain and reads its answer.
async fn ask_drain(conn: quinn::Connection, req: link::Reseal) -> Result<link::Resealed, String> {
    let exchange = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        link::write_frame(&mut send, &Request::Reseal(req)).await?;
        send.finish().map_err(|e| e.to_string())?;
        link::read_frame_max::<link::Resealed>(&mut recv, link::MAX_STATUS_FRAME).await
    };
    tokio::time::timeout(RESEAL_TIMEOUT, exchange)
        .await
        .map_err(|_| "the drain didn't answer a re-seal request".to_owned())?
        .map_err(|e| format!("re-seal request: {e}"))
}

/// One pass over every sealed field, each batch answered by `ask`. Returns how many were
/// replaced; an error leaves the rest as they were, for the next pass.
async fn reseal_all<F, Fut>(
    store: &crate::store::Store,
    seal: &Recipients,
    mut ask: F,
) -> Result<usize, String>
where
    F: FnMut(link::Reseal) -> Fut,
    Fut: Future<Output = Result<link::Resealed, String>>,
{
    let fields = store
        .run(crate::store::Store::sealed_fields)
        .await
        .map_err(|e| e.to_string())?;
    let want = seal.keys();
    let (mut replaced, mut unopened) = (0, 0);
    for chunk in fields.chunks(link::MAX_RESEAL_ITEMS) {
        let answer = ask(link::Reseal {
            items: chunk.to_vec(),
        })
        .await?;
        if answer.recipients.is_empty() {
            return Err(format!("the drain can't re-seal: {}", answer.detail));
        }
        if answer.recipients != want {
            return Err(
                "drain.seal_recipients isn't the same key set as relay.seal.recipients".into(),
            );
        }
        if answer.items.len() != chunk.len() {
            return Err("the drain's answer doesn't match the request".into());
        }
        let map: std::collections::HashMap<String, String> = chunk
            .iter()
            .zip(answer.items)
            .filter_map(|(old, new)| Some((old.clone(), new?)))
            .collect();
        unopened += chunk.len() - map.len();
        replaced += store
            .run(move |s| s.replace_sealed(&map))
            .await
            .map_err(|e| e.to_string())?;
    }
    if unopened > 0 {
        return Err(format!(
            "{unopened} stored targets or notes didn't open at the drain (see its log; check drain.identities and drain.expect_stanzas)"
        ));
    }
    Ok(replaced)
}

async fn offer_loop(
    mut conn: watch::Receiver<Option<quinn::Connection>>,
    cfg: Arc<RelayLink>,
    spool: &Spool,
    metrics: &RelayMetrics,
    shutdown: &mut watch::Receiver<bool>,
) {
    let ttl = i64::try_from(cfg.timeout.get().as_millis())
        .unwrap_or(i64::MAX / 2)
        .saturating_add(60_000);
    let tick = cfg
        .retry_interval
        .get()
        .clamp(Duration::from_millis(100), TICK);
    let mut inflight = tokio::task::JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let current = conn.borrow().clone();
        if let Some(c) = current {
            while inflight.len() < IN_FLIGHT {
                let got = spool
                    .store()
                    .run(move |s| s.lease(1, now_ms(), ttl, hopmail_core::id::random_token))
                    .await;
                match got.map(|v| v.into_iter().next()) {
                    Ok(Some((id, q))) => {
                        let span = tracing::info_span!("offer", msg = %id, attempt = q.attempts);
                        inflight.spawn(
                            offer(
                                c.clone(),
                                spool.clone(),
                                metrics.clone(),
                                Arc::clone(&cfg),
                                id,
                                q.seq,
                                q.size,
                            )
                            .instrument(span),
                        );
                    }
                    Ok(None) => break,
                    Err(e) => {
                        metrics.error(kind::STATE_DB);
                        warn!(kind = kind::STATE_DB, error = %e, "can't read the spool index");
                        break;
                    }
                }
            }
        }
        tokio::select! {
            Some(_) = inflight.join_next(), if !inflight.is_empty() => {}
            () = spool.added() => {}
            r = conn.changed() => if r.is_err() { break },
            () = tokio::time::sleep(tick) => {}
            _ = shutdown.changed() => {}
        }
    }
    // Unfinished offers are abandoned; their leases are cleared on the next start, and the drain
    // remembers what it already delivered.
    inflight.abort_all();
}

async fn offer(
    conn: quinn::Connection,
    spool: Spool,
    metrics: RelayMetrics,
    cfg: Arc<RelayLink>,
    id: MessageId,
    seq: Option<Seq>,
    size: u64,
) {
    let later = || {
        now_ms().saturating_add(
            i64::try_from(cfg.retry_interval.get().as_millis()).unwrap_or(i64::MAX / 2),
        )
    };
    let res = async {
        let file = spool.open_message(id).await.map_err(|e| e.to_string())?;
        exchange(&conn, id, seq, size, Source::File(file)).await
    };
    let res = tokio::time::timeout(cfg.timeout.get(), res).await;
    let verdict = match res {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            inc(&metrics.handoff, &[("result", "link_error")]);
            warn!(kind = kind::HANDOFF, error = %e, "offering a message failed; it'll be offered again");
            // A dead link offers it again on reconnect; a live one that failed holds it back.
            let r = if conn.close_reason().is_some() {
                spool.store().run(move |s| s.release(id)).await
            } else {
                let until = later();
                spool.store().run(move |s| s.defer(id, until)).await
            };
            if let Err(e) = r {
                warn!(kind = kind::STATE_DB, error = %e, "updating the lease");
            }
            return;
        }
        Err(_) => Verdict {
            outcome: Outcome::Deferred,
            detail: format!("no answer within {:?}", cfg.timeout.get()),
        },
    };
    let label = match verdict.outcome {
        Outcome::Durable => "durable",
        Outcome::Deferred => "deferred",
        Outcome::Rejected => "rejected",
        Outcome::Unknown => "unknown",
    };
    inc(&metrics.handoff, &[("result", label)]);
    match verdict.outcome {
        Outcome::Durable => {
            match spool.remove(id).await {
                Ok(()) => info!("the drain has it; deleted"),
                Err(e) => {
                    metrics.error(kind::SPOOL_IO);
                    tracing::error!(kind = kind::SPOOL_IO, error = %e, "the drain has it, but deleting failed; it'll be offered again");
                }
            }
            return;
        }
        Outcome::Rejected => {
            metrics.error(kind::HANDOFF);
            tracing::error!(kind = kind::HANDOFF, detail = %verdict.detail, "the drain won't take this message; it stays spooled");
        }
        Outcome::Deferred | Outcome::Unknown => {
            warn!(kind = kind::HANDOFF, outcome = label, detail = %verdict.detail, "the drain didn't take it; holding it back");
        }
    }
    let until = later();
    if let Err(e) = spool.store().run(move |s| s.defer(id, until)).await {
        warn!(kind = kind::STATE_DB, error = %e, "updating the lease");
    }
}

/// Where an offer's sealed bytes come from.
enum Source<'a> {
    File(tokio::fs::File),
    Bytes(&'a [u8]),
}

/// Sends the offer and the sealed bytes, and reads the verdict.
async fn exchange(
    conn: &quinn::Connection,
    id: MessageId,
    seq: Option<Seq>,
    size: u64,
    src: Source<'_>,
) -> Result<Verdict, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    link::write_frame(
        &mut send,
        &Request::Offer(Offer {
            id: id.to_string(),
            size,
            seq,
        }),
    )
    .await?;
    let sent = match src {
        Source::File(mut f) => tokio::io::copy(&mut f, &mut send)
            .await
            .map_err(|e| e.to_string())?,
        Source::Bytes(b) => {
            send.write_all(b).await.map_err(|e| e.to_string())?;
            b.len() as u64
        }
    };
    if sent != size {
        return Err(format!(
            "the spool file holds {sent} bytes, the index says {size}"
        ));
    }
    send.finish().map_err(|e| e.to_string())?;
    link::read_frame(&mut recv).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use crate::model::User;
    use crate::store::Store;
    use hopmail_core::hash::HashKey;
    use hopmail_core::seal::generate;

    /// A directory whose fields were sealed to key set `1`, holding two users' sealed targets.
    fn rotated() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("state.redb"), HashKey::generate()).unwrap();
        for (id, sealed) in [("local:a", "sealed-a"), ("local:b", "sealed-b")] {
            s.put_user(&User {
                id: id.into(),
                name: id.into(),
                sealed_target: Some(sealed.into()),
                account_public: None,
                admin: false,
                chosen_alias_limit: 10,
                created_at: 0,
            })
            .unwrap();
        }
        s.set_sealed_to(1).unwrap();
        (dir, s)
    }

    fn keys(n: usize) -> Recipients {
        let keys: Vec<String> = (0..n).map(|_| generate().recipient).collect();
        Recipients::load(&keys).unwrap()
    }

    fn metrics() -> RelayMetrics {
        RelayMetrics::new(&mut prometheus_client::registry::Registry::default())
    }

    /// A drain that answers every request with `recipients`, re-sealing every item except
    /// `unopened`.
    fn drain(
        recipients: Vec<String>,
        unopened: &'static str,
    ) -> impl FnMut(link::Reseal) -> std::future::Ready<Result<link::Resealed, String>> {
        move |req| {
            std::future::ready(Ok(link::Resealed {
                items: req
                    .items
                    .iter()
                    .map(|i| (i != unopened).then(|| format!("{i}-new")))
                    .collect(),
                recipients: recipients.clone(),
                detail: String::new(),
            }))
        }
    }

    async fn pass(
        s: &Store,
        seal: &Recipients,
        ask: impl FnMut(link::Reseal) -> std::future::Ready<Result<link::Resealed, String>>,
    ) -> bool {
        reseal_pass(s, seal, fingerprint(seal), ask, &metrics()).await
    }

    #[tokio::test]
    async fn a_refused_reseal_records_nothing() {
        let seal = keys(2);
        let fields = ["sealed-a", "sealed-b"];

        // The drain has no seal_recipients: nothing re-sealed, nothing recorded.
        let (_d, s) = rotated();
        assert!(!pass(&s, &seal, drain(vec![], "")).await);
        assert_eq!(s.sealed_to().unwrap(), Some(1));
        assert_eq!(s.sealed_fields().unwrap(), fields);

        // The drain seals to another key set than the relay's.
        let (_d, s) = rotated();
        assert!(!pass(&s, &seal, drain(keys(2).keys(), "")).await);
        assert_eq!(s.sealed_to().unwrap(), Some(1));
        assert_eq!(s.sealed_fields().unwrap(), fields);

        // One field didn't open: the other is replaced, but the key set isn't recorded.
        let (_d, s) = rotated();
        assert!(!pass(&s, &seal, drain(seal.keys(), "sealed-b")).await);
        assert_eq!(s.sealed_to().unwrap(), Some(1));
        assert_eq!(s.sealed_fields().unwrap(), ["sealed-a-new", "sealed-b"]);

        // The drain didn't answer.
        let (_d, s) = rotated();
        let silent = |_| std::future::ready(Err("timed out".to_owned()));
        assert!(!pass(&s, &seal, silent).await);
        assert_eq!(s.sealed_to().unwrap(), Some(1));

        // Every field re-sealed to the relay's own keys: now it's recorded.
        let (_d, s) = rotated();
        assert!(pass(&s, &seal, drain(seal.keys(), "")).await);
        assert_eq!(s.sealed_to().unwrap(), Some(fingerprint(&seal)));
        assert_eq!(s.sealed_fields().unwrap(), ["sealed-a-new", "sealed-b-new"]);
    }

    #[tokio::test]
    async fn a_database_without_a_key_set_records_the_current_one() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(&dir.path().join("state.redb"), HashKey::generate()).unwrap();
        let (seal, next) = (keys(2), keys(2));
        let m = metrics();

        // First start after the upgrade: no re-seal, but the current set is recorded...
        assert!(!reseal_needed(&s, fingerprint(&seal), &m).await);
        assert_eq!(s.sealed_to().unwrap(), Some(fingerprint(&seal)));
        // ...so the same keys need nothing, and the next rotation is noticed.
        assert!(!reseal_needed(&s, fingerprint(&seal), &m).await);
        assert!(reseal_needed(&s, fingerprint(&next), &m).await);
        assert_eq!(s.sealed_to().unwrap(), Some(fingerprint(&seal)));
    }
}
