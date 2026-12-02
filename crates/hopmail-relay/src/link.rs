//! The relay's end of the link ([`hopmail_core::link`]): accepts the drain's connection and
//! offers it every spooled message, oldest first, one stream each.
//!
//! A message is deleted only when the drain answers `durable`: it's fsynced in the drain's
//! custody. Any other answer holds it back for `retry_interval`. A broken link offers it again as
//! soon as a drain is connected; no answer within `timeout` holds it back like a deferral. The
//! lease in the index keeps two offers of one message from overlapping.

use std::sync::Arc;
use std::time::Duration;

use hopmail_core::config::RelayLink;
use hopmail_core::id::MessageId;
use hopmail_core::link::{self, Offer, Outcome, Verdict};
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

/// Listens for the drain and offers it mail until `shutdown`.
pub async fn serve(
    server: quinn::ServerConfig,
    cfg: RelayLink,
    spool: Spool,
    metrics: RelayMetrics,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let endpoint = quinn::Endpoint::server(server, cfg.listen)
        .map_err(|e| format!("link listener {}: {e}", cfg.listen))?;
    info!(addr = %cfg.listen, "link listening");
    // Leases left by a previous run belong to offers that no longer exist.
    spool
        .store()
        .run(crate::store::Store::release_all)
        .await
        .map_err(|e| format!("clearing old leases: {e}"))?;
    let (current, conn) = watch::channel(None);
    let acceptor = tokio::spawn(accept(endpoint.clone(), current, metrics.clone()));
    offer_loop(conn, Arc::new(cfg), &spool, &metrics, &mut shutdown).await;
    acceptor.abort();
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
    size: u64,
) {
    let later = || {
        now_ms().saturating_add(
            i64::try_from(cfg.retry_interval.get().as_millis()).unwrap_or(i64::MAX / 2),
        )
    };
    let res = tokio::time::timeout(cfg.timeout.get(), exchange(&conn, &spool, id, size)).await;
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

/// Sends the offer and the sealed bytes, and reads the verdict.
async fn exchange(
    conn: &quinn::Connection,
    spool: &Spool,
    id: MessageId,
    size: u64,
) -> Result<Verdict, String> {
    let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
    let mut file = spool.open_message(id).await.map_err(|e| e.to_string())?;
    link::write_frame(
        &mut send,
        &Offer {
            id: id.to_string(),
            size,
        },
    )
    .await?;
    let sent = tokio::io::copy(&mut file, &mut send)
        .await
        .map_err(|e| e.to_string())?;
    if sent != size {
        return Err(format!(
            "the spool file holds {sent} bytes, the index says {size}"
        ));
    }
    send.finish().map_err(|e| e.to_string())?;
    link::read_frame(&mut recv).await
}
