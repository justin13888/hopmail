//! The drain's end of the link ([`hopmail_core::link`]): dials the relay, keeps one connection
//! up, and takes each message the relay offers, on its own stream, into custody.
//!
//! The drain answers `durable` only once the message is fsynced in custody; the relay deletes its
//! copy on that answer and on nothing else. A repeated offer (the answer was lost) finds the
//! message already in custody and is answered `durable` again.

use std::net::SocketAddr;
use std::time::Duration;

use hopmail_core::config::DrainLink;
use hopmail_core::link::{self, Offer, Outcome, Request, Status, StatusAck, Verdict};
use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, debug, info, warn};

use crate::custody::Custody;
use crate::metrics::{DrainMetrics, inc};

const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How long one address gets to complete the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Loads the link key and builds the QUIC client config. Fails before anything connects.
pub fn prepare(cfg: &DrainLink, concurrency: u32) -> Result<quinn::ClientConfig, String> {
    let key = link::LinkKey::load(&cfg.key).map_err(|e| format!("drain.link.key: {e}"))?;
    link::client_config(
        &key,
        cfg.relay_key,
        link::Tuning {
            initial_mtu: cfg.initial_mtu,
            streams: concurrency,
        },
    )
    .map_err(|e| e.to_string())
}

/// Connects, serves, and reconnects with backoff until `shutdown`. On shutdown, messages in
/// hand are finished first.
pub async fn run(
    client: quinn::ClientConfig,
    cfg: DrainLink,
    max_sealed: u64,
    custody: Custody,
    metrics: DrainMetrics,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        if *shutdown.borrow() {
            return;
        }
        let attempt = tokio::select! {
            r = connect(&client, &cfg.relay) => r,
            _ = shutdown.changed() => return,
        };
        match attempt {
            Ok((endpoint, conn)) => {
                info!(relay = %cfg.relay, addr = %conn.remote_address(), "connected to the relay");
                metrics.connected.set(1);
                metrics.touch();
                backoff = Duration::from_secs(1);
                let stopping = serve(&conn, max_sealed, &custody, &metrics, &mut shutdown).await;
                metrics.connected.set(0);
                if stopping {
                    conn.close(0u32.into(), b"drain stopping");
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
                    return;
                }
            }
            Err(e) => {
                metrics.error(kind::HANDOFF);
                warn!(kind = kind::HANDOFF, relay = %cfg.relay, error = %e, retry_in = ?backoff, "can't reach the relay");
            }
        }
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Tries each address `relay` resolves to, in order, until one completes the handshake.
async fn connect(
    client: &quinn::ClientConfig,
    relay: &str,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(relay)
        .await
        .map_err(|e| format!("resolving {relay}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("{relay} resolves to nothing"));
    }
    let mut errors = Vec::new();
    for addr in addrs {
        match connect_to(client, addr).await {
            Ok(c) => return Ok(c),
            Err(e) => errors.push(format!("{addr}: {e}")),
        }
    }
    Err(errors.join("; "))
}

async fn connect_to(
    client: &quinn::ClientConfig,
    addr: SocketAddr,
) -> Result<(quinn::Endpoint, quinn::Connection), String> {
    let local: SocketAddr = if addr.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = quinn::Endpoint::client(local).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(client.clone());
    let connecting = endpoint
        .connect(addr, link::SERVER_NAME)
        .map_err(|e| e.to_string())?;
    // A silent address (nothing listening, UDP dropped) would otherwise take the idle timeout.
    let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
        .await
        .map_err(|_| "no answer".to_owned())?
        .map_err(|e| e.to_string())?;
    Ok((endpoint, conn))
}

/// Handles offers until the connection ends (false) or `shutdown` (true).
async fn serve(
    conn: &quinn::Connection,
    max_sealed: u64,
    custody: &Custody,
    metrics: &DrainMetrics,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let mut tasks = tokio::task::JoinSet::new();
    let stopping = loop {
        tokio::select! {
            s = conn.accept_bi() => match s {
                Ok((send, recv)) => {
                    let span = tracing::info_span!("offer", stream = %send.id());
                    tasks.spawn(handle(send, recv, max_sealed, custody.clone(), metrics.clone()).instrument(span));
                }
                Err(e) => {
                    metrics.error(kind::HANDOFF);
                    warn!(kind = kind::HANDOFF, error = %e, "lost the link to the relay");
                    break false;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = shutdown.changed() => break true,
        }
    };
    if stopping {
        info!(in_hand = tasks.len(), "finishing messages in hand");
        while tasks.join_next().await.is_some() {}
    } else {
        // Receives in hand can't be answered any more; the relay offers them again.
        tasks.abort_all();
    }
    stopping
}

async fn handle(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    max_sealed: u64,
    custody: Custody,
    metrics: DrainMetrics,
) {
    let offer: Offer = match link::read_frame_max(&mut recv, link::MAX_STATUS_FRAME).await {
        Ok(Request::Offer(o)) => o,
        Ok(Request::Status(st)) => return status(send, st, custody, metrics).await,
        Ok(Request::Unknown) => {
            debug!("a request this drain doesn't know; ignored");
            return;
        }
        Err(e) => {
            warn!(kind = kind::HANDOFF, error = %e, "unreadable request");
            return;
        }
    };
    let verdict = if offer.size > max_sealed {
        metrics.error(kind::OPEN);
        tracing::error!(kind = kind::OPEN, msg = %offer.id, size = offer.size, "offered a sealed message over the size limit");
        Verdict {
            outcome: Outcome::Rejected,
            detail: format!("over the drain's {max_sealed}-byte limit (drain.max_message_size)"),
        }
    } else {
        #[allow(clippy::cast_possible_truncation, reason = "bounded by max_sealed")]
        let mut sealed = vec![0u8; offer.size as usize];
        if let Err(e) = recv.read_exact(&mut sealed).await {
            warn!(kind = kind::HANDOFF, msg = %offer.id, error = %e, "the offer broke off");
            return;
        }
        metrics.touch();
        match custody.receive(&offer.id, offer.seq, &sealed).await {
            Ok(()) => {
                hopmail_core::crash::point("drain.custody");
                debug!(msg = %offer.id, size = offer.size, "in custody");
                Verdict {
                    outcome: Outcome::Durable,
                    detail: String::new(),
                }
            }
            Err(e) => {
                metrics.error(kind::SPOOL_IO);
                tracing::error!(kind = kind::SPOOL_IO, msg = %offer.id, error = %e, "couldn't take custody");
                Verdict {
                    outcome: Outcome::Deferred,
                    detail: e.to_string(),
                }
            }
        }
    };
    let sent = async {
        link::write_frame(&mut send, &verdict).await?;
        send.finish().map_err(|e| e.to_string())
    };
    if let Err(e) = sent.await {
        warn!(kind = kind::HANDOFF, msg = %offer.id, error = %e, "couldn't answer the relay; it'll offer the message again");
    }
}

/// Checks the ledger against the relay's status, reports gaps, and acknowledges.
async fn status(mut send: quinn::SendStream, st: Status, custody: Custody, metrics: DrainMetrics) {
    let epoch = st.epoch;
    let gaps = match tokio::task::spawn_blocking(move || custody.reconcile_ledger(&st)).await {
        Ok(Ok(g)) => g,
        Ok(Err(e)) => {
            metrics.error(kind::SPOOL_IO);
            tracing::error!(kind = kind::SPOOL_IO, error = %e, "checking the ledger failed");
            return;
        }
        Err(_) => return,
    };
    for s in &gaps.lost {
        metrics.error(kind::LOST);
        inc(&metrics.ledger_gaps, &[("class", "lost")]);
        tracing::error!(kind = kind::LOST, seq = %s, "the relay accepted a message the drain never received, and no longer has it");
    }
    for s in &gaps.unconfirmed {
        inc(&metrics.ledger_gaps, &[("class", "unconfirmed")]);
        warn!(kind = kind::LOST, seq = %s, "a message was being handed over when the relay stopped; its sender most likely got no 250 and retried");
    }
    debug!(epoch, "ledger checked");
    let sent = async {
        link::write_frame(&mut send, &StatusAck {}).await?;
        send.finish().map_err(|e| e.to_string())
    };
    if let Err(e) = sent.await {
        debug!(error = %e, "couldn't acknowledge the ledger status");
    }
}
