//! The drain's end of the link ([`hopmail_core::link`]): dials the relay, keeps one connection
//! up, and takes each message the relay offers, on its own stream, into custody.
//!
//! The drain answers `durable` only once the message is fsynced in custody; the relay deletes its
//! copy on that answer and on nothing else. A repeated offer (the answer was lost) finds the
//! message already in custody and is answered `durable` again.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hopmail_core::config::DrainLink;
use hopmail_core::link::{
    self, Offer, Outcome, Request, Reseal, Resealed, Status, StatusAck, Verdict,
};
use hopmail_core::seal::{Opener, Recipients};
use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, debug, info, warn};

use crate::custody::Custody;
use crate::metrics::{DrainMetrics, inc};

const MAX_BACKOFF: Duration = Duration::from_secs(60);

/// How long one address gets to complete the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Opens stored fields the relay sends ([`Reseal`]) and seals them again to
/// `drain.seal_recipients`. The keys are the drain's own: a relay naming them could have targets
/// sealed to a key of its own.
pub struct Resealer {
    opener: Arc<Opener>,
    to: Option<Recipients>,
}

impl std::fmt::Debug for Resealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resealer")
            .field("to", &self.to)
            .finish_non_exhaustive()
    }
}

impl Resealer {
    /// `to` is `None` when `drain.seal_recipients` is unset: every request is refused.
    #[must_use]
    pub fn new(opener: Arc<Opener>, to: Option<Recipients>) -> Self {
        Self { opener, to }
    }

    /// Seals each item again, or answers why not.
    #[must_use]
    pub fn reseal(&self, req: &Reseal) -> Resealed {
        let Some(to) = &self.to else {
            return Resealed {
                items: vec![None; req.items.len()],
                recipients: Vec::new(),
                detail: "drain.seal_recipients is unset".into(),
            };
        };
        if req.items.len() > link::MAX_RESEAL_ITEMS {
            return Resealed {
                items: vec![None; req.items.len()],
                recipients: Vec::new(),
                detail: format!("more than {} items", link::MAX_RESEAL_ITEMS),
            };
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        let items: Vec<Option<String>> = req
            .items
            .iter()
            .map(|item| {
                let sealed = b64.decode(item).ok()?;
                let opened = self.opener.open(&sealed).ok()?;
                hopmail_core::seal::seal_all(to, &opened.message, &opened.meta)
                    .ok()
                    .map(|s| b64.encode(s))
            })
            .collect();
        let failed = items.iter().filter(|i| i.is_none()).count();
        Resealed {
            items,
            recipients: to.keys(),
            detail: if failed == 0 {
                String::new()
            } else {
                format!("{failed} didn't open")
            },
        }
    }
}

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
    resealer: Arc<Resealer>,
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
                let stopping = serve(
                    &conn,
                    max_sealed,
                    &custody,
                    &resealer,
                    &metrics,
                    &mut shutdown,
                )
                .await;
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
    resealer: &Arc<Resealer>,
    metrics: &DrainMetrics,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let mut tasks = tokio::task::JoinSet::new();
    let stopping = loop {
        tokio::select! {
            s = conn.accept_bi() => match s {
                Ok((send, recv)) => {
                    let span = tracing::info_span!("offer", stream = %send.id());
                    let ctx = (custody.clone(), Arc::clone(resealer), metrics.clone());
                    tasks.spawn(handle(send, recv, max_sealed, ctx).instrument(span));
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
        // Receives in hand can't be answered any more; the relay offers them again. Those still reading
        // end by themselves with the connection; one that's writing finishes, so a new offer of it is
        // answered from custody instead of refused as being received already.
        tasks.detach_all();
    }
    stopping
}

async fn handle(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    max_sealed: u64,
    (custody, resealer, metrics): (Custody, Arc<Resealer>, DrainMetrics),
) {
    let offer: Offer = match link::read_frame_max(&mut recv, link::MAX_STATUS_FRAME).await {
        Ok(Request::Offer(o)) => o,
        Ok(Request::Status(st)) => return status(send, st, custody, metrics).await,
        Ok(Request::Reseal(r)) => return reseal(send, r, resealer, metrics).await,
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
        take_custody(&custody, &offer, &sealed, &metrics).await
    };
    let sent = async {
        link::write_frame(&mut send, &verdict).await?;
        send.finish().map_err(|e| e.to_string())
    };
    if let Err(e) = sent.await {
        warn!(kind = kind::HANDOFF, msg = %offer.id, error = %e, "couldn't answer the relay; it'll offer the message again");
    }
}

/// Writes an offered message into custody and says what to answer the relay. Logs taking it at
/// info, with its id as `msg`.
async fn take_custody(
    custody: &Custody,
    offer: &Offer,
    sealed: &[u8],
    metrics: &DrainMetrics,
) -> Verdict {
    match custody.receive(&offer.id, offer.seq, sealed).await {
        Ok(()) => {
            hopmail_core::crash::point("drain.custody");
            info!(msg = %offer.id, size = offer.size, "in custody");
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
}

/// Seals stored fields again (see [`Resealer`]) and answers.
async fn reseal(
    mut send: quinn::SendStream,
    req: Reseal,
    resealer: Arc<Resealer>,
    metrics: DrainMetrics,
) {
    let n = req.items.len();
    let Ok(answer) = tokio::task::spawn_blocking(move || resealer.reseal(&req)).await else {
        return;
    };
    if answer.recipients.is_empty() {
        metrics.error(kind::SEAL);
        warn!(kind = kind::SEAL, detail = %answer.detail, "the relay asked to re-seal stored targets and notes, and this drain can't");
    } else if !answer.detail.is_empty() {
        metrics.error(kind::OPEN);
        warn!(kind = kind::OPEN, items = n, detail = %answer.detail, "some stored targets or notes didn't open for re-sealing");
    } else {
        debug!(items = n, "re-sealed stored targets and notes");
    }
    let sent = async {
        link::write_frame(&mut send, &answer).await?;
        send.finish().map_err(|e| e.to_string())
    };
    if let Err(e) = sent.await {
        debug!(error = %e, "couldn't answer a re-seal request");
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use hopmail_core::seal::{Meta, generate, seal_all};
    use hopmail_core::secret::ExposeSecret as _;

    fn meta() -> Meta {
        Meta {
            id: hopmail_core::id::MessageId::new(),
            received_at: String::new(),
            received_by: String::new(),
            client_ip: String::new(),
            helo: String::new(),
            tls: None,
            mail_from: String::new(),
            recipients: vec![],
            authentication_results: String::new(),
            handoff: None,
        }
    }

    #[tokio::test]
    async fn taking_custody_is_logged_at_info_with_the_message_id() {
        let dir = tempfile::tempdir().unwrap();
        let custody = Custody::open(dir.path()).unwrap();
        let metrics = DrainMetrics::new(&mut prometheus_client::registry::Registry::default());
        let id = hopmail_core::id::MessageId::new().to_string();
        let offer = Offer {
            id: id.clone(),
            size: 6,
            seq: None,
        };

        let events = crate::test_log::Events::default();
        let _guard = tracing::subscriber::set_default(events.clone());
        let verdict = take_custody(&custody, &offer, b"sealed", &metrics).await;
        assert_eq!(verdict.outcome, Outcome::Durable, "{}", verdict.detail);

        let line = events.find("in custody").unwrap();
        assert_eq!(crate::test_log::field(&line, "msg"), Some(id.as_str()));
        assert_eq!(crate::test_log::field(&line, "size"), Some("6"));
    }

    #[test]
    fn reseals_to_its_own_keys_only() {
        let dir = tempfile::tempdir().unwrap();
        let (drain, old, new) = (generate(), generate(), generate());
        let key = dir.path().join("drain.key");
        std::fs::write(&key, drain.identity.expose_secret()).unwrap();
        let opener = Arc::new(Opener::load(&[&key], &[2]).unwrap());
        let before = Recipients::load(&[drain.recipient.clone(), old.recipient]).unwrap();
        let after = Recipients::load(&[drain.recipient, new.recipient]).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        let stored = b64.encode(seal_all(&before, b"me@mail.internal", &meta()).unwrap());
        let req = Reseal {
            items: vec![stored, b64.encode(b"not sealed")],
        };

        let refused = Resealer::new(Arc::clone(&opener), None).reseal(&req);
        assert_eq!(refused.items, vec![None, None]);
        assert_eq!(refused.recipients, Vec::<String>::new());

        let got = Resealer::new(Arc::clone(&opener), Some(after.clone())).reseal(&req);
        assert_eq!(got.recipients, after.keys());
        assert!(got.items[1].is_none(), "garbage doesn't open");
        assert_eq!(got.detail, "1 didn't open");
        let again = b64.decode(got.items[0].as_ref().unwrap()).unwrap();
        let opened = opener.open(&again).unwrap();
        assert_eq!(opened.message.as_slice(), b"me@mail.internal");
    }
}
