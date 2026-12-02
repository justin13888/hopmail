//! Pull transport: lease from the queue, deliver, ack.
//!
//! A message is acked only after downstream said 2xx for every recipient. Anything else leaves
//! the lease to expire, so the queue offers it again after `lease_ttl`: a natural backoff that
//! needs no state here.

use std::sync::Arc;
use std::time::Duration;

use hopmail_core::telemetry::kind;
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::metrics::{DrainMetrics, inc};
use crate::process::{Handled, Processor};

#[derive(Debug, Deserialize)]
struct Leased {
    lease: String,
    id: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct Leases {
    leases: Vec<Leased>,
}

/// The pull loop's settings.
#[derive(Clone, Debug)]
pub struct Pull {
    /// The queue's drain API base URL.
    pub base: String,
    /// Messages per lease request.
    pub batch: u32,
    /// Wait between empty polls.
    pub poll: Duration,
}

/// Runs until `shutdown` turns true. Finishes the message in hand first.
pub async fn run(
    client: reqwest::Client,
    pull: Pull,
    proc: Arc<Processor>,
    metrics: DrainMetrics,
    mut shutdown: watch::Receiver<bool>,
) {
    let base = pull.base.trim_end_matches('/').to_owned();
    let mut backoff = pull.poll;
    info!(queue = %base, "pulling");
    loop {
        if *shutdown.borrow() {
            return;
        }
        let leases = match lease(&client, &base, pull.batch).await {
            Ok(l) => {
                metrics.touch();
                backoff = pull.poll;
                l
            }
            Err(e) => {
                metrics.error(kind::HANDOFF);
                warn!(kind = kind::HANDOFF, error = %e, retry_in = ?backoff, "can't reach the queue");
                if sleep_or_stop(&mut shutdown, backoff).await {
                    return;
                }
                backoff = (backoff * 2).min(Duration::from_secs(300));
                continue;
            }
        };
        if leases.is_empty() {
            if sleep_or_stop(&mut shutdown, pull.poll).await {
                return;
            }
            continue;
        }
        for l in leases {
            let span = tracing::info_span!("lease", msg = %l.id);
            let _e = span.enter();
            let sealed = match fetch(&client, &base, &l).await {
                Ok(b) => b,
                Err(e) => {
                    metrics.error(kind::HANDOFF);
                    warn!(kind = kind::HANDOFF, error = %e, "fetching a leased message failed; it'll be offered again");
                    continue;
                }
            };
            match proc.handle(&sealed).await {
                Handled::Delivered(_) => match ack(&client, &base, &l.lease).await {
                    Ok(()) => {
                        inc(&metrics.messages, &[("result", "acked")]);
                        debug!("acked");
                    }
                    Err(e) => {
                        metrics.error(kind::HANDOFF);
                        error!(kind = kind::HANDOFF, error = %e, "ack failed after delivery; the message will be delivered again (at-least-once)");
                    }
                },
                Handled::Retry(_) | Handled::Refused(_) | Handled::Unopenable(_) => {}
            }
        }
    }
}

async fn sleep_or_stop(shutdown: &mut watch::Receiver<bool>, d: Duration) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => false,
        _ = shutdown.changed() => true,
    }
}

async fn lease(client: &reqwest::Client, base: &str, batch: u32) -> Result<Vec<Leased>, String> {
    let r = client
        .post(format!("{base}/v1/leases"))
        .query(&[("max", batch)])
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("lease: HTTP {}", r.status()));
    }
    Ok(r.json::<Leases>().await.map_err(|e| e.to_string())?.leases)
}

async fn fetch(client: &reqwest::Client, base: &str, l: &Leased) -> Result<Vec<u8>, String> {
    let r = client
        .get(format!("{base}/v1/leases/{}/message", l.lease))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("fetch: HTTP {}", r.status()));
    }
    let body = r.bytes().await.map_err(|e| e.to_string())?;
    if body.len() as u64 != l.size {
        return Err(format!(
            "fetch: got {} bytes, the lease said {}",
            body.len(),
            l.size
        ));
    }
    Ok(body.to_vec())
}

async fn ack(client: &reqwest::Client, base: &str, lease: &str) -> Result<(), String> {
    let mut last = String::new();
    for attempt in 0..3u32 {
        match client
            .post(format!("{base}/v1/leases/{lease}/ack"))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => return Ok(()),
            Ok(r) => last = format!("HTTP {}", r.status()),
            Err(e) => last = e.to_string(),
        }
        tokio::time::sleep(Duration::from_millis(500 * u64::from(attempt + 1))).await;
    }
    Err(last)
}
