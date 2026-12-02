//! The queue's side of push: posting sealed messages to a drain's push listener.
//!
//! Used two ways: by the `proxy` modes during DATA (the reply goes back to the sender), and by
//! transport `push`, which retries spooled messages until the drain says they're delivered.

use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use hopmail_core::id::MessageId;
use hopmail_core::telemetry::kind;
use serde::Deserialize;
use tokio::sync::watch;
use tracing::{info, warn};

use crate::metrics::{RelayMetrics, inc};
use crate::model::now_ms;
use crate::smtp::{Forward, ForwardOutcome};
use crate::spool::Spool;

#[derive(Debug, Deserialize)]
struct PushReply {
    delivered: bool,
    code: u16,
    enhanced: String,
    text: String,
}

/// Posts to one drain.
#[derive(Clone, Debug)]
pub struct PushClient {
    client: reqwest::Client,
    url: String,
}

impl PushClient {
    /// `client` should be a mutual-TLS client ([`hopmail_core::tls::mtls_http_client`]).
    pub fn new(client: reqwest::Client, url: &str) -> Self {
        Self {
            client,
            url: format!("{}/v1/messages", url.trim_end_matches('/')),
        }
    }

    /// Posts the sealed file. `Reply` carries downstream's verdict; `Unavailable` means the drain
    /// couldn't be reached or couldn't open the message.
    pub async fn send(&self, path: &Path) -> ForwardOutcome {
        let file = match tokio::fs::File::open(path).await {
            Ok(f) => f,
            Err(e) => return ForwardOutcome::Unavailable(format!("reading the sealed file: {e}")),
        };
        let body = reqwest::Body::wrap_stream(tokio_util::io::ReaderStream::new(file));
        let resp = match self
            .client
            .post(&self.url)
            .header("content-type", "application/octet-stream")
            .body(body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => return ForwardOutcome::Unavailable(e.to_string()),
        };
        if !resp.status().is_success() {
            return ForwardOutcome::Unavailable(format!("drain answered HTTP {}", resp.status()));
        }
        match resp.json::<PushReply>().await {
            Ok(r) => {
                // A drain that says "not delivered" with a 2xx code would make the sender think
                // it was; never relay that.
                let code = if !r.delivered && (200..300).contains(&r.code) {
                    451
                } else {
                    r.code
                };
                ForwardOutcome::Reply {
                    code,
                    enhanced: r.enhanced,
                    text: r.text,
                }
            }
            Err(e) => ForwardOutcome::Unavailable(format!("unreadable drain reply: {e}")),
        }
    }
}

/// [`PushClient`] with a deadline, for the proxy modes.
#[derive(Clone, Debug)]
pub struct Proxy {
    /// The client.
    pub client: PushClient,
    /// How long downstream gets before the queue gives up (and, in `proxy-then-queue`, queues).
    pub timeout: Duration,
}

impl Forward for Proxy {
    fn forward<'a>(
        &'a self,
        _id: MessageId,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = ForwardOutcome> + Send + 'a>> {
        Box::pin(async move {
            match tokio::time::timeout(self.timeout, self.client.send(path)).await {
                Ok(o) => o,
                Err(_) => ForwardOutcome::Unavailable("downstream timed out".into()),
            }
        })
    }
}

/// Transport `push`: offers every spooled message to the drain, oldest first, every
/// `interval`, until `shutdown`. Deletes a message only when the drain says it's delivered.
pub async fn run(
    spool: Spool,
    client: PushClient,
    interval: Duration,
    metrics: RelayMetrics,
    mut shutdown: watch::Receiver<bool>,
) {
    info!("pushing queued mail to the drain");
    loop {
        let ttl = i64::try_from(interval.as_millis()).unwrap_or(i64::MAX);
        let batch = spool
            .store()
            .run(move |s| s.lease(32, now_ms(), ttl, hopmail_core::id::random_token))
            .await;
        let batch = match batch {
            Ok(b) => b,
            Err(e) => {
                metrics.error(kind::STATE_DB);
                warn!(kind = kind::STATE_DB, error = %e, "can't read the spool index");
                Vec::new()
            }
        };
        let full = batch.len() == 32;
        for (id, _) in batch {
            let path = spool.path_of(id);
            match client.send(&path).await {
                ForwardOutcome::Reply { code, .. } if (200..300).contains(&code) => {
                    if let Err(e) = spool.remove(id).await {
                        metrics.error(kind::SPOOL_IO);
                        warn!(kind = kind::SPOOL_IO, msg = %id, error = %e, "delivered but couldn't delete; it'll be pushed again");
                    }
                    inc(&metrics.handoff, &[("op", "push_ok")]);
                    info!(msg = %id, "pushed and deleted");
                }
                ForwardOutcome::Reply {
                    code,
                    enhanced,
                    text,
                } => {
                    inc(&metrics.handoff, &[("op", "push_fail")]);
                    warn!(kind = kind::DELIVERY, msg = %id, code, %enhanced, %text, "drain couldn't deliver; will retry");
                }
                ForwardOutcome::Unavailable(why) => {
                    inc(&metrics.handoff, &[("op", "push_fail")]);
                    metrics.error(kind::HANDOFF);
                    warn!(kind = kind::HANDOFF, msg = %id, reason = %why, "drain unavailable; will retry");
                    break;
                }
            }
        }
        if !full {
            tokio::select! {
                () = tokio::time::sleep(interval) => {}
                _ = shutdown.changed() => return,
            }
        } else if *shutdown.borrow() {
            return;
        }
    }
}
