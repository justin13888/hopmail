//! Works through custody: delivers each message when it's due, `concurrency` at a time, and
//! deletes it once every recipient has it.
//!
//! A deferral waits `retry_interval`, doubling with each attempt up to an hour. A permanent
//! refusal or an unopenable message waits an hour each time and keeps alerting: nothing in
//! custody is ever dropped.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, error, info, warn};

use crate::custody::{Custody, Entry, State, now_ms};
use crate::metrics::{DrainMetrics, inc};
use crate::process::{Handled, Processor};

const HOUR_MS: i64 = 3_600_000;

/// How long until the next attempt after `attempts` deferrals.
fn backoff(base: Duration, attempts: u32) -> i64 {
    let base = i64::try_from(base.as_millis()).unwrap_or(HOUR_MS);
    base.saturating_mul(1 << attempts.saturating_sub(1).min(20))
        .min(HOUR_MS)
}

/// Runs until `shutdown`; attempts in hand finish first.
pub async fn run(
    custody: Custody,
    proc: Arc<Processor>,
    concurrency: usize,
    retry: Duration,
    metrics: DrainMetrics,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut inflight: HashSet<String> = HashSet::new();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let c = custody.clone();
        let rows = match tokio::task::spawn_blocking(move || c.all()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, error = %e, "reading custody failed");
                Vec::new()
            }
            Err(_) => Vec::new(),
        };
        metrics.observe_custody(&rows, now_ms());
        let now = now_ms();
        let mut next_due = now + 30_000;
        for (id, e) in rows {
            if inflight.contains(&id) {
                continue;
            }
            if e.next_attempt > now {
                next_due = next_due.min(e.next_attempt);
                continue;
            }
            if inflight.len() >= concurrency {
                break;
            }
            inflight.insert(id.clone());
            let span = tracing::info_span!("deliver", msg = %id, attempt = e.attempts + 1);
            let (c, p, m) = (custody.clone(), Arc::clone(&proc), metrics.clone());
            tasks.spawn(
                async move {
                    attempt(&c, &p, &m, &id, e, retry).await;
                    id
                }
                .instrument(span),
            );
        }
        let wait = Duration::from_millis(u64::try_from((next_due - now).max(50)).unwrap_or(50));
        tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok(id) = done {
                    inflight.remove(&id);
                }
            }
            () = custody.added() => {}
            () = tokio::time::sleep(wait) => {}
            _ = shutdown.changed() => {}
        }
    }
    if !tasks.is_empty() {
        info!(in_hand = tasks.len(), "finishing deliveries in hand");
    }
    while tasks.join_next().await.is_some() {}
}

async fn attempt(
    custody: &Custody,
    proc: &Processor,
    metrics: &DrainMetrics,
    id: &str,
    mut e: Entry,
    retry: Duration,
) {
    let handled = match custody.read(id).await {
        Ok(sealed) => proc.handle(custody, id, &sealed).await,
        Err(err) => {
            metrics.error(kind::SPOOL_IO);
            error!(kind = kind::SPOOL_IO, error = %err, "reading a message in custody failed");
            Handled::Retry(crate::deliver::Reply {
                code: 451,
                enhanced: "4.3.0".into(),
                text: "custody unreadable".into(),
            })
        }
    };
    e.attempts += 1;
    let now = now_ms();
    let (label, state, next) = match &handled {
        Handled::Delivered(_) => {
            inc(&metrics.messages, &[("result", "delivered")]);
            if let Err(err) = custody.remove(id).await {
                metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, error = %err, "delivered but couldn't delete it from custody; recipients that have it are skipped next time");
            }
            if let Some(delay) = now.checked_sub(e.received_at) {
                #[allow(clippy::cast_precision_loss)]
                metrics.custody_seconds.observe(delay as f64 / 1000.0);
            }
            return;
        }
        Handled::Retry(_) => ("retry", State::Pending, now + backoff(retry, e.attempts)),
        Handled::Refused(_) => ("refused", State::Refused, now + HOUR_MS),
        Handled::Unopenable(_) => ("unopenable", State::Unopenable, now + HOUR_MS),
    };
    inc(&metrics.messages, &[("result", label)]);
    e.state = state;
    e.next_attempt = next;
    let (c, id2) = (custody.clone(), id.to_owned());
    if !matches!(
        tokio::task::spawn_blocking(move || c.update(&id2, &e)).await,
        Ok(Ok(()))
    ) {
        warn!(
            kind = kind::SPOOL_IO,
            "couldn't record the attempt; it'll be retried sooner"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_to_an_hour() {
        let base = Duration::from_secs(60);
        assert_eq!(backoff(base, 1), 60_000);
        assert_eq!(backoff(base, 2), 120_000);
        assert_eq!(backoff(base, 4), 480_000);
        assert_eq!(backoff(base, 30), HOUR_MS);
    }
}
