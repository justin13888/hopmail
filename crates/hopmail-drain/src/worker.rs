//! Works through custody: delivers each message when it's due, `concurrency` at a time, and
//! deletes it once every recipient has it.
//!
//! A deferral waits `retry_interval`, doubling with each attempt up to an hour. A permanent
//! refusal or an unopenable message waits an hour each time and keeps alerting. Nothing in custody
//! is ever dropped, except what `refused_max` has no room for, and then only once the fallback
//! mailbox has a notice of it. A mail server that takes no notice either is what's broken, not
//! the message, so everything stays.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::telemetry::kind;
use tokio::sync::watch;
use tracing::{Instrument as _, error, info, warn};

use crate::custody::{Custody, Entry, Millis, State, now_ms};
use crate::metrics::{DrainMetrics, inc};
use crate::process::{Handled, Patience, Processor};

const HOUR_MS: i64 = 3_600_000;

/// How long until the next attempt after `attempts` deferrals.
fn backoff(base: Duration, attempts: u32) -> i64 {
    let base = i64::try_from(base.as_millis()).unwrap_or(HOUR_MS);
    base.saturating_mul(1 << attempts.saturating_sub(1).min(20))
        .min(HOUR_MS)
}

/// When custody gives up on a message that only downstream won't have.
#[derive(Clone, Copy, Debug, Default)]
pub struct Limits {
    /// `drain.refused_max`, in bytes.
    pub refused_max: Option<u64>,
    /// `drain.deferred_max`; `None` without a fallback mailbox to send it to.
    pub deferred_max: Option<Duration>,
    /// `drain.deferred_room`, in bytes.
    pub deferred_room: u64,
}

/// Past `deferred_room`, this many deferrals are enough.
const ENOUGH_DEFERRALS: u32 = 3;

/// Runs until `shutdown`; attempts in hand finish first. An error if custody can't be written any
/// more: only opening it again, in a new process, helps.
pub async fn run(
    custody: Custody,
    proc: Arc<Processor>,
    concurrency: usize,
    retry: Duration,
    limits: Limits,
    metrics: DrainMetrics,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    // The messages in hand, and which of them are retries.
    let mut inflight: HashMap<String, bool> = HashMap::new();
    // Held from the look at `refused_max` until what came of it is recorded: two messages refused at
    // once would otherwise each see the other as what fills it.
    let refusing = Arc::new(tokio::sync::Mutex::new(()));
    // Not before, for attempts custody couldn't record.
    let mut hold: HashMap<String, i64> = HashMap::new();
    let mut unwritable = None;
    let hold_ms = i64::try_from(retry.as_millis()).unwrap_or(HOUR_MS);
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        let c = custody.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || c.check_suspect()).await {
            unwritable = Some(e.to_string());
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
        let mut ready = Vec::new();
        for (id, e) in rows {
            if inflight.contains_key(&id) {
                continue;
            }
            let due = e.next_attempt.max(hold.get(&id).copied().unwrap_or(0));
            if due > now {
                next_due = next_due.min(due);
                continue;
            }
            ready.push((id, e));
        }
        for (id, e) in pick(ready, &inflight, concurrency) {
            inflight.insert(id.clone(), retried(&e));
            let span = tracing::info_span!("deliver", msg = %id, attempt = e.attempts + 1);
            let (c, p, m) = (custody.clone(), Arc::clone(&proc), metrics.clone());
            let refusing = Arc::clone(&refusing);
            tasks.spawn(
                async move {
                    let recorded = attempt(&c, &p, &m, &id, e, (retry, limits), &refusing).await;
                    (id, recorded)
                }
                .instrument(span),
            );
        }
        let wait = Duration::from_millis(u64::try_from((next_due - now).max(50)).unwrap_or(50));
        tokio::select! {
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if let Ok((id, recorded)) = done {
                    inflight.remove(&id);
                    if recorded {
                        hold.remove(&id);
                    } else {
                        hold.insert(id, now_ms() + hold_ms);
                        custody.suspect();
                    }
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
    unwritable.map_or(Ok(()), |e| Err(format!("custody can't be written: {e}")))
}

/// Whether it was tried before, whatever came of it.
fn retried(e: &Entry) -> bool {
    e.attempts > 0 || e.state != State::Pending
}

/// Which of the `ready` messages to start, the longest due first. Shares the places between new mail
/// and retries: retries leave one free for what comes, and new mail leaves one while a retry is due.
/// With a `concurrency` of 1 the longest due goes, of either kind.
fn pick(
    ready: Vec<(String, Entry)>,
    inflight: &HashMap<String, bool>,
    concurrency: usize,
) -> Vec<(String, Entry)> {
    let due = |e: &Entry| e.next_attempt.max(e.received_at);
    let mut ready = ready;
    ready.sort_by_key(|(_, e)| due(e));
    let mut free = concurrency.saturating_sub(inflight.len());
    if concurrency == 1 {
        ready.truncate(free);
        return ready;
    }
    let (retries, fresh): (Vec<_>, Vec<_>) = ready.into_iter().partition(|(_, e)| retried(e));
    let retries_now = inflight.values().filter(|r| **r).count();
    let fresh_now = inflight.len() - retries_now;
    let fresh_max = concurrency - usize::from(!retries.is_empty() || retries_now > 0);
    let mut picked = Vec::new();
    for (kind, room) in [
        (fresh, fresh_max.saturating_sub(fresh_now)),
        (retries, (concurrency - 1).saturating_sub(retries_now)),
    ] {
        let n = room.min(free);
        picked.extend(kind.into_iter().take(n));
        free = concurrency.saturating_sub(inflight.len() + picked.len());
    }
    picked
}

/// Whether `e` and the other messages in custody that are `like` it take more than `max` bytes.
async fn no_room(
    custody: &Custody,
    id: &str,
    e: &Entry,
    max: u64,
    like: impl Fn(&Entry) -> bool,
) -> bool {
    let c = custody.clone();
    let Ok(Ok(rows)) = tokio::task::spawn_blocking(move || c.all()).await else {
        return false;
    };
    let others: u64 = rows
        .iter()
        .filter(|(i, o)| i != id && like(o))
        .map(|(_, o)| o.size)
        .sum();
    others.saturating_add(e.size) > max
}

/// One attempt. False if custody couldn't record what came of it.
async fn attempt(
    custody: &Custody,
    proc: &Processor,
    metrics: &DrainMetrics,
    id: &str,
    mut e: Entry,
    (retry, limits): (Duration, Limits),
    refusing: &tokio::sync::Mutex<()>,
) -> bool {
    // Recorded first: a delivery that can't be recorded afterwards isn't repeated at every start.
    let started = now_ms();
    let last_attempt = e.last_attempt;
    e.attempts += 1;
    e.next_attempt = started + backoff(retry, e.attempts);
    if !record(custody, id, &e).await {
        return false;
    }
    let out = limits.deferred_max.is_some()
        && e.deferrals >= ENOUGH_DEFERRALS
        && no_room(custody, id, &e, limits.deferred_room, |o| {
            o.state == State::Pending && o.deferrals >= ENOUGH_DEFERRALS
        })
        .await;
    let patience = Patience {
        last_attempt,
        alone_ms: &e.alone_ms,
        max_ms: limits
            .deferred_max
            .map(|m| Millis::try_from(m.as_millis()).unwrap_or(Millis::MAX)),
        out,
    };
    let mut _refusing = None;
    let handled = match custody.read(id).await {
        Ok(sealed) => {
            let handled = proc.handle(custody, id, &sealed, &patience).await;
            if matches!(handled, Handled::Refused(_)) {
                _refusing = Some(refusing.lock().await);
            }
            if let (Handled::Refused(reply), Some(max)) = (&handled, limits.refused_max)
                && no_room(custody, id, &e, max, |o| o.state == State::Refused).await
                && proc.notice(&sealed, reply).await
            {
                metrics.error(kind::DELIVERY);
                error!(
                    kind = kind::DELIVERY,
                    size = e.size,
                    "deleted a message downstream refuses in every form: refused_max is reached, and the fallback mailbox has a notice of it"
                );
                inc(&metrics.messages, &[("result", "deleted")]);
                if let Err(err) = custody.remove(id).await {
                    metrics.error(kind::SPOOL_IO);
                    error!(kind = kind::SPOOL_IO, error = %err, "couldn't delete it from custody");
                    return false;
                }
                return true;
            }
            handled
        }
        Err(err) => {
            metrics.error(kind::SPOOL_IO);
            error!(kind = kind::SPOOL_IO, error = %err, "reading a message in custody failed");
            Handled::Retry {
                reply: crate::deliver::Reply {
                    code: 0,
                    enhanced: "4.3.0".into(),
                    text: "custody unreadable".into(),
                },
                alone: Vec::new(),
            }
        }
    };
    let now = now_ms();
    let (label, state, next) = match &handled {
        Handled::Delivered(_) => {
            inc(&metrics.messages, &[("result", "delivered")]);
            let removed = custody.remove(id).await;
            if let Err(err) = &removed {
                metrics.error(kind::SPOOL_IO);
                error!(kind = kind::SPOOL_IO, error = %err, "delivered but couldn't delete it from custody; recipients that have it are skipped next time");
            }
            if let Some(delay) = now.checked_sub(e.received_at) {
                #[allow(clippy::cast_precision_loss)]
                metrics.custody_seconds.observe(delay as f64 / 1000.0);
            }
            return removed.is_ok();
        }
        Handled::Retry { .. } => ("retry", State::Pending, now + backoff(retry, e.attempts)),
        Handled::Refused(_) => ("refused", State::Refused, now + HOUR_MS),
        Handled::Unopenable(_) => ("unopenable", State::Unopenable, now + HOUR_MS),
    };
    inc(&metrics.messages, &[("result", label)]);
    if let Handled::Retry { reply, alone } = &handled {
        e.deferrals += u32::from(reply.code >= 400);
        for who in alone {
            // At most an hour, the longest wait, so time the drain was off doesn't count.
            *e.alone_ms.entry(who.clone()).or_default() += (now - last_attempt).clamp(0, HOUR_MS);
        }
    }
    e.last_attempt = now;
    e.state = state;
    e.next_attempt = next;
    record(custody, id, &e).await
}

/// Writes `e`. False if custody can't be written.
async fn record(custody: &Custody, id: &str, e: &Entry) -> bool {
    let (c, id, e) = (custody.clone(), id.to_owned(), e.clone());
    let recorded = matches!(
        tokio::task::spawn_blocking(move || c.update(&id, &e)).await,
        Ok(Ok(()))
    );
    if !recorded {
        warn!(
            kind = kind::SPOOL_IO,
            "couldn't record the attempt; it'll be retried"
        );
    }
    recorded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_are_shared() {
        // The number in the name is when it was due.
        let entry = |name: &str| {
            let due = name
                .trim_start_matches(char::is_alphabetic)
                .parse()
                .unwrap_or(0);
            Entry {
                attempts: u32::from(name.starts_with("retry")),
                received_at: due,
                next_attempt: due,
                ..Entry::default()
            }
        };
        let started = |ready: &[&str], inflight: &[(&str, bool)], c| -> Vec<String> {
            let ready = ready.iter().map(|n| ((*n).to_owned(), entry(n))).collect();
            let inflight = inflight
                .iter()
                .map(|(i, r)| ((*i).to_owned(), *r))
                .collect();
            pick(ready, &inflight, c)
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        };
        let both = ["retry3", "retry1", "retry2", "new5", "new4", "new6"];
        assert_eq!(started(&both, &[], 2), ["new4", "retry1"]);
        assert_eq!(started(&both, &[], 4), ["new4", "new5", "new6", "retry1"]);
        assert_eq!(started(&both, &[("x", true)], 2), ["new4"]);
        assert_eq!(started(&both, &[("x", false)], 2), ["retry1"]);
        assert_eq!(started(&both[3..], &[], 2), ["new4", "new5"]);
        assert_eq!(started(&both[..3], &[], 2), ["retry1"], "one free");
        assert_eq!(started(&both, &[("x", true), ("y", false)], 2), [""; 0]);
        assert_eq!(started(&both, &[], 1), ["retry1"]);
        assert_eq!(started(&["retry9", "new4"], &[], 1), ["new4"]);
        assert_eq!(started(&both, &[("x", true)], 1), [""; 0]);
    }

    #[test]
    fn backoff_doubles_to_an_hour() {
        let base = Duration::from_secs(60);
        assert_eq!(backoff(base, 1), 60_000);
        assert_eq!(backoff(base, 2), 120_000);
        assert_eq!(backoff(base, 4), 480_000);
        assert_eq!(backoff(base, 30), HOUR_MS);
    }
}
