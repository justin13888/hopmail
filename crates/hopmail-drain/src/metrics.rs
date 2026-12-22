//! The drain's Prometheus metrics. Every name here is listed in the README's "What to watch".

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;

type Labels = Vec<(&'static str, String)>;

/// A counter family with free-form labels.
pub type Counters = Family<Labels, Counter>;

/// Counts one event with these labels.
pub fn inc(f: &Counters, labels: &[(&'static str, &str)]) {
    f.get_or_create(&labels.iter().map(|(k, v)| (*k, (*v).to_owned())).collect())
        .inc();
}

/// The drain's metrics.
#[derive(Clone, Debug)]
pub struct DrainMetrics {
    /// `hopmail_drain_deliveries_total{result}`: `delivered`, `tempfail`, `permfail`.
    pub deliveries: Counters,
    /// `hopmail_drain_messages_total{result}`: what each delivery attempt came to: `delivered`,
    /// `retry`, `refused`, `unopenable`.
    pub messages: Counters,
    /// `hopmail_errors_total{kind}`.
    pub errors: Counters,
    /// `hopmail_drain_last_success_timestamp_seconds`: last successful exchange with the relay.
    pub last_success: Gauge,
    /// `hopmail_drain_link_up`: 1 while connected to the relay.
    pub connected: Gauge,
    /// `hopmail_drain_custody_messages`.
    pub custody_messages: Gauge,
    /// `hopmail_drain_custody_bytes`: sealed bytes in custody.
    pub custody_bytes: Gauge,
    /// `hopmail_drain_custody_oldest_seconds`: how long the oldest message has been in custody.
    pub custody_oldest: Gauge,
    /// `hopmail_drain_custody_seconds`: from taking custody to the last recipient's 2xx.
    pub custody_seconds: Histogram,
    /// `hopmail_drain_ledger_gaps_total{class}`: `lost` (an accepted message neither side has)
    /// or `unconfirmed` (handed over as the relay crashed; the sender likely retried).
    pub ledger_gaps: Counters,
}

impl DrainMetrics {
    /// Creates and registers the metrics.
    pub fn new(r: &mut Registry) -> Self {
        let m = Self {
            deliveries: Counters::default(),
            messages: Counters::default(),
            errors: Counters::default(),
            last_success: Gauge::default(),
            connected: Gauge::default(),
            custody_messages: Gauge::default(),
            custody_bytes: Gauge::default(),
            custody_oldest: Gauge::default(),
            custody_seconds: Histogram::new([0.05, 0.25, 1.0, 5.0, 30.0, 300.0, 3600.0, 86400.0]),
            ledger_gaps: Counters::default(),
        };
        // Exported at 0 from the start: `increase()` misses a series' first appearance.
        for result in ["delivered", "tempfail", "permfail", "fallback"] {
            m.deliveries
                .get_or_create(&vec![("result", result.to_owned())])
                .inc_by(0);
        }
        m.messages
            .get_or_create(&vec![("result", "deleted".to_owned())])
            .inc_by(0);
        r.register(
            "hopmail_drain_deliveries",
            "Per-recipient deliveries to the mail server, by result",
            m.deliveries.clone(),
        );
        r.register(
            "hopmail_drain_messages",
            "Messages handled, by result",
            m.messages.clone(),
        );
        r.register("hopmail_errors", "Logged errors, by kind", m.errors.clone());
        r.register(
            "hopmail_drain_last_success_timestamp_seconds",
            "Unix time of the last successful exchange with the relay",
            m.last_success.clone(),
        );
        r.register(
            "hopmail_drain_link_up",
            "1 while connected to the relay",
            m.connected.clone(),
        );
        r.register(
            "hopmail_drain_custody_messages",
            "Messages in custody, not yet delivered",
            m.custody_messages.clone(),
        );
        r.register(
            "hopmail_drain_custody_bytes",
            "Sealed bytes in custody",
            m.custody_bytes.clone(),
        );
        r.register(
            "hopmail_drain_custody_oldest_seconds",
            "Time the oldest message has been in custody",
            m.custody_oldest.clone(),
        );
        r.register(
            "hopmail_drain_ledger_gaps",
            "Ledger numbers the drain never received, by class",
            m.ledger_gaps.clone(),
        );
        r.register(
            "hopmail_drain_custody_seconds",
            "From taking custody to delivery",
            m.custody_seconds.clone(),
        );
        m
    }

    /// Counts an error by kind.
    pub fn error(&self, kind: &str) {
        inc(&self.errors, &[("kind", kind)]);
    }

    /// Copies custody counts into the gauges.
    pub fn observe_custody(&self, rows: &[(String, crate::custody::Entry)], now_ms: i64) {
        let g = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        self.custody_messages.set(g(rows.len() as u64));
        self.custody_bytes
            .set(g(rows.iter().map(|(_, e)| e.size).sum()));
        let oldest = rows.iter().map(|(_, e)| e.received_at).min();
        self.custody_oldest
            .set(oldest.map_or(0, |o| (now_ms - o).max(0) / 1000));
    }

    /// Marks a successful exchange with the relay now.
    pub fn touch(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.last_success
            .set(i64::try_from(now).unwrap_or(i64::MAX));
    }
}
