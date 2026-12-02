//! The drain's Prometheus metrics. Every name here is listed in the README's "What to watch".

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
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
    /// `hopmail_drain_messages_total{result}`: `delivered`, `retry`, `unopenable`.
    pub messages: Counters,
    /// `hopmail_errors_total{kind}`.
    pub errors: Counters,
    /// `hopmail_drain_last_success_timestamp_seconds`: last successful exchange with the relay.
    pub last_success: Gauge,
    /// `hopmail_drain_link_up`: 1 while connected to the relay.
    pub connected: Gauge,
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
        };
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
        m
    }

    /// Counts an error by kind.
    pub fn error(&self, kind: &str) {
        inc(&self.errors, &[("kind", kind)]);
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
