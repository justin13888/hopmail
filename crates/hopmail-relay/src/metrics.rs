//! The relay's Prometheus metrics. Every name here is listed in the README's "What to watch".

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

/// The relay's metrics.
#[derive(Clone, Debug)]
pub struct RelayMetrics {
    /// `hopmail_relay_smtp_connections_total{result}`: `accepted` or a refusal reason.
    pub connections: Counters,
    /// `hopmail_relay_smtp_sessions_active`.
    pub sessions_active: Gauge,
    /// `hopmail_relay_smtp_refusals_total{stage,code,reason}`.
    pub refusals: Counters,
    /// `hopmail_relay_messages_accepted_total`.
    pub accepted: Counter,
    /// `hopmail_relay_message_size_bytes`.
    pub message_size: Histogram,
    /// `hopmail_relay_auth_results_total{method,result}`.
    pub auth: Counters,
    /// `hopmail_relay_smtp_tls_total{version}`: `none` for sessions that never started TLS.
    pub tls: Counters,
    /// `hopmail_relay_sessions_total{tls,group}`: sessions by TLS version (`1.2`, `1.3`) and
    /// key-exchange group as rustls names it, counted at a session's first accepted MAIL;
    /// `none` for both when the session is plaintext.
    pub sessions: Counters,
    /// `hopmail_relay_spool_bytes`.
    pub queue_bytes: Gauge,
    /// `hopmail_relay_spool_messages`.
    pub queue_messages: Gauge,
    /// `hopmail_relay_spool_max_bytes`.
    pub queue_max_bytes: Gauge,
    /// `hopmail_relay_spool_max_messages`.
    pub queue_max_messages: Gauge,
    /// `hopmail_relay_spool_refusing`: 1 while above high water.
    pub queue_refusing: Gauge,
    /// `hopmail_relay_spool_oldest_seconds`: age of the oldest queued message.
    pub queue_oldest_seconds: Gauge,
    /// `hopmail_relay_handoff_total{result}`: what the drain said about an offered message
    /// (`durable`, `deferred`, `rejected`), or `link_error`.
    pub handoff: Counters,
    /// `hopmail_relay_link_up`: 1 while a drain is connected.
    pub link_up: Gauge,
    /// `hopmail_relay_handoff_seconds`: end of DATA to the drain's answer, or giving up.
    pub handoff_seconds: Histogram,
    /// `hopmail_relay_spills_total{reason}`: messages written to the spool instead of handed
    /// over: `link_down`, `timeout`, `deferred`, `link_error`, `memory` (too large for memory).
    pub spills: Counters,
    /// `hopmail_relay_inflight_memory_bytes`: sealed bytes held in memory by sessions.
    pub inflight_memory: Gauge,
    /// `hopmail_relay_disk_free_bytes`: free space on the spool's filesystem.
    pub disk_free: Gauge,
    /// `hopmail_errors_total{kind}`: the `kind` of every logged error.
    pub errors: Counters,
    /// `hopmail_relay_aliases_created_total{via}`.
    pub aliases_created: Counters,
    /// Accepted recipients whose mail goes to `default_target`, by why: `system`
    /// (`postmaster@`), or `no_target` (neither the alias nor its owner has one).
    pub default_target: Counters,
}

impl RelayMetrics {
    /// Creates and registers the metrics.
    pub fn new(r: &mut Registry) -> Self {
        let m = Self {
            connections: Counters::default(),
            sessions_active: Gauge::default(),
            refusals: Counters::default(),
            accepted: Counter::default(),
            message_size: Histogram::new([4e3, 16e3, 64e3, 256e3, 1e6, 4e6, 16e6, 64e6]),
            auth: Counters::default(),
            tls: Counters::default(),
            sessions: Counters::default(),
            queue_bytes: Gauge::default(),
            queue_messages: Gauge::default(),
            queue_max_bytes: Gauge::default(),
            queue_max_messages: Gauge::default(),
            queue_refusing: Gauge::default(),
            queue_oldest_seconds: Gauge::default(),
            handoff: Counters::default(),
            link_up: Gauge::default(),
            handoff_seconds: Histogram::new([
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
            ]),
            spills: Counters::default(),
            inflight_memory: Gauge::default(),
            disk_free: Gauge::default(),
            errors: Counters::default(),
            aliases_created: Counters::default(),
            default_target: Counters::default(),
        };
        // Exported at 0 from the start: `increase()` misses a series' first appearance.
        for reason in ["system", "no_target"] {
            m.default_target
                .get_or_create(&vec![("reason", reason.to_owned())])
                .inc_by(0);
        }
        r.register(
            "hopmail_relay_smtp_connections",
            "SMTP connections, by outcome",
            m.connections.clone(),
        );
        r.register(
            "hopmail_relay_smtp_sessions_active",
            "SMTP sessions open now",
            m.sessions_active.clone(),
        );
        r.register(
            "hopmail_relay_smtp_refusals",
            "Refused SMTP commands, by stage, reply code and reason",
            m.refusals.clone(),
        );
        r.register(
            "hopmail_relay_messages_accepted",
            "Messages answered with 250",
            m.accepted.clone(),
        );
        r.register(
            "hopmail_relay_message_size_bytes",
            "Size of accepted messages",
            m.message_size.clone(),
        );
        r.register(
            "hopmail_relay_auth_results",
            "SPF, DKIM, DMARC and ARC results",
            m.auth.clone(),
        );
        r.register(
            "hopmail_relay_smtp_tls",
            "SMTP sessions by TLS version",
            m.tls.clone(),
        );
        r.register(
            "hopmail_relay_sessions",
            "SMTP sessions that got as far as an accepted MAIL, by TLS version and key-exchange group",
            m.sessions.clone(),
        );
        r.register(
            "hopmail_relay_spool_bytes",
            "Sealed bytes queued",
            m.queue_bytes.clone(),
        );
        r.register(
            "hopmail_relay_spool_messages",
            "Messages queued",
            m.queue_messages.clone(),
        );
        r.register(
            "hopmail_relay_spool_max_bytes",
            "Configured max_bytes",
            m.queue_max_bytes.clone(),
        );
        r.register(
            "hopmail_relay_spool_max_messages",
            "Configured max_messages",
            m.queue_max_messages.clone(),
        );
        r.register(
            "hopmail_relay_spool_refusing",
            "1 while above the high-water mark",
            m.queue_refusing.clone(),
        );
        r.register(
            "hopmail_relay_spool_oldest_seconds",
            "Age of the oldest queued message",
            m.queue_oldest_seconds.clone(),
        );
        r.register(
            "hopmail_relay_handoff",
            "Messages offered to the drain, by result",
            m.handoff.clone(),
        );
        r.register(
            "hopmail_relay_link_up",
            "1 while a drain is connected",
            m.link_up.clone(),
        );
        r.register(
            "hopmail_relay_handoff_seconds",
            "End of DATA to the drain's answer",
            m.handoff_seconds.clone(),
        );
        r.register(
            "hopmail_relay_spills",
            "Messages spooled instead of handed straight to the drain, by reason",
            m.spills.clone(),
        );
        r.register(
            "hopmail_relay_inflight_memory_bytes",
            "Sealed bytes held in memory by sessions",
            m.inflight_memory.clone(),
        );
        r.register(
            "hopmail_relay_disk_free_bytes",
            "Free space on the spool's filesystem",
            m.disk_free.clone(),
        );
        r.register("hopmail_errors", "Logged errors, by kind", m.errors.clone());
        r.register(
            "hopmail_relay_default_target",
            "Accepted recipients sent to default_target, by reason",
            m.default_target.clone(),
        );
        r.register(
            "hopmail_relay_aliases_created",
            "Aliases created, by interface",
            m.aliases_created.clone(),
        );
        m
    }

    /// Copies spool usage into the gauges.
    pub fn observe_usage(&self, u: &crate::spool::Usage, now_ms: i64) {
        let g = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        self.queue_bytes.set(g(u.bytes));
        self.queue_messages.set(g(u.messages));
        self.queue_max_bytes.set(g(u.max_bytes));
        self.queue_max_messages.set(g(u.max_messages));
        self.queue_refusing.set(i64::from(u.refusing));
        self.queue_oldest_seconds
            .set(u.oldest_arrival.map_or(0, |a| (now_ms - a).max(0) / 1000));
    }

    /// Counts an error by kind.
    pub fn error(&self, kind: &str) {
        inc(&self.errors, &[("kind", kind)]);
    }
}
