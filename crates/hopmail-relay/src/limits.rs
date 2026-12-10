//! In-memory limits: sessions per source, new-session rate per source, unknown-recipient
//! counts per source, refusal log lines per source, and per-alias message rates. Lost on restart, which only resets the windows.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where a connection comes from, for limiting: an `IPv4` address or an `IPv6` /64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Source(u128);

impl Source {
    /// The source of `ip`.
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self(u128::from(u32::from(v4))),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self(u128::from(u32::from(v4))),
                None => Self((u128::from(v6) >> 64) << 64 | (1 << 63)),
            },
        }
    }
}

#[derive(Debug, Default)]
struct Window {
    start: Option<Instant>,
    count: u32,
}

impl Window {
    /// Counts one event; returns the count within the current window.
    fn hit(&mut self, now: Instant, per: Duration) -> u32 {
        if self.start.is_none_or(|s| now.duration_since(s) >= per) {
            self.start = Some(now);
            self.count = 0;
        }
        self.count += 1;
        self.count
    }

    fn current(&self, now: Instant, per: Duration) -> u32 {
        if self.start.is_some_and(|s| now.duration_since(s) < per) {
            self.count
        } else {
            0
        }
    }
}

#[derive(Debug, Default)]
struct State {
    open: HashMap<Source, usize>,
    total_open: usize,
    connects: HashMap<Source, Window>,
    unknown: HashMap<Source, Window>,
    alias_rates: HashMap<String, Window>,
    refusal_logs: HashMap<Source, LogBudget>,
}

/// Refusal log lines from one source in the current window, and those left out.
#[derive(Debug, Default)]
struct LogBudget {
    window: Window,
    suppressed: u32,
}

/// The limits, shared by every session.
#[derive(Clone, Debug)]
pub struct Limiter {
    state: Arc<Mutex<State>>,
    max_concurrency: usize,
    per_source_connections: usize,
    per_source_rate: hopmail_core::units::Rate,
    max_unknown: u32,
}

/// Why a connection was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectRefusal {
    /// All session slots are taken.
    Busy,
    /// This source has too many sessions open.
    SourceBusy,
    /// This source opened too many sessions recently.
    SourceRate,
    /// This source sent too many unknown recipients recently.
    SourceBlocked,
}

impl ConnectRefusal {
    /// A label for metrics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Busy => "busy",
            Self::SourceBusy => "source_busy",
            Self::SourceRate => "source_rate",
            Self::SourceBlocked => "source_blocked",
        }
    }
}

/// Holds a session slot; releases it on drop.
#[derive(Debug)]
pub struct Slot {
    limiter: Limiter,
    source: Source,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut s = self
            .limiter
            .state
            .lock()
            .expect("limiter lock is never poisoned");
        s.total_open = s.total_open.saturating_sub(1);
        if let Some(n) = s.open.get_mut(&self.source) {
            *n -= 1;
            if *n == 0 {
                s.open.remove(&self.source);
            }
        }
    }
}

const UNKNOWN_WINDOW: Duration = Duration::from_secs(3_600);
/// Refusals logged per source per [`REFUSAL_LOG_WINDOW`]; the rest are only counted.
const REFUSAL_LOGS: u32 = 10;
const REFUSAL_LOG_WINDOW: Duration = Duration::from_secs(60);

impl Limiter {
    /// From the configured limits.
    pub fn new(l: &hopmail_core::config::Limits) -> Self {
        Self {
            state: Arc::default(),
            max_concurrency: l.max_concurrency,
            per_source_connections: l.per_source.connections,
            per_source_rate: l.per_source.rate,
            max_unknown: l.max_unknown_recipients,
        }
    }

    /// Admits a new connection, or says why not.
    pub fn connect(&self, source: Source) -> Result<Slot, ConnectRefusal> {
        let now = Instant::now();
        let mut s = self.state.lock().expect("limiter lock is never poisoned");
        if s.unknown
            .get(&source)
            .is_some_and(|w| w.current(now, UNKNOWN_WINDOW) >= self.max_unknown * 2)
        {
            return Err(ConnectRefusal::SourceBlocked);
        }
        if s.total_open >= self.max_concurrency {
            return Err(ConnectRefusal::Busy);
        }
        if s.open.get(&source).copied().unwrap_or(0) >= self.per_source_connections {
            return Err(ConnectRefusal::SourceBusy);
        }
        if s.connects
            .entry(source)
            .or_default()
            .hit(now, self.per_source_rate.per)
            > self.per_source_rate.count
        {
            return Err(ConnectRefusal::SourceRate);
        }
        s.total_open += 1;
        *s.open.entry(source).or_default() += 1;
        // Forget idle sources now and then so the maps don't grow without bound.
        if s.connects.len() > 10_000 {
            let per = self.per_source_rate.per;
            s.connects.retain(|_, w| w.current(now, per) > 0);
            s.unknown.retain(|_, w| w.current(now, UNKNOWN_WINDOW) > 0);
            // A forgotten source loses its count of unlogged refusals; the metric still has them.
            s.refusal_logs
                .retain(|_, b| b.window.current(now, REFUSAL_LOG_WINDOW) > 0);
        }
        Ok(Slot {
            limiter: self.clone(),
            source,
        })
    }

    /// Counts an unknown recipient. Returns how long to wait before answering (a growing
    /// delay once over the limit, to slow down address harvesting), or `None` to disconnect.
    pub fn unknown_recipient(&self, source: Source) -> Option<Duration> {
        let mut s = self.state.lock().expect("limiter lock is never poisoned");
        let n = s
            .unknown
            .entry(source)
            .or_default()
            .hit(Instant::now(), UNKNOWN_WINDOW);
        if n >= self.max_unknown * 2 {
            None
        } else if n > self.max_unknown {
            Some(Duration::from_secs(u64::from(n - self.max_unknown).min(10)))
        } else {
            Some(Duration::ZERO)
        }
    }

    /// Counts a refusal to log for `source`, so a flood can't fill the log. Returns `None` when
    /// this source is over its budget (ten a minute), or how many of its refusals went unlogged
    /// since the last line that was logged.
    pub fn refusal_log(&self, source: Source) -> Option<u32> {
        let mut s = self.state.lock().expect("limiter lock is never poisoned");
        let budget = s.refusal_logs.entry(source).or_default();
        if budget.window.hit(Instant::now(), REFUSAL_LOG_WINDOW) > REFUSAL_LOGS {
            budget.suppressed = budget.suppressed.saturating_add(1);
            None
        } else {
            Some(std::mem::take(&mut budget.suppressed))
        }
    }

    /// Counts a message for an alias with a rate; true if still within it.
    pub fn alias_rate(&self, alias_id: &str, rate: hopmail_core::units::Rate) -> bool {
        let mut s = self.state.lock().expect("limiter lock is never poisoned");
        s.alias_rates
            .entry(alias_id.to_owned())
            .or_default()
            .hit(Instant::now(), rate.per)
            <= rate.count
    }

    /// Sessions open now.
    pub fn open_sessions(&self) -> usize {
        self.state
            .lock()
            .expect("limiter lock is never poisoned")
            .total_open
    }
}

/// Whether `ip` is in any of `cidrs` (`10.0.0.0/8`, `2001:db8::/32`, or a bare address).
pub fn in_networks(ip: IpAddr, cidrs: &[String]) -> bool {
    cidrs.iter().any(|c| cidr_contains(c, ip))
}

fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
    let (net, len) = match cidr.split_once('/') {
        Some((n, l)) => (n, l.parse::<u32>().ok()),
        None => (cidr, None),
    };
    let Ok(net) = net.trim().parse::<IpAddr>() else {
        return false;
    };
    let ip = match (net, ip) {
        (IpAddr::V4(_), IpAddr::V6(v6)) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        _ => ip,
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let len = len.unwrap_or(32).min(32);
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let len = len.unwrap_or(128).min(128);
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

/// Checks every entry of a CIDR list parses; for config validation.
pub fn check_networks(cidrs: &[String]) -> Result<(), String> {
    for c in cidrs {
        let net = c.split_once('/').map_or(c.as_str(), |(n, l)| {
            let _ = l;
            n
        });
        if net.trim().parse::<IpAddr>().is_err()
            || c.split_once('/')
                .is_some_and(|(_, l)| l.parse::<u8>().is_err())
        {
            return Err(format!("`{c}` isn't an address or CIDR"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hopmail_core::config::Limits;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv6_sources_group_by_64() {
        assert_eq!(
            Source::of(ip("2001:db8::1")),
            Source::of(ip("2001:db8::ffff"))
        );
        assert_ne!(
            Source::of(ip("2001:db8::1")),
            Source::of(ip("2001:db8:0:1::1"))
        );
        assert_eq!(
            Source::of(ip("::ffff:192.0.2.1")),
            Source::of(ip("192.0.2.1"))
        );
    }

    #[test]
    fn per_source_connections_and_release() {
        let l = Limiter::new(&Limits::default());
        let s = Source::of(ip("192.0.2.1"));
        let slots: Vec<_> = (0..4).map(|_| l.connect(s).unwrap()).collect();
        assert_eq!(l.connect(s).unwrap_err(), ConnectRefusal::SourceBusy);
        drop(slots);
        assert_eq!(l.open_sessions(), 0);
        assert!(l.connect(s).is_ok());
    }

    #[test]
    fn unknown_recipients_slow_then_cut_off() {
        let l = Limiter::new(&Limits {
            max_unknown_recipients: 2,
            ..Limits::default()
        });
        let s = Source::of(ip("192.0.2.9"));
        assert_eq!(l.unknown_recipient(s), Some(Duration::ZERO));
        assert_eq!(l.unknown_recipient(s), Some(Duration::ZERO));
        assert_eq!(l.unknown_recipient(s), Some(Duration::from_secs(1)));
        assert_eq!(l.unknown_recipient(s), None);
        assert_eq!(l.connect(s).unwrap_err(), ConnectRefusal::SourceBlocked);
    }

    #[test]
    fn refusal_logs_are_limited_per_source() {
        let l = Limiter::new(&Limits::default());
        let s = Source::of(ip("192.0.2.3"));
        for _ in 0..REFUSAL_LOGS {
            assert_eq!(l.refusal_log(s), Some(0));
        }
        assert_eq!(l.refusal_log(s), None);
        assert_eq!(l.refusal_log(s), None);
        assert_eq!(l.refusal_log(Source::of(ip("192.0.2.4"))), Some(0));
        // The next window's first line says how many were left out.
        l.state
            .lock()
            .unwrap()
            .refusal_logs
            .get_mut(&s)
            .unwrap()
            .window
            .start = Instant::now().checked_sub(REFUSAL_LOG_WINDOW);
        assert_eq!(l.refusal_log(s), Some(2));
        assert_eq!(l.refusal_log(s), Some(0));
    }

    #[test]
    fn cidrs() {
        let nets = vec![
            "10.0.0.0/8".to_owned(),
            "2001:db8::/32".to_owned(),
            "192.0.2.7".to_owned(),
        ];
        assert!(in_networks(ip("10.1.2.3"), &nets));
        assert!(in_networks(ip("::ffff:10.1.2.3"), &nets));
        assert!(in_networks(ip("2001:db8:1::5"), &nets));
        assert!(in_networks(ip("192.0.2.7"), &nets));
        assert!(!in_networks(ip("192.0.2.8"), &nets));
        assert!(check_networks(&nets).is_ok());
        assert!(check_networks(&["10.0.0.0/x".to_owned()]).is_err());
    }
}
