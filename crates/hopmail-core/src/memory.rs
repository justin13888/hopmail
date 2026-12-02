//! How much memory each binary needs, from its config: the `size` command, and a warning at
//! startup when the cgroup's limit is below it.
//!
//! The estimate adds up what the config bounds: buffers per SMTP session or delivery, the
//! in-memory handoff budget, the QUIC windows, and the databases' page caches, plus a fixed base
//! for the runtime, TLS, DNS caches and the allocator. It's an upper bound for steady load, not
//! a measurement; the constants below err high.

use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::path::Path;

use crate::units::ByteSize;

const MIB: u64 = 1 << 20;

/// The relay's fixed share: runtime, TLS and OIDC state, DNS caches, the web UI, allocator slack.
pub const RELAY_BASE: u64 = 64 * MIB;
/// The drain's fixed share.
pub const DRAIN_BASE: u64 = 48 * MIB;
/// Page cache of the relay's `state.redb`.
pub const RELAY_DB_CACHE: u64 = 32 * MIB;
/// Page cache of the drain's `custody.redb`.
pub const DRAIN_DB_CACHE: u64 = 16 * MIB;
/// One SMTP session: the header section DKIM needs (`1 MiB` at most), TLS and read buffers, and the
/// sealer's chunk.
pub const SESSION: u64 = MIB + 256 * 1024;
/// What the relay may have sent on the link and not yet had acknowledged.
pub const LINK_SEND_WINDOW: u64 = 8 * MIB;
/// What the drain buffers per stream on the link.
pub const LINK_STREAM_WINDOW: u64 = MIB;

/// The largest sealed message the drain takes, for a plaintext limit of `max_message_size`:
/// the age framing adds 16 bytes per `64 KiB`, and the header and metadata less than `1 MiB`.
#[must_use]
pub fn sealed_limit(max_message_size: u64) -> u64 {
    max_message_size + max_message_size / 1024 + MIB
}

/// One line of an estimate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// What it's for.
    pub what: String,
    /// Bytes.
    pub bytes: u64,
}

/// An estimate, line by line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Estimate {
    /// The parts.
    pub lines: Vec<Line>,
}

impl Estimate {
    fn add(&mut self, what: impl Into<String>, bytes: u64) {
        self.lines.push(Line {
            what: what.into(),
            bytes,
        });
    }

    /// The sum of the lines.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.lines.iter().map(|l| l.bytes).sum()
    }

    /// What to request: the total, rounded up to `16 MiB`.
    #[must_use]
    pub fn request(&self) -> u64 {
        self.total().div_ceil(16 * MIB) * 16 * MIB
    }

    /// What to set as the limit: half again the request, for bursts and fragmentation.
    #[must_use]
    pub fn limit(&self) -> u64 {
        (self.request() * 3 / 2).div_ceil(16 * MIB) * 16 * MIB
    }

    /// The breakdown and the recommendation, for people.
    #[must_use]
    pub fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut s = String::new();
        for l in &self.lines {
            let _ = writeln!(s, "{:>10}  {}", mib(l.bytes), l.what);
        }
        let _ = writeln!(s, "{:>10}  total\n", mib(self.total()));
        let _ = writeln!(
            s,
            "requests.memory: {}Mi\nlimits.memory:   {}Mi",
            self.request() / MIB,
            self.limit() / MIB
        );
        s
    }
}

fn mib(b: u64) -> String {
    let tenths = (b * 10).div_ceil(MIB);
    format!("{}.{} MiB", tenths / 10, tenths % 10)
}

/// The relay's estimate.
#[must_use]
pub fn relay(max_concurrency: usize, inflight_memory: u64) -> Estimate {
    let mut e = Estimate::default();
    e.add("base: runtime, TLS, DNS caches, web UI", RELAY_BASE);
    e.add("state.redb page cache", RELAY_DB_CACHE);
    e.add(
        format!("{max_concurrency} SMTP sessions (limits.max_concurrency)"),
        max_concurrency as u64 * SESSION,
    );
    e.add(
        "sealed mail held for the drain (limits.inflight_memory)",
        inflight_memory,
    );
    e.add("link send window", LINK_SEND_WINDOW);
    e
}

/// The drain's estimate. Each message is held whole while it's received and while it's
/// delivered (sealed, and opened).
#[must_use]
pub fn drain(concurrency: u32, max_message_size: u64) -> Estimate {
    let n = u64::from(concurrency);
    let sealed = sealed_limit(max_message_size);
    let mut e = Estimate::default();
    e.add("base: runtime, TLS, DNS caches", DRAIN_BASE);
    e.add("custody.redb page cache", DRAIN_DB_CACHE);
    e.add(
        format!("{concurrency} messages being received (concurrency × sealed size)"),
        n * (sealed + LINK_STREAM_WINDOW),
    );
    e.add(
        format!("{concurrency} messages being delivered (sealed and opened)"),
        n * (sealed + max_message_size + 256 * 1024),
    );
    e
}

/// The memory limit of this process's cgroup (v2, else v1), if there is one.
#[must_use]
pub fn cgroup_limit() -> Option<u64> {
    let parse = |s: &str| {
        let s = s.trim();
        s.parse::<u64>().ok().filter(|&v| v < 1 << 60) // v1 says "no limit" with a huge number
    };
    let own = std::fs::read_to_string("/proc/self/cgroup")
        .ok()
        .and_then(|c| {
            c.lines()
                .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
        });
    let mut v2 = Vec::new();
    if let Some(p) = own {
        v2.push(format!(
            "/sys/fs/cgroup{}/memory.max",
            p.trim_end_matches('/')
        ));
    }
    v2.push("/sys/fs/cgroup/memory.max".to_owned());
    for p in v2 {
        if let Ok(s) = std::fs::read_to_string(&p) {
            return parse(&s); // "max" is no limit
        }
    }
    std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes")
        .ok()
        .and_then(|s| parse(&s))
}

/// A warning when `limit` (from [`cgroup_limit`]) is below the estimate.
#[must_use]
pub fn check(e: &Estimate, limit: Option<u64>) -> Option<String> {
    let limit = limit?;
    (limit < e.total()).then(|| {
        format!(
            "the memory limit is {} MiB, below the {} MiB this config may need; under load the process may be killed. `size` shows the breakdown",
            limit / MIB,
            e.total().div_ceil(MIB)
        )
    })
}

/// One input to an estimate: a config key, its default, and a prompt.
struct Input {
    path: &'static [&'static str],
    default: &'static str,
    prompt: &'static str,
}

/// Reads each input from the config file if it sets it, else asks on stdin (when it's a
/// terminal), else takes the default.
fn gather(config: &Path, inputs: &[Input]) -> Result<Vec<String>, String> {
    let file: Option<toml::Table> = match std::fs::read_to_string(config) {
        Ok(text) => Some(toml::from_str(&text).map_err(|e| format!("{}: {e}", config.display()))?),
        Err(_) => None,
    };
    let ask = std::io::stdin().is_terminal();
    let mut out = Vec::new();
    for i in inputs {
        let set = file.as_ref().and_then(|t| {
            let mut v: &toml::Value = t.get(i.path[0])?;
            for k in &i.path[1..] {
                v = v.get(k)?;
            }
            Some(match v {
                toml::Value::String(s) => s.clone(),
                other => other.to_string(),
            })
        });
        let value = match set {
            Some(v) => v,
            None if ask => {
                let mut err = std::io::stderr();
                let _ = write!(err, "{} [{}]: ", i.prompt, i.default);
                let _ = err.flush();
                let mut line = String::new();
                std::io::stdin()
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| e.to_string())?;
                let line = line.trim();
                if line.is_empty() {
                    i.default.to_owned()
                } else {
                    line.to_owned()
                }
            }
            None => i.default.to_owned(),
        };
        out.push(value);
    }
    Ok(out)
}

fn bytes(s: &str, what: &str) -> Result<u64, String> {
    s.parse::<ByteSize>()
        .map(ByteSize::bytes)
        .map_err(|e| format!("{what}: {e}"))
}

/// `hopmail-relay size`.
pub fn relay_command(config: &Path) -> Result<String, String> {
    let v = gather(
        config,
        &[
            Input {
                path: &["relay", "limits", "max_concurrency"],
                default: "32",
                prompt: "Simultaneous SMTP sessions (limits.max_concurrency)",
            },
            Input {
                path: &["relay", "limits", "inflight_memory"],
                default: "64MiB",
                prompt: "Memory for mail on its way to the drain (limits.inflight_memory)",
            },
        ],
    )?;
    let n = v[0].parse().map_err(|e| format!("max_concurrency: {e}"))?;
    Ok(relay(n, bytes(&v[1], "inflight_memory")?).render())
}

/// `hopmail-drain size`.
pub fn drain_command(config: &Path) -> Result<String, String> {
    let v = gather(
        config,
        &[
            Input {
                path: &["drain", "concurrency"],
                default: "4",
                prompt: "Messages delivered at once (concurrency)",
            },
            Input {
                path: &["drain", "max_message_size"],
                default: "25MiB",
                prompt: "Largest message, as the relay's limits.max_message_size (max_message_size)",
            },
        ],
    )?;
    let n = v[0].parse().map_err(|e| format!("concurrency: {e}"))?;
    Ok(drain(n, bytes(&v[1], "max_message_size")?).render())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn defaults() {
        let r = relay(32, 64 * MIB);
        assert_eq!(r.total(), (64 + 32 + 40 + 64 + 8) * MIB);
        assert_eq!(r.request(), 208 * MIB);
        assert_eq!(r.limit(), 320 * MIB);
        let d = drain(4, 25 * MIB);
        assert_eq!(d.request(), 384 * MIB, "{}", d.render());
    }

    #[test]
    fn warns_only_below_the_estimate() {
        let r = relay(32, 64 * MIB);
        assert!(check(&r, None).is_none());
        assert!(check(&r, Some(4 << 30)).is_none());
        assert!(check(&r, Some(128 * MIB)).unwrap().contains("128 MiB"));
    }

    #[test]
    fn the_command_reads_the_config() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("relay.toml");
        std::fs::write(
            &p,
            "[relay.limits]\nmax_concurrency = 8\ninflight_memory = \"16MiB\"\n",
        )
        .unwrap();
        let out = relay_command(&p).unwrap();
        assert!(out.contains("8 SMTP sessions"), "{out}");
        assert!(out.contains("requests.memory: 144Mi"), "{out}");
    }
}
