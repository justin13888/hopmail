//! The configuration files: the relay's (`[relay]`) and the drain's (`[drain]`), each with
//! `[log]` and `[telemetry]`.
//!
//! Every key is documented here and in docs/operate. Unknown keys are an
//! error, so a typo can't silently fall back to a default. Paths are taken as written; relative
//! paths resolve against the working directory.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::units::{ByteSize, Rate, Span};

/// The relay's file (`hopmail-relay`): `[log]`, `[telemetry]` and `[relay]`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayFile {
    /// Logging.
    #[serde(default)]
    pub log: LogConfig,
    /// Metrics and traces.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// The Landlock sandbox.
    #[serde(default)]
    pub sandbox: SandboxConfig,
    /// The relay.
    pub relay: RelayConfig,
}

/// The drain's file (`hopmail-drain`): `[log]`, `[telemetry]` and `[drain]`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainFile {
    /// Logging.
    #[serde(default)]
    pub log: LogConfig,
    /// Metrics and traces.
    #[serde(default)]
    pub telemetry: TelemetryConfig,
    /// The Landlock sandbox.
    #[serde(default)]
    pub sandbox: SandboxConfig,
    /// The drain.
    pub drain: DrainConfig,
}

/// `[sandbox]`: what the process may touch once started (see `hopmail_core::harden`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SandboxConfig {
    /// Restrict the process with Landlock. Turn off only to rule the sandbox out while
    /// debugging.
    pub enabled: bool,
    /// More paths to allow reading, beyond the files the config names and the system's.
    pub read: Vec<PathBuf>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            read: Vec::new(),
        }
    }
}

impl SandboxConfig {
    /// The sandbox for a process that reads `config`, the files `files`, and writes under
    /// `write`. `None` when turned off.
    #[must_use]
    pub fn build(
        &self,
        config: &Path,
        files: &[PathBuf],
        write: &[PathBuf],
    ) -> Option<crate::harden::Sandbox> {
        if !self.enabled {
            return None;
        }
        let mut sb = crate::harden::Sandbox::new();
        sb.read(config);
        for f in files.iter().chain(&self.read) {
            sb.read(f);
        }
        for w in write {
            sb.write(w);
        }
        Some(sb)
    }
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|e| ConfigError::Read(path.to_owned(), e))
}

fn bad<T>(m: String) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(m))
}

impl RelayFile {
    /// Reads and validates a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&read(path)?)
    }

    /// Parses and validates config text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.relay.validate()?;
        Ok(cfg)
    }
}

impl DrainFile {
    /// Reads and validates a config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&read(path)?)
    }

    /// Parses and validates config text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
        cfg.drain.validate()?;
        Ok(cfg)
    }
}

impl RelayConfig {
    /// Every file this config names that the relay reads while running.
    #[must_use]
    pub fn files(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self
            .seal
            .recipients
            .iter()
            .filter(|r| !r.starts_with("age1"))
            .map(PathBuf::from)
            .collect();
        if let Some(t) = &self.tls {
            v.extend([t.cert.clone(), t.key.clone()]);
        }
        if let Some(o) = self.api.as_ref().and_then(|a| a.oidc.as_ref()) {
            v.push(o.client_secret_file.clone());
        }
        v.push(self.link.key.clone());
        v.push(self.directory_key_file.clone());
        v
    }

    /// Checks what serde can't: ranges, cross-key consistency.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let q = self;
        let l = &q.limits;
        if !(0.0 < l.low_water && l.low_water < l.high_water && l.high_water <= 1.0) {
            return bad("relay.limits: need 0 < low_water < high_water <= 1".into());
        }
        for (k, v) in [
            ("per_recipient", l.share.per_recipient),
            ("per_sender_domain", l.share.per_sender_domain),
        ] {
            if !(0.0 < v && v <= 1.0) {
                return bad(format!("relay.limits.share.{k} must be in (0, 1]"));
            }
        }
        if l.max_message_size.bytes() > l.max_bytes.bytes() {
            return bad("relay.limits.max_message_size can't exceed max_bytes".into());
        }
        if q.domains.is_empty() {
            return bad("relay.domains is empty; list the domains hopmail answers for".into());
        }
        if let Some(d) = q
            .alias_domains
            .iter()
            .find(|a| !q.domains.iter().any(|d| d.eq_ignore_ascii_case(a)))
        {
            return bad(format!("relay.alias_domains: `{d}` isn't in relay.domains"));
        }
        if q.directory_key_file.starts_with(&q.data_dir) {
            return bad("relay.directory_key_file must be outside data_dir, so a copy of data_dir alone can't test addresses against the directory".into());
        }
        if q.seal.recipients.is_empty() && !q.seal.none {
            return bad("relay.seal.recipients is empty; add a key, or set `none = true` to store plaintext".into());
        }
        for c in &q.classes {
            if c.kind == ClassKind::Handoff
                && c.require.spf_domain.is_none()
                && c.require.dkim_domain.is_none()
            {
                return bad(format!(
                    "class `{}`: a handoff class needs require.spf_domain or require.dkim_domain",
                    c.name
                ));
            }
        }
        if let Some(api) = &q.api
            && api.web_ui
            && api.oidc.is_none()
        {
            return bad(
                "relay.api.web_ui needs [relay.api.oidc]: the UI signs in with OpenID Connect"
                    .into(),
            );
        }
        if let Some(o) = q.api.as_ref().and_then(|a| a.oidc.as_ref())
            && !(o.issuer.starts_with("https://") || is_loopback_url(&o.issuer))
        {
            // The ID token's signature isn't checked; TLS to the provider stands in for it.
            return bad(
                "relay.api.oidc.issuer must be https:// (or loopback, for development)".into(),
            );
        }
        if let Some(t) = q
            .api
            .as_ref()
            .and_then(|a| a.oidc.as_ref())
            .and_then(|o| o.target_template.as_deref())
            && let Err(e) = parse_target_template(t)
        {
            return bad(format!("relay.api.oidc.target_template: {e}"));
        }
        Ok(())
    }
}

impl DrainConfig {
    /// Every file this config names that the drain reads while running.
    #[must_use]
    pub fn files(&self) -> Vec<PathBuf> {
        let mut v = self.identities.clone();
        v.extend(
            self.seal_recipients
                .iter()
                .filter(|r| !r.starts_with("age1"))
                .map(PathBuf::from),
        );
        v.push(self.link.key.clone());
        let d = &self.deliver;
        v.extend([&d.ca, &d.cert, &d.key].into_iter().flatten().cloned());
        v
    }

    /// Checks what serde can't.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let d = self;
        if d.concurrency == 0 {
            return bad("drain.concurrency must be at least 1".into());
        }
        if d.deliver.lmtp.is_some() == d.deliver.smtp.is_some() {
            return bad("drain.deliver needs exactly one of `lmtp` or `smtp`".into());
        }
        if d.deliver.cert.is_some() != d.deliver.key.is_some() {
            return bad("drain.deliver needs both `cert` and `key`, or neither".into());
        }
        let starttls = d.deliver.starttls == StartTls::Require;
        if d.deliver.tls && starttls {
            return bad(
                "drain.deliver takes `tls = true` or `starttls = \"require\"`, not both".into(),
            );
        }
        if d.deliver.cert.is_some() && !d.deliver.tls && !starttls {
            return bad("drain.deliver.cert needs `tls = true` or `starttls = \"require\"`: a certificate is only shown inside TLS".into());
        }
        if let Some(f) = &d.deliver.fallback
            && !is_address(f)
        {
            return bad("drain.deliver.fallback isn't one address".into());
        }
        if d.refused_max.is_some() && d.deliver.fallback.is_none() {
            return bad(
                "drain.refused_max needs drain.deliver.fallback, which gets the notices".into(),
            );
        }
        Ok(())
    }
}

/// Whether `s` is one plain address: something, `@`, something, and nothing that could end the
/// SMTP command it goes into.
fn is_address(s: &str) -> bool {
    s.rsplit_once('@')
        .is_some_and(|(l, d)| !l.is_empty() && !d.is_empty())
        && !s
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '<' || c == '>')
}

/// Why a config file was refused.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file couldn't be read.
    #[error("reading {0}: {1}")]
    Read(PathBuf, #[source] std::io::Error),
    /// The TOML didn't match the schema.
    #[error("{0}")]
    Parse(String),
    /// The values are inconsistent.
    #[error("{0}")]
    Invalid(String),
}

/// `[log]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    /// A `tracing` filter such as `info` or `info,hopmail_relay::smtp=debug`. A bare `debug` or
    /// `trace` applies to hopmail's crates only, dependencies stay at `info`. `RUST_LOG` and `-v`
    /// override it.
    pub level: String,
    /// `json` (one object per line, for collectors) or `pretty` (for a terminal).
    pub format: LogFormat,
    /// The level the relay logs SMTP refusals at: `info`, so a refused sender shows at the
    /// default `level`, or `debug`. Rate-limited per source either way. The drain ignores it.
    pub refusals: RefusalLevel,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Json,
            refusals: RefusalLevel::Info,
        }
    }
}

/// The level SMTP refusals are logged at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RefusalLevel {
    /// Shown at the default `log.level`.
    #[default]
    Info,
    /// Shown only when `log.level` includes debug.
    Debug,
}

/// Log line format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line.
    #[default]
    Json,
    /// Human-readable, coloured when on a terminal.
    Pretty,
}

/// `[telemetry]`
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelemetryConfig {
    /// Where `/metrics`, `/healthz` and `/readyz` are served. Unauthenticated: keep it off the
    /// public interface. Off if unset.
    pub listen: Option<SocketAddr>,
    /// OTLP/HTTP traces endpoint, e.g. `http://otel-collector:4318`. Off if unset. Needs a binary
    /// built with the `otlp` feature (the release binaries and image are).
    pub otlp_endpoint: Option<String>,
    /// Fraction of traces kept, 0 to 1.
    pub otlp_sample_ratio: Option<f64>,
}

/// `[relay]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// The name in the greeting and EHLO reply, and in `Received` headers. Should match the MX
    /// record and the certificate.
    pub hostname: String,
    /// Domains hopmail answers for. Aliases live in these; the first is the default for
    /// generated ones. `postmaster@` each of them (and `hostname`) is always accepted.
    pub domains: Vec<String>,
    /// Which of `domains` users may make aliases in, through every API and the web UI; the first
    /// is the default for generated ones. All of `domains` if empty. An admin's
    /// `hopmail-relay alias add` may still use any of `domains`, and aliases that exist on the
    /// others keep delivering.
    #[serde(default)]
    pub alias_domains: Vec<String>,
    /// SMTP listen address.
    #[serde(default = "default_smtp_listen")]
    pub listen: SocketAddr,
    /// Accept PROXY protocol (v1 or v2) headers from these networks only. Off if unset.
    pub proxy_protocol: Option<ProxyProtocol>,
    /// STARTTLS certificate.
    pub tls: Option<SmtpTls>,
    /// Where state lives: `spool/` (sealed messages), `state.redb` (directory, index, sessions)
    /// and `hash.key`. Must be on a filesystem where fsync means durable.
    pub data_dir: PathBuf,
    /// The key that turns alias addresses into the directory's keys (HMAC), so the state database
    /// doesn't hold the addresses. Outside `data_dir`: a backup or disk image of `data_dir` alone
    /// then can't test guesses. `hopmail-relay directory-key --out FILE` makes one.
    pub directory_key_file: PathBuf,
    /// Unclaimed `pending` aliases are deleted after this long.
    #[serde(default = "default_pending_ttl")]
    pub pending_ttl: Span,
    /// How many days of each user's history to keep. A day counts if it had activity, and so
    /// does each relay restart, since either starts a new history key. Older keys and their
    /// records are deleted when a new key is made. Counting keys rather than dates keeps dates
    /// off the disk.
    #[serde(default = "default_history_days")]
    pub history_days: u32,
    /// How many addresses a new user may choose rather than have generated, deleted ones
    /// included (their addresses stay reserved). Each user keeps their own limit, which an admin
    /// can change; this is what a user gets when they're created, and what users from before
    /// the limit existed were given once.
    #[serde(default = "default_chosen_alias_limit")]
    pub chosen_alias_limit: u32,
    /// Mailbox used when an alias's owner has none, e.g. `me@mail.internal`. Messages to an alias
    /// with no target and no default are refused with 550.
    pub default_target: Option<String>,
    /// Queue limits.
    #[serde(default)]
    pub limits: Limits,
    /// Sealing.
    pub seal: SealConfig,
    /// Email authentication.
    #[serde(default)]
    pub auth: AuthConfig,
    /// Sender classes for `handoff` aliases, by name.
    #[serde(default, rename = "class")]
    pub classes: Vec<ClassConfig>,
    /// The alias APIs and web UI. Off if unset.
    pub api: Option<ApiConfig>,
    /// The link the drain connects to.
    pub link: RelayLink,
}

fn default_smtp_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 25))
}
fn default_history_days() -> u32 {
    365
}
/// `relay.chosen_alias_limit` when the config doesn't set it.
pub const DEFAULT_CHOSEN_ALIAS_LIMIT: u32 = 10;
fn default_chosen_alias_limit() -> u32 {
    DEFAULT_CHOSEN_ALIAS_LIMIT
}
fn default_pending_ttl() -> Span {
    Span(std::time::Duration::from_hours(168))
}

/// `relay.proxy_protocol`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyProtocol {
    /// CIDRs allowed to send a PROXY header. Connections from elsewhere are refused.
    pub trusted: Vec<String>,
}

/// `relay.tls`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpTls {
    /// PEM certificate chain. Reloaded when the file changes.
    pub cert: PathBuf,
    /// PEM private key.
    pub key: PathBuf,
    /// Refuse MAIL before STARTTLS (530), except from `exempt` networks.
    #[serde(default = "yes")]
    pub require: bool,
    /// Networks allowed to send without TLS when `require` is set.
    #[serde(default)]
    pub exempt: Vec<String>,
}

fn yes() -> bool {
    true
}

/// `[relay.limits]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest message accepted.
    pub max_message_size: ByteSize,
    /// Spool size ceiling.
    pub max_bytes: ByteSize,
    /// Memory for sealed messages on their way to the drain, all sessions together. A message
    /// that doesn't fit, or would take more than a quarter of it, is written to the spool's
    /// `tmp/` as it arrives instead.
    pub inflight_memory: ByteSize,
    /// Spool message-count ceiling.
    pub max_messages: u64,
    /// New mail gets 452 when the spool's filesystem would have less than this free after it:
    /// for a disk smaller than `max_bytes`, or shared.
    pub min_free: ByteSize,
    /// Above this fraction of either ceiling, new mail gets 452.
    pub high_water: f64,
    /// Accepting resumes below this fraction.
    pub low_water: f64,
    /// Per-recipient and per-sender-domain fractions of the spool.
    pub share: Share,
    /// A message older than this raises the `hopmail_relay_spool_oldest_seconds` alert. Never dropped.
    pub max_age: Span,
    /// Simultaneous SMTP sessions.
    pub max_concurrency: usize,
    /// Per source address (`IPv4`, or `IPv6` /64).
    pub per_source: PerSource,
    /// Recipients per message.
    pub max_recipients: usize,
    /// Unknown recipients from one source, per hour, before it's slowed and then cut off.
    pub max_unknown_recipients: u32,
    /// Idle time before a session is closed.
    pub idle_timeout: Span,
    /// How long the relay waits before its greeting. A client that talks first is a spam engine
    /// that doesn't wait for the server (pregreeting); it gets 554 and is disconnected. `0s` turns
    /// it off.
    pub banner_delay: Span,
    /// The longest a session may last in all, however busy.
    pub session_timeout: Span,
    /// The longest one message's DATA or BDAT may take, against a sender that trickles it.
    pub data_timeout: Span,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_size: ByteSize(25 << 20),
            max_bytes: ByteSize(4 << 30),
            inflight_memory: ByteSize(64 << 20),
            max_messages: 50_000,
            min_free: ByteSize(256 << 20),
            high_water: 0.9,
            low_water: 0.8,
            share: Share::default(),
            max_age: Span(std::time::Duration::from_hours(720)),
            max_concurrency: 32,
            per_source: PerSource::default(),
            max_recipients: 50,
            max_unknown_recipients: 10,
            idle_timeout: Span(std::time::Duration::from_secs(300)),
            banner_delay: Span(std::time::Duration::from_secs(2)),
            session_timeout: Span(std::time::Duration::from_mins(30)),
            data_timeout: Span(std::time::Duration::from_mins(20)),
        }
    }
}

/// `relay.limits.share`
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Share {
    /// Largest fraction of the spool one recipient may hold.
    pub per_recipient: f64,
    /// Largest fraction of the spool one sending domain may hold.
    pub per_sender_domain: f64,
}

impl Default for Share {
    fn default() -> Self {
        Self {
            per_recipient: 0.25,
            per_sender_domain: 0.25,
        }
    }
}

/// `relay.limits.per_source`
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PerSource {
    /// Simultaneous sessions from one source.
    pub connections: usize,
    /// New sessions from one source.
    pub rate: Rate,
}

impl Default for PerSource {
    fn default() -> Self {
        Self {
            connections: 4,
            rate: Rate {
                count: 20,
                per: std::time::Duration::from_secs(60),
            },
        }
    }
}

/// `[relay.seal]`
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SealConfig {
    /// age post-quantum recipients (`age1pq1…`), or paths to files holding one per line. Every
    /// message is sealed to all of them; any one opens it.
    #[serde(default)]
    pub recipients: Vec<String>,
    /// Store plaintext. Only for operators who trust the relay host's disk.
    #[serde(default)]
    pub none: bool,
}

/// `[relay.auth]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuthConfig {
    /// DNS resolver for SPF, DKIM, DMARC and ARC: `system` (resolv.conf), `cloudflare`, `google`
    /// or `quad9`.
    pub resolver: String,
    /// Refuse (550) mail that fails DMARC under `p=reject`, or for one of `relay.domains`, when
    /// nothing in it authenticates: no SPF or DKIM pass for any domain. Put it off (451) when DNS
    /// fails where its answer decides that. Off, neither happens, and such mail is accepted and
    /// delivered as junk, like other failures under `reject` or `quarantine`.
    pub enforce_dmarc_reject: bool,
    /// Refuse (550) mail whose From doesn't name exactly one valid author domain, or that mail
    /// programs could read differently. Off, such mail is taken, and DMARC judges what it can.
    pub enforce_single_from_domain: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            resolver: "system".into(),
            enforce_dmarc_reject: true,
            enforce_single_from_domain: true,
        }
    }
}

/// `[[relay.class]]`: who may send to `handoff` aliases of this class.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClassConfig {
    /// Referred to by aliases.
    pub name: String,
    /// Only `handoff` is configurable; `direct` and `system` are built in.
    pub kind: ClassKind,
    /// What the session must prove; either passing is enough.
    pub require: HandoffRequire,
}

/// Recipient classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ClassKind {
    /// Anyone may send.
    Direct,
    /// Only an authenticated forwarder may send.
    Handoff,
    /// `postmaster` and other required addresses.
    System,
}

/// `relay.class.require`
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HandoffRequire {
    /// SPF must pass for a MAIL FROM in this domain (or a subdomain).
    pub spf_domain: Option<String>,
    /// Or: a valid DKIM signature with `d=` this domain (or a subdomain).
    pub dkim_domain: Option<String>,
}

/// `[relay.api]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    /// HTTP listen address. Put TLS in front (ingress or reverse proxy).
    pub listen: SocketAddr,
    /// The public base URL, e.g. `https://hopmail.example.org`. Used in the JMAP session, OIDC
    /// redirects and cookie scoping.
    pub public_url: String,
    /// Serve the addy.io-compatible endpoint for Bitwarden's generator.
    #[serde(default = "yes")]
    pub bitwarden_addy: bool,
    /// Serve the web UI at `/`. Needs `oidc`.
    #[serde(default)]
    pub web_ui: bool,
    /// `OpenID` Connect sign-in for the web UI.
    pub oidc: Option<OidcConfig>,
    /// Serve an MTA-STS policy (RFC 8461) at `/.well-known/mta-sts.txt`.
    pub mta_sts: Option<MtaSts>,
}

/// `[relay.api.mta_sts]`: the policy that tells senders to require TLS to this relay. Serve it
/// as `https://mta-sts.<domain>/.well-known/mta-sts.txt` for each domain, with a certificate
/// valid for that name.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MtaSts {
    /// `testing` (senders report failures but deliver anyway), `enforce`, or `none` (withdraw).
    pub mode: StsMode,
    /// The MX names senders may deliver to. Defaults to `hostname`.
    #[serde(default)]
    pub mx: Vec<String>,
    /// How long senders cache the policy.
    #[serde(default = "default_sts_max_age")]
    pub max_age: Span,
}

/// MTA-STS policy mode.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StsMode {
    /// Report, don't enforce.
    Testing,
    /// Senders must use TLS with a valid certificate for a listed MX.
    Enforce,
    /// The policy is withdrawn.
    None,
}

impl MtaSts {
    /// The policy file, given the relay's hostname for a missing `mx`.
    #[must_use]
    pub fn policy(&self, hostname: &str) -> String {
        let mode = match self.mode {
            StsMode::Testing => "testing",
            StsMode::Enforce => "enforce",
            StsMode::None => "none",
        };
        let mut s = String::from("version: STSv1\r\nmode: ");
        s.push_str(mode);
        s.push_str("\r\n");
        let mx: Vec<&str> = if self.mx.is_empty() {
            vec![hostname]
        } else {
            self.mx.iter().map(String::as_str).collect()
        };
        for m in mx {
            s.push_str("mx: ");
            s.push_str(m);
            s.push_str("\r\n");
        }
        s.push_str("max_age: ");
        s.push_str(&self.max_age.get().as_secs().to_string());
        s.push_str("\r\n");
        s
    }

    /// The policy id for the `_mta-sts` TXT record: changes whenever the policy does.
    #[must_use]
    pub fn id(&self, hostname: &str) -> String {
        use sha2::Digest as _;
        let d = sha2::Sha256::digest(self.policy(hostname).as_bytes());
        hex::encode(&d[..8])
    }
}

fn default_sts_max_age() -> Span {
    Span(std::time::Duration::from_hours(24 * 7))
}

/// `[relay.api.oidc]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The issuer URL; discovery is fetched from `{issuer}/.well-known/openid-configuration`.
    pub issuer: String,
    /// Client id registered with the provider. Redirect URI: `{public_url}/auth/callback`.
    pub client_id: String,
    /// File holding the client secret.
    pub client_secret_file: PathBuf,
    /// Extra scopes beyond `openid email profile`.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The claim listing a user's groups.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Members of this group are admins. Nobody is if unset.
    pub admin_group: Option<String>,
    /// If set, only members of this group may sign in.
    pub user_group: Option<String>,
    /// Claim giving a new user's default delivery target (usually `email`).
    #[serde(default = "default_target_claim")]
    pub target_claim: String,
    /// Builds a new user's delivery target from string claims instead of `target_claim`, e.g.
    /// `{preferred_username}@mail.example.com`. Each `{claim}` is replaced by that claim's value;
    /// braces can't appear otherwise. See [`parse_target_template`].
    pub target_template: Option<String>,
    /// How long a sign-in lasts.
    #[serde(default = "default_session_ttl")]
    pub session_ttl: Span,
}

/// True for `http://localhost…`, `http://127.…` and `http://[::1]…`.
fn is_loopback_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    let host = host
        .rsplit_once(':')
        .filter(|(h, p)| !h.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
        .map_or(host, |(h, _)| h);
    host == "localhost" || host.starts_with("127.") || host == "[::1]"
}

/// A piece of `oidc.target_template`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplatePart<'a> {
    /// Copied as it is.
    Text(&'a str),
    /// Replaced by the value of the claim it names.
    Claim(&'a str),
}

/// Splits a target template into text and `{claim}` placeholders. A claim name is anything but
/// braces, so URI-named claims work. An empty name, an unclosed or stray brace, or a template
/// without a placeholder (which would give every user the same target) is an error.
pub fn parse_target_template(t: &str) -> Result<Vec<TemplatePart<'_>>, String> {
    let mut parts = Vec::new();
    let mut rest = t;
    while !rest.is_empty() {
        let open = rest.find('{').unwrap_or(rest.len());
        let text = &rest[..open];
        if text.contains('}') {
            return Err("a `}` without its `{`".into());
        }
        if !text.is_empty() {
            parts.push(TemplatePart::Text(text));
        }
        rest = &rest[open..];
        let Some(after) = rest.strip_prefix('{') else {
            break;
        };
        let close = after.find('}').ok_or("a `{` without its `}`")?;
        let name = &after[..close];
        if name.is_empty() || name.contains('{') {
            return Err("a placeholder needs a claim name between `{` and `}`".into());
        }
        parts.push(TemplatePart::Claim(name));
        rest = &after[close + 1..];
    }
    if !parts.iter().any(|p| matches!(p, TemplatePart::Claim(_))) {
        return Err("no `{claim}` placeholder".into());
    }
    Ok(parts)
}

fn default_groups_claim() -> String {
    "groups".into()
}
fn default_target_claim() -> String {
    "email".into()
}
fn default_session_ttl() -> Span {
    Span(std::time::Duration::from_hours(12))
}

/// `[relay.link]`: where the drain connects (QUIC, UDP). See `hopmail_core::link`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLink {
    /// UDP listen address. Only the drain holding `drain_key` gets past the handshake.
    pub listen: SocketAddr,
    /// The relay's link key (PKCS#8 PEM). `hopmail-relay link-key --out FILE` creates one.
    pub key: PathBuf,
    /// The drain's link public key, `ed25519:…`, as `hopmail-drain link-key` prints it.
    pub drain_key: crate::link::PublicKey,
    /// Start path MTU discovery here instead of 1200 bytes, on a path known to carry larger
    /// datagrams (e.g. 1380 inside a `WireGuard` tunnel). Unset is right almost everywhere.
    pub initial_mtu: Option<u16>,
    /// How long an SMTP session waits at the end of DATA for the drain to take the message.
    /// After that, or with no drain connected, the message is fsynced to the spool and offered
    /// later. Only the sender's wait depends on it, never safety.
    #[serde(default = "default_handoff_timeout")]
    pub handoff_timeout: Span,
    /// How long the drain gets to answer for one spooled message before it's offered again.
    #[serde(default = "default_link_timeout")]
    pub timeout: Span,
    /// After the drain couldn't deliver a message, wait this long before offering it again.
    #[serde(default = "default_retry")]
    pub retry_interval: Span,
}

fn default_max_message_size() -> ByteSize {
    ByteSize(25 << 20)
}
fn default_handoff_timeout() -> Span {
    Span(std::time::Duration::from_secs(5))
}
fn default_link_timeout() -> Span {
    Span(std::time::Duration::from_secs(600))
}
fn default_retry() -> Span {
    Span(std::time::Duration::from_secs(60))
}

/// `[drain]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainConfig {
    /// The link to the relay.
    pub link: DrainLink,
    /// Where messages in custody live: `custody/` (sealed files) and `custody.redb`. Must be on a
    /// filesystem where fsync means durable.
    pub data_dir: PathBuf,
    /// File(s) holding the age identities that open messages (`AGE-SECRET-KEY-PQ-1…`).
    pub identities: Vec<PathBuf>,
    /// How many recipient stanzas a message must carry, normally 2 (drain + recovery). A message
    /// sealed to more is refused and alerted on: the relay may be sealing to an extra key. While
    /// a key rotation is under way, a list (`[2, 3]`) accepts each count in it; see
    /// [`ExpectStanzas`].
    pub expect_stanzas: ExpectStanzas,
    /// The public keys the relay's `seal.recipients` should hold (`age1pq1…`, or files of them).
    /// When the relay's key set changes, it sends its stored targets and alias notes over the
    /// link, and the drain opens each and seals it again to these keys, never to keys the relay
    /// names. Unset, the drain refuses to re-seal. Their count must be one of `expect_stanzas`.
    #[serde(default)]
    pub seal_recipients: Vec<String>,
    /// Downstream delivery.
    pub deliver: Deliver,
    /// Messages delivered at once, and offers taken from the relay at once.
    #[serde(default = "default_concurrency")]
    pub concurrency: u32,
    /// Wait after downstream defers a message, doubling with each attempt up to an hour.
    #[serde(default = "default_retry")]
    pub retry_interval: Span,
    /// How long downstream may defer one message (`4xx`) before that counts as refusing it for good,
    /// so that it goes to `deliver.fallback`. Only time in which the same mailbox took other mail
    /// counts, so an outage never does, nor does a reply that it's full. Once messages deferred three
    /// times or more take more than `deferred_room` together, one more deferral is enough.
    #[serde(default = "default_deferred_max")]
    pub deferred_max: Span,
    /// How long downstream may answer one message with `4xx` in all, whatever else it takes and
    /// whatever the reason, before one more counts as refusing it. So no message is retried for
    /// ever, also when its mailbox gets no other mail or stays full. Time in which downstream
    /// couldn't be reached doesn't count.
    #[serde(default = "default_deferred_limit")]
    pub deferred_limit: Span,
    /// See `deferred_max`. Bounds the space used.
    #[serde(default = "default_deferred_room")]
    pub deferred_room: ByteSize,
    /// How much mail refused for good, in every form and by `deliver.fallback` too, may stay in
    /// custody. The next such message is deleted, once the fallback mailbox has taken a notice
    /// saying whose it was. Unset, there is no limit.
    pub refused_max: Option<ByteSize>,
    /// The largest message the relay accepts (its `limits.max_message_size`). A sealed message
    /// too large for it is rejected, and memory is sized from it.
    #[serde(default = "default_max_message_size")]
    pub max_message_size: ByteSize,
    /// Header added to messages for `disabled` aliases, and to those the relay marked as junk for
    /// failing DMARC, so the mail server files them as junk.
    #[serde(default = "default_junk_header")]
    pub junk_header: String,
}

fn default_deferred_max() -> Span {
    Span(std::time::Duration::from_hours(24))
}

/// What ordinary mail servers take before they give up (RFC 5321, 4.5.4.1: 4 to 5 days).
fn default_deferred_limit() -> Span {
    Span(std::time::Duration::from_hours(5 * 24))
}

fn default_deferred_room() -> ByteSize {
    ByteSize(256 << 20)
}

fn default_concurrency() -> u32 {
    4
}

/// `drain.expect_stanzas`: the stanza counts a sealed message, target or note may carry. Written
/// as one count (`2`) or a list (`[2, 3]`). A list is for the rotation window, when mail and
/// stored fields sealed to the old key set and to the new one both exist. `0` means plaintext
/// and stands alone: a list mixing it with sealed counts would let a relay downgrade any message
/// to plaintext.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "OneOrMany", into = "Vec<usize>")]
pub struct ExpectStanzas(Vec<usize>);

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(usize),
    Many(Vec<usize>),
}

impl TryFrom<OneOrMany> for ExpectStanzas {
    type Error = String;

    fn try_from(v: OneOrMany) -> Result<Self, String> {
        let counts = match v {
            OneOrMany::One(n) => vec![n],
            OneOrMany::Many(v) => v,
        };
        Self::new(counts)
    }
}

impl From<ExpectStanzas> for Vec<usize> {
    fn from(e: ExpectStanzas) -> Self {
        e.0
    }
}

impl ExpectStanzas {
    /// Checks and sorts `counts`: at least one, and `0` only on its own.
    pub fn new(mut counts: Vec<usize>) -> Result<Self, String> {
        counts.sort_unstable();
        counts.dedup();
        if counts.is_empty() {
            return Err("drain.expect_stanzas needs at least one count".into());
        }
        if counts.len() > 1 && counts[0] == 0 {
            return Err(
                "drain.expect_stanzas can't mix 0 (plaintext) with sealed counts".to_owned(),
            );
        }
        Ok(Self(counts))
    }

    /// The accepted counts, sorted.
    #[must_use]
    pub fn counts(&self) -> &[usize] {
        &self.0
    }
}

/// `[drain.link]`: how the drain reaches the relay.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainLink {
    /// The relay's link address, `host:port` (UDP).
    pub relay: String,
    /// The drain's link key (PKCS#8 PEM). `hopmail-drain link-key --out FILE` creates one.
    pub key: PathBuf,
    /// The relay's link public key, `ed25519:…`, as `hopmail-relay link-key` prints it.
    pub relay_key: crate::link::PublicKey,
    /// See `relay.link.initial_mtu`.
    pub initial_mtu: Option<u16>,
}
fn default_junk_header() -> String {
    "X-Spam-Flag: YES".into()
}

/// `drain.deliver`: exactly one of `lmtp` or `smtp`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Deliver {
    /// `host:port` of an LMTP server.
    pub lmtp: Option<String>,
    /// `host:port` of an SMTP server.
    pub smtp: Option<String>,
    /// TLS from the first byte, before downstream's greeting. Verified against `ca`, or the system
    /// roots. Not together with `starttls = "require"`.
    #[serde(default)]
    pub tls: bool,
    /// STARTTLS to downstream.
    #[serde(default)]
    pub starttls: StartTls,
    /// CA for downstream's certificate (PEM). The system roots if unset.
    pub ca: Option<PathBuf>,
    /// The certificate shown to a downstream that asks for one (PEM, leaf first), reloaded when it
    /// changes. Needs `key`, and `tls` or `starttls = "require"`, and makes TLS 1.3 the only
    /// version.
    pub cert: Option<PathBuf>,
    /// The private key for `cert` (PEM).
    pub key: Option<PathBuf>,
    /// How long downstream may take per command before the delivery counts as failed.
    #[serde(default = "default_deliver_timeout")]
    pub timeout: Span,
    /// Name in LHLO/EHLO.
    #[serde(default = "default_helo")]
    pub helo: String,
    /// A mailbox for mail downstream refuses for good (`5xx`), so it stays readable: delivered
    /// there instead, with the refusal's codes in `X-Hopmail-Fallback`, and warned about. Unset,
    /// or if this mailbox refuses too, the message stays in custody.
    pub fallback: Option<String>,
    /// Extra headers to add to every message, `Name: value`.
    #[serde(default)]
    pub add_headers: BTreeMap<String, String>,
}

fn default_deliver_timeout() -> Span {
    Span(std::time::Duration::from_secs(120))
}

fn default_helo() -> String {
    "hopmail-drain".into()
}

/// Downstream STARTTLS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StartTls {
    /// Never.
    #[default]
    Off,
    /// Always; fail if not offered. Verified against `ca`, or the system roots.
    Require,
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = include_str!("../../../examples/relay.toml");
    const DRAIN: &str = include_str!("../../../examples/drain.toml");

    #[test]
    fn the_fallback_is_one_address() {
        let with = |v: &str| {
            DrainFile::parse(&DRAIN.replacen(
                "deliver = { ",
                &format!("deliver = {{ fallback = \"{v}\", "),
                1,
            ))
        };
        let ok = with("fallback@mail.test").unwrap();
        assert_eq!(
            ok.drain.deliver.fallback.as_deref(),
            Some("fallback@mail.test")
        );
        for v in ["fallback", "@mail.test", "a@b c@d", "a@b>"] {
            assert!(with(v).is_err(), "{v}");
        }
        let limited = |s: &str| s.replacen("[drain]\n", "[drain]\nrefused_max = \"1GiB\"\n", 1);
        assert!(
            DrainFile::parse(&limited(DRAIN)).is_err(),
            "nowhere for the notices"
        );
    }

    #[test]
    fn a_client_certificate_has_its_key_and_tls() {
        let with = |more: &str| {
            DrainFile::parse(&DRAIN.replacen("deliver = { ", &format!("deliver = {{ {more}, "), 1))
        };
        let (cert, key) = (r#"cert = "/tls/c.pem""#, r#"key = "/tls/k.pem""#);
        let (at_once, later) = ("tls = true", r#"starttls = "require""#);
        for tls in [at_once, later] {
            let drain = with(&[tls, cert, key].join(", ")).unwrap().drain;
            assert_eq!(drain.deliver.tls, tls == at_once);
            for file in ["/tls/c.pem", "/tls/k.pem"] {
                assert!(drain.files().contains(&file.into()), "the sandbox needs it");
            }
            assert!(with(tls).is_ok());
        }
        for (bad, why) in [
            ([at_once, cert].join(", "), "both"),
            ([later, key].join(", "), "both"),
            ([cert, key].join(", "), "inside TLS"),
            ([at_once, later].join(", "), "not both"),
        ] {
            let e = with(&bad).unwrap_err().to_string();
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    #[test]
    fn alias_domains_are_served_domains() {
        let with = |v: &str| {
            RELAY.replacen(
                "\ndomains =",
                &format!("\nalias_domains = {v}\ndomains ="),
                1,
            )
        };
        let first = RelayFile::parse(RELAY).unwrap().relay.domains[0].to_uppercase();
        assert!(RelayFile::parse(&with(&format!("[\"{first}\"]"))).is_ok());
        let e = RelayFile::parse(&with("[\"elsewhere.test\"]")).unwrap_err();
        assert!(e.to_string().contains("alias_domains"), "{e}");
    }

    #[test]
    fn example_configs_are_valid() {
        RelayFile::parse(RELAY).expect("examples/relay.toml parses");
        DrainFile::parse(DRAIN).expect("examples/drain.toml parses");
    }

    #[test]
    fn unknown_keys_are_refused() {
        let err = RelayFile::parse(&RELAY.replace("level = ", "loudness = ")).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
        let err = DrainFile::parse(&format!("{DRAIN}\n[relay]\n")).unwrap_err();
        assert!(err.to_string().contains("unknown field"), "{err}");
    }

    #[test]
    fn target_template_parts() {
        use TemplatePart::{Claim, Text};
        assert_eq!(
            parse_target_template("{preferred_username}@mail.test").unwrap(),
            [Claim("preferred_username"), Text("@mail.test")]
        );
        assert_eq!(
            parse_target_template("x.{a}-{urn:b/c}").unwrap(),
            [Text("x."), Claim("a"), Text("-"), Claim("urn:b/c")]
        );
        for bad in [
            "",
            "me@mail.test",
            "{}@x",
            "{a@x",
            "a}@x",
            "{a{b}@x",
            "{a}}",
        ] {
            assert!(parse_target_template(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_bad_target_template_is_refused() {
        let with = |t: &str| {
            RelayFile::parse(&RELAY.replace(
                "admin_group = \"hopmail-admins\"",
                &format!("admin_group = \"hopmail-admins\"\ntarget_template = \"{t}\""),
            ))
        };
        let ok = with("{preferred_username}@mail.test").unwrap();
        assert_eq!(
            ok.relay
                .api
                .and_then(|a| a.oidc)
                .and_then(|o| o.target_template)
                .as_deref(),
            Some("{preferred_username}@mail.test")
        );
        let err = with("{preferred_username@mail.test").unwrap_err();
        assert!(err.to_string().contains("target_template"), "{err}");
    }

    #[test]
    fn expect_stanzas_takes_a_count_or_a_list() {
        let with = |v: &str| DrainFile::parse(&DRAIN.replace("expect_stanzas = 2", v));
        assert_eq!(
            with("expect_stanzas = 2")
                .unwrap()
                .drain
                .expect_stanzas
                .counts(),
            [2]
        );
        assert_eq!(
            with("expect_stanzas = [3, 2, 3]")
                .unwrap()
                .drain
                .expect_stanzas
                .counts(),
            [2, 3]
        );
        for bad in ["expect_stanzas = []", "expect_stanzas = [0, 2]"] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn refusals_log_at_info_or_debug() {
        let with = |v: &str| RelayFile::parse(&RELAY.replace("refusals = \"info\"", v));
        assert_eq!(with("").unwrap().log.refusals, RefusalLevel::Info);
        assert_eq!(
            with("refusals = \"debug\"").unwrap().log.refusals,
            RefusalLevel::Debug
        );
        assert!(with("refusals = \"warn\"").is_err());
    }

    #[test]
    fn watermarks_are_checked() {
        let mut cfg = RelayFile::parse(RELAY).unwrap();
        cfg.relay.limits.low_water = 0.95;
        assert!(cfg.relay.validate().is_err());
    }

    #[test]
    fn handoff_needs_a_requirement() {
        let mut cfg = RelayFile::parse(RELAY).unwrap();
        cfg.relay.classes[0].require = HandoffRequire::default();
        assert!(cfg.relay.validate().is_err());
    }

    #[test]
    fn loopback_issuers() {
        assert!(is_loopback_url("http://127.0.0.1:5556/dex"));
        assert!(is_loopback_url("http://localhost:8080"));
        assert!(is_loopback_url("http://[::1]:1/x"));
        assert!(!is_loopback_url("http://id.example.org"));
        assert!(!is_loopback_url("http://localhost.evil.test"));
        assert!(!is_loopback_url("https://localhost"));
    }
}
