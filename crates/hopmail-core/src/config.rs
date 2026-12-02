//! The configuration files: the relay's (`[relay]`) and the drain's (`[drain]`), each with
//! `[log]` and `[telemetry]`.
//!
//! Every key is documented here and in the README's configuration reference. Unknown keys are an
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
        if let Some(d) = &self.drain_api {
            v.extend([d.cert.clone(), d.key.clone(), d.client_ca.clone()]);
        }
        if let Some(p) = &self.push {
            v.extend([p.ca.clone(), p.cert.clone(), p.key.clone()]);
        }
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
        if q.seal.recipients.is_empty() && !q.seal.none {
            return bad("relay.seal.recipients is empty; add a key, or set `none = true` to store plaintext".into());
        }
        if matches!(q.mode, Mode::Proxy | Mode::ProxyThenQueue) && q.push.is_none() {
            return bad("relay.mode proxy and proxy-then-queue need a [relay.push] table".into());
        }
        if q.transport == Transport::Push && q.push.is_none() {
            return bad("relay.transport = \"push\" needs a [relay.push] table".into());
        }
        if q.transport == Transport::Pull && q.drain_api.is_none() && q.mode != Mode::Proxy {
            return bad("relay.transport = \"pull\" needs a [relay.drain_api] table".into());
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
        Ok(())
    }
}

impl DrainConfig {
    /// Every file this config names that the drain reads while running.
    #[must_use]
    pub fn files(&self) -> Vec<PathBuf> {
        let mut v = self.identities.clone();
        v.extend([self.cert.clone(), self.key.clone()]);
        v.extend(self.queue_ca.iter().cloned());
        v.extend(self.push_client_ca.iter().cloned());
        v.extend(self.deliver.ca.iter().cloned());
        v
    }

    /// Checks what serde can't.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let d = self;
        if d.transport == Transport::Pull && d.queue.is_none() {
            return bad("drain.transport = \"pull\" needs drain.queue".into());
        }
        if d.transport == Transport::Push && d.push_listen.is_none() {
            return bad("drain.transport = \"push\" needs drain.push_listen".into());
        }
        if d.deliver.lmtp.is_some() == d.deliver.smtp.is_some() {
            return bad("drain.deliver needs exactly one of `lmtp` or `smtp`".into());
        }
        Ok(())
    }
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
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
            format: LogFormat::Json,
        }
    }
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

/// Where the queue hands mail over, see the README's "Handoff modes".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// Accept, seal, spool; deliver later.
    #[default]
    Queue,
    /// Relay during DATA and answer with downstream's reply; store nothing.
    Proxy,
    /// `proxy` while downstream answers, `queue` when it doesn't.
    ProxyThenQueue,
}

/// How queued mail moves between queue and drain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    /// The drain connects to the queue and leases messages.
    #[default]
    Pull,
    /// The queue connects to the drain and posts messages.
    Push,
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
    /// SMTP listen address.
    #[serde(default = "default_smtp_listen")]
    pub listen: SocketAddr,
    /// Accept PROXY protocol (v1 or v2) headers from these networks only. Off if unset.
    pub proxy_protocol: Option<ProxyProtocol>,
    /// STARTTLS certificate.
    pub tls: Option<SmtpTls>,
    /// See [`Mode`].
    #[serde(default)]
    pub mode: Mode,
    /// See [`Transport`].
    #[serde(default)]
    pub transport: Transport,
    /// Where state lives: `spool/` (sealed messages), `state.redb` (directory, index, sessions)
    /// and `hash.key`. Must be on a filesystem where fsync means durable.
    pub data_dir: PathBuf,
    /// Unclaimed `pending` aliases are deleted after this long.
    #[serde(default = "default_pending_ttl")]
    pub pending_ttl: Span,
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
    /// The listener drains pull from (transport `pull`).
    pub drain_api: Option<DrainApiConfig>,
    /// The drain's push listener (transport `push`, modes `proxy` and `proxy-then-queue`).
    pub push: Option<PushTarget>,
}

fn default_smtp_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 25))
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
    /// Spool message-count ceiling.
    pub max_messages: u64,
    /// Above this fraction of either ceiling, new mail gets 452.
    pub high_water: f64,
    /// Accepting resumes below this fraction.
    pub low_water: f64,
    /// Per-recipient and per-sender-domain fractions of the queue.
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
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_message_size: ByteSize(25 << 20),
            max_bytes: ByteSize(4 << 30),
            max_messages: 50_000,
            high_water: 0.9,
            low_water: 0.8,
            share: Share::default(),
            max_age: Span(std::time::Duration::from_hours(720)),
            max_concurrency: 32,
            per_source: PerSource::default(),
            max_recipients: 50,
            max_unknown_recipients: 10,
            idle_timeout: Span(std::time::Duration::from_secs(300)),
        }
    }
}

/// `relay.limits.share`
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct Share {
    /// Largest fraction of the queue one recipient may hold.
    pub per_recipient: f64,
    /// Largest fraction of the queue one sending domain may hold.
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
    /// Store plaintext. Only for operators who trust the queue host's disk.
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
    /// Refuse (550) mail whose DMARC result is `fail` under a `p=reject` policy.
    pub enforce_dmarc_reject: bool,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            resolver: "system".into(),
            enforce_dmarc_reject: true,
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

fn default_groups_claim() -> String {
    "groups".into()
}
fn default_target_claim() -> String {
    "email".into()
}
fn default_session_ttl() -> Span {
    Span(std::time::Duration::from_hours(12))
}

/// `[relay.drain_api]`: the mutual-TLS listener drains pull from.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainApiConfig {
    /// Listen address. Keep it on a private network.
    pub listen: SocketAddr,
    /// Server certificate chain (PEM). The listener restarts when it changes.
    pub cert: PathBuf,
    /// Server key (PEM).
    pub key: PathBuf,
    /// CA that signs drain client certificates (PEM).
    pub client_ca: PathBuf,
    /// A lease not acked within this long expires and the message is offered again.
    #[serde(default = "default_lease_ttl")]
    pub lease_ttl: Span,
}

fn default_lease_ttl() -> Span {
    Span(std::time::Duration::from_secs(300))
}

/// `[relay.push]`: how the queue reaches a drain's push listener.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PushTarget {
    /// The drain's push URL, e.g. `https://drain.internal:8443`.
    pub url: String,
    /// CA that signs the drain's server certificate.
    pub ca: PathBuf,
    /// Queue client certificate and key (PEM), presented to the drain.
    pub cert: PathBuf,
    /// Queue client key.
    pub key: PathBuf,
    /// In `proxy-then-queue`, how long to wait for downstream before queueing instead.
    #[serde(default = "default_push_timeout")]
    pub timeout: Span,
    /// How often queued mail is retried in transport `push`.
    #[serde(default = "default_retry")]
    pub retry_interval: Span,
}

fn default_push_timeout() -> Span {
    Span(std::time::Duration::from_secs(30))
}
fn default_retry() -> Span {
    Span(std::time::Duration::from_secs(60))
}

/// `[drain]`
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainConfig {
    /// See [`Transport`]; must match the queue's.
    #[serde(default)]
    pub transport: Transport,
    /// Pull: the queue's drain API URL, e.g. `https://queue.internal:8443`.
    pub queue: Option<String>,
    /// Pull: CA that signs the queue's server certificate.
    pub queue_ca: Option<PathBuf>,
    /// Client certificate (pull) or server certificate (push), PEM.
    pub cert: PathBuf,
    /// Key for `cert`.
    pub key: PathBuf,
    /// Push: listen address for the queue's posts.
    pub push_listen: Option<SocketAddr>,
    /// Push: CA that signs the queue's client certificate.
    pub push_client_ca: Option<PathBuf>,
    /// File(s) holding the age identities that open messages (`AGE-SECRET-KEY-PQ-1…`).
    pub identities: Vec<PathBuf>,
    /// How many recipient stanzas a message must carry, normally 2 (drain + recovery). A message
    /// sealed to more is refused and alerted on: the queue may be sealing to an extra key.
    pub expect_stanzas: usize,
    /// Downstream delivery.
    pub deliver: Deliver,
    /// Pull: wait this long between empty polls.
    #[serde(default = "default_poll")]
    pub poll_interval: Span,
    /// Pull: messages leased at once.
    #[serde(default = "default_batch")]
    pub batch: u32,
    /// Header added to messages for `disabled` aliases, so the mail server files them as junk.
    #[serde(default = "default_junk_header")]
    pub junk_header: String,
}

fn default_poll() -> Span {
    Span(std::time::Duration::from_secs(5))
}
fn default_batch() -> u32 {
    8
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
    /// STARTTLS to downstream.
    #[serde(default)]
    pub starttls: StartTls,
    /// CA for downstream's certificate (PEM). The system roots if unset.
    pub ca: Option<PathBuf>,
    /// How long downstream may take per command before the delivery counts as failed.
    #[serde(default = "default_deliver_timeout")]
    pub timeout: Span,
    /// Name in LHLO/EHLO.
    #[serde(default = "default_helo")]
    pub helo: String,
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
