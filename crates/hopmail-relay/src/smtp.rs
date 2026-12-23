//! The SMTP server on port 25: one task per session, a state machine over smtp-proto's parser.
//!
//! Every check runs at the earliest command that has the information (README, "Policy"), and
//! every refusal happens inside the session, so the sender's own server reports it: hopmail never
//! bounces. A message streams through the bare-CR/LF guard, the DKIM body hasher and the sealer
//! into the spool; nothing readable is written and memory per session stays bounded.

use hopmail_core::secret::{SecretVec, Zeroize as _, Zeroizing};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::config::{ClassConfig, ClassKind, RefusalLevel, RelayConfig};
use hopmail_core::hash::HashKey;
use hopmail_core::seal::{Meta, Recipients, SealedRecipient, Sealer};
use hopmail_core::telemetry::kind;
use smtp_proto::request::receiver::{BdatReceiver, DataReceiver, RequestReceiver};
use smtp_proto::{Error as ProtoError, Request};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tracing::{Instrument as _, debug, info, warn};

use crate::aliases::{Aliases, Resolution, Target, resolve};
use crate::auth::{Accumulator, Envelope, Spf, Verify};
use crate::limits::{Limiter, Source, in_networks};
use crate::metrics::{RelayMetrics, inc};
use crate::model::{AliasState, now_ms, rfc3339};
use crate::spool::{Admission, Draft, Spool};

/// The header section must end within this many bytes; DKIM needs it in memory.
const MAX_HEADER_BYTES: usize = 1 << 20;
/// Protocol errors tolerated before the session is closed.
const MAX_ERRORS: u32 = 10;

/// Everything sessions share.
pub struct Context {
    /// The `[relay]` config.
    pub cfg: Arc<RelayConfig>,
    /// The spool.
    pub spool: Spool,
    /// Alias rules.
    pub aliases: Aliases,
    /// In-memory limits.
    pub limiter: Limiter,
    /// SPF/DKIM/DMARC/ARC.
    pub verify: Arc<dyn Verify>,
    /// Metrics.
    pub metrics: RelayMetrics,
    /// Keys addresses are hashed under.
    pub hash: HashKey,
    /// Keys messages are sealed to.
    pub seal: Recipients,
    /// STARTTLS, if configured.
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// The drain, to hand new messages to. `None` spools every message (tests).
    pub link: Option<crate::link::Link>,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("smtp::Context")
            .field("hostname", &self.cfg.hostname)
            .finish_non_exhaustive()
    }
}

impl Context {
    fn class(&self, name: &str) -> Option<&ClassConfig> {
        self.cfg
            .classes
            .iter()
            .find(|c| c.name == name && c.kind == ClassKind::Handoff)
    }
}

/// Accepts connections until `shutdown` fires, then waits for open sessions to end (each is
/// bounded by the idle timeout).
pub async fn serve(
    ctx: Arc<Context>,
    listener: TcpListener,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let ctx = Arc::clone(&ctx);
                    let span = tracing::info_span!("session", session = %ulid::Ulid::generate(), peer = %peer.ip());
                    let stop = shutdown.clone();
                    tasks.spawn(async move { connection(ctx, stream, peer, stop).await }.instrument(span));
                }
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            _ = shutdown.changed() => break,
        }
    }
    info!(
        open = tasks.len(),
        "SMTP listener stopped; waiting for open sessions"
    );
    while tasks.join_next().await.is_some() {}
}

async fn connection(
    ctx: Arc<Context>,
    mut stream: TcpStream,
    peer: SocketAddr,
    shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let mut ip = peer.ip();
    if let Some(pp) = &ctx.cfg.proxy_protocol {
        if !in_networks(peer.ip(), &pp.trusted) {
            inc(&ctx.metrics.connections, &[("result", "untrusted_proxy")]);
            warn!("connection from outside proxy_protocol.trusted; closing");
            return;
        }
        match tokio::time::timeout(
            Duration::from_secs(10),
            crate::proxy_protocol::read_header(&mut stream),
        )
        .await
        {
            Ok(Ok(Some(client))) => ip = client,
            Ok(Ok(None)) => return, // a proxy health check
            Ok(Err(e)) => {
                inc(&ctx.metrics.connections, &[("result", "bad_proxy_header")]);
                warn!(error = %e, "bad PROXY header; closing");
                return;
            }
            Err(_) => return,
        }
        tracing::Span::current().record("peer", tracing::field::display(ip));
    }
    let slot = match ctx.limiter.connect(Source::of(ip)) {
        Ok(slot) => slot,
        Err(why) => {
            inc(&ctx.metrics.connections, &[("result", why.as_str())]);
            log_refusal(&ctx.limiter, ip, "connect", 421, why.as_str(), &[], None);
            let _ = stream
                .write_all(
                    format!(
                        "421 4.7.0 {} Too many connections, try again later\r\n",
                        ctx.cfg.hostname
                    )
                    .as_bytes(),
                )
                .await;
            return;
        }
    };
    inc(&ctx.metrics.connections, &[("result", "accepted")]);
    ctx.metrics.sessions_active.inc();
    let mut session = Session::new(Arc::clone(&ctx), ip);
    let outcome = session.run(Box::new(stream), shutdown).await;
    inc(
        &ctx.metrics.tls,
        &[("version", session.tls_version.as_deref().unwrap_or("none"))],
    );
    if let Some(draft) = session.draft.take() {
        draft.abort().await;
    }
    ctx.metrics.sessions_active.dec();
    drop(slot);
    debug!(?outcome, "session ended");
}

/// A byte stream: plain TCP before STARTTLS, TLS after.
trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Debug)]
enum Ended {
    Quit,
    Closed,
    Idle,
    Pregreet,
    TooLong,
    Errors,
    Shutdown,
    Io(#[expect(dead_code, reason = "read through Debug in the session-end log")] String),
}

enum Phase {
    Command,
    Data(DataReceiver),
    Bdat(BdatReceiver),
    /// BDAT after a refused transaction: discard the chunk.
    BdatDiscard(BdatReceiver),
}

/// The most sealed targets and notes one message carries, in bytes. The drain takes 1 `MiB` beyond
/// `max_message_size` ([`hopmail_core::memory::sealed_limit`]), and a message over that would
/// never leave the spool. Far above any one recipient's: [`crate::aliases::MAX_TARGETS`] inboxes
/// with the longest note take under 200 `KiB`.
const MAX_ENVELOPE: usize = 512 << 10;
/// The longest sealed note that travels with a message. New ones are always under it; one stored
/// before notes had a limit is left out, with a warning, rather than holding up the mail.
const MAX_SEALED_NOTE: usize = 24 << 10;

struct Rcpt {
    original: String,
    targets: Vec<Target>,
    alias_email: String,
    alias_id: String,
    owner: String,
    state: AliasState,
    note: Option<String>,
    system: bool,
    hash: String,
}

impl Rcpt {
    /// What it adds to the sealed envelope, about.
    fn envelope(&self) -> usize {
        let note = self.note.as_ref().map_or(0, String::len);
        self.targets
            .iter()
            .map(|t| match t {
                Target::Plain(t) | Target::Sealed(t) => t.len() + note + 256,
            })
            .sum()
    }
}

struct Tx {
    from: String,
    sender_domain_hash: String,
    spf: Spf,
    rcpts: Vec<Rcpt>,
    /// `direct`, or a handoff class name: one kind per message.
    class: Option<String>,
    /// Handoff recipients whose sender proof must come from DKIM at end of DATA.
    needs_dkim: Option<String>,
}

/// The stream state of one message body.
struct Body {
    sealer: Sealer,
    auth: Accumulator,
    size: u64,
    oversize: bool,
    bare_eol: bool,
    last: u8,
    header_end: bool,
    header_tail: SecretVec,
    header_overflow: bool,
    io_error: Option<String>,
}

struct Session {
    ctx: Arc<Context>,
    ip: IpAddr,
    helo: Option<String>,
    tls_version: Option<String>,
    /// The `tls` and `group` labels of `hopmail_relay_sessions_total`, set at STARTTLS.
    tls_labels: Option<(String, String)>,
    /// Whether `hopmail_relay_sessions_total` has counted this session yet.
    counted: bool,
    tx: Option<Tx>,
    body: Option<Body>,
    draft: Option<Draft>,
    out: Vec<u8>,
    errors: u32,
    /// Set when the reply to STARTTLS has been queued; the upgrade happens after it's flushed.
    starttls: bool,
    quit: bool,
    /// The tarpit delay to apply before the next flush (unknown recipients).
    delay: Duration,
    disconnect: bool,
    /// Keyed hashes of the recipients the command in progress concerns, for refusal logs.
    rcpt_hashes: Vec<String>,
}

/// What a refused handoff sender presented, so the log says what `require` would have matched.
struct Presented {
    /// The SPF result and the domain it was checked for.
    spf: &'static str,
    spf_domain: String,
    /// The `d=` domains whose DKIM signatures verified; `None` at RCPT, before the body.
    dkim_pass: Option<Vec<String>>,
}

/// Logs a refusal at `log.refusals`' level.
macro_rules! refusal_event {
    ($($field:tt)+) => {
        match hopmail_core::telemetry::refusal_level() {
            RefusalLevel::Info => info!($($field)+),
            RefusalLevel::Debug => debug!($($field)+),
        }
    };
}

/// Logs a refused connection or command, unless its source is over its log budget.
fn log_refusal(
    limiter: &Limiter,
    ip: IpAddr,
    stage: &str,
    code: u16,
    reason: &str,
    rcpts: &[String],
    presented: Option<&Presented>,
) {
    let Some(suppressed) = limiter.refusal_log(Source::of(ip)) else {
        return;
    };
    let rcpts = (!rcpts.is_empty()).then(|| rcpts.join(","));
    let dkim_pass = presented.and_then(|p| p.dkim_pass.as_ref().map(|d| d.join(",")));
    refusal_event!(
        stage,
        code,
        reason,
        rcpts = rcpts.as_deref(),
        spf = presented.map(|p| p.spf),
        spf_domain = presented.map(|p| p.spf_domain.as_str()),
        dkim_pass = dkim_pass.as_deref(),
        suppressed = (suppressed > 0).then_some(suppressed),
        "refused"
    );
}

/// The `tls` and `group` labels for a TLS session: the version as `1.2` or `1.3` (rustls's name
/// for any other), and the key-exchange group as rustls names it. `unknown` where rustls has
/// none, e.g. the group of a resumed TLS 1.2 session.
fn tls_labels(
    version: Option<rustls::ProtocolVersion>,
    group: Option<rustls::NamedGroup>,
) -> (String, String) {
    let version = match version {
        Some(rustls::ProtocolVersion::TLSv1_2) => "1.2".to_owned(),
        Some(rustls::ProtocolVersion::TLSv1_3) => "1.3".to_owned(),
        Some(v) => format!("{v:?}"),
        None => "unknown".to_owned(),
    };
    let group = group.map_or_else(|| "unknown".to_owned(), |g| format!("{g:?}"));
    (version, group)
}

fn reply(out: &mut Vec<u8>, code: u16, enhanced: &str, text: &str) {
    out.extend_from_slice(format!("{code} {enhanced} {text}\r\n").as_bytes());
}

impl Session {
    fn new(ctx: Arc<Context>, ip: IpAddr) -> Self {
        Self {
            ctx,
            ip,
            helo: None,
            tls_version: None,
            tls_labels: None,
            counted: false,
            tx: None,
            body: None,
            draft: None,
            out: Vec::with_capacity(512),
            errors: 0,
            starttls: false,
            quit: false,
            delay: Duration::ZERO,
            disconnect: false,
            rcpt_hashes: Vec::new(),
        }
    }

    fn refuse(
        &mut self,
        stage: &'static str,
        code: u16,
        enhanced: &str,
        text: &str,
        reason: &'static str,
    ) {
        self.refuse_presenting(stage, code, enhanced, text, reason, None);
    }

    /// [`Self::refuse`], logging what a refused handoff sender presented.
    fn refuse_presenting(
        &mut self,
        stage: &'static str,
        code: u16,
        enhanced: &str,
        text: &str,
        reason: &'static str,
        presented: Option<&Presented>,
    ) {
        inc(
            &self.ctx.metrics.refusals,
            &[
                ("stage", stage),
                ("code", &code.to_string()),
                ("reason", reason),
            ],
        );
        log_refusal(
            &self.ctx.limiter,
            self.ip,
            stage,
            code,
            reason,
            &self.rcpt_hashes,
            presented,
        );
        reply(&mut self.out, code, enhanced, text);
    }

    async fn run(
        &mut self,
        mut stream: Box<dyn Io>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Ended {
        let host = self.ctx.cfg.hostname.clone();
        let limits = &self.ctx.cfg.limits;
        let session_end = tokio::time::Instant::now() + limits.session_timeout.get();
        let delay = limits.banner_delay.get();
        if !delay.is_zero() {
            let mut probe = [0u8; 1];
            tokio::select! {
                r = tokio::time::timeout(delay, stream.read(&mut probe)) => match r {
                    Err(_) => {}
                    Ok(Ok(0)) => return Ended::Closed,
                    Ok(Ok(_)) => {
                        self.refuse("connect", 554, "5.5.1", &format!("{host} You talked before the greeting"), "pregreet");
                        let _ = self.flush(&mut stream).await;
                        return Ended::Pregreet;
                    }
                    Ok(Err(e)) => return Ended::Io(e.to_string()),
                },
                _ = shutdown.changed() => return Ended::Shutdown,
            }
        }
        self.out
            .extend_from_slice(format!("220 {host} ESMTP hopmail\r\n").as_bytes());
        let mut rx = RequestReceiver::default();
        let mut phase = Phase::Command;
        let mut buf = Zeroizing::new(vec![0u8; 16 * 1024]);
        let idle = limits.idle_timeout.get();
        let data_timeout = limits.data_timeout.get();
        let mut data_end: Option<tokio::time::Instant> = None;
        loop {
            if let Err(e) = self.flush(&mut stream).await {
                return Ended::Io(e.to_string());
            }
            if self.quit {
                return Ended::Quit;
            }
            if self.disconnect {
                return Ended::Errors;
            }
            if self.starttls {
                self.starttls = false;
                let Some(cfg) = self.ctx.tls.clone() else {
                    return Ended::Io("no TLS config".into());
                };
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    tokio_rustls::TlsAcceptor::from(cfg).accept(stream),
                )
                .await
                {
                    Ok(Ok(tls)) => {
                        let (_, conn) = tls.get_ref();
                        let version = conn
                            .protocol_version()
                            .map_or_else(|| "unknown".into(), |v| format!("{v:?}"));
                        let suite = conn
                            .negotiated_cipher_suite()
                            .map_or_default(|s| format!("{:?}", s.suite()));
                        let group = conn
                            .negotiated_key_exchange_group()
                            .map_or_default(|g| format!("{:?}", g.name()));
                        debug!(%version, %suite, %group, "STARTTLS done");
                        self.tls_labels = Some(tls_labels(
                            conn.protocol_version(),
                            conn.negotiated_key_exchange_group()
                                .map(rustls::crypto::SupportedKxGroup::name),
                        ));
                        self.tls_version =
                            Some(format!("{version} {suite} {group}").trim().to_owned());
                        stream = Box::new(tls);
                    }
                    Ok(Err(e)) => {
                        debug!(error = %e, "TLS handshake failed");
                        inc(
                            &self.ctx.metrics.refusals,
                            &[
                                ("stage", "starttls"),
                                ("code", "0"),
                                ("reason", "handshake"),
                            ],
                        );
                        return Ended::Io(e.to_string());
                    }
                    Err(_) => return Ended::Idle,
                }
                // RFC 3207: forget everything learned before TLS, and anything pipelined after
                // STARTTLS (that's the command-injection attack); `rx` is rebuilt for the same reason.
                self.helo = None;
                self.tx = None;
                rx = RequestReceiver::default();
                phase = Phase::Command;
                continue;
            }
            let between_messages = matches!(phase, Phase::Command) && self.body.is_none();
            if between_messages {
                data_end = None;
            } else if data_end.is_none() {
                data_end = Some(tokio::time::Instant::now() + data_timeout);
            }
            let deadline = data_end.map_or(session_end, |d| d.min(session_end));
            let read = tokio::select! {
                r = tokio::time::timeout(idle, stream.read(&mut buf)) => r,
                () = tokio::time::sleep_until(deadline) => {
                    self.refuse("session", 421, "4.4.2", &format!("{host} Session too long, closing"), "too_long");
                    let _ = self.flush(&mut stream).await;
                    return Ended::TooLong;
                }
                _ = shutdown.changed(), if between_messages => {
                    reply(&mut self.out, 421, "4.3.2", &format!("{host} Shutting down, try again later"));
                    let _ = self.flush(&mut stream).await;
                    return Ended::Shutdown;
                }
            };
            let n = match read {
                Ok(Ok(0)) => return Ended::Closed,
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Ended::Io(e.to_string()),
                Err(_) => {
                    reply(
                        &mut self.out,
                        421,
                        "4.4.2",
                        &format!("{host} Idle timeout, closing"),
                    );
                    let _ = self.flush(&mut stream).await;
                    return Ended::Idle;
                }
            };
            let mut it = buf[..n].iter();
            loop {
                match &mut phase {
                    Phase::Command => match rx.ingest(&mut it) {
                        Ok(req) => {
                            let req = req.into_owned();
                            if let Some(next) = self.command(req).await {
                                phase = next;
                            }
                            if self.starttls || self.quit || self.disconnect {
                                break; // anything after these is discarded
                            }
                        }
                        Err(ProtoError::NeedsMoreData { .. }) => break,
                        Err(e) => {
                            self.protocol_error(&e);
                            if self.disconnect {
                                break;
                            }
                        }
                    },
                    Phase::Data(dr) => {
                        // Unescaping only shrinks, so this never reallocates.
                        let mut chunk = Zeroizing::new(Vec::with_capacity(it.len()));
                        let done = dr.ingest(&mut it, &mut chunk);
                        self.consume(&chunk).await;
                        if done {
                            phase = Phase::Command;
                            self.end_of_data().await;
                            if self.disconnect {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    Phase::Bdat(br) => {
                        let mut chunk = Zeroizing::new(Vec::with_capacity(it.len()));
                        let done = br.ingest(&mut it, &mut chunk);
                        self.consume(&chunk).await;
                        if done {
                            let last = br.is_last;
                            phase = Phase::Command;
                            if last {
                                self.end_of_data().await;
                                if self.disconnect {
                                    break;
                                }
                            } else {
                                let size = self.body.as_ref().map_or(0, |b| b.size);
                                reply(
                                    &mut self.out,
                                    250,
                                    "2.0.0",
                                    &format!("{size} octets received"),
                                );
                            }
                        } else {
                            break;
                        }
                    }
                    Phase::BdatDiscard(br) => {
                        let mut sink = Vec::new();
                        if br.ingest(&mut it, &mut sink) {
                            phase = Phase::Command;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }

    async fn flush(&mut self, stream: &mut Box<dyn Io>) -> std::io::Result<()> {
        if !self.delay.is_zero() {
            tokio::time::sleep(std::mem::take(&mut self.delay)).await;
        }
        if !self.out.is_empty() {
            stream.write_all(&self.out).await?;
            stream.flush().await?;
            self.out.clear();
        }
        Ok(())
    }

    fn protocol_error(&mut self, e: &ProtoError) {
        self.errors += 1;
        let (code, enh, text, reason) = match e {
            ProtoError::UnknownCommand => (
                500,
                "5.5.1",
                "Command unrecognized".to_owned(),
                "unknown_command",
            ),
            ProtoError::InvalidSenderAddress => (
                501,
                "5.1.7",
                "Bad sender address syntax".to_owned(),
                "bad_sender",
            ),
            ProtoError::InvalidRecipientAddress => (
                501,
                "5.1.3",
                "Bad recipient address syntax".to_owned(),
                "bad_recipient",
            ),
            ProtoError::SyntaxError { syntax } => {
                (501, "5.5.2", format!("Syntax: {syntax}"), "syntax")
            }
            ProtoError::InvalidParameter { param } => (
                501,
                "5.5.4",
                format!("Invalid parameter {param}"),
                "bad_param",
            ),
            ProtoError::UnsupportedParameter { .. } => (
                504,
                "5.5.4",
                "Unsupported parameter".to_owned(),
                "unsupported_param",
            ),
            ProtoError::ResponseTooLong => {
                (500, "5.5.6", "Line too long".to_owned(), "line_too_long")
            }
            ProtoError::NeedsMoreData { .. } | ProtoError::InvalidResponse { .. } => {
                (500, "5.5.1", "Syntax error".to_owned(), "syntax")
            }
        };
        self.refuse("command", code, enh, &text, reason);
        if self.errors >= MAX_ERRORS {
            reply(
                &mut self.out,
                421,
                "4.7.0",
                &format!("{} Too many errors, closing", self.ctx.cfg.hostname),
            );
            self.disconnect = true;
        }
    }

    async fn command(&mut self, req: Request<String>) -> Option<Phase> {
        let host = self.ctx.cfg.hostname.clone();
        match req {
            Request::Ehlo { host: client } => {
                self.helo = Some(client);
                self.tx = None;
                let l = &self.ctx.cfg.limits;
                let mut caps = vec![
                    host.clone(),
                    format!("SIZE {}", l.max_message_size.bytes()),
                    "PIPELINING".into(),
                    "8BITMIME".into(),
                    "SMTPUTF8".into(),
                    "ENHANCEDSTATUSCODES".into(),
                    "CHUNKING".into(),
                ];
                if self.ctx.tls.is_some() && self.tls_version.is_none() {
                    caps.push("STARTTLS".into());
                }
                let last = caps.len() - 1;
                for (i, c) in caps.iter().enumerate() {
                    let sep = if i == last { ' ' } else { '-' };
                    self.out
                        .extend_from_slice(format!("250{sep}{c}\r\n").as_bytes());
                }
            }
            Request::Helo { host: client } => {
                self.helo = Some(client);
                self.tx = None;
                reply(&mut self.out, 250, "2.0.0", &host);
            }
            Request::Lhlo { .. } => {
                self.refuse("ehlo", 500, "5.5.1", "This is SMTP, not LMTP", "lhlo");
            }
            Request::StartTls => {
                if self.ctx.tls.is_none() || self.tls_version.is_some() {
                    self.refuse(
                        "starttls",
                        454,
                        "4.7.0",
                        "TLS not available",
                        "tls_unavailable",
                    );
                } else {
                    reply(&mut self.out, 220, "2.0.0", "Ready to start TLS");
                    self.starttls = true;
                }
            }
            Request::Mail { from } => self.mail(from).await,
            Request::Rcpt { to } => self.rcpt(&to.address).await,
            Request::Data => return self.data(false, 0, false),
            Request::Bdat {
                chunk_size,
                is_last,
            } => return self.data(true, chunk_size, is_last),
            Request::Rset => {
                self.reset().await;
                reply(&mut self.out, 250, "2.0.0", "Reset");
            }
            Request::Noop { .. } => reply(&mut self.out, 250, "2.0.0", "OK"),
            Request::Quit => {
                reply(&mut self.out, 221, "2.0.0", &format!("{host} Bye"));
                self.quit = true;
            }
            Request::Vrfy { .. } => reply(&mut self.out, 252, "2.5.0", "Cannot verify"),
            Request::Expn { .. }
            | Request::Help { .. }
            | Request::Etrn { .. }
            | Request::Atrn { .. }
            | Request::Burl { .. } => {
                self.refuse(
                    "command",
                    502,
                    "5.5.1",
                    "Command not implemented",
                    "not_implemented",
                );
            }
            Request::Auth { .. } => self.refuse(
                "command",
                503,
                "5.5.1",
                "AUTH not available: this server only receives",
                "auth",
            ),
        }
        None
    }

    async fn reset(&mut self) {
        self.tx = None;
        self.body = None;
        if let Some(d) = self.draft.take() {
            d.abort().await;
        }
    }

    async fn mail(&mut self, from: smtp_proto::MailFrom<String>) {
        if self.helo.is_none() {
            return self.refuse("mail", 503, "5.5.1", "Send EHLO first", "no_helo");
        }
        if self.tx.is_some() {
            return self.refuse("mail", 503, "5.5.1", "Nested MAIL command", "nested_mail");
        }
        let cfg = &self.ctx.cfg;
        if let Some(tls) = &cfg.tls
            && tls.require
            && self.tls_version.is_none()
            && !in_networks(self.ip, &tls.exempt)
        {
            return self.refuse(
                "mail",
                530,
                "5.7.0",
                "Must issue a STARTTLS command first",
                "tls_required",
            );
        }
        let declared = from.size as u64;
        if declared > cfg.limits.max_message_size.bytes() {
            return self.refuse("mail", 552, "5.3.4", "Message too big", "declared_size");
        }
        if !plain_sender(&from.address) {
            return self.refuse(
                "mail",
                553,
                "5.1.7",
                "Sender address not supported",
                "sender_syntax",
            );
        }
        let sender_domain = from.address.rsplit_once('@').map_or_else(
            || self.helo.clone().unwrap_or_default(),
            |(_, d)| d.to_owned(),
        );
        let sender_domain_hash = self.ctx.hash.domain(&sender_domain);
        match self.ctx.spool.admit(&[], &sender_domain_hash, declared) {
            Admission::Ok => {}
            Admission::Full => {
                return self.refuse(
                    "mail",
                    452,
                    "4.3.1",
                    "Insufficient system storage, try again later",
                    "queue_full",
                );
            }
            Admission::SenderShare => {
                return self.refuse(
                    "mail",
                    452,
                    "4.3.1",
                    "Too much queued from your domain, try again later",
                    "sender_share",
                );
            }
            Admission::RecipientShare => {}
        }
        let helo = self.helo.clone().unwrap_or_default();
        let spf = self
            .ctx
            .verify
            .spf(Envelope {
                ip: self.ip,
                helo: &helo,
                mail_from: &from.address,
            })
            .await;
        inc(
            &self.ctx.metrics.auth,
            &[("method", "spf"), ("result", spf.result)],
        );
        self.tx = Some(Tx {
            from: from.address,
            sender_domain_hash,
            spf,
            rcpts: Vec::new(),
            class: None,
            needs_dkim: None,
        });
        if !self.counted {
            self.counted = true;
            let (tls, group) = self
                .tls_labels
                .as_ref()
                .map_or(("none", "none"), |(t, g)| (t.as_str(), g.as_str()));
            inc(
                &self.ctx.metrics.sessions,
                &[("tls", tls), ("group", group)],
            );
        }
        reply(&mut self.out, 250, "2.1.0", "Sender OK");
    }

    async fn rcpt(&mut self, address: &str) {
        self.rcpt_hashes = vec![self.ctx.hash.address(&address.to_ascii_lowercase())];
        self.rcpt_checked(address).await;
        self.rcpt_hashes.clear();
    }

    async fn rcpt_checked(&mut self, address: &str) {
        let Some(tx) = &self.tx else {
            return self.refuse("rcpt", 503, "5.5.1", "Need MAIL first", "no_mail");
        };
        // Counted in copies: an alias with several inboxes is that many deliveries.
        let copies: usize = tx.rcpts.iter().map(|r| r.targets.len()).sum();
        if copies >= self.ctx.cfg.limits.max_recipients {
            return self.refuse(
                "rcpt",
                452,
                "4.5.3",
                "Too many recipients",
                "too_many_rcpts",
            );
        }
        let cfg = Arc::clone(&self.ctx.cfg);
        let store = self.ctx.aliases.store().clone();
        let addr = address.to_owned();
        let res = store
            .run(move |s| {
                resolve(
                    s,
                    &addr,
                    &cfg.domains,
                    &cfg.hostname,
                    cfg.default_target.as_deref(),
                    now_ms(),
                )
            })
            .await;
        let (alias, targets) = match res {
            Ok(Resolution::Accept { alias, targets }) => (alias, targets),
            Ok(Resolution::TryLater(why)) => {
                return self.refuse("rcpt", 450, "4.2.1", "Mailbox temporarily unavailable", why);
            }
            Ok(Resolution::Refuse(why)) => {
                // One answer for every refusal, so the reply can't be used to probe alias states.
                self.refuse("rcpt", 550, "5.1.1", "Recipient address rejected", why);
                if why == "unknown" || why == "syntax" {
                    if let Some(d) = self.ctx.limiter.unknown_recipient(Source::of(self.ip)) {
                        self.delay = d;
                    } else {
                        let text = format!(
                            "{} Too many unknown recipients, closing",
                            self.ctx.cfg.hostname
                        );
                        self.refuse("rcpt", 421, "4.7.0", &text, "unknown_limit");
                        self.disconnect = true;
                    }
                }
                return;
            }
            Err(e) => {
                self.ctx.metrics.error(kind::STATE_DB);
                tracing::error!(kind = kind::STATE_DB, error = %e, "recipient lookup failed");
                return self.refuse("rcpt", 451, "4.3.0", "Temporary lookup failure", "state_db");
            }
        };
        // One class of recipient per message, so a handoff check failing at end of DATA never
        // takes a `direct` recipient down with it. Senders retry the rest in a new transaction.
        let class = if alias.class == "system" {
            "direct".to_owned()
        } else {
            alias.class.clone()
        };
        let tx = self.tx.as_ref().expect("checked above");
        if tx.class.as_ref().is_some_and(|c| *c != class) {
            return self.refuse(
                "rcpt",
                452,
                "4.5.3",
                "One kind of recipient per message, try this one separately",
                "mixed_class",
            );
        }
        let mut needs_dkim = None;
        if class != "direct" {
            let Some(c) = self.ctx.class(&class) else {
                tracing::error!(class = %class, "alias names a class that isn't configured; refusing");
                return self.refuse(
                    "rcpt",
                    451,
                    "4.3.0",
                    "Temporary configuration problem",
                    "unknown_class",
                );
            };
            let spf_ok = c
                .require
                .spf_domain
                .as_deref()
                .is_some_and(|d| tx.spf.passes_for(d));
            if !spf_ok {
                if let Some(d) = &c.require.dkim_domain {
                    needs_dkim = Some(d.clone());
                } else {
                    let presented = Presented {
                        spf: tx.spf.result,
                        spf_domain: tx.spf.domain.clone(),
                        dkim_pass: None,
                    };
                    return self.refuse_presenting(
                        "rcpt",
                        550,
                        "5.7.1",
                        "Sender not authorized for this recipient",
                        "handoff",
                        Some(&presented),
                    );
                }
            }
        }
        if let Some(rate) = alias.rate.as_deref().and_then(|r| r.parse().ok())
            && !self.ctx.limiter.alias_rate(&alias.id, rate)
        {
            return self.refuse(
                "rcpt",
                450,
                "4.2.1",
                "Mailbox temporarily unavailable",
                "alias_rate",
            );
        }
        let hash = self.ctx.hash.address(&alias.email);
        if self
            .ctx
            .spool
            .admit(std::slice::from_ref(&hash), &tx.sender_domain_hash, 0)
            == Admission::RecipientShare
        {
            return self.refuse(
                "rcpt",
                452,
                "4.2.2",
                "Mailbox full, try again later",
                "rcpt_share",
            );
        }
        let note = alias.sealed_note.clone().filter(|n| {
            let fits = n.len() <= MAX_SEALED_NOTE;
            if !fits {
                warn!(kind = kind::SEAL, alias = %alias.id, bytes = n.len(), "this alias's note is too long to travel with its mail; set it again");
            }
            fits
        });
        let rcpt = Rcpt {
            original: address.to_owned(),
            targets,
            alias_email: alias.email.clone(),
            alias_id: alias.id.clone(),
            owner: alias.owner.clone(),
            state: alias.state,
            note,
            system: alias.class == "system",
            hash,
        };
        let tx = self.tx.as_mut().expect("checked above");
        let envelope: usize = tx.rcpts.iter().map(Rcpt::envelope).sum();
        if !tx.rcpts.is_empty() && envelope + rcpt.envelope() > MAX_ENVELOPE {
            return self.refuse(
                "rcpt",
                452,
                "4.5.3",
                "Too many recipients",
                "too_many_rcpts",
            );
        }
        tx.class = Some(class);
        if needs_dkim.is_some() {
            tx.needs_dkim = needs_dkim;
        }
        // Named twice, delivered once.
        if !tx.rcpts.iter().any(|r| r.alias_email == rcpt.alias_email) {
            tx.rcpts.push(rcpt);
        }
        reply(&mut self.out, 250, "2.1.5", "Recipient OK");
    }

    fn data(&mut self, bdat: bool, chunk: usize, last: bool) -> Option<Phase> {
        let ready = self.tx.as_ref().is_some_and(|t| !t.rcpts.is_empty());
        if !ready {
            if bdat {
                self.refuse("data", 503, "5.5.1", "No valid recipients", "no_rcpt");
                return Some(Phase::BdatDiscard(BdatReceiver::new(chunk, last)));
            }
            self.refuse("data", 503, "5.5.1", "No valid recipients", "no_rcpt");
            return None;
        }
        if self.body.is_none() {
            let sealer = match self.ctx.seal.sealer() {
                Ok(s) => s,
                Err(e) => {
                    self.ctx.metrics.error(kind::SEAL);
                    tracing::error!(kind = kind::SEAL, error = %e, "can't start sealing");
                    self.refuse("data", 451, "4.3.0", "Temporary local problem", "seal");
                    return bdat.then(|| Phase::BdatDiscard(BdatReceiver::new(chunk, last)));
                }
            };
            self.draft = Some(self.ctx.spool.begin());
            self.body = Some(Body {
                sealer,
                auth: Accumulator::new(),
                size: 0,
                oversize: false,
                bare_eol: false,
                last: b'\n',
                header_end: false,
                header_tail: SecretVec::default(),
                header_overflow: false,
                io_error: None,
            });
        }
        if bdat {
            Some(Phase::Bdat(BdatReceiver::new(chunk, last)))
        } else {
            reply(
                &mut self.out,
                354,
                "2.0.0",
                "End data with <CR><LF>.<CR><LF>",
            );
            Some(Phase::Data(DataReceiver::new()))
        }
    }

    /// Feeds message bytes through the checks and the sealer into the draft.
    async fn consume(&mut self, chunk: &[u8]) {
        let max = self.ctx.cfg.limits.max_message_size.bytes();
        let Some(body) = self.body.as_mut() else {
            return;
        };
        if chunk.is_empty() || body.oversize || body.bare_eol || body.io_error.is_some() {
            body.last = chunk.last().copied().unwrap_or(body.last);
            body.size += chunk.len() as u64;
            body.oversize |= body.size > max;
            return;
        }
        // Bare CR or LF: refused, against SMTP smuggling and because downstream would read the
        // line endings differently from us.
        let mut prev = body.last;
        for &b in chunk {
            if (b == b'\n' && prev != b'\r') || (prev == b'\r' && b != b'\n') {
                body.bare_eol = true;
                break;
            }
            prev = b;
        }
        body.last = prev;
        body.size += chunk.len() as u64;
        if body.size > max {
            body.oversize = true;
        }
        if !body.header_end {
            body.header_tail.extend_from_slice(chunk);
            if body.header_tail.windows(4).any(|w| w == b"\r\n\r\n") {
                body.header_end = true;
                body.header_tail = SecretVec::default();
            } else if body.header_tail.len() > MAX_HEADER_BYTES {
                body.header_overflow = true;
            } else if body.header_tail.len() > 3 {
                // Only the last three bytes matter for spotting a boundary across chunks; the
                // total length is tracked by `size` while the header hasn't ended.
                let n = body.header_tail.len();
                let mut keep = [0u8; 3];
                keep.copy_from_slice(&body.header_tail[n - 3..]);
                body.header_tail.clear();
                body.header_tail.extend_from_slice(&keep);
                keep.zeroize();
                if body.size > MAX_HEADER_BYTES as u64 {
                    body.header_overflow = true;
                }
            }
        }
        if body.bare_eol || body.oversize || body.header_overflow {
            return;
        }
        body.auth.write(chunk);
        if let Err(e) = body.sealer.write(chunk) {
            body.io_error = Some(e.to_string());
            return;
        }
        let ct = body.sealer.take();
        if let Some(d) = self.draft.as_mut()
            && let Err(e) = d.write(&ct).await
        {
            body.io_error = Some(e.to_string());
        }
    }

    async fn end_of_data(&mut self) {
        self.rcpt_hashes = self
            .tx
            .as_ref()
            .map_or_default(|t| t.rcpts.iter().map(|r| r.hash.clone()).collect());
        self.end_of_data_checked().await;
        self.rcpt_hashes.clear();
    }

    async fn end_of_data_checked(&mut self) {
        let Some(body) = self.body.take() else { return };
        let Some(tx) = self.tx.take() else { return };
        let Some(mut draft) = self.draft.take() else {
            return;
        };
        info!(msg = %draft.id(), size = body.size, rcpts = tx.rcpts.len(), "end of DATA");
        let fail = |s: &mut Self, code, enh, text, reason| {
            s.refuse("data", code, enh, text, reason);
        };
        // smtp-proto also ends DATA at `<CR><LF>.<CR><CR><LF>`, which leaves a CR behind.
        if body.bare_eol || body.last == b'\r' {
            draft.abort().await;
            // What follows may be part of the same message, for a server that ends it elsewhere.
            self.disconnect = true;
            return fail(
                self,
                550,
                "5.6.0",
                "Bare CR or LF in message; use CRLF line endings",
                "bare_eol",
            );
        }
        if let Some(e) = &body.io_error {
            draft.abort().await;
            self.ctx.metrics.error(kind::SPOOL_IO);
            tracing::error!(kind = kind::SPOOL_IO, error = %e, "writing the sealed message failed");
            return fail(self, 451, "4.3.0", "Temporary local problem", "spool");
        }
        if body.oversize {
            draft.abort().await;
            return fail(self, 552, "5.3.4", "Message too big", "size");
        }
        if body.header_overflow {
            draft.abort().await;
            return fail(self, 552, "5.3.4", "Header section too big", "header_size");
        }
        let helo = self.helo.clone().unwrap_or_default();
        let env = Envelope {
            ip: self.ip,
            helo: &helo,
            mail_from: &tx.from,
        };
        let verdict = self.ctx.verify.verify(env, &tx.spf, body.auth).await;
        let dmarc = verdict
            .results
            .iter()
            .find(|(m, _)| *m == "dmarc")
            .map_or("none", |r| r.1);
        for (method, result) in &verdict.results {
            inc(
                &self.ctx.metrics.auth,
                &[("method", method), ("result", result)],
            );
        }
        if verdict.dmarc_reject && self.ctx.cfg.auth.enforce_dmarc_reject {
            draft.abort().await;
            return fail(
                self,
                550,
                "5.7.1",
                "Rejected by the sender domain's DMARC policy",
                "dmarc",
            );
        }
        let mut handoff = None;
        if let Some(class) = tx.class.as_deref().filter(|c| *c != "direct") {
            if let Some(dkim_domain) = &tx.needs_dkim {
                if !verdict.dkim_passes_for(dkim_domain) {
                    draft.abort().await;
                    let presented = Presented {
                        spf: tx.spf.result,
                        spf_domain: tx.spf.domain.clone(),
                        dkim_pass: Some(verdict.dkim_pass.clone()),
                    };
                    return self.refuse_presenting(
                        "data",
                        550,
                        "5.7.1",
                        "Sender not authorized for this recipient",
                        "handoff",
                        Some(&presented),
                    );
                }
                handoff = Some(format!("class={class}; dkim={dkim_domain}"));
            } else {
                handoff = Some(format!("class={class}; spf={}", tx.spf.domain));
            }
        }
        let hashes: Vec<String> = tx.rcpts.iter().map(|r| r.hash.clone()).collect();
        if self
            .ctx
            .spool
            .admit(&hashes, &tx.sender_domain_hash, body.size)
            != Admission::Ok
        {
            draft.abort().await;
            return fail(
                self,
                452,
                "4.3.1",
                "Insufficient system storage, try again later",
                "queue_full",
            );
        }
        let meta = Meta {
            id: draft.id(),
            received_at: rfc3339(now_ms()),
            received_by: self.ctx.cfg.hostname.clone(),
            client_ip: self.ip.to_string(),
            helo,
            tls: self.tls_version.clone(),
            mail_from: tx.from.clone(),
            recipients: tx
                .rcpts
                .iter()
                // One recipient per inbox, so the drain delivers and records each on its own.
                .flat_map(|r| r.targets.iter().map(move |t| (r, t)))
                .map(|(r, target)| SealedRecipient {
                    original: r.original.clone(),
                    target: match target {
                        Target::Plain(t) => t.clone(),
                        Target::Sealed(_) => String::new(),
                    },
                    sealed_target: match target {
                        Target::Sealed(s) => Some(s.clone()),
                        Target::Plain(_) => None,
                    },
                    state: r.state.as_str().to_owned(),
                    note: r.note.clone(),
                })
                .collect(),
            authentication_results: verdict.header.clone(),
            handoff,
        };
        let size = body.size;
        hopmail_core::crash::point("relay.data");
        let tail = match body.sealer.finish(&meta) {
            Ok(t) => t,
            Err(e) => {
                draft.abort().await;
                self.ctx.metrics.error(kind::SEAL);
                tracing::error!(kind = kind::SEAL, error = %e, "sealing failed");
                return fail(self, 451, "4.3.0", "Temporary local problem", "seal");
            }
        };
        if let Err(e) = draft.write(&tail).await {
            draft.abort().await;
            self.ctx.metrics.error(kind::SPOOL_IO);
            tracing::error!(kind = kind::SPOOL_IO, error = %e, "writing the sealed message failed");
            return fail(self, 451, "4.3.0", "Temporary local problem", "spool");
        }
        let id = draft.id();
        let span = tracing::info_span!("message", msg = %id);
        async {
            let seq = self.ctx.spool.ledger().assign();
            if let Some(link) = self.ctx.link.clone() {
                let handed = match draft.in_memory() {
                    Some(sealed) => link.hand_over(id, seq, sealed).await,
                    None => Err("memory"),
                };
                match handed {
                    Ok(()) => {
                        hopmail_core::crash::point("relay.durable");
                        self.ctx.spool.ledger().settled(seq);
                        draft.abort().await;
                        self.accepted(&tx, size, dmarc).await;
                        info!(size, rcpts = tx.rcpts.len(), "handed to the drain");
                        reply(&mut self.out, 250, "2.0.0", &format!("Queued as {id}"));
                        return;
                    }
                    Err(reason) => {
                        inc(&self.ctx.metrics.spills, &[("reason", reason)]);
                        info!(reason, "not handed over; spilling to the spool");
                    }
                }
            }
            // Pending for the same aliases `accepted` counts a delivery on.
            let alias_ids = tx
                .rcpts
                .iter()
                .filter(|r| !r.system)
                .map(|r| r.alias_id.clone())
                .collect();
            match self
                .ctx
                .spool
                .commit(draft, seq, hashes, tx.sender_domain_hash.clone(), alias_ids)
                .await
            {
                Ok(id) => {
                    self.accepted(&tx, size, dmarc).await;
                    info!(size, rcpts = tx.rcpts.len(), "spooled");
                    reply(&mut self.out, 250, "2.0.0", &format!("Queued as {id}"));
                }
                Err(e) => {
                    self.ctx.metrics.error(kind::SPOOL_IO);
                    tracing::error!(kind = kind::SPOOL_IO, error = %e, "committing to the spool failed");
                    fail(self, 451, "4.3.0", "Temporary local problem", "spool");
                }
            }
        }
        .instrument(span)
        .await;
    }

    async fn accepted(&mut self, tx: &Tx, size: u64, dmarc: &str) {
        self.ctx.metrics.accepted.inc();
        #[allow(clippy::cast_precision_loss)]
        self.ctx.metrics.message_size.observe(size as f64);
        for r in &tx.rcpts {
            if r.targets.iter().any(|t| matches!(t, Target::Plain(_))) {
                let reason = if r.system { "system" } else { "no_target" };
                inc(&self.ctx.metrics.default_target, &[("reason", reason)]);
                if !r.system {
                    warn!(kind = kind::FALLBACK, rcpt = %r.hash, "neither the alias nor its owner has a target; sent to default_target");
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        for r in tx.rcpts.iter().filter(|r| !r.system) {
            if !seen.insert(r.alias_email.clone()) {
                continue;
            }
            if let Err(e) = self.ctx.aliases.record_delivery(&r.alias_email).await {
                warn!(kind = kind::STATE_DB, error = %e, "recording delivery on the alias failed");
            }
            self.ctx
                .aliases
                .history()
                .arrival(&r.owner, &r.alias_id, size, dmarc);
        }
    }
}

/// Runs one SMTP session over `input`, with offline checks and no TLS or link: messages that pass
/// are spooled. For `fuzz/`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub async fn fuzz_session(parts: &crate::run::Parts, input: &[u8]) {
    let ctx = Arc::new(Context {
        cfg: Arc::clone(&parts.cfg),
        spool: parts.spool.clone(),
        aliases: parts.aliases.clone(),
        limiter: Limiter::new(&parts.cfg.limits),
        verify: Arc::new(crate::auth::Offline::default()),
        metrics: parts.metrics.clone(),
        hash: HashKey::generate(),
        seal: parts.seal.clone(),
        tls: None,
        link: None,
    });
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(client);
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let mut session = Session::new(ctx, IpAddr::from([192, 0, 2, 1]));
    let feed = async {
        let _ = wr.write_all(input).await;
        let _ = wr.shutdown().await;
    };
    let drain = async {
        let mut sink = [0u8; 4096];
        while matches!(rd.read(&mut sink).await, Ok(n) if n > 0) {}
    };
    let serve = async {
        session.run(Box::new(server), rx).await;
        if let Some(d) = session.draft.take() {
            d.abort().await;
        }
    };
    tokio::join!(feed, drain, serve);
}

/// Whether a sender is written without quotes (RFC 5321's atoms and dots, or non-ASCII) at a domain
/// or an address literal.
///
/// Only unquoted local parts are supported. That's deliberate, though RFC 5321 allows quoted ones.
fn plain_sender(address: &str) -> bool {
    let (local, domain) = address.rsplit_once('@').unwrap_or((address, ""));
    let only = |s: &str, more: &str| {
        s.chars()
            .all(|c| !c.is_ascii() || c.is_ascii_alphanumeric() || more.contains(c))
    };
    only(local, "!#$%&'*+-/=?^_`{|}~.") && only(domain, "-._:[]")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;
    use std::sync::Mutex;

    /// Runs `f` with JSON logging into a buffer at info, and returns the lines.
    fn logged(f: impl FnOnce()) -> Vec<String> {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = {
            let buf = Arc::clone(&buf);
            move || BufWriter(Arc::clone(&buf))
        };
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_max_level(tracing::Level::INFO)
            .with_writer(writer)
            .finish();
        tracing::subscriber::with_default(subscriber, f);
        let out = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        out.lines().map(str::to_owned).collect()
    }

    struct BufWriter(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for BufWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn refusals_are_logged_at_info_with_what_a_handoff_presented() {
        let limiter = Limiter::new(&hopmail_core::config::Limits::default());
        let ip: IpAddr = "192.0.2.5".parse().unwrap();
        let presented = Presented {
            spf: "pass",
            spf_domain: "fwd.example".into(),
            dkim_pass: Some(vec!["a.example".into(), "b.example".into()]),
        };
        let lines = logged(|| {
            log_refusal(&limiter, ip, "connect", 421, "source_rate", &[], None);
            log_refusal(
                &limiter,
                ip,
                "data",
                550,
                "handoff",
                &["h1".into(), "h2".into()],
                Some(&presented),
            );
        });
        assert_eq!(lines.len(), 2, "{lines:?}");
        let first: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(first["level"], "INFO");
        assert_eq!(first["stage"], "connect");
        assert_eq!(first["code"], 421);
        assert_eq!(first["reason"], "source_rate");
        assert!(first.get("rcpts").is_none() && first.get("spf").is_none());
        let second: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(second["rcpts"], "h1,h2");
        assert_eq!(second["spf"], "pass");
        assert_eq!(second["spf_domain"], "fwd.example");
        assert_eq!(second["dkim_pass"], "a.example,b.example");
    }

    #[test]
    fn tls_labels_use_short_versions_and_rustls_group_names() {
        use rustls::{NamedGroup, ProtocolVersion};
        let l = tls_labels;
        assert_eq!(
            l(
                Some(ProtocolVersion::TLSv1_3),
                Some(NamedGroup::X25519MLKEM768)
            ),
            ("1.3".into(), "X25519MLKEM768".into())
        );
        assert_eq!(
            l(Some(ProtocolVersion::TLSv1_2), Some(NamedGroup::secp256r1)),
            ("1.2".into(), "secp256r1".into())
        );
        assert_eq!(
            l(Some(ProtocolVersion::TLSv1_2), None),
            ("1.2".into(), "unknown".into())
        );
        assert_eq!(l(None, None), ("unknown".into(), "unknown".into()));
    }

    #[test]
    fn a_flood_of_refusals_is_logged_up_to_the_budget() {
        let limiter = Limiter::new(&hopmail_core::config::Limits::default());
        let ip: IpAddr = "192.0.2.6".parse().unwrap();
        let lines = logged(|| {
            for _ in 0..100 {
                log_refusal(&limiter, ip, "rcpt", 550, "unknown", &[], None);
            }
        });
        assert_eq!(lines.len(), 10);
    }
}
