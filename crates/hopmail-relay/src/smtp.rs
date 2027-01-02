//! The SMTP server on port 25: one task per session, a state machine over smtp-proto's parser.
//!
//! Every check runs at the earliest command that has the information (docs/operate/relay.md), and
//! every refusal happens inside the session, so the sender's own server reports it: hopmail never
//! bounces. A message streams through the bare-CR/LF guard, the DKIM body hasher and the sealer
//! into the spool; nothing readable is written and memory per session stays bounded. Only its header
//! section is held until it ends, so that results naming our host can be left out (INB.12).

use hopmail_core::secret::{Zeroize as _, Zeroizing};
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
use crate::auth::{Accumulator, Envelope, Spf, Verify, same_domain};
use crate::headers::{Head, MAX_RECEIVED, Section};
use crate::limits::{Limiter, Source, in_networks};
use crate::metrics::{RelayMetrics, inc};
use crate::model::{AliasState, now_ms, rfc3339};
use crate::spool::{Admission, Draft, Spool};

/// The header section must end within this many bytes; DKIM needs it in memory.
const MAX_HEADER_BYTES: usize = 1 << 20;
/// The longest line without its CRLF (RFC 5322, 2.1.1). Longer ones are recorded.
const MAX_LINE: usize = 998;
/// The reply when DNS fails where its answer decides (INB.2).
const DNS_FAILED: &str = "Can't look up the sender's domain, try again later";
/// The reply to a command line with a bare CR or LF in it.
const BARE_EOL: &str = "Bare CR or LF; end lines with CRLF";
/// The reply to AUTH.
const NO_AUTH: &str = "AUTH not available: this server only receives";
/// What a client may add to MAIL: the parameters of the extensions offered to it. RCPT has none (INB.5).
const MAIL_PARAMETERS: [&str; 3] = ["SIZE", "BODY", "SMTPUTF8"];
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
    /// The rest of a command line that was refused before its end.
    SkipLine,
    Data(Incoming),
    Bdat(BdatReceiver),
    /// BDAT after a refused transaction: discard the chunk.
    BdatDiscard(BdatReceiver),
}

/// The content of a message sent with DATA, as it arrives: where it ends, and its dots taken out.
struct Incoming {
    receiver: DataReceiver,
    /// The last read ended in a CR, which is passed on with what follows it.
    held: bool,
}

impl Incoming {
    fn new() -> Self {
        let mut receiver = DataReceiver::new();
        // It knows a line's beginning only by the end of the one before, and the first line has
        // none. Without this, `.` alone wouldn't end an empty message.
        receiver.ingest(&mut b"\r\n".iter(), &mut Vec::new());
        Self {
            receiver,
            held: false,
        }
    }

    /// Takes what belongs to the message off `it`. Returns its content, and whether it's all there.
    fn take(&mut self, it: &mut std::slice::Iter<'_, u8>) -> (Zeroizing<Vec<u8>>, bool) {
        // Unescaping only shrinks, so with room for the CR held back this never reallocates.
        let mut chunk = Zeroizing::new(Vec::with_capacity(it.len() + 1));
        if self.held {
            chunk.push(b'\r');
        }
        let done = self.receiver.ingest(it, &mut chunk);
        // The receiver takes the CR of the last line back out of `chunk` when it sees the LF, which
        // may come with the next read.
        self.held = !done && chunk.last() == Some(&b'\r');
        if self.held {
            chunk.pop();
        }
        (chunk, done)
    }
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
    /// The sender marked the message as internationalized.
    smtputf8: bool,
}

/// The stream state of one message body.
struct Body {
    sealer: Sealer,
    auth: Accumulator,
    size: u64,
    oversize: bool,
    bare_eol: bool,
    nul: bool,
    last: u8,
    /// How long the line so far is, and whether any was over [`MAX_LINE`].
    line: usize,
    long_line: bool,
    /// The header section while it arrives, then what it holds.
    head: Option<Head>,
    section: Section,
    header_overflow: bool,
    io_error: Option<String>,
}

impl Body {
    fn new(sealer: Sealer) -> Self {
        Self {
            sealer,
            auth: Accumulator::new(),
            size: 0,
            oversize: false,
            bare_eol: false,
            nul: false,
            last: b'\n',
            line: 0,
            long_line: false,
            head: Some(Head::default()),
            section: Section::default(),
            header_overflow: false,
            io_error: None,
        }
    }

    /// Looks at every byte, whatever has been found already: after a message that is refused, a bare
    /// CR or LF still has to close the session.
    fn scan(&mut self, chunk: &[u8]) {
        for &b in chunk {
            self.bare_eol |= bare(self.last, b);
            self.nul |= b == 0;
            if b == b'\n' {
                // The CR was counted.
                self.long_line |= self.line > MAX_LINE + 1;
                self.line = 0;
            } else {
                self.line = self.line.saturating_add(1);
            }
            self.last = b;
        }
    }

    /// Whether what arrived is refused already, so the rest needn't be kept.
    fn refused(&self) -> bool {
        self.bare_eol
            || self.nul
            || self.oversize
            || self.header_overflow
            || self.section.malformed
            || self.io_error.is_some()
    }

    /// Seals `bytes` into `draft`.
    async fn seal(&mut self, draft: Option<&mut Draft>, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Err(e) = self.sealer.write(bytes) {
            self.io_error = Some(e.to_string());
            return;
        }
        let ct = self.sealer.take();
        if let Some(d) = draft
            && let Err(e) = d.write(&ct).await
        {
            self.io_error = Some(e.to_string());
        }
    }

    /// Reads the header section, now that all of it is here, and passes it on: as it came to the
    /// checks, which a signature may need, and without the results that name `host` to the sealer.
    async fn end_head(&mut self, host: &str, mut draft: Option<&mut Draft>) {
        let Some(head) = self.head.take() else { return };
        self.section = Section::read(head.as_slice(), host);
        if self.section.malformed {
            return;
        }
        self.auth.write(head.as_slice());
        for part in std::mem::take(&mut self.section.keep) {
            self.seal(draft.as_deref_mut(), &head.as_slice()[part])
                .await;
        }
    }

    /// What is odd about the message but no reason to refuse it.
    fn odd(&self, smtputf8: bool) -> Vec<String> {
        let mut odd = self.section.odd.clone();
        if self.long_line || self.line > MAX_LINE {
            odd.push(format!("line over {MAX_LINE} bytes"));
        }
        if self.section.eight_bit && !smtputf8 {
            odd.push("8-bit header without SMTPUTF8".to_owned());
        }
        odd
    }
}

/// Whether `b` after `prev` makes either of them a bare CR or LF. Refused, against SMTP smuggling and
/// because downstream would read the line endings differently from us.
fn bare(prev: u8, b: u8) -> bool {
    (b == b'\n') != (prev == b'\r')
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
        // The command line so far, as it came, and the last byte of it.
        let mut line = Zeroizing::new(Vec::with_capacity(512));
        let mut last = b'\n';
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
                self.reset().await;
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
                    Phase::Command => {
                        let before = it.as_slice();
                        let parsed = rx.ingest(&mut it).map(Request::into_owned);
                        let taken = &before[..before.len() - it.len()];
                        let broken = taken
                            .iter()
                            .any(|&b| bare(std::mem::replace(&mut last, b), b));
                        if broken {
                            self.close(500, "5.5.2", BARE_EOL, "bare_eol");
                            break;
                        }
                        line.extend_from_slice(taken);
                        match parsed {
                            Ok(Request::StartTls) if self.offers_tls() && it.len() > 0 => {
                                self.close(554, "5.5.1", "Data after STARTTLS", "starttls_data");
                            }
                            Ok(req) => {
                                if let Some(next) = self.command(req, &line).await {
                                    phase = next;
                                }
                            }
                            Err(ProtoError::NeedsMoreData { .. }) => break,
                            Err(e) => {
                                // The parser can stop before the end of a line it refuses.
                                if line.last() != Some(&b'\n') {
                                    phase = Phase::SkipLine;
                                }
                                self.protocol_error(&e);
                            }
                        }
                        line.zeroize();
                        if self.starttls || self.quit || self.disconnect {
                            break; // anything after these is discarded
                        }
                    }
                    Phase::SkipLine => {
                        let rest = it.as_slice();
                        let end = rest.iter().position(|b| *b == b'\n').map(|i| i + 1);
                        let (skipped, rest) = rest.split_at(end.unwrap_or(rest.len()));
                        it = rest.iter();
                        if skipped
                            .iter()
                            .any(|&b| bare(std::mem::replace(&mut last, b), b))
                        {
                            self.close(500, "5.5.2", BARE_EOL, "bare_eol");
                            break;
                        }
                        if end.is_none() {
                            break;
                        }
                        phase = Phase::Command;
                    }
                    Phase::Data(incoming) => {
                        let (chunk, done) = incoming.take(&mut it);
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

    /// Refuses what the client sent and ends the session: what follows can't be trusted to mean what
    /// it says.
    fn close(&mut self, code: u16, enhanced: &str, text: &str, reason: &'static str) {
        self.refuse("command", code, enhanced, text, reason);
        self.disconnect = true;
    }

    /// Whether STARTTLS is on offer now.
    fn offers_tls(&self) -> bool {
        self.ctx.tls.is_some() && self.tls_version.is_none()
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
            ProtoError::SyntaxError { syntax } if syntax.starts_with("AUTH") => {
                (502, "5.5.1", NO_AUTH.to_owned(), "auth")
            }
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
                555,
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

    /// Runs a command, which came as `line`.
    async fn command(&mut self, req: Request<String>, line: &[u8]) -> Option<Phase> {
        let host = self.ctx.cfg.hostname.clone();
        match req {
            Request::Ehlo { host: client } => {
                self.helo = Some(client);
                self.reset().await;
                let l = &self.ctx.cfg.limits;
                let mut caps = vec![
                    host.clone(),
                    format!("SIZE {}", l.max_message_size.bytes()),
                    "PIPELINING".into(),
                    "8BITMIME".into(),
                    "SMTPUTF8".into(),
                    "ENHANCEDSTATUSCODES".into(),
                    "CHUNKING".into(),
                    // RFC 9422 allows six digits.
                    format!("LIMITS RCPTMAX={}", l.max_recipients.clamp(1, 999_999)),
                ];
                if self.offers_tls() {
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
                self.reset().await;
                reply(&mut self.out, 250, "2.0.0", &host);
            }
            Request::Lhlo { .. } => {
                self.refuse("ehlo", 500, "5.5.1", "This is SMTP, not LMTP", "lhlo");
            }
            Request::StartTls => {
                if self.offers_tls() {
                    reply(&mut self.out, 220, "2.0.0", "Ready to start TLS");
                    self.starttls = true;
                } else {
                    self.refuse(
                        "starttls",
                        454,
                        "4.7.0",
                        "TLS not available",
                        "tls_unavailable",
                    );
                }
            }
            Request::Mail { from } => {
                let (_, parameters) = path_and_parameters(line);
                let offered = parameters.iter().all(|p| {
                    MAIL_PARAMETERS
                        .iter()
                        .any(|m| p.eq_ignore_ascii_case(m.as_bytes()))
                });
                if !offered || from.flags & smtp_proto::MAIL_BODY_BINARYMIME != 0 {
                    self.refuse(
                        "mail",
                        555,
                        "5.5.4",
                        "Unsupported parameter",
                        "unsupported_param",
                    );
                } else {
                    self.mail(from).await;
                }
            }
            Request::Rcpt { to } => {
                let (path, parameters) = path_and_parameters(line);
                if !parameters.is_empty() {
                    self.refuse(
                        "rcpt",
                        555,
                        "5.5.4",
                        "Unsupported parameter",
                        "unsupported_param",
                    );
                } else if to.address.is_empty() && path.eq_ignore_ascii_case(b"postmaster") {
                    // RFC 5321, 4.5.1: the one recipient that needs no domain.
                    self.rcpt(&format!("postmaster@{host}")).await;
                } else {
                    self.rcpt(&to.address).await;
                }
            }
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
            Request::Auth { .. } => self.refuse("command", 502, "5.5.1", NO_AUTH, "auth"),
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
        let verify = &self.ctx.verify;
        let spf = verify.spf(Envelope {
            ip: self.ip,
            helo: &helo,
            mail_from: &from.address,
        });
        // A bounce has no sender domain.
        let domain = from.address.rsplit_once('@').map(|(_, d)| d);
        let no_mail = async {
            match domain {
                Some(d) => verify.takes_no_mail(d).await,
                None => Ok(false),
            }
        };
        let (spf, no_mail) = tokio::join!(spf, no_mail);
        match no_mail {
            Ok(false) => {}
            Ok(true) => {
                return self.refuse(
                    "mail",
                    550,
                    "5.7.27",
                    "Sender domain takes no mail (null MX)",
                    "null_mx",
                );
            }
            Err(e) => {
                debug!(error = %e, "looking up the sender domain's MX failed");
                return self.refuse("mail", 451, "4.4.3", DNS_FAILED, "sender_dns");
            }
        }
        inc(
            &self.ctx.metrics.auth,
            &[("method", "spf"), ("result", spf.result)],
        );
        let smtputf8 = from.flags & smtp_proto::MAIL_SMTPUTF8 != 0 || !from.address.is_ascii();
        self.tx = Some(Tx {
            from: from.address,
            sender_domain_hash,
            spf,
            rcpts: Vec::new(),
            class: None,
            needs_dkim: None,
            smtputf8,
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
                } else if c
                    .require
                    .spf_domain
                    .as_deref()
                    .is_some_and(|d| tx.spf.unsure_for(d))
                {
                    return self.refuse("rcpt", 451, "4.4.3", DNS_FAILED, "handoff_dns");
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
        if !bdat && self.body.is_some() {
            self.close(503, "5.5.1", "DATA after BDAT", "bdat_then_data");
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
            self.body = Some(Body::new(sealer));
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
            Some(Phase::Data(Incoming::new()))
        }
    }

    /// Feeds message bytes through the checks and the sealer into the draft.
    async fn consume(&mut self, chunk: &[u8]) {
        let max = self.ctx.cfg.limits.max_message_size.bytes();
        let Some(body) = self.body.as_mut() else {
            return;
        };
        body.scan(chunk);
        body.size += chunk.len() as u64;
        body.oversize |= body.size > max;
        if body.refused() {
            return;
        }
        let mut rest = chunk;
        if let Some(head) = &mut body.head {
            let ended = head.push(chunk);
            body.header_overflow = head.as_slice().len() > MAX_HEADER_BYTES;
            let Some(n) = ended.filter(|_| !body.header_overflow) else {
                return;
            };
            rest = &chunk[n..];
            body.end_head(&self.ctx.cfg.hostname, self.draft.as_mut())
                .await;
            if body.refused() {
                return;
            }
        }
        body.auth.write(rest);
        body.seal(self.draft.as_mut(), rest).await;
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
        let Some(mut body) = self.body.take() else {
            return;
        };
        let Some(tx) = self.tx.take() else { return };
        let Some(mut draft) = self.draft.take() else {
            return;
        };
        if !body.refused() {
            // A message may be all header section, with no empty line to end it.
            body.end_head(&self.ctx.cfg.hostname, Some(&mut draft))
                .await;
        }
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
        // Before the size of the header section, which isn't counted on after a NUL: whether it was
        // over the limit by then depends on where the reads ended.
        if body.nul {
            draft.abort().await;
            return fail(self, 550, "5.6.0", "NUL byte in message", "nul");
        }
        if body.header_overflow {
            draft.abort().await;
            return fail(self, 552, "5.3.4", "Header section too big", "header_size");
        }
        if body.section.malformed {
            draft.abort().await;
            let text = "Header section has a line that is no header field";
            return fail(self, 550, "5.6.0", text, "header_syntax");
        }
        if body.section.received > MAX_RECEIVED {
            draft.abort().await;
            let text = "Too many Received fields: this is a mail loop";
            return fail(self, 554, "5.4.6", text, "loop");
        }
        let helo = self.helo.clone().unwrap_or_default();
        let env = Envelope {
            ip: self.ip,
            helo: &helo,
            mail_from: &tx.from,
        };
        let smtputf8 = tx.smtputf8 || tx.rcpts.iter().any(|r| !r.original.is_ascii());
        let odd = body.odd(smtputf8);
        let mut verdict = self.ctx.verify.verify(env, &tx.spf, body.auth).await;
        verdict.record(&odd);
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
        if verdict.out_of_time {
            draft.abort().await;
            return fail(
                self,
                451,
                "4.4.3",
                "Checking the message took too long, try again later",
                "checks_timeout",
            );
        }
        let from_refused = if verdict.from_lines_differ {
            Some("from_lines")
        } else {
            verdict.from_unusable.then_some("from_domain")
        };
        if let Some(reason) = from_refused.filter(|_| self.ctx.cfg.auth.enforce_single_from_domain)
        {
            draft.abort().await;
            return fail(
                self,
                550,
                "5.7.1",
                "From must name exactly one valid author domain",
                reason,
            );
        }
        // DEC.34: a failure is refused only if nothing authenticates, for any domain; else it's junk.
        let unsure = verdict.dmarc_unsure.as_deref();
        let author = verdict.dmarc_failed.as_deref().or(unsure);
        let ours = author.is_some_and(|author| {
            let domains = &self.ctx.cfg.domains;
            domains.iter().any(|d| same_domain(d, author))
        });
        let strict = verdict.dmarc_reject || ours;
        let junk = strict || verdict.dmarc_quarantine;
        let authenticates = tx.spf.result == "pass" || !verdict.dkim_pass.is_empty();
        if !authenticates && self.ctx.cfg.auth.enforce_dmarc_reject {
            // NET.15: only where the answer DNS failed to give would change what happens.
            let dns_decides = if unsure.is_some() {
                junk || verdict.dmarc_unread
            } else {
                strict && (tx.spf.result == "temperror" || !verdict.dkim_unsure.is_empty())
            };
            if dns_decides {
                draft.abort().await;
                return fail(self, 451, "4.4.3", DNS_FAILED, "dmarc_dns");
            }
            if strict {
                draft.abort().await;
                let text = "The message fails DMARC and nothing in it authenticates";
                return fail(self, 550, "5.7.1", text, "dmarc");
            }
        }
        if !odd.is_empty() {
            info!(msg = %draft.id(), odd = odd.join(", "), "recorded with the message");
        }
        if junk {
            info!(msg = %draft.id(), "didn't pass DMARC; marked as junk");
        }
        let mut handoff = None;
        if let Some(class) = tx.class.as_deref().filter(|c| *c != "direct") {
            if let Some(dkim_domain) = &tx.needs_dkim {
                if !verdict.dkim_passes_for(dkim_domain) {
                    draft.abort().await;
                    let spf_unsure = self
                        .ctx
                        .class(class)
                        .and_then(|c| c.require.spf_domain.as_deref())
                        .is_some_and(|d| tx.spf.unsure_for(d));
                    if spf_unsure || verdict.dkim_unsure_for(dkim_domain) {
                        return fail(self, 451, "4.4.3", DNS_FAILED, "handoff_dns");
                    }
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
            smtputf8,
            junk,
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

/// A session with offline checks and no TLS or link: messages that pass are spooled.
#[cfg(any(test, feature = "fuzzing"))]
fn offline_session(parts: &crate::run::Parts) -> Session {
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
    Session::new(ctx, IpAddr::from([192, 0, 2, 1]))
}

/// Runs one SMTP session over `input`, with offline checks and no TLS or link: messages that pass
/// are spooled. For `fuzz/`.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub async fn fuzz_session(parts: &crate::run::Parts, input: &[u8]) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut rd, mut wr) = tokio::io::split(client);
    let (_stop, rx) = tokio::sync::watch::channel(false);
    let mut session = offline_session(parts);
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

/// The path of a MAIL or RCPT command, without its brackets, and the names of the parameters after it.
/// The parser takes the parameters of every extension there is, and doesn't say which were there.
fn path_and_parameters(line: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let start = line
        .iter()
        .position(|b| *b == b'<')
        .map_or(line.len(), |i| i + 1);
    let rest = &line[start..];
    let (mut quoted, mut escaped) = (false, false);
    let end = rest.iter().position(|&b| {
        if escaped {
            escaped = false;
        } else {
            match b {
                b'\\' if quoted => escaped = true,
                b'"' => quoted = !quoted,
                _ => return b == b'>' && !quoted,
            }
        }
        false
    });
    let end = end.unwrap_or(rest.len());
    let names = rest[end..]
        .split(|b| *b == b'>' || b.is_ascii_whitespace())
        .filter(|p| !p.is_empty())
        .map(|p| p.split(|b| *b == b'=').next().unwrap_or(p))
        .collect();
    (&rest[..end], names)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    use super::*;
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{self, Poll};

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

    /// A client whose every read is one of `reads`, and who then hangs up.
    struct Scripted {
        reads: std::collections::VecDeque<Vec<u8>>,
        replies: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if let Some(mut read) = self.reads.pop_front() {
                let rest = read.split_off(read.len().min(buf.remaining()));
                buf.put_slice(&read);
                if !rest.is_empty() {
                    self.reads.push_front(rest);
                }
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.replies.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A relay that takes messages of up to `max` bytes.
    fn relay(max: u64) -> (tempfile::TempDir, crate::run::Parts) {
        use hopmail_core::link::LinkKey;

        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        std::fs::write(at("dkey"), HashKey::generate().to_hex().as_str()).unwrap();
        LinkKey::create(&at("link.key")).unwrap();
        let toml = format!(
            r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:1"
data_dir = "{data}"
directory_key_file = "{dkey}"
default_target = "me@mail.internal"
seal = {{ none = true }}
link = {{ listen = "127.0.0.1:0", key = "{key}", drain_key = "{drain}" }}
limits = {{ banner_delay = "0s" }}
"#,
            data = at("data").display(),
            dkey = at("dkey").display(),
            key = at("link.key").display(),
            drain = LinkKey::create(&at("drain.key")).unwrap().0.public(),
        );
        let mut cfg = hopmail_core::config::RelayFile::parse(&toml).unwrap().relay;
        cfg.limits.max_message_size = hopmail_core::units::ByteSize(max);
        let parts = crate::run::open(&cfg, &mut prometheus_client::registry::Registry::default());
        (dir, parts.unwrap())
    }

    const ENVELOPE: &str =
        "MAIL FROM:<a@shop.test>\r\nRCPT TO:<postmaster@example.org>\r\nDATA\r\n";

    /// Sends [`ENVELOPE`], then `reads`. Gives the replies after the first `354`, without message
    /// ids, and the messages that were kept.
    async fn converse(parts: &crate::run::Parts, reads: &[&[u8]]) -> (String, Vec<Vec<u8>>) {
        let replies = Arc::default();
        let hello = format!("EHLO client.test\r\n{ENVELOPE}").into_bytes();
        let stream = Scripted {
            reads: std::iter::once(hello)
                .chain(reads.iter().map(|r| r.to_vec()))
                .filter(|r| !r.is_empty())
                .collect(),
            replies: Arc::clone(&replies),
        };
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let mut session = offline_session(parts);
        session.run(Box::new(stream), stopped).await;
        if let Some(draft) = session.draft.take() {
            draft.abort().await;
        }

        let replies = String::from_utf8(replies.lock().unwrap().clone()).unwrap();
        let (_, replies) = replies.split_once("\r\n354 ").unwrap();
        let (_, replies) = replies.split_once("\r\n").unwrap();
        let mut out = String::new();
        let mut kept = Vec::new();
        for line in replies.split_inclusive("\r\n") {
            let Some((queued, id)) = line.split_once("Queued as ") else {
                out.push_str(line);
                continue;
            };
            out.push_str(queued);
            out.push_str("Queued\r\n");
            let id = id.trim_end().parse().unwrap();
            let frame = std::fs::read(parts.spool.path_of(id)).unwrap();
            let frame = hopmail_core::secret::SecretVec::from_vec(frame);
            let opened = hopmail_core::seal::parse_frame(&frame).unwrap();
            kept.push(opened.message.to_vec());
            parts.spool.remove(id).await.unwrap();
        }
        assert_eq!(parts.spool.usage().messages, 0, "only what a reply said");
        (out, kept)
    }

    /// Checks that `wire`, sent after DATA, is answered with `codes` and leaves `kept`: in one
    /// read, in two that meet at any byte, and a byte at a time.
    async fn however_it_is_cut(
        parts: &crate::run::Parts,
        wire: &str,
        codes: &[&str],
        kept: &[&str],
    ) {
        let whole = converse(parts, &[wire.as_bytes()]).await;
        let got: Vec<_> = whole.0.lines().collect();
        assert_eq!(got.len(), codes.len(), "{wire:?}: {got:?}");
        for (line, code) in got.iter().zip(codes) {
            assert!(line.starts_with(code), "{wire:?}: {got:?}");
        }
        let messages: Vec<_> = kept.iter().map(|m| m.as_bytes().to_vec()).collect();
        assert_eq!(whole.1, messages, "{wire:?}");
        for at in 1..wire.len() {
            let (a, b) = wire.as_bytes().split_at(at);
            assert_eq!(converse(parts, &[a, b]).await, whole, "{wire:?} at {at}");
        }
        let bytes: Vec<_> = wire.as_bytes().chunks(1).collect();
        assert_eq!(converse(parts, &bytes).await, whole, "{wire:?} in bytes");
    }

    #[tokio::test]
    async fn a_message_is_taken_the_same_however_it_is_cut() {
        let (_dir, parts) = relay(1000);
        let first = "From: a@shop.test\r\n\r\n.\r\n.a\r\n\r\n";
        let second = "From: b@shop.test\r\n\r\ntwo\r\n";
        let wire = format!(
            "From: a@shop.test\r\n\r\n..\r\n..a\r\n\r\n.\r\n{ENVELOPE}{second}.\r\nQUIT\r\n"
        );
        let codes = ["250 2.0.0", "250", "250", "354", "250 2.0.0", "221"];
        however_it_is_cut(&parts, &wire, &codes, &[first, second]).await;
        // The first line has a dot taken out too.
        let wire = "..X: 1\r\n.\r\nQUIT\r\n";
        however_it_is_cut(&parts, wire, &["250 2.0.0", "221"], &[".X: 1\r\n"]).await;
    }

    #[tokio::test]
    async fn an_empty_message_ends_and_is_refused() {
        let (_dir, parts) = relay(1000);
        let codes = ["550 5.6.0 Header section", "250", "221"];
        however_it_is_cut(&parts, ".\r\nNOOP\r\nQUIT\r\n", &codes, &[]).await;
    }

    #[tokio::test]
    async fn a_bare_line_end_is_refused_however_it_is_cut() {
        let (_dir, parts) = relay(1000);
        for start in ["", "X: 1\r\n\r\nhi\r\n"] {
            for end in [
                ".\r\r\n",
                ".\n",
                ".\r",
                ".\r\r\r\n",
                "\r.\r\n",
                "\n.\r\n",
                "a\rb\r\n",
                "a\nb\r\n",
            ] {
                let wire = format!("{start}{end}NOOP\r\n.\r\nNOOP\r\n");
                // One reply: the session is closed.
                however_it_is_cut(&parts, &wire, &["550 5.6.0 Bare CR or LF"], &[]).await;
            }
        }
    }

    #[tokio::test]
    async fn the_size_limit_is_the_same_however_a_message_is_cut() {
        let fits = "X: 1\r\n\r\nhello\r\n";
        let (_dir, parts) = relay(fits.len() as u64);
        let wire = format!("{fits}.\r\nQUIT\r\n");
        however_it_is_cut(&parts, &wire, &["250 2.0.0", "221"], &[fits]).await;
        let wire = "X: 1\r\n\r\nhello!\r\n.\r\nQUIT\r\n";
        however_it_is_cut(&parts, wire, &["552 5.3.4", "221"], &[]).await;
    }

    /// A header section over its limit that also has a NUL gets one answer, whether or not the NUL
    /// comes in the read that goes over.
    #[tokio::test]
    async fn a_nul_in_too_large_a_header_section_has_one_answer() {
        let (_dir, parts) = relay(2 << 20);
        let over = format!("X: {}", "a".repeat(MAX_HEADER_BYTES));
        let wire = format!("{over}\0\r\n\r\n.\r\nQUIT\r\n");
        for at in [over.len(), MAX_HEADER_BYTES - 1] {
            let (a, b) = wire.as_bytes().split_at(at);
            let (replies, kept) = converse(&parts, &[a, b]).await;
            assert!(
                replies.starts_with("550 5.6.0 NUL"),
                "cut at {at}: {replies}"
            );
            assert_eq!(kept, Vec::<Vec<u8>>::new());
        }
    }

    #[test]
    fn paths_and_parameters_are_read_off_the_line() {
        for (line, path, parameters) in [
            ("MAIL FROM:<a@b.test>\r\n", "a@b.test", vec![]),
            (
                "mail from: <a@b.test>  SIZE=1 body=8BITMIME\tX\r\n",
                "a@b.test",
                vec!["SIZE", "body", "X"],
            ),
            ("RCPT TO:<Postmaster> \r\n", "Postmaster", vec![]),
            (
                "RCPT TO:<\"a> b\\\"=\"@b.test> NOTIFY=NEVER\r\n",
                "\"a> b\\\"=\"@b.test",
                vec!["NOTIFY"],
            ),
            ("NOOP\r\n", "", vec![]),
        ] {
            let (p, names) = path_and_parameters(line.as_bytes());
            assert_eq!(p, path.as_bytes(), "{line:?}");
            let parameters: Vec<&[u8]> = parameters.iter().map(|p| p.as_bytes()).collect();
            assert_eq!(names, parameters, "{line:?}");
        }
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
