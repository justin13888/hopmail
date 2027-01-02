//! Delivery to the mail server over LMTP or SMTP, one transaction per recipient.
//!
//! One transaction per recipient lets each copy carry its own headers (the original address, what
//! the alias is for, the junk flag), and makes a partial failure unambiguous. Reply parsing is
//! smtp-proto's; the conversation is small enough to write out.

use hopmail_core::secret::SecretVec;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hopmail_core::config::{Deliver, StartTls};
use hopmail_core::telemetry::kind;
use hopmail_core::tls::{LOOK, REMIND, ReloadingCert, Validity};
use rustls::NamedGroup;
use rustls::crypto::CryptoProvider;
use smtp_proto::Response;
use smtp_proto::response::parser::ResponseReceiver;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::metrics::DrainMetrics;

/// How one delivery ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Downstream answered 2xx after DATA.
    Delivered(Reply),
    /// 4xx, a timeout, or a connection problem: try again later.
    TempFail(Reply),
    /// 5xx: downstream refuses. hopmail doesn't bounce, so the message stays queued and alerts.
    PermFail(Reply),
}

impl Outcome {
    /// The reply.
    pub fn reply(&self) -> &Reply {
        match self {
            Self::Delivered(r) | Self::TempFail(r) | Self::PermFail(r) => r,
        }
    }
}

/// RFC 3463: no answer from host.
const UNREACHED: &str = "4.4.1";

/// An SMTP reply, or a synthetic one for local failures (code 0 is never sent on the wire).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Reply {
    /// Reply code.
    pub code: u16,
    /// Enhanced status code, `x.y.z`, if any.
    pub enhanced: String,
    /// Text.
    pub text: String,
}

impl Reply {
    fn local(code: u16, enhanced: &str, text: impl Into<String>) -> Self {
        Self {
            code,
            enhanced: enhanced.into(),
            text: text.into(),
        }
    }

    /// Whether downstream wasn't reached at all: refused, or no greeting in time. So it says nothing
    /// about the message. Once it has greeted, a lost connection is `4.4.2` and may be the message's
    /// doing.
    pub fn unreached(&self) -> bool {
        self.code == 0 && self.enhanced == UNREACHED
    }

    fn from_proto(r: &Response<String>) -> Self {
        let e = r.esc;
        let enhanced = if e == [0, 0, 0] {
            String::new()
        } else {
            format!("{}.{}.{}", e[0], e[1], e[2])
        };
        Self {
            code: r.code(),
            enhanced,
            text: r.message().replace('\n', " "),
        }
    }

    fn classify(self) -> Outcome {
        match self.code {
            200..=299 => Outcome::Delivered(self),
            500..=599 => Outcome::PermFail(self),
            _ => Outcome::TempFail(self),
        }
    }
}

impl std::fmt::Display for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.code, self.enhanced, self.text)
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// What is handed over after `DATA`: the drain's own headers, then the `message`, complete and with
/// CRLF line endings.
#[derive(Clone, Copy)]
pub(crate) struct Mail<'a> {
    /// The drain's headers as sent with `SMTPUTF8`.
    pub(crate) headers: &'a [u8],
    /// The same with every address in ASCII, as sent without `SMTPUTF8`: what the drain writes
    /// itself never gets a message refused.
    pub(crate) ascii_headers: &'a [u8],
    /// `headers` name an original address beyond ASCII, so `SMTPUTF8` is asked for if it's offered.
    pub(crate) utf8_original: bool,
    pub(crate) message: &'a [u8],
    /// A header field of `message` is internationalized, so the server has to take `SMTPUTF8` even
    /// if both addresses are ASCII.
    pub(crate) utf8_headers: bool,
}

/// A delivery target and how to reach it.
#[derive(Clone)]
pub struct Downstream {
    addr: String,
    lmtp: bool,
    helo: String,
    timeout: Duration,
    tls: Option<Tls>,
    cert: Option<Arc<ReloadingCert>>,
}

/// TLS to downstream, and when it starts.
#[derive(Clone)]
struct Tls {
    config: Arc<rustls::ClientConfig>,
    /// With the connection, before the greeting. Otherwise by STARTTLS.
    at_once: bool,
}

impl std::fmt::Debug for Downstream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Downstream({} {})",
            if self.lmtp { "lmtp" } else { "smtp" },
            self.addr
        )
    }
}

impl Downstream {
    /// From `[drain.deliver]`.
    pub fn new(cfg: &Deliver) -> Result<Self, String> {
        let (addr, lmtp) = match (&cfg.lmtp, &cfg.smtp) {
            (Some(a), None) => (a.clone(), true),
            (None, Some(a)) => (a.clone(), false),
            _ => return Err("drain.deliver needs exactly one of lmtp or smtp".into()),
        };
        let cert = match (&cfg.cert, &cfg.key) {
            (Some(cert), Some(key)) => Some(
                ReloadingCert::new(cert, key).map_err(|e| format!("drain.deliver.cert: {e}"))?,
            ),
            _ => None,
        };
        let tls = if cfg.tls || cfg.starttls == StartTls::Require {
            Some(Tls {
                config: Arc::new(client_config(cfg.ca.as_deref(), cert.clone())?),
                at_once: cfg.tls,
            })
        } else {
            None
        };
        Ok(Self {
            addr,
            lmtp,
            helo: cfg.helo.clone(),
            timeout: cfg.timeout.get(),
            tls,
            cert,
        })
    }

    /// The client certificate, for [`watch`].
    pub fn certificate(&self) -> Option<Arc<ReloadingCert>> {
        self.cert.clone()
    }

    /// Delivers `headers` followed by `message` (complete, CRLF line endings) from `mail_from`
    /// to `rcpt`. The two are streamed, never joined into one copy.
    pub async fn deliver(
        &self,
        mail_from: &str,
        rcpt: &str,
        headers: &[u8],
        message: &[u8],
    ) -> Outcome {
        let mail = Mail {
            headers,
            ascii_headers: headers,
            utf8_original: false,
            message,
            utf8_headers: false,
        };
        self.hand_over(mail_from, rcpt, mail).await
    }

    /// [`Self::deliver`], for mail that may have internationalized headers.
    pub(crate) async fn hand_over(&self, mail_from: &str, rcpt: &str, mail: Mail<'_>) -> Outcome {
        let mut answered = None;
        let mut greeted = false;
        let result = tokio::time::timeout(
            self.timeout * 4,
            self.session(mail_from, rcpt, mail, &mut greeted, &mut answered),
        )
        .await;
        // The answer stands, however long the goodbye takes.
        if let Some(mut c) = answered {
            let _ = tokio::time::timeout(QUIT_TIMEOUT, c.command("QUIT\r\n")).await;
        }
        match result {
            // 421 closes the connection, whatever it answers: the server's state, not this message.
            Ok(Ok(Outcome::TempFail(r))) if r.code == 421 => self.unavailable(&r),
            Ok(Ok(o)) => o,
            Ok(Err(e)) => Outcome::TempFail(Reply::local(
                0,
                if greeted { "4.4.2" } else { UNREACHED },
                format!("downstream {}: {e}", self.addr),
            )),
            Err(_) => Outcome::TempFail(Reply::local(
                0,
                if greeted { "4.4.2" } else { UNREACHED },
                format!("downstream {} timed out", self.addr),
            )),
        }
    }

    /// A reply about the server, not about the message: always tried again, and never counted as
    /// a refusal.
    fn unavailable(&self, r: &Reply) -> Outcome {
        Outcome::TempFail(Reply::local(
            0,
            "4.3.2",
            format!("downstream {} isn't taking mail: {r}", self.addr),
        ))
    }

    /// Sets `greeted` once downstream has said anything, and leaves the connection in `answered` once
    /// the message has its answer.
    async fn session(
        &self,
        mail_from: &str,
        rcpt: &str,
        mail: Mail<'_>,
        greeted: &mut bool,
        answered: &mut Option<Conn>,
    ) -> std::io::Result<Outcome> {
        let tcp = TcpStream::connect(&self.addr).await?;
        tcp.set_nodelay(true)?;
        let mut c = Conn {
            io: Box::new(tcp),
            buf: Vec::new(),
            timeout: self.timeout,
        };
        if let Some(tls) = self.tls.as_ref().filter(|tls| tls.at_once) {
            // As long as the greeting may take.
            tokio::time::timeout(self.timeout, self.shake_hands(&mut c, tls)).await??;
        }
        let greet = c.read_reply().await?;
        *greeted = true;
        if greet.code != 220 {
            return Ok(self.unavailable(&greet));
        }
        let hello = if self.lmtp { "LHLO" } else { "EHLO" };
        let mut caps = c.command(&format!("{hello} {}\r\n", self.helo)).await?;
        if caps.code != 250 {
            return Ok(self.unavailable(&caps));
        }
        if let Some(tls) = self.tls.as_ref().filter(|tls| !tls.at_once) {
            if !has_cap(&caps, "STARTTLS") {
                return Ok(Outcome::TempFail(Reply::local(
                    0,
                    "4.7.10",
                    "downstream doesn't offer STARTTLS, which drain.deliver.starttls requires",
                )));
            }
            let r = c.command("STARTTLS\r\n").await?;
            if r.code != 220 {
                return Ok(self.unavailable(&r));
            }
            self.shake_hands(&mut c, tls).await?;
            caps = c.command(&format!("{hello} {}\r\n", self.helo)).await?;
            if caps.code != 250 {
                return Ok(self.unavailable(&caps));
            }
        }
        // The message is never altered, so one downstream can't take must wait for one that can.
        let eight_bit = !mail.message.is_ascii();
        let utf8_addresses = !mail_from.is_ascii() || !rcpt.is_ascii();
        if eight_bit && !has_cap(&caps, "8BITMIME") {
            return Ok(Outcome::TempFail(Reply::local(
                0,
                "4.6.3",
                "the message has 8-bit content and downstream doesn't offer 8BITMIME",
            )));
        }
        let needed = utf8_addresses || mail.utf8_headers;
        let offered = has_cap(&caps, "SMTPUTF8");
        if needed && !offered {
            // Permanent: trying again can't change it, but a fallback mailbox can take it.
            let what = if utf8_addresses {
                "addresses"
            } else {
                "headers"
            };
            return Ok(Outcome::PermFail(Reply::local(
                553,
                "5.6.7",
                format!("the {what} need SMTPUTF8, which downstream doesn't offer"),
            )));
        }
        let mut params = String::new();
        if has_cap(&caps, "8BITMIME") {
            params.push_str(" BODY=8BITMIME");
        }
        let mut headers = mail.ascii_headers;
        if needed || offered && mail.utf8_original {
            params.push_str(" SMTPUTF8");
            headers = mail.headers;
        }
        let r = c
            .command(&format!("MAIL FROM:<{mail_from}>{params}\r\n"))
            .await?;
        if r.code != 250 {
            return Ok(r.classify_not_delivered());
        }
        let r = c.command(&format!("RCPT TO:<{rcpt}>\r\n")).await?;
        if !(200..300).contains(&r.code) {
            return Ok(r.classify_not_delivered());
        }
        let r = c.command("DATA\r\n").await?;
        if r.code != 354 {
            return Ok(r.classify_not_delivered());
        }
        write_data(&mut c.io, headers, mail.message).await?;
        // LMTP answers once per accepted recipient; there's exactly one here.
        let r = c.read_reply().await?;
        *answered = Some(c);
        Ok(r.classify())
    }

    /// Goes on with `c` inside TLS. What was read before is dropped.
    async fn shake_hands(&self, c: &mut Conn, tls: &Tls) -> std::io::Result<()> {
        let host = self
            .addr
            .rsplit_once(':')
            .map_or(self.addr.as_str(), |(h, _)| h)
            .trim_matches(['[', ']'])
            .to_owned();
        let name = rustls::pki_types::ServerName::try_from(host)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let io = std::mem::replace(
            &mut c.io,
            Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())),
        );
        let stream = tokio_rustls::TlsConnector::from(Arc::clone(&tls.config))
            .connect(name, io)
            .await?;
        c.io = Box::new(stream);
        c.buf.clear();
        Ok(())
    }
}

/// The usual provider, with the post-quantum hybrid offered first (NET.2): a server may take the
/// first group it knows, and hopmail-server takes no other from the drain. The classical ones stay
/// for servers without it.
fn provider() -> Arc<CryptoProvider> {
    let mut provider = Arc::unwrap_or_clone(hopmail_core::tls::provider());
    provider
        .kx_groups
        .sort_by_key(|group| group.name() != NamedGroup::X25519MLKEM768);
    Arc::new(provider)
}

/// TLS to downstream, whose certificate has to be for the name in `lmtp` or `smtp`. With a
/// certificate of our own, TLS 1.3 only: it's encrypted there.
fn client_config(
    ca: Option<&Path>,
    cert: Option<Arc<ReloadingCert>>,
) -> Result<rustls::ClientConfig, String> {
    let versions = if cert.is_some() {
        &[&rustls::version::TLS13]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?;
    let builder = if let Some(ca) = ca {
        builder.with_root_certificates(hopmail_core::tls::roots(ca).map_err(|e| e.to_string())?)
    } else {
        use rustls_platform_verifier::BuilderVerifierExt as _;
        builder
            .with_platform_verifier()
            .map_err(|e| e.to_string())?
    };
    Ok(match cert {
        None => builder.with_no_client_auth(),
        Some(cert) => {
            let mut config = builder.with_client_cert_resolver(cert);
            // A resumed session keeps the certificate it began with, and a renewed one has to show.
            config.resumption = rustls::client::Resumption::disabled();
            config
        }
    })
}

/// Takes over a renewed client certificate, within a minute or at a SIGHUP, and says when the one
/// in use expires soon. Runs until `stop` turns true.
///
/// Listens for SIGHUP once called, not once polled: until something does, the signal ends the
/// process.
pub fn watch(
    cert: Arc<ReloadingCert>,
    metrics: DrainMetrics,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<impl Future<Output = ()>> {
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    Ok(async move {
        let mut watched = Watched::new(cert, metrics);
        let mut tick = tokio::time::interval(LOOK);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                Some(()) = hangup.recv() => {}
                _ = stop.wait_for(|stop| *stop) => return,
            }
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            watched.look(now, Instant::now());
        }
    })
}

struct Watched {
    cert: Arc<ReloadingCert>,
    metrics: DrainMetrics,
    /// When the certificate in use was last said to expire. Not by the wall clock, which can be set
    /// back.
    reminded: Option<Instant>,
}

impl Watched {
    fn new(cert: Arc<ReloadingCert>, metrics: DrainMetrics) -> Self {
        Self {
            cert,
            metrics,
            reminded: None,
        }
    }

    /// `now` is in seconds since 1970, and `at` the same moment.
    fn look(&mut self, now: i64, at: Instant) {
        match self.cert.try_reload() {
            Ok(true) => self.reminded = None,
            Ok(false) => {}
            Err(e) => {
                self.metrics.error(kind::TLS);
                tracing::error!(kind = kind::TLS, error = %e, "couldn't load the new client certificate; keeping the old one");
            }
        }
        let chain = self.cert.chain();
        let soon = chain.iter().filter_map(Validity::of);
        let soon = soon.filter(|v| v.ends_soon(now)).map(|v| v.until);
        let Some(until) = soon.min() else {
            return;
        };
        if self
            .reminded
            .is_some_and(|last| at.duration_since(last) < REMIND)
        {
            return;
        }
        self.reminded = Some(at);
        self.metrics.error(kind::CERTIFICATE);
        tracing::error!(
            kind = kind::CERTIFICATE,
            file = %self.cert.path().display(),
            days = (until - now).div_euclid(DAY),
            "the client certificate for the mail server {}",
            if until <= now { "has expired" } else { "expires soon" }
        );
    }
}

const DAY: i64 = 86_400;

trait NotDelivered {
    fn classify_not_delivered(self) -> Outcome;
}

impl NotDelivered for Reply {
    /// A reply that ends the attempt before DATA completed can't be a delivery, whatever its
    /// code says.
    fn classify_not_delivered(self) -> Outcome {
        if (500..600).contains(&self.code) {
            Outcome::PermFail(self)
        } else {
            Outcome::TempFail(self)
        }
    }
}

fn has_cap(caps: &Reply, name: &str) -> bool {
    caps.text.split(' ').any(|w| w.eq_ignore_ascii_case(name))
        || caps
            .text
            .to_ascii_uppercase()
            .split(['\n', ' '])
            .any(|w| w == name)
}

/// Whether `message` has bytes beyond ASCII in a header field, its own or that of a part at any level
/// (RFC 6531, 3.2). Text that only looks like a header, as in a quoted reply, doesn't count.
pub(crate) fn utf8_headers(message: &[u8]) -> bool {
    // Every boundary named so far, whichever part it belongs to.
    let mut boundaries = HashSet::new();
    // Whether this line may be in a header section, and whether it has a field to continue.
    let (mut header, mut open) = (true, false);
    // Whether the field is a Content-Type, and whether its media type is still to come.
    let (mut content_type, mut untyped) = (false, false);
    // The part is a message, whose own header section follows the part's.
    let mut nested = false;
    for line in message.split_inclusive(|b| *b == b'\n') {
        if let Some(delimiter) = line.trim_ascii_end().strip_prefix(b"--") {
            let begins = boundaries.contains(delimiter);
            let ends = || delimiter.strip_suffix(b"--");
            if begins || ends().is_some_and(|b| boundaries.contains(b)) {
                (header, open, nested) = (begins, false, false);
                continue;
            }
        }
        if !header {
            continue;
        }
        if line == b"\r\n" {
            (header, open, nested) = (nested, false, false);
            continue;
        }
        let value = if open && matches!(line[0], b' ' | b'\t') {
            line
        } else if let Some((name, value)) = field(line) {
            content_type = name.eq_ignore_ascii_case(b"Content-Type");
            untyped = content_type;
            value
        } else {
            header = false;
            continue;
        };
        if !line.is_ascii() {
            return true;
        }
        open = true;
        if content_type {
            boundaries.extend(boundary(value));
        }
        if untyped && !value.trim_ascii().is_empty() {
            untyped = false;
            nested |= is_message(value);
        }
    }
    false
}

/// Whether a part with this Content-Type is itself a message. The other `message/` types, like a
/// delivery status, aren't.
fn is_message(content_type: &[u8]) -> bool {
    let media_type = content_type
        .trim_ascii_start()
        .split(|b| matches!(b, b';' | b'(') || b.is_ascii_whitespace())
        .next()
        .unwrap_or_default();
    [&b"message/rfc822"[..], b"message/global"]
        .iter()
        .any(|t| media_type.eq_ignore_ascii_case(t))
}

/// Where `what` begins in `line`, whatever its case.
fn find(line: &[u8], what: &[u8]) -> Option<usize> {
    line.windows(what.len())
        .position(|w| w.eq_ignore_ascii_case(what))
}

/// The `boundary` parameter on this line of a header (RFC 2046, 5.1.1).
fn boundary(line: &[u8]) -> Option<&[u8]> {
    const NAME: &[u8] = b"boundary=";
    let value = &line[find(line, NAME)? + NAME.len()..];
    let value = match value.strip_prefix(b"\"") {
        Some(quoted) => quoted.split(|b| *b == b'"').next()?,
        None => value
            .split(|b| *b == b';' || b.is_ascii_whitespace())
            .next()?,
    };
    (!value.is_empty()).then_some(value)
}

/// The name and value of the header field that begins on this line, if one does (RFC 5322, 2.2), even
/// with blanks before the colon.
fn field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|b| *b == b':')?;
    let name = line[..colon].trim_ascii_end();
    let valid = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
    valid.then_some((name, &line[colon + 1..]))
}

/// Dot-stuffing for DATA, a piece at a time, so the message is never copied whole.
struct DotStuffer {
    at_line_start: bool,
    last_two: [u8; 2],
}

impl DotStuffer {
    fn new() -> Self {
        Self {
            at_line_start: true,
            last_two: [0, 0],
        }
    }

    fn feed(&mut self, input: &[u8], out: &mut SecretVec) {
        out.reserve(input.len() + input.len() / 64 + 1);
        for &b in input {
            if self.at_line_start && b == b'.' {
                out.extend_from_slice(b".");
            }
            out.extend_from_slice(&[b]);
            self.at_line_start = b == b'\n';
            self.last_two = [self.last_two[1], b];
        }
    }

    /// The terminator, with a CRLF first if the message didn't end with one.
    fn finish(self, out: &mut SecretVec) {
        if self.last_two != *b"\r\n" {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b".\r\n");
    }
}

/// How much plaintext is staged before each write to downstream.
const DATA_PIECE: usize = 16 * 1024;

/// How long to wait for the answer to `QUIT`, once the message has its own.
const QUIT_TIMEOUT: Duration = Duration::from_secs(5);

/// Writes `headers` and `message` dot-stuffed and terminated, through one small buffer that is
/// zeroed as it goes.
async fn write_data(io: &mut Box<dyn Io>, headers: &[u8], message: &[u8]) -> std::io::Result<()> {
    let mut stuffer = DotStuffer::new();
    let mut out = SecretVec::with_capacity(DATA_PIECE * 2 + 8);
    for piece in headers.chunks(DATA_PIECE).chain(message.chunks(DATA_PIECE)) {
        stuffer.feed(piece, &mut out);
        io.write_all(&out).await?;
        out.clear();
    }
    stuffer.finish(&mut out);
    io.write_all(&out).await?;
    io.flush().await
}

/// Dot-stuffs and terminates a whole message, for tests.
#[cfg(test)]
fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut out = SecretVec::default();
    let mut s = DotStuffer::new();
    s.feed(message, &mut out);
    s.finish(&mut out);
    out.to_vec()
}

struct Conn {
    io: Box<dyn Io>,
    buf: Vec<u8>,
    timeout: Duration,
}

impl Conn {
    async fn command(&mut self, line: &str) -> std::io::Result<Reply> {
        self.io.write_all(line.as_bytes()).await?;
        self.io.flush().await?;
        self.read_reply().await
    }

    async fn read_reply(&mut self) -> std::io::Result<Reply> {
        let mut parser = ResponseReceiver::default();
        let mut chunk = [0u8; 4096];
        loop {
            if !self.buf.is_empty() {
                let mut it = self.buf.iter();
                match parser.parse(&mut it) {
                    Ok(r) => {
                        let used = self.buf.len() - it.len();
                        self.buf.drain(..used);
                        return Ok(Reply::from_proto(&r));
                    }
                    Err(smtp_proto::Error::NeedsMoreData { .. }) => self.buf.clear(),
                    Err(e) => {
                        return Err(std::io::Error::other(format!("unparsable reply: {e:?}")));
                    }
                }
            }
            let n = tokio::time::timeout(self.timeout, self.io.read(&mut chunk))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "reply timed out")
                })??;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "downstream closed the connection",
                ));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;

    #[test]
    fn the_hybrid_group_is_offered_first_and_the_classical_ones_still_are() {
        let config = client_config(None, None).unwrap();
        let groups = &config.crypto_provider().kx_groups;
        let names: Vec<_> = groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            names,
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    #[test]
    fn dot_stuffing() {
        assert_eq!(
            dot_stuff(b"a\r\n.b\r\n..c\r\n"),
            b"a\r\n..b\r\n...c\r\n.\r\n"
        );
        assert_eq!(dot_stuff(b".x"), b"..x\r\n.\r\n");
        assert_eq!(dot_stuff(b""), b"\r\n.\r\n");
        // Split anywhere, the result is the same.
        let msg = b"a\r\n.b\r\n..c\r\n.";
        for cut in 0..msg.len() {
            let mut out = SecretVec::default();
            let mut s = DotStuffer::new();
            s.feed(&msg[..cut], &mut out);
            s.feed(&msg[cut..], &mut out);
            s.finish(&mut out);
            assert_eq!(out.as_slice(), dot_stuff(msg).as_slice(), "cut at {cut}");
        }
    }

    #[test]
    fn internationalized_headers_are_found_at_any_level() {
        const PART: &str = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n";
        for (message, want) in [
            ("Subject: \u{fc}\r\n\r\nhi\r\n".to_owned(), true),
            ("Subject: a\r\n \u{fc}\r\n\r\nhi\r\n".to_owned(), true),
            ("Subject : \u{fc}\r\n\r\nhi\r\n".to_owned(), true),
            ("Subject: a\r\n\r\nhi\r\n".to_owned(), false),
            // Only the text is.
            (
                "Subject: a\r\n\r\nTo: \u{fc}\r\n\r\nTo: \u{fc}\r\n".to_owned(),
                false,
            ),
            (
                "Subject: a\r\n\r\n-----Original Message-----\r\nFrom: \u{fc}\r\n".to_owned(),
                false,
            ),
            (format!("{PART}\u{fc}: x\r\n"), false),
            (format!("{PART}\r\nhi\r\n--b--\r\nTo: \u{fc}\r\n"), false),
            (
                format!("{PART}Content-Type: text/plain\r\n\r\n\u{fc}\r\n--b--\r\n"),
                false,
            ),
            (format!("{PART}\r\nTo: \u{fc}\r\n--b--\r\n"), false),
            // A part's are.
            (
                "Content-Type: multipart/mixed;\r\n\tBoundary=\"a b\"; x=y\r\n\r\n--a b\r\nX: \u{fc}\r\n".to_owned(),
                true,
            ),
            (
                format!(
                    "{PART}\r\nhi\r\n--b\r\nContent-Disposition: attachment;\r\n\tfilename=\"\u{fc}\"\r\n\r\nx\r\n--b--\r\n"
                ),
                true,
            ),
            (
                format!("{PART}Content-Type: Message/RFC822\r\n\r\nSubject: \u{fc}\r\n\r\nhi\r\n"),
                true,
            ),
            (
                format!(
                    "{PART}Content-Type:\r\n message/global\r\n\r\nTo: a\r\n\r\nTo: \u{fc}\r\n"
                ),
                false,
            ),
            (
                format!("{PART}Content-Type:\r\n message/global; x=y\r\n\r\nTo: \u{fc}\r\n"),
                true,
            ),
            // What only looks like an attached message isn't one.
            (
                format!(
                    "{PART}Content-Type: message/global-delivery-status\r\n\r\nX: \u{fc}\r\n"
                ),
                false,
            ),
            (
                format!("{PART}Content-Type: message/global-headers\r\n\r\nTo: \u{fc}\r\n"),
                false,
            ),
            (
                format!(
                    "{PART}Content-Type: text/plain;\r\n name=\"message/rfc822\"\r\n\r\nTo: \u{fc}\r\n"
                ),
                false,
            ),
            (
                "Subject: message/rfc822; boundary=b\r\n\r\nTo: \u{fc}\r\n--b\r\nTo: \u{fc}\r\n"
                    .to_owned(),
                false,
            ),
        ] {
            assert_eq!(utf8_headers(message.as_bytes()), want, "{message}");
        }
    }

    /// A self-signed certificate that began and ends this many days from now, and its key.
    fn certificate(days: (i64, i64)) -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut params = rcgen::CertificateParams::new(vec!["mx.example.org".into()]).unwrap();
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now + time::Duration::days(days.0);
        params.not_after = now + time::Duration::days(days.1);
        let key = rcgen::KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap(), key)
    }

    #[test]
    fn a_renewed_certificate_is_taken_over_and_a_bad_one_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        let mut changes = 0;
        let mut put = |path: &Path, text: &str| {
            std::fs::write(path, text).unwrap();
            changes += 10;
            let file = std::fs::File::options().write(true).open(path).unwrap();
            file.set_modified(std::time::SystemTime::now() + Duration::from_secs(changes))
                .unwrap();
        };
        // The one that signed it expires first, and counts too.
        let ((old, old_key), (signer, _)) = (certificate((-5, 85)), certificate((-80, 10)));
        put(&cert, &(old.pem() + &signer.pem()));
        put(&key, &old_key.serialize_pem());

        let metrics = DrainMetrics::new(&mut prometheus_client::registry::Registry::default());
        let errors = |kind: &str| {
            let labels = vec![("kind", kind.to_owned())];
            metrics.errors.get_or_create(&labels).get()
        };
        let mut watched = Watched::new(ReloadingCert::new(&cert, &key).unwrap(), metrics.clone());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let start = Instant::now();
        // This many seconds from now, by both clocks.
        let after = |s: i64| (now + s, start + Duration::from_secs(s.cast_unsigned()));
        let mut look = |(now, at)| {
            watched.look(now, at);
            watched.cert.chain()
        };
        look(after(0));
        look(after(60));
        assert_eq!(errors(kind::CERTIFICATE), 1, "once a day");
        look(after(DAY));
        assert_eq!(errors(kind::CERTIFICATE), 2);
        let (set_back, at) = (now - DAY, after(2 * DAY).1);
        look((set_back, at));
        assert_eq!(errors(kind::CERTIFICATE), 3, "a day on, whatever the clock");

        // Only half of it is there yet.
        let (new, new_key) = certificate((-1, 89));
        put(&cert, &new.pem());
        let kept = [old.der().clone(), signer.der().clone()];
        assert_eq!(look(after(2 * DAY + 60)), kept);
        assert_eq!(errors(kind::TLS), 1);
        put(&key, &new_key.serialize_pem());
        assert_eq!(look(after(2 * DAY + 120)), [new.der().clone()]);
        look(after(4 * DAY));
        assert_eq!((errors(kind::TLS), errors(kind::CERTIFICATE)), (1, 3));
    }
}
