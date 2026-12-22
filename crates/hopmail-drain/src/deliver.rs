//! Delivery to the mail server over LMTP or SMTP, one transaction per recipient.
//!
//! One transaction per recipient lets each copy carry its own headers (the original address, what
//! the alias is for, the junk flag), and makes a partial failure unambiguous. Reply parsing is
//! smtp-proto's; the conversation is small enough to write out.

use hopmail_core::secret::SecretVec;
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::config::{Deliver, StartTls};
use smtp_proto::Response;
use smtp_proto::response::parser::ResponseReceiver;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpStream;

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

/// A delivery target and how to reach it.
#[derive(Clone)]
pub struct Downstream {
    addr: String,
    lmtp: bool,
    helo: String,
    timeout: Duration,
    tls: Option<Arc<rustls::ClientConfig>>,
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
        let tls = match cfg.starttls {
            StartTls::Off => None,
            StartTls::Require => {
                let provider = hopmail_core::tls::provider();
                let builder = rustls::ClientConfig::builder_with_provider(provider)
                    .with_safe_default_protocol_versions()
                    .map_err(|e| e.to_string())?;
                let cfg = if let Some(ca) = &cfg.ca {
                    builder
                        .with_root_certificates(
                            hopmail_core::tls::roots(ca).map_err(|e| e.to_string())?,
                        )
                        .with_no_client_auth()
                } else {
                    use rustls_platform_verifier::BuilderVerifierExt as _;
                    builder
                        .with_platform_verifier()
                        .map_err(|e| e.to_string())?
                        .with_no_client_auth()
                };
                Some(Arc::new(cfg))
            }
        };
        Ok(Self {
            addr,
            lmtp,
            helo: cfg.helo.clone(),
            timeout: cfg.timeout.get(),
            tls,
        })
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
        let mut answered = None;
        let result = tokio::time::timeout(
            self.timeout * 4,
            self.session(mail_from, rcpt, headers, message, &mut answered),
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
                "4.4.1",
                format!("downstream {}: {e}", self.addr),
            )),
            Err(_) => Outcome::TempFail(Reply::local(
                0,
                "4.4.2",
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

    /// Leaves the connection in `answered` once the message has its answer.
    async fn session(
        &self,
        mail_from: &str,
        rcpt: &str,
        headers: &[u8],
        message: &[u8],
        answered: &mut Option<Conn>,
    ) -> std::io::Result<Outcome> {
        let tcp = TcpStream::connect(&self.addr).await?;
        tcp.set_nodelay(true)?;
        let mut c = Conn {
            io: Box::new(tcp),
            buf: Vec::new(),
            timeout: self.timeout,
        };
        let greet = c.read_reply().await?;
        if greet.code != 220 {
            return Ok(self.unavailable(&greet));
        }
        let hello = if self.lmtp { "LHLO" } else { "EHLO" };
        let mut caps = c.command(&format!("{hello} {}\r\n", self.helo)).await?;
        if caps.code != 250 {
            return Ok(self.unavailable(&caps));
        }
        if let Some(tls) = &self.tls {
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
            let stream = tokio_rustls::TlsConnector::from(Arc::clone(tls))
                .connect(name, io)
                .await?;
            c.io = Box::new(stream);
            c.buf.clear();
            caps = c.command(&format!("{hello} {}\r\n", self.helo)).await?;
            if caps.code != 250 {
                return Ok(self.unavailable(&caps));
            }
        }
        // The message is never altered, so one downstream can't take must wait for one that can.
        let eight_bit = !message.is_ascii();
        let utf8_addresses = !mail_from.is_ascii() || !rcpt.is_ascii();
        if eight_bit && !has_cap(&caps, "8BITMIME") {
            return Ok(Outcome::TempFail(Reply::local(
                0,
                "4.6.3",
                "the message has 8-bit content and downstream doesn't offer 8BITMIME",
            )));
        }
        if utf8_addresses && !has_cap(&caps, "SMTPUTF8") {
            // Permanent: trying again can't change it, but a fallback mailbox can take it.
            return Ok(Outcome::PermFail(Reply::local(
                553,
                "5.6.7",
                "the addresses need SMTPUTF8, which downstream doesn't offer",
            )));
        }
        let mut params = String::new();
        if has_cap(&caps, "8BITMIME") {
            params.push_str(" BODY=8BITMIME");
        }
        if utf8_addresses {
            params.push_str(" SMTPUTF8");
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
        write_data(&mut c.io, headers, message).await?;
        // LMTP answers once per accepted recipient; there's exactly one here.
        let r = c.read_reply().await?;
        *answered = Some(c);
        Ok(r.classify())
    }
}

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
    use super::*;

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
}
