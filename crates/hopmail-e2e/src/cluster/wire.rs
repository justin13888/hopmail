//! Small clients that reach the machines through sockets in the run's directory: a mail server that
//! sends, and a mail program that reads by IMAP and by JMAP. Everything blocks, with a limit.

use std::io::{self, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde_json::{Value, json};

use super::ledger::Answer;
use super::message::{Message, find};

/// The relay's `hostname`.
const MX: &str = "mx.example.org";
/// The server's.
const MAIL: &str = "mail.example.org";
/// Longer than either side takes for anything when all is well.
const PATIENCE: Duration = Duration::from_secs(45);

/// Reads a mailbox, given the address and the password: every message, whole.
pub type Read = fn(&Ways, &str, &str) -> io::Result<Vec<Vec<u8>>>;

type Tls = BufReader<StreamOwned<ClientConnection, UnixStream>>;

/// Where the machines are reached, and what their certificates are checked against.
#[derive(Clone)]
pub struct Ways {
    dir: PathBuf,
    tls: Arc<ClientConfig>,
}

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

impl Ways {
    /// Those of the run in this directory, as `install.sh` left it.
    pub fn new(run: &Path) -> Result<Self, String> {
        let mut roots = RootCertStore::empty();
        let ca = CertificateDer::from_pem_file(run.join("keys/public.crt")).map_err(text)?;
        roots.add(ca).map_err(text)?;
        let tls = ClientConfig::builder_with_provider(hopmail_core::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(text)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            dir: run.to_owned(),
            tls: Arc::new(tls),
        })
    }

    fn plain(&self, socket: &str) -> io::Result<UnixStream> {
        let stream = UnixStream::connect(self.dir.join(socket))?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        Ok(stream)
    }

    fn tls(&self, stream: UnixStream, name: &'static str) -> io::Result<Tls> {
        let name = ServerName::try_from(name).map_err(io::Error::other)?;
        let client = ClientConnection::new(self.tls.clone(), name).map_err(io::Error::other)?;
        Ok(BufReader::new(StreamOwned::new(client, stream)))
    }

    fn mail(&self, socket: &str) -> io::Result<Tls> {
        self.tls(self.plain(socket)?, MAIL)
    }
}

fn line(from: &mut impl io::BufRead) -> io::Result<String> {
    let mut line = String::new();
    if from.read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line)
}

/// One SMTP reply, all its lines.
fn reply(from: &mut impl io::BufRead) -> io::Result<String> {
    let mut all = String::new();
    loop {
        let line = line(from)?;
        all += &line;
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(all);
        }
    }
}

/// A connection to the relay, as another mail server makes it.
pub struct Smtp(Tls);

impl Smtp {
    /// Connects, and starts TLS, which the relay insists on.
    pub fn connect(ways: &Ways) -> io::Result<Self> {
        let mut plain = BufReader::new(ways.plain("smtp.sock")?);
        let good = |reply: String| match reply.as_bytes().first() {
            Some(b'2') => Ok(()),
            _ => Err(io::Error::other(reply)),
        };
        good(reply(&mut plain)?)?;
        for command in ["EHLO out.shop.example\r\n", "STARTTLS\r\n"] {
            plain.get_mut().write_all(command.as_bytes())?;
            good(reply(&mut plain)?)?;
        }
        let mut smtp = Self(ways.tls(plain.into_inner(), MX)?);
        good(smtp.ask("EHLO out.shop.example")?)?;
        Ok(smtp)
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let stream = self.0.get_mut();
        stream.write_all(bytes)?;
        stream.flush()
    }

    fn ask(&mut self, command: &str) -> io::Result<String> {
        self.write(format!("{command}\r\n").as_bytes())?;
        reply(&mut self.0)
    }

    /// Sends a message. Whether the connection is good for another is the second value.
    pub fn send(&mut self, message: &Message) -> (Answer, bool) {
        self.send_from("ann@shop.example", message)
    }

    fn send_from(&mut self, from: &str, message: &Message) -> (Answer, bool) {
        for (command, good) in [
            (format!("MAIL FROM:<{from}> BODY=8BITMIME"), '2'),
            (format!("RCPT TO:<{}>", message.to), '2'),
            ("DATA".to_owned(), '3'),
        ] {
            match self.ask(&command) {
                Ok(reply) if reply.starts_with(good) => {}
                Ok(reply) => return (judge(reply, false), false),
                Err(e) => return (Answer::NotSent(text(e)), false),
            }
        }
        if let Err(e) = self.write(&stuffed(&message.bytes)) {
            return (Answer::NotSent(text(e)), false);
        }
        // From here on the relay may have all of it.
        match self.write(b".\r\n").and_then(|()| reply(&mut self.0)) {
            Ok(reply) if reply.starts_with('2') => (Answer::Accepted, true),
            Ok(reply) => (judge(reply, true), false),
            Err(e) => (Answer::Unknown(text(e)), false),
        }
    }
}

/// What a reply means that isn't the one hoped for. `whole` is whether all of the message was sent: only
/// then can there be a copy of it.
fn judge(reply: String, whole: bool) -> Answer {
    match reply.as_bytes().first() {
        Some(b'4') if whole => Answer::Later(reply),
        Some(b'4') => Answer::NotSent(reply),
        _ => Answer::Refused(reply),
    }
}

/// With a dot before each line that starts with one.
fn stuffed(message: &[u8]) -> Vec<u8> {
    let mut all = Vec::with_capacity(message.len() + 64);
    for line in message.split_inclusive(|b| *b == b'\n') {
        if line.starts_with(b".") {
            all.push(b'.');
        }
        all.extend_from_slice(line);
    }
    all
}

/// Every message in the inbox, by IMAP.
pub fn imap(ways: &Ways, address: &str, password: &str) -> io::Result<Vec<Vec<u8>>> {
    let mut tls = ways.mail("imap.sock")?;
    let wrong = |line: String| io::Error::other(format!("IMAP said: {line}"));
    line(&mut tls)?;
    let plain = STANDARD.encode(format!("\0{address}\0{password}"));
    let mut all = Vec::new();
    for (tag, command) in [
        ("a", format!("AUTHENTICATE PLAIN {plain}")),
        ("b", "EXAMINE INBOX".to_owned()),
        ("c", "UID FETCH 1:* (UID BODY.PEEK[])".to_owned()),
        ("d", "LOGOUT".to_owned()),
    ] {
        tls.get_mut()
            .write_all(format!("{tag} {command}\r\n").as_bytes())?;
        tls.get_mut().flush()?;
        loop {
            let line = line(&mut tls)?;
            if let Some(ended) = line.strip_prefix(&format!("{tag} ")) {
                if !ended.starts_with("OK") {
                    return Err(wrong(line));
                }
                break;
            }
            // A literal: its length is at the end of the line, and it follows.
            let length = line.trim_end().strip_suffix('}');
            if let Some((_, length)) = length.and_then(|l| l.rsplit_once('{')) {
                let Ok(length) = length.parse() else {
                    return Err(wrong(line));
                };
                let mut message = vec![0; length];
                tls.read_exact(&mut message)?;
                all.push(message);
            }
        }
    }
    Ok(all)
}

struct Jmap {
    tls: Tls,
    basic: String,
}

impl Jmap {
    fn ask(&mut self, method: &str, path: &str, body: &str) -> io::Result<Vec<u8>> {
        let (basic, length) = (&self.basic, body.len());
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {MAIL}\r\nAuthorization: Basic {basic}\r\n\
             Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n{body}"
        );
        self.tls.get_mut().write_all(request.as_bytes())?;
        self.tls.get_mut().flush()?;
        let status = line(&mut self.tls)?;
        let mut length = None;
        loop {
            let field = line(&mut self.tls)?.to_ascii_lowercase();
            if field == "\r\n" {
                break;
            }
            if let Some(value) = field.strip_prefix("content-length:") {
                length = value.trim().parse().ok();
            }
        }
        let length = length.ok_or_else(|| io::Error::other("JMAP gave no length"))?;
        let mut body = vec![0; length];
        self.tls.read_exact(&mut body)?;
        if !status.starts_with("HTTP/1.1 200") {
            let body = String::from_utf8_lossy(&body);
            return Err(io::Error::other(format!("JMAP said: {status}{body}")));
        }
        Ok(body)
    }
}

/// Every message of the account, whatever mailbox it's in, by JMAP.
pub fn jmap(ways: &Ways, address: &str, password: &str) -> io::Result<Vec<Vec<u8>>> {
    const MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";
    let wrong = |what: &Value| io::Error::other(format!("JMAP said: {what}"));
    let mut jmap = Jmap {
        tls: ways.mail("jmap.sock")?,
        basic: STANDARD.encode(format!("{address}:{password}")),
    };
    let session: Value = serde_json::from_slice(&jmap.ask("GET", "/.well-known/jmap", "")?)?;
    let account = &session["primaryAccounts"][MAIL_CAPABILITY];
    let path = |url: &str| {
        let path = session[url].as_str()?.strip_prefix("https://")?;
        Some(path[path.find('/')?..].replace("{accountId}", account.as_str()?))
    };
    let (Some(api), Some(download)) = (path("apiUrl"), path("downloadUrl")) else {
        return Err(wrong(&session));
    };
    let mut all = Vec::new();
    loop {
        // As many as any server gives at once (RFC 8620, section 2).
        let query = json!({"accountId": account, "position": all.len(), "limit": 250});
        let ids = json!({"resultOf": "q", "name": "Email/query", "path": "/ids"});
        let request = json!({
            "using": ["urn:ietf:params:jmap:core", MAIL_CAPABILITY],
            "methodCalls": [
                ["Email/query", query, "q"],
                ["Email/get", {"accountId": account, "#ids": ids, "properties": ["blobId"]}, "g"],
            ],
        });
        let answer = jmap.ask("POST", &api, &request.to_string())?;
        let answer: Value = serde_json::from_slice(&answer)?;
        let list = answer["methodResponses"][1][1]["list"].as_array();
        let list = list.ok_or_else(|| wrong(&answer))?;
        if list.is_empty() {
            return Ok(all);
        }
        for email in list {
            let blob = email["blobId"].as_str().ok_or_else(|| wrong(email))?;
            let path = download.replace("{blobId}", blob).replace("{name}", "m");
            let path = path.replace("{type}", "application/octet-stream");
            all.push(jmap.ask("GET", &path, "")?);
        }
    }
}

/// Sends the message of `edge check` (INB.25) through the relay to an address at the server.
pub fn deployment_check(ways: &Ways, printed: &[u8]) -> Result<(), String> {
    let printed = String::from_utf8_lossy(printed);
    let bytes = printed.lines().collect::<Vec<_>>().join("\r\n") + "\r\n";
    let message = Message {
        to: "shop@example.org",
        mailboxes: &[],
        bytes: bytes.into_bytes(),
    };
    if find(&message.bytes, b"\r\n\r\n").is_none() {
        return Err(format!("that's no message: {printed}"));
    }
    match Smtp::connect(ways).map_err(text)?.send(&message).0 {
        Answer::Accepted => Ok(()),
        other => Err(format!("the relay didn't take the check: {other:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_dots_at_the_start_of_a_line_are_doubled() {
        assert_eq!(
            stuffed(b".\r\na.\r\n..b\r\n\r\n"),
            b"..\r\na.\r\n...b\r\n\r\n"
        );
    }

    #[test]
    fn a_4xx_before_all_was_sent_leaves_no_copy() {
        let busy = || "451 busy\r\n".to_owned();
        assert_eq!(judge(busy(), false), Answer::NotSent(busy()));
        assert_eq!(judge(busy(), true), Answer::Later(busy()));
        for whole in [false, true] {
            assert_eq!(
                judge("550 no".into(), whole),
                Answer::Refused("550 no".into())
            );
        }
    }

    #[test]
    fn a_reply_ends_with_the_line_that_says_so() {
        let mut two: &[u8] = b"250-a\r\n250 b\r\n354 c\r\n";
        assert_eq!(reply(&mut two).unwrap(), "250-a\r\n250 b\r\n");
        assert_eq!(reply(&mut two).unwrap(), "354 c\r\n");
        assert!(reply(&mut two).is_err());
    }
}
