//! Helpers shared by the tests: ports, link keys, an LMTP sink and an SMTP client.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc, reason = "test code")]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::link::{LinkKey, PublicKey};
use rustls::NamedGroup;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::CertificateDer;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

/// A port that `bind` finds free and that no other test of this process was given: it's bound only
/// later, and until then the system may offer it again.
fn unused(bind: impl Fn() -> std::io::Result<std::net::SocketAddr>) -> u16 {
    static GIVEN: Mutex<std::collections::BTreeSet<u16>> =
        Mutex::new(std::collections::BTreeSet::new());
    loop {
        let port = bind().unwrap().port();
        if GIVEN.lock().unwrap().insert(port) {
            return port;
        }
    }
}

/// A free TCP port on loopback.
pub fn free_port() -> u16 {
    unused(|| std::net::TcpListener::bind("127.0.0.1:0")?.local_addr())
}

/// A free UDP port on loopback.
pub fn free_udp_port() -> u16 {
    unused(|| std::net::UdpSocket::bind("127.0.0.1:0")?.local_addr())
}

/// Makes a link key at `path`; returns its public half.
pub fn link_key(path: &Path) -> PublicKey {
    LinkKey::create(path).unwrap().0.public()
}

/// Accepts LMTP sessions, answers the final DATA with `reply`, and sends what it accepted
/// (recipient, message) to `tx`. Two mailboxes answer RCPT TO by name, whatever `reply` says:
/// `gone@…` is refused for good, `busy@…` deferred. A sender is refused for good if its local part
/// starts with `bad`, and so is a message with a `Refuse: yes` header, or with `Refuse: always` even
/// inside an attachment. One with `Refuse: soon` gets a temporary reply,
/// with `Refuse: later` in any form, and with `Refuse: full` a permanent one that the mailbox is full. Whatever names `blocked@` is refused. A `reply` that says
/// `closed` is given instead of the greeting.
pub async fn lmtp_sink(
    listener: TcpListener,
    reply: Arc<Mutex<&'static str>>,
    tx: mpsc::UnboundedSender<(String, String)>,
) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (tx, reply) = (tx.clone(), Arc::clone(&reply));
        tokio::spawn(async move { lmtp_session(stream, Stage::Plain, &reply, &tx).await });
    }
}

/// [`lmtp_sink`] for a server that takes mail only inside TLS, which starts with the connection if
/// it's `at_once`, or else by STARTTLS. Like hopmail-server with its drain, it takes the first key
/// exchange group the client offers, and hangs up unless that's a post-quantum hybrid. Each
/// handshake that it and `tls` are content with puts the client's certificate into `peers`.
pub async fn lmtp_tls_sink(
    listener: TcpListener,
    tls: TlsAcceptor,
    at_once: bool,
    peers: mpsc::UnboundedSender<CertificateDer<'static>>,
    reply: Arc<Mutex<&'static str>>,
    tx: mpsc::UnboundedSender<(String, String)>,
) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let (tls, peers) = (tls.clone(), peers.clone());
        let (tx, reply) = (tx.clone(), Arc::clone(&reply));
        tokio::spawn(async move {
            let (stream, stage) = if at_once {
                (stream, Stage::Plain)
            } else {
                let begun = lmtp_session(stream, Stage::BeforeTls, &reply, &tx).await;
                let Some(stream) = begun else { return };
                (stream, Stage::AfterTls)
            };
            let Ok(stream) = tls.accept(stream).await else {
                return;
            };
            let connection = stream.get_ref().1;
            let group = connection.negotiated_key_exchange_group();
            if group.map(SupportedKxGroup::name) != Some(NamedGroup::X25519MLKEM768) {
                return;
            }
            if let Some(chain) = connection.peer_certificates() {
                peers.send(chain[0].clone()).unwrap();
            }
            lmtp_session(stream, stage, &reply, &tx).await;
        });
    }
}

/// Where a session stands with STARTTLS.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// It isn't offered: there's no TLS, or there was from the start.
    Plain,
    /// It's offered, and nothing else is taken.
    BeforeTls,
    /// It's done, so the greeting was given already.
    AfterTls,
}

/// One session, until it ends or the client may start its handshake: then it gives the connection
/// back.
async fn lmtp_session<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    stage: Stage,
    reply: &Mutex<&'static str>,
    tx: &mpsc::UnboundedSender<(String, String)>,
) -> Option<S> {
    let (r, mut w) = tokio::io::split(stream);
    let mut r = BufReader::new(r);
    let now = *reply.lock().unwrap();
    if now.contains("closed") {
        w.write_all(format!("{now}\r\n").as_bytes()).await.unwrap();
        return None;
    }
    if stage != Stage::AfterTls {
        w.write_all(b"220 sink LMTP\r\n").await.unwrap();
    }
    let (mut rcpt, mut bad_sender) = (String::new(), false);
    let mut line = String::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await.unwrap() == 0 {
            return None;
        }
        let up = line.to_ascii_uppercase();
        if up.starts_with("LHLO") {
            let caps: &[u8] = match stage {
                Stage::BeforeTls => b"250-sink\r\n250 STARTTLS\r\n",
                _ => b"250-sink\r\n250-8BITMIME\r\n250 PIPELINING\r\n",
            };
            w.write_all(caps).await.unwrap();
        } else if stage == Stage::BeforeTls && up.starts_with("STARTTLS") {
            w.write_all(b"220 2.0.0 go\r\n").await.unwrap();
            return Some(r.into_inner().unsplit(w));
        } else if stage == Stage::BeforeTls && !up.starts_with("QUIT") {
            w.write_all(b"530 5.7.0 STARTTLS first\r\n").await.unwrap();
        } else if up.starts_with("MAIL FROM:<") {
            bad_sender = up.starts_with("MAIL FROM:<BAD");
            let answer: &[u8] = if bad_sender {
                b"501 5.1.8 bad sender\r\n"
            } else {
                b"250 2.1.0 ok\r\n"
            };
            w.write_all(answer).await.unwrap();
        } else if bad_sender && (up.starts_with("RCPT") || up.starts_with("DATA")) {
            w.write_all(b"503 5.5.1 no sender\r\n").await.unwrap();
        } else if up.starts_with("RCPT TO:<") {
            rcpt = line[9..line.find('>').unwrap()].to_owned();
            let answer = if rcpt.starts_with("gone@") {
                format!("550 5.1.1 <{rcpt}> no such user\r\n")
            } else if rcpt.starts_with("busy@") {
                "451 4.2.1 later\r\n".to_owned()
            } else {
                "250 2.1.5 ok\r\n".to_owned()
            };
            w.write_all(answer.as_bytes()).await.unwrap();
        } else if up.starts_with("DATA") {
            w.write_all(b"354 go\r\n").await.unwrap();
            let mut msg = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).await.unwrap() == 0 {
                    return None;
                }
                if line == ".\r\n" {
                    break;
                }
                msg.push_str(line.strip_prefix('.').unwrap_or(&line));
            }
            let headers = msg.split("\r\n\r\n").next().unwrap_or_default();
            let answer = if headers.contains("Refuse: yes") {
                "554 5.6.0 not this message"
            } else if msg.contains("Refuse: always") || msg.contains("blocked@") {
                "554 5.6.0 not in any form"
            } else if msg.contains("Refuse: own full") {
                // Only the recipient's own mailbox is; the other refuses every form.
                if rcpt.starts_with("fallback@") {
                    "554 5.6.0 not in any form"
                } else {
                    "552 storage exceeded"
                }
            } else if msg.contains("Refuse: full") {
                "552 5.2.2 mailbox full"
            } else if headers.contains("Refuse: large") {
                "452 4.2.2 mailbox full"
            } else if headers.contains("Refuse: soon") || msg.contains("Refuse: later") {
                "450 4.0.0 try later"
            } else {
                *reply.lock().unwrap()
            };
            w.write_all(format!("{answer}\r\n").as_bytes())
                .await
                .unwrap();
            if answer.starts_with('2') {
                tx.send((rcpt.clone(), msg)).unwrap();
            }
        } else if up.starts_with("QUIT") {
            w.write_all(b"221 bye\r\n").await.unwrap();
            return None;
        } else {
            w.write_all(b"250 ok\r\n").await.unwrap();
        }
    }
}

/// Reads one SMTP reply, all its lines.
pub async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut all = String::new();
    loop {
        let mut line = String::new();
        r.read_line(&mut line).await.unwrap();
        all.push_str(&line);
        if line.len() < 4 || line.as_bytes()[3] == b' ' {
            return all;
        }
    }
}

/// One SMTP transaction; `body` must already be dot-stuffed. Returns the reply to the message,
/// empty if the connection closed instead.
pub async fn send(port: u16, to: &str, body: &str) -> String {
    send_from(port, "sender@shop.test", to, body).await
}

/// [`send`] from a sender of your choice.
pub async fn send_from(port: u16, from: &str, to: &str, body: &str) -> String {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    assert!(reply(&mut r).await.starts_with("220"));
    for cmd in [
        "EHLO client.test".to_owned(),
        format!("MAIL FROM:<{from}>"),
        format!("RCPT TO:<{to}>"),
        "DATA".to_owned(),
    ] {
        w.write_all(format!("{cmd}\r\n").as_bytes()).await.unwrap();
        let got = reply(&mut r).await;
        assert!(
            got.starts_with('2') || got.starts_with("354"),
            "{cmd}: {got}"
        );
    }
    w.write_all(body.as_bytes()).await.unwrap();
    w.write_all(b"\r\n.\r\n").await.unwrap();
    let done = reply(&mut r).await;
    let _ = w.write_all(b"QUIT\r\n").await;
    let mut rest = Vec::new();
    let _ = r.read_to_end(&mut rest).await;
    done
}

/// Waits until something listens on `port`.
pub async fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing listening on {port}");
}

/// Waits until `f` holds, up to 10 seconds.
pub async fn wait_until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting until {what}");
}
