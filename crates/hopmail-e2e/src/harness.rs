//! Helpers shared by the tests: ports, link keys, an LMTP sink and an SMTP client.

#![allow(clippy::unwrap_used, clippy::missing_panics_doc, reason = "test code")]

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::link::{LinkKey, PublicKey};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// A free TCP port on loopback.
pub fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A free UDP port on loopback.
pub fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut r = BufReader::new(r);
            let now = *reply.lock().unwrap();
            if now.contains("closed") {
                w.write_all(format!("{now}\r\n").as_bytes()).await.unwrap();
                return;
            }
            w.write_all(b"220 sink LMTP\r\n").await.unwrap();
            let (mut rcpt, mut bad_sender) = (String::new(), false);
            let mut line = String::new();
            loop {
                line.clear();
                if r.read_line(&mut line).await.unwrap() == 0 {
                    return;
                }
                let up = line.to_ascii_uppercase();
                if up.starts_with("LHLO") {
                    w.write_all(b"250-sink\r\n250-8BITMIME\r\n250 PIPELINING\r\n")
                        .await
                        .unwrap();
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
                            return;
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
                    return;
                } else {
                    w.write_all(b"250 ok\r\n").await.unwrap();
                }
            }
        });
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
