//! The whole path in one process: SMTP into the relay, sealed, offered to a drain over the QUIC
//! link, opened, and delivered to an LMTP sink.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::config::{DrainConfig, DrainFile, RelayConfig, RelayFile};
use hopmail_core::link::{LinkKey, PublicKey};
use hopmail_core::secret::ExposeSecret as _;
use hopmail_drain::custody::Custody;
use hopmail_drain::metrics::DrainMetrics;
use hopmail_relay::aliases::{NewAlias, Note};
use hopmail_relay::model::{AliasState, User};
use hopmail_relay::spool::Spool;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn link_key(path: &Path) -> PublicKey {
    LinkKey::create(path).unwrap().0.public()
}

/// Accepts LMTP sessions, answers the final DATA with `reply`, and sends what it accepted
/// (recipient, message) to `tx`.
async fn lmtp_sink(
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
            w.write_all(b"220 sink LMTP\r\n").await.unwrap();
            let mut rcpt = String::new();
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
                } else if up.starts_with("RCPT TO:<") {
                    rcpt = line[9..line.find('>').unwrap()].to_owned();
                    w.write_all(b"250 2.1.5 ok\r\n").await.unwrap();
                } else if up.starts_with("DATA") {
                    w.write_all(b"354 go\r\n").await.unwrap();
                    let mut msg = String::new();
                    loop {
                        line.clear();
                        r.read_line(&mut line).await.unwrap();
                        if line == ".\r\n" {
                            break;
                        }
                        msg.push_str(line.strip_prefix('.').unwrap_or(&line));
                    }
                    let answer = *reply.lock().unwrap();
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

async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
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

/// One SMTP transaction; `body` must already be dot-stuffed. Returns the reply to the message.
async fn send(port: u16, to: &str, body: &str) -> String {
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut r = BufReader::new(r);
    assert!(reply(&mut r).await.starts_with("220"));
    for cmd in [
        "EHLO client.test".to_owned(),
        "MAIL FROM:<sender@shop.test>".to_owned(),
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
    w.write_all(b"QUIT\r\n").await.unwrap();
    let mut rest = Vec::new();
    let _ = r.read_to_end(&mut rest).await;
    done
}

async fn wait_for_port(port: u16) {
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing listening on {port}");
}

async fn wait_until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting until {what}");
}

/// Keys, an LMTP sink and free ports, shared by both sides' configs.
struct World {
    dir: tempfile::TempDir,
    recipient: String,
    smtp: u16,
    link: u16,
    relay_key: PublicKey,
    drain_key: PublicKey,
    sink: std::net::SocketAddr,
    sink_reply: Arc<Mutex<&'static str>>,
    delivered: mpsc::UnboundedReceiver<(String, String)>,
    stop: watch::Sender<bool>,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let kp = hopmail_core::seal::generate();
        std::fs::write(
            dir.path().join("drain.key"),
            format!("{}\n", kp.identity.expose_secret()),
        )
        .unwrap();
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let (tx, delivered) = mpsc::unbounded_channel();
        let sink_reply = Arc::new(Mutex::new("250 2.0.0 delivered"));
        tokio::spawn(lmtp_sink(sink, Arc::clone(&sink_reply), tx));
        let (stop, _) = watch::channel(false);
        let relay_key = link_key(&dir.path().join("relay-link.key"));
        let drain_key = link_key(&dir.path().join("drain-link.key"));
        Self {
            dir,
            recipient: kp.recipient,
            smtp: free_port(),
            link: free_udp_port(),
            relay_key,
            drain_key,
            sink: sink_addr,
            sink_reply,
            delivered,
            stop,
        }
    }

    fn p(&self, f: &str) -> PathBuf {
        self.dir.path().join(f)
    }

    /// The relay's config; `extra` goes into `[relay.link]`.
    fn relay(&self, extra: &str) -> RelayConfig {
        let dkey = format!("{}.dkey", self.p("data").display());
        if !std::path::Path::new(&dkey).exists() {
            std::fs::write(
                &dkey,
                hopmail_core::hash::HashKey::generate().to_hex().as_str(),
            )
            .unwrap();
        }
        let toml = format!(
            r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{data}"
directory_key_file = "{data}.dkey"
default_target = "me@mail.internal"
seal = {{ recipients = ["{rcpt}"] }}
limits = {{ banner_delay = "0s" }}

[relay.link]
listen = "127.0.0.1:{link}"
key = "{key}"
drain_key = "{drain}"
{extra}
"#,
            smtp = self.smtp,
            data = self.p("data").display(),
            rcpt = self.recipient,
            link = self.link,
            key = self.p("relay-link.key").display(),
            drain = self.drain_key,
        );
        RelayFile::parse(&toml).unwrap().relay
    }

    /// The drain's config, connecting with the link key in `key`.
    fn drain(&self, key: &str) -> DrainConfig {
        let toml = format!(
            r#"
[drain]
data_dir = "{data}"
retry_interval = "300ms"
identities = ["{id}"]
expect_stanzas = 1
deliver = {{ lmtp = "{sink}", timeout = "5s" }}

[drain.link]
relay = "127.0.0.1:{link}"
key = "{key}"
relay_key = "{relay}"
"#,
            data = self.p("drain-data").display(),
            id = self.p("drain.key").display(),
            sink = self.sink,
            link = self.link,
            key = self.p(key).display(),
            relay = self.relay_key,
        );
        DrainFile::parse(&toml).unwrap().drain
    }

    /// Starts the relay with an `enabled` alias `shop@example.org`.
    async fn start_relay(&self, q: RelayConfig) -> Spool {
        let mut reg = prometheus_client::registry::Registry::default();
        let parts = hopmail_relay::run::open(&q, &mut reg).unwrap();
        let user = User {
            id: "local:me".into(),
            name: "me".into(),
            sealed_target: None,
            account_public: None,
            admin: true,
            created_at: 0,
        };
        parts.aliases.ensure_user(user).await.unwrap();
        let alias = NewAlias {
            email: Some("shop@example.org".into()),
            state: Some(AliasState::Enabled),
            // Its own target, so it travels sealed to the drain (not `default_target`).
            target: Some("shop-box@mail.internal".into()),
            note: Note {
                for_domain: Some("shop.example".into()),
                tag: Some("shopping".into()),
                ..Note::default()
            },
            ..NewAlias::default()
        };
        parts.aliases.create("local:me", alias).await.unwrap();
        let spool = parts.spool.clone();
        let deps = hopmail_relay::run::Deps {
            verify: Arc::new(hopmail_relay::auth::Offline::default()),
        };
        tokio::spawn(hopmail_relay::run::run(
            parts,
            deps,
            reg,
            None,
            self.stop.subscribe(),
        ));
        wait_for_port(self.smtp).await;
        spool
    }

    fn start_drain(&self, d: DrainConfig) -> (Custody, DrainMetrics) {
        let mut reg = prometheus_client::registry::Registry::default();
        let prepared = hopmail_drain::run::prepare(&d, &mut reg).unwrap();
        let out = (prepared.custody.clone(), prepared.metrics.clone());
        tokio::spawn(hopmail_drain::run::run(
            d,
            prepared,
            reg,
            None,
            self.stop.subscribe(),
        ));
        out
    }

    async fn delivered(&mut self) -> (String, String) {
        tokio::time::timeout(Duration::from_secs(15), self.delivered.recv())
            .await
            .expect("delivered within 15s")
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handoff_over_the_link() {
    let mut w = World::new().await;
    let spool = w.start_relay(w.relay("")).await;

    let reply = send(
        w.smtp,
        "shop@example.org",
        "Subject: hi\r\n\r\n..leading dot\r\nbody",
    )
    .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(spool.usage().messages, 1, "spooled before the drain runs");

    let (custody, metrics) = w.start_drain(w.drain("drain-link.key"));
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "shop-box@mail.internal");
    assert!(msg.starts_with("Received: from client.test"), "{msg}");
    assert!(
        msg.contains("X-Hopmail-Original-To: shop@example.org\r\n"),
        "{msg}"
    );
    assert!(msg.contains("X-Hopmail-Id: "), "{msg}");
    assert!(
        msg.contains("X-Hopmail-Alias-For: shop.example\r\n"),
        "{msg}"
    );
    assert!(msg.contains("X-Hopmail-Tag: shopping\r\n"), "{msg}");
    assert!(
        msg.contains("Subject: hi\r\n\r\n.leading dot\r\nbody"),
        "{msg}"
    );
    wait_until("the spool is empty", || spool.usage().messages == 0).await;

    // With the link up, a new message is handed over before the 250, and never spooled.
    let reply = send(w.smtp, "shop@example.org", "Subject: next\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(spool.usage().messages, 0, "not spooled");
    let spooled = std::fs::read_dir(w.p("data/spool"))
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name() != "tmp")
        .count();
    assert_eq!(spooled, 0, "no spool file");
    assert_eq!(
        std::fs::read_dir(w.p("data/spool/tmp")).unwrap().count(),
        0,
        "no draft file"
    );
    let (_, msg) = w.delivered().await;
    assert!(msg.contains("Subject: next"), "{msg}");
    wait_until("the spool is empty", || spool.usage().messages == 0).await;
    assert!(w.delivered.try_recv().is_err(), "each delivered once");

    // The relay sent its ledger status on connecting, and nothing was missing.
    wait_until("the drain recorded a status", || {
        custody.ledger_baseline().unwrap().is_some()
    })
    .await;
    let mut text = String::new();
    let mut reg = prometheus_client::registry::Registry::default();
    reg.register("gaps", "", metrics.ledger_gaps.clone());
    prometheus_client::encoding::text::encode(&mut text, &reg).unwrap();
    assert!(!text.contains("class="), "no gaps: {text}");
    w.stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_drain_keeps_it_while_downstream_defers() {
    let mut w = World::new().await;
    *w.sink_reply.lock().unwrap() = "451 4.3.0 try later";
    let spool = w.start_relay(w.relay("")).await;
    let _ = w.start_drain(w.drain("drain-link.key"));
    let reply = send(w.smtp, "shop@example.org", "Subject: later\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    // The drain takes custody at once, and the relay's copy goes.
    wait_until("the relay's spool is empty", || spool.usage().messages == 0).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        w.delivered.try_recv().is_err(),
        "not delivered while deferred"
    );
    assert_eq!(custody(&w), 1, "in the drain's custody");

    *w.sink_reply.lock().unwrap() = "250 2.0.0 delivered";
    let (_, msg) = w.delivered().await;
    assert!(msg.contains("Subject: later"), "{msg}");
    wait_until("custody is empty", || custody(&w) == 0).await;
    w.stop.send(true).unwrap();
}

/// Sealed files in the drain's custody.
fn custody(w: &World) -> usize {
    std::fs::read_dir(w.p("drain-data/custody"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "hop")
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drain_with_another_key_gets_nothing() {
    let mut w = World::new().await;
    let spool = w.start_relay(w.relay("")).await;
    let reply = send(w.smtp, "shop@example.org", "Subject: mine\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");

    link_key(&w.p("impostor.key"));
    let _ = w.start_drain(w.drain("impostor.key"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(w.delivered.try_recv().is_err(), "nothing delivered");
    assert_eq!(spool.usage().messages, 1, "still spooled");
    w.stop.send(true).unwrap();
}

/// The drain prepends its headers and changes nothing else: what the sender sent (dot-unstuffed)
/// is what the mail server gets, byte for byte, so DKIM and S/MIME signatures still verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_message_arrives_byte_for_byte() {
    let mut w = World::new().await;
    let _spool = w.start_relay(w.relay("")).await;
    let _ = w.start_drain(w.drain("drain-link.key"));
    let long = "x".repeat(996);
    let original = format!(
        "DKIM-Signature: v=1; a=rsa-sha256; d=shop.test; s=s1;\r\n\tbh=AAAA; b=BBBB\r\n\
         Subject: =?UTF-8?Q?calf=C3=A9?= \r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Transfer-Encoding: 8bit\r\n\
         \r\n\
         café, naïve, 日本語, emoji 📬\r\n\
         trailing spaces   \r\n\
         \ttab first\r\n\
         .a line that starts with a dot\r\n\
         ..two dots\r\n\
         {long}\r\n\
         \r\n\
         \r\n\
         last line"
    );
    // On the wire, lines starting with a dot get another.
    let stuffed = original
        .split("\r\n")
        .map(|l| {
            if l.starts_with('.') {
                format!(".{l}")
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n");
    let reply = send(w.smtp, "shop@example.org", &stuffed).await;
    assert!(reply.starts_with("250"), "{reply}");
    let (_, msg) = w.delivered().await;
    let expected = format!("{original}\r\n");
    assert!(
        msg.ends_with(&expected),
        "the message changed in transit:\n{msg}"
    );
    let added = &msg[..msg.len() - expected.len()];
    assert!(
        added
            .lines()
            .all(|l| l.starts_with(|c: char| c.is_ascii_uppercase() || c == '\t')),
        "only headers are prepended: {added}"
    );
    w.stop.send(true).unwrap();
}
