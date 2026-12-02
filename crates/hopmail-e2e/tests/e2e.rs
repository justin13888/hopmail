//! The whole path in one process: SMTP into the queue, sealed, handed to a drain over mutual TLS,
//! opened, and delivered to an LMTP sink. One test per handoff: pull, push, proxy, and
//! proxy-then-queue.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::config::{DrainConfig, DrainFile, RelayConfig, RelayFile};
use hopmail_core::secret::ExposeSecret as _;
use hopmail_relay::aliases::NewAlias;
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

/// A CA, a server certificate for 127.0.0.1, and a client certificate, as files in `dir`.
fn pki(dir: &Path) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.distinguished_name
        .push(DnType::CommonName, "hopmail test CA");
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca, ca_key);
    std::fs::write(dir.join("ca.crt"), ca_cert.pem()).unwrap();
    for (name, san) in [("server", "127.0.0.1"), ("client", "peer")] {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).unwrap();
        std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
    }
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

/// Keys, certificates, an LMTP sink and free ports, shared by both roles' configs.
struct World {
    dir: tempfile::TempDir,
    recipient: String,
    smtp: u16,
    link: u16,
    sink: std::net::SocketAddr,
    sink_reply: Arc<Mutex<&'static str>>,
    delivered: mpsc::UnboundedReceiver<(String, String)>,
    stop: watch::Sender<bool>,
}

impl World {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        pki(dir.path());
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
        Self {
            dir,
            recipient: kp.recipient,
            smtp: free_port(),
            link: free_port(),
            sink: sink_addr,
            sink_reply,
            delivered,
            stop,
        }
    }

    fn p(&self, f: &str) -> PathBuf {
        self.dir.path().join(f)
    }

    /// The queue's config; `extra` goes into `[relay]`.
    fn queue(&self, extra: &str) -> RelayConfig {
        let toml = format!(
            r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{data}"
default_target = "me@mail.internal"
seal = {{ recipients = ["{rcpt}"] }}
{extra}
"#,
            smtp = self.smtp,
            data = self.p("data").display(),
            rcpt = self.recipient,
        );
        RelayFile::parse(&toml).unwrap().relay
    }

    /// `[relay.push]`, posting to the drain's push listener.
    fn push_target(&self) -> String {
        format!(
            r#"push = {{ url = "https://127.0.0.1:{link}", ca = "{ca}", cert = "{cert}", key = "{key}", timeout = "5s", retry_interval = "200ms" }}"#,
            link = self.link,
            ca = self.p("ca.crt").display(),
            cert = self.p("client.crt").display(),
            key = self.p("client.key").display(),
        )
    }

    /// The drain's config, presenting certificate `cert` (`client` to pull, `server` to be
    /// pushed to); `extra` goes into `[drain]`.
    fn drain(&self, cert: &str, extra: &str) -> DrainConfig {
        let toml = format!(
            r#"
[drain]
cert = "{cert}"
key = "{key}"
identities = ["{id}"]
expect_stanzas = 1
deliver = {{ lmtp = "{sink}", timeout = "5s" }}
{extra}
"#,
            cert = self.p(&format!("{cert}.crt")).display(),
            key = self.p(&format!("{cert}.key")).display(),
            id = self.p("drain.key").display(),
            sink = self.sink,
        );
        DrainFile::parse(&toml).unwrap().drain
    }

    /// Starts the queue with an `enabled` alias `shop@example.org`.
    async fn start_queue(&self, q: RelayConfig) -> Spool {
        let mut reg = prometheus_client::registry::Registry::default();
        let parts = hopmail_relay::run::open(&q, &mut reg).unwrap();
        let user = User {
            id: "local:me".into(),
            name: "me".into(),
            target: None,
            admin: true,
            created_at: 0,
        };
        parts.aliases.ensure_user(user).await.unwrap();
        let alias = NewAlias {
            email: Some("shop@example.org".into()),
            state: Some(AliasState::Enabled),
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

    fn start_drain(&self, d: DrainConfig) {
        let mut reg = prometheus_client::registry::Registry::default();
        let (proc, metrics) = hopmail_drain::run::prepare(&d, &mut reg).unwrap();
        tokio::spawn(hopmail_drain::run::run(
            d,
            proc,
            metrics,
            reg,
            None,
            self.stop.subscribe(),
        ));
    }

    async fn delivered(&mut self) -> (String, String) {
        tokio::time::timeout(Duration::from_secs(15), self.delivered.recv())
            .await
            .expect("delivered within 15s")
            .unwrap()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pull() {
    let mut w = World::new().await;
    let drain_api = format!(
        r#"drain_api = {{ listen = "127.0.0.1:{link}", cert = "{cert}", key = "{key}", client_ca = "{ca}", lease_ttl = "1m" }}"#,
        link = w.link,
        cert = w.p("server.crt").display(),
        key = w.p("server.key").display(),
        ca = w.p("ca.crt").display(),
    );
    let spool = w.start_queue(w.queue(&drain_api)).await;

    let reply = send(
        w.smtp,
        "shop@example.org",
        "Subject: hi\r\n\r\n..leading dot\r\nbody",
    )
    .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(spool.usage().messages, 1, "queued before the drain runs");

    let pull = format!(
        "transport = \"pull\"\nqueue = \"https://127.0.0.1:{}\"\nqueue_ca = \"{}\"\npoll_interval = \"100ms\"",
        w.link,
        w.p("ca.crt").display()
    );
    w.start_drain(w.drain("client", &pull));
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "me@mail.internal");
    assert!(msg.starts_with("Received: from client.test"), "{msg}");
    assert!(
        msg.contains("X-Hopmail-Original-To: shop@example.org\r\n"),
        "{msg}"
    );
    assert!(msg.contains("X-Hopmail-Id: "), "{msg}");
    assert!(
        msg.contains("Subject: hi\r\n\r\n.leading dot\r\nbody"),
        "{msg}"
    );
    wait_until("the spool is empty", || spool.usage().messages == 0).await;
    assert!(w.delivered.try_recv().is_err(), "delivered once");
    w.stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_relays_downstream_replies() {
    let mut w = World::new().await;
    let spool = w
        .start_queue(w.queue(&format!("mode = \"proxy\"\n{}", w.push_target())))
        .await;
    let push = format!(
        "transport = \"push\"\npush_listen = \"127.0.0.1:{}\"\npush_client_ca = \"{}\"",
        w.link,
        w.p("ca.crt").display()
    );
    w.start_drain(w.drain("server", &push));
    wait_for_port(w.link).await;

    let reply = send(w.smtp, "shop@example.org", "Subject: live\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    let (_, msg) = w.delivered().await;
    assert!(msg.contains("Subject: live"), "{msg}");

    // Downstream's refusal reaches the sender, and nothing stays behind.
    *w.sink_reply.lock().unwrap() = "552 5.2.2 mailbox full";
    let reply = send(w.smtp, "shop@example.org", "Subject: refused\r\n\r\nbody").await;
    assert!(reply.starts_with("552"), "{reply}");
    assert_eq!(spool.usage().messages, 0);
    w.stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxy_then_queue_falls_back_and_pushes_later() {
    let mut w = World::new().await;
    let q = w.queue(&format!(
        "mode = \"proxy-then-queue\"\ntransport = \"push\"\n{}",
        w.push_target()
    ));
    let spool = w.start_queue(q).await;

    // No drain yet: the message is queued instead of refused.
    let reply = send(w.smtp, "shop@example.org", "Subject: later\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(spool.usage().messages, 1);

    // Once the drain is up, the push loop delivers it and the queue deletes it.
    let push = format!(
        "transport = \"push\"\npush_listen = \"127.0.0.1:{}\"\npush_client_ca = \"{}\"",
        w.link,
        w.p("ca.crt").display()
    );
    w.start_drain(w.drain("server", &push));
    let (_, msg) = w.delivered().await;
    assert!(msg.contains("Subject: later"), "{msg}");
    wait_until("the spool is empty", || spool.usage().messages == 0).await;
    w.stop.send(true).unwrap();
}
