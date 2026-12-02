//! The whole path in one process: SMTP into the queue, sealed to disk, leased over mutual TLS by
//! a pull drain, opened, delivered to an LMTP sink, acked, and deleted from the spool.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use hopmail_core::config::Config;
use hopmail_queue::aliases::NewAlias;
use hopmail_queue::model::{AliasState, User};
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
    for (name, san) in [("server", "127.0.0.1"), ("client", "drain")] {
        let key = KeyPair::generate().unwrap();
        let params = CertificateParams::new(vec![san.to_owned()]).unwrap();
        let cert = params.signed_by(&key, &issuer).unwrap();
        std::fs::write(dir.join(format!("{name}.crt")), cert.pem()).unwrap();
        std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
    }
}

/// Accepts LMTP sessions and sends each delivered message (and its recipient) to `tx`.
async fn lmtp_sink(listener: TcpListener, tx: mpsc::UnboundedSender<(String, String)>) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        let tx = tx.clone();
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
                    w.write_all(b"250 2.0.0 delivered\r\n").await.unwrap();
                    tx.send((rcpt.clone(), msg)).unwrap();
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

/// One SMTP transaction; `body` must already be dot-stuffed.
async fn send(port: u16, from: &str, to: &str, body: &str) -> String {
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
    w.write_all(b"QUIT\r\n").await.unwrap();
    let mut rest = Vec::new();
    let _ = r.read_to_end(&mut rest).await;
    done
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn smtp_to_lmtp_over_pull() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    pki(d);
    let kp = hopmail_core::seal::generate();
    std::fs::write(d.join("drain.key"), format!("{}\n", kp.identity)).unwrap();
    let (smtp, api) = (free_port(), free_port());
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(lmtp_sink(sink, tx));

    let p = |f: &str| d.join(f).display().to_string();
    let toml = format!(
        r#"
[log]
level = "debug"
format = "pretty"

[queue]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{data}"
default_target = "me@mail.internal"
[queue.seal]
recipients = ["{rcpt}"]
[queue.auth]
resolver = "system"
enforce_dmarc_reject = true
[queue.drain_api]
listen = "127.0.0.1:{api}"
cert = "{scrt}"
key = "{skey}"
client_ca = "{ca}"
lease_ttl = "1m"

[drain]
transport = "pull"
queue = "https://127.0.0.1:{api}"
queue_ca = "{ca}"
cert = "{ccrt}"
key = "{ckey}"
identities = ["{id}"]
expect_stanzas = 1
poll_interval = "100ms"
deliver = {{ lmtp = "{sink_addr}" }}
"#,
        data = p("data"),
        rcpt = kp.recipient,
        scrt = p("server.crt"),
        skey = p("server.key"),
        ca = p("ca.crt"),
        ccrt = p("client.crt"),
        ckey = p("client.key"),
        id = p("drain.key"),
    );
    let cfg = Config::parse(&toml).unwrap();
    let (q, dc) = (cfg.queue.unwrap(), cfg.drain.unwrap());
    let (stop_tx, stop) = watch::channel(false);

    let mut reg = prometheus_client::registry::Registry::default();
    let parts = hopmail_queue::run::open(&q, &mut reg).unwrap();
    let user = User {
        id: "local:me".into(),
        name: "me".into(),
        target: None,
        admin: true,
        created_at: 0,
    };
    parts.aliases.ensure_user(user).await.unwrap();
    let alias = parts
        .aliases
        .create(
            "local:me",
            NewAlias {
                email: Some("shop@example.org".into()),
                state: Some(AliasState::Enabled),
                ..NewAlias::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(alias.email, "shop@example.org");
    let spool = parts.spool.clone();
    let deps = hopmail_queue::run::Deps {
        verify: Arc::new(hopmail_queue::auth::Offline::default()),
    };
    let queue = tokio::spawn(hopmail_queue::run::run(
        parts,
        deps,
        reg,
        None,
        stop.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let reply = send(
        smtp,
        "sender@shop.test",
        "shop@example.org",
        "Subject: hi\r\n\r\n..leading dot\r\nbody",
    )
    .await;
    assert!(reply.starts_with("250"), "{reply}");
    assert_eq!(spool.usage().messages, 1, "queued before the drain runs");

    let mut dreg = prometheus_client::registry::Registry::default();
    let (proc, metrics) = hopmail_drain::run::prepare(&dc, &mut dreg).unwrap();
    let drain = tokio::spawn(hopmail_drain::run::run(
        dc,
        proc,
        metrics,
        dreg,
        None,
        stop.clone(),
    ));

    let (to, msg) = tokio::time::timeout(Duration::from_secs(15), rx.recv())
        .await
        .expect("delivered within 15s")
        .unwrap();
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

    // The ack follows the 250 closely; wait for the spool to empty.
    for _ in 0..50 {
        if spool.usage().messages == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(spool.usage().messages, 0, "acked and deleted");
    assert!(rx.try_recv().is_err(), "delivered once");

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), queue)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), drain)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
