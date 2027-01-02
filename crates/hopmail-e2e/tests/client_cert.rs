//! The drain and a mail server that takes mail only from a client certificate, over STARTTLS or
//! TLS from the first byte, and only if the key is exchanged with the post-quantum hybrid.

#![allow(clippy::unwrap_used, reason = "test code")]

mod edge;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use hopmail_core::config::{Deliver, DrainFile};
use hopmail_core::telemetry::kind;
use hopmail_core::units::Span;
use hopmail_drain::deliver::{Downstream, Outcome};
use hopmail_e2e::harness::{lmtp_tls_sink, send, wait_until};
use rcgen::{CertificateParams, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const DAY: Duration = Duration::from_hours(24);

/// The two ways into TLS, as in `drain.deliver`.
const STARTTLS: &str = r#"starttls = "require""#;
const AT_ONCE: &str = "tls = true";

struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cert: rcgen::Certificate,
}

impl Ca {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        Self {
            issuer: Issuer::new(params, key),
            cert,
        }
    }

    /// A certificate for `name` that began 30 days ago and ends in `days`, and its key.
    fn sign(&self, name: &str, days: u32) -> (rcgen::Certificate, KeyPair) {
        let mut params = CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.not_before = (SystemTime::now() - DAY * 30).into();
        params.not_after = (SystemTime::now() + DAY * days).into();
        let key = KeyPair::generate().unwrap();
        (params.signed_by(&key, &self.issuer).unwrap(), key)
    }

    /// The same, in `cert.pem` and `key.pem` in `dir`.
    fn write(&self, dir: &Path, name: &str, days: u32) -> CertificateDer<'static> {
        let (cert, key) = self.sign(name, days);
        std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), key.serialize_pem()).unwrap();
        cert.der().clone()
    }

    /// TLS for a server called `name` that wants a client certificate from this CA.
    fn server(&self, name: &str, version: &'static SupportedProtocolVersion) -> ServerConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.cert.der().clone()).unwrap();
        let provider = hopmail_core::tls::provider();
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .unwrap();
        let (cert, key) = self.sign(name, 90);
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_client_cert_verifier(clients)
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap()
    }
}

/// A mail server on loopback, the certificates it was shown and the mail it took.
struct Server {
    addr: SocketAddr,
    peers: mpsc::UnboundedReceiver<CertificateDer<'static>>,
    mail: mpsc::UnboundedReceiver<(String, String)>,
}

impl Server {
    /// One that begins TLS the way `how` says.
    async fn start(tls: ServerConfig, how: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shown, peers) = mpsc::unbounded_channel();
        let (took, mail) = mpsc::unbounded_channel();
        let reply = Arc::new(Mutex::new("250 2.0.0 delivered"));
        let tls = Arc::new(tls).into();
        let at_once = how == AT_ONCE;
        tokio::spawn(lmtp_tls_sink(listener, tls, at_once, shown, reply, took));
        Self { addr, peers, mail }
    }

    /// The subject line of the next message, and the certificate it came with.
    async fn next(&mut self) -> (String, CertificateDer<'static>) {
        let (_, mail) = tokio::time::timeout(Duration::from_secs(15), self.mail.recv())
            .await
            .expect("delivered within 15s")
            .unwrap();
        let subject = mail.lines().find(|l| l.starts_with("Subject:")).unwrap();
        (subject.to_owned(), self.peers.recv().await.unwrap())
    }
}

/// `drain.deliver` for the server at `port`, with TLS as `how` says and the files in `dir`.
fn deliver(dir: &Path, port: u16, how: &str) -> String {
    let dir = dir.display();
    format!(
        r#"{{ lmtp = "localhost:{port}", timeout = "5s", {how}, ca = "{dir}/ca.pem", cert = "{dir}/cert.pem", key = "{dir}/key.pem" }}"#
    )
}

/// From the relay to a server that wants a certificate, which is renewed on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_goes_out_with_the_certificate_in_the_files() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), Ca::new());
    std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
    let first = ca.write(dir.path(), "mx.example.org", 90);
    let tls = ca.server("localhost", &rustls::version::TLS13);
    let mut server = Server::start(tls, STARTTLS).await;

    let deliver = deliver(dir.path(), server.addr.port(), STARTTLS);
    let (smtp, metrics, stop) =
        edge::start(dir.path(), "mx.example.org", "me@mail.internal", &deliver).await;
    let warned = || {
        let labels = vec![("kind", kind::CERTIFICATE.to_owned())];
        metrics.errors.get_or_create(&labels).get()
    };

    let sent = send(smtp, "shop@example.org", "Subject: one\r\n\r\nbody").await;
    assert!(sent.starts_with("250"), "{sent}");
    assert_eq!(server.next().await, ("Subject: one".to_owned(), first));
    assert_eq!(warned(), 0);

    // The next one ends soon, which is told as soon as it's in use.
    let second = ca.write(dir.path(), "mx.example.org", 5);
    let hangup = std::process::Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status();
    assert!(hangup.unwrap().success());
    wait_until("the renewed certificate is in use", || warned() == 1).await;
    let sent = send(smtp, "shop@example.org", "Subject: two\r\n\r\nbody").await;
    assert!(sent.starts_with("250"), "{sent}");
    assert_eq!(server.next().await, ("Subject: two".to_owned(), second));
    stop.send(true).unwrap();
}

/// Whoever isn't the configured server, or doesn't want this client, gets no mail, and it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_waits_unless_both_sides_know_each_other_over_tls_1_3() {
    for how in [STARTTLS, AT_ONCE] {
        waits_unless_both_sides_know_each_other(how).await;
    }
}

async fn waits_unless_both_sides_know_each_other(how: &str) {
    let (ca, other) = (Ca::new(), Ca::new());
    let v13 = &rustls::version::TLS13;
    for (what, tls, client, with_cert, fine) in [
        (
            "as it should be",
            ca.server("localhost", v13),
            &ca,
            true,
            true,
        ),
        (
            "another server's name",
            ca.server("mail.test", v13),
            &ca,
            true,
            false,
        ),
        (
            "an older TLS",
            ca.server("localhost", &rustls::version::TLS12),
            &ca,
            true,
            false,
        ),
        (
            "another CA's client",
            ca.server("localhost", v13),
            &other,
            true,
            false,
        ),
        (
            "no certificate",
            ca.server("localhost", v13),
            &ca,
            false,
            false,
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
        client.write(dir.path(), "mx.example.org", 90);
        let mut server = Server::start(tls, how).await;
        let text = format!("deliver = {}", deliver(dir.path(), server.addr.port(), how));
        let mut config = config(&text);
        if !with_cert {
            (config.cert, config.key) = (None, None);
        }
        let outcome = Downstream::new(&config)
            .unwrap()
            .deliver(
                "a@shop.test",
                "me@mail.internal",
                b"",
                b"Subject: t\r\n\r\nhi\r\n",
            )
            .await;
        assert_eq!(
            matches!(outcome, Outcome::Delivered(_)),
            fine,
            "{how}, {what}: {outcome:?}"
        );
        assert_eq!(
            matches!(outcome, Outcome::TempFail(_)),
            !fine,
            "{how}, {what}: {outcome:?}"
        );
        // Without a greeting it says nothing about the message, so it never counts against it.
        assert_eq!(
            outcome.reply().unreached(),
            !fine && how == AT_ONCE,
            "{how}, {what}: {outcome:?}"
        );
        assert_eq!(server.mail.try_recv().is_ok(), fine, "{how}, {what}");
    }
}

/// The handshake may take `timeout`, as the greeting may, and not the whole attempt's four times that.
#[tokio::test]
async fn a_server_that_never_shakes_hands_is_given_up_after_the_timeout() {
    let (dir, ca) = (tempfile::tempdir().unwrap(), Ca::new());
    std::fs::write(dir.path().join("ca.pem"), ca.cert.pem()).unwrap();
    ca.write(dir.path(), "mx.example.org", 90);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = config(&format!("deliver = {}", deliver(dir.path(), port, AT_ONCE)));
    let timeout = Duration::from_secs(2);
    config.timeout = Span(timeout);
    let downstream = Downstream::new(&config).unwrap();
    let start = Instant::now();
    let attempt = downstream.deliver("a@shop.test", "me@mail.internal", b"", b"\r\nhi\r\n");
    // The connection stays open, and nothing is ever said on it.
    let (outcome, _silent) = tokio::join!(attempt, listener.accept());
    let took = start.elapsed();
    assert!(
        matches!(&outcome, Outcome::TempFail(reply) if reply.unreached()),
        "{outcome:?}"
    );
    assert!(took >= timeout && took < timeout * 3, "{took:?}");
}

/// `deliver` out of a drain's config that has nothing else of note.
fn config(deliver: &str) -> Deliver {
    let example = include_str!("../../../examples/drain.toml");
    let text: Vec<_> = example
        .lines()
        .map(|l| {
            if l.starts_with("deliver = ") {
                deliver
            } else {
                l
            }
        })
        .collect();
    DrainFile::parse(&text.join("\n")).unwrap().drain.deliver
}
