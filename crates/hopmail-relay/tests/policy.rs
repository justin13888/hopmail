//! The queue's SMTP policy, driven over TCP against a running queue with fake authentication.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::sync::Arc;
use std::time::Duration;

use hopmail_relay::aliases::NewAlias;
use hopmail_relay::auth::{Offline, Spf};
use hopmail_relay::model::{AliasState, User};
use hopmail_relay::spool::Spool;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::watch;

struct Queue {
    port: u16,
    spool: Spool,
    /// The key recipients are hashed with in logs.
    hash: hopmail_core::hash::HashKey,
    metrics: hopmail_relay::metrics::RelayMetrics,
    /// `shop@example.org`'s alias id.
    shop_id: String,
    _stop: watch::Sender<bool>,
    dir: tempfile::TempDir,
}

/// `limits` is a `[relay.limits]` section, or empty; the banner delay is off unless it sets one.
async fn start(limits: &str, verify: impl hopmail_relay::auth::Verify) -> Queue {
    let limits = if limits.contains("banner_delay") {
        limits.to_owned()
    } else if limits.contains("[relay.limits]") {
        limits.replace("[relay.limits]", "[relay.limits]\nbanner_delay = \"0s\"")
    } else {
        "[relay.limits]\nbanner_delay = \"0s\"".to_owned()
    };
    let dir = tempfile::tempdir().unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dkey = format!("{}.dkey", dir.path().join("data").display());
    std::fs::write(
        &dkey,
        hopmail_core::hash::HashKey::generate().to_hex().as_str(),
    )
    .unwrap();
    let toml = format!(
        r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{port}"
data_dir = "{data}"
directory_key_file = "{data}.dkey"
default_target = "me@mail.internal"
seal = {{ none = true }}
link = {{ listen = "127.0.0.1:0", key = "{key}", drain_key = "{drain}" }}
{limits}
[[relay.class]]
name = "duck"
kind = "handoff"
require = {{ spf_domain = "duck.com", dkim_domain = "duck.com" }}
[[relay.class]]
name = "fwd"
kind = "handoff"
require = {{ spf_domain = "fwd.example" }}
"#,
        data = dir.path().join("data").display(),
        key = dir.path().join("link.key").display(),
        drain = hopmail_core::link::LinkKey::create(&dir.path().join("drain-link.key"))
            .unwrap()
            .0
            .public(),
    );
    hopmail_core::link::LinkKey::create(&dir.path().join("link.key")).unwrap();
    let q = hopmail_core::config::RelayFile::parse(&toml).unwrap().relay;
    let mut reg = prometheus_client::registry::Registry::default();
    let parts = hopmail_relay::run::open(&q, &mut reg).unwrap();
    let hash = hopmail_relay::run::load_hash_key(&q.data_dir).unwrap();
    let user = User {
        id: "local:me".into(),
        name: "me".into(),
        sealed_target: None,
        account_public: None,
        admin: false,
        chosen_alias_limit: 10,
        created_at: 0,
    };
    parts.aliases.ensure_user(user).await.unwrap();
    let mut shop_id = String::new();
    for (email, class) in [
        ("shop@example.org", None),
        ("sh\u{f6}p@example.org", None),
        ("duck@example.org", Some("duck")),
        ("fwd@example.org", Some("fwd")),
    ] {
        let req = NewAlias {
            email: Some(email.into()),
            class: class.map(Into::into),
            state: Some(AliasState::Enabled),
            ..NewAlias::default()
        };
        let a = parts.aliases.create("local:me", req).await.unwrap();
        if email == "shop@example.org" {
            shop_id = a.id;
        }
    }
    let spool = parts.spool.clone();
    let metrics = parts.metrics.clone();
    let (stop_tx, stop) = watch::channel(false);
    let deps = hopmail_relay::run::Deps {
        verify: Arc::new(verify),
    };
    tokio::spawn(hopmail_relay::run::run(parts, deps, reg, None, stop));
    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Queue {
        port,
        spool,
        hash,
        metrics,
        shop_id,
        _stop: stop_tx,
        dir,
    }
}

struct Client {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl Client {
    async fn connect(q: &Queue) -> Self {
        let (r, w) = TcpStream::connect(("127.0.0.1", q.port))
            .await
            .unwrap()
            .into_split();
        let mut c = Self {
            r: BufReader::new(r),
            w,
        };
        assert!(c.reply().await.starts_with("220"));
        assert!(c.cmd("EHLO client.test").await.starts_with("250"));
        c
    }

    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            self.r.read_line(&mut line).await.unwrap();
            all.push_str(&line);
            if line.len() < 4 || line.as_bytes()[3] == b' ' {
                return all;
            }
        }
    }

    async fn cmd(&mut self, line: &str) -> String {
        self.w
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .unwrap();
        self.reply().await
    }

    /// MAIL, RCPT, DATA and `raw` (sent as is, then the terminator). Returns the first refusal,
    /// or the reply to the message. Resets after a refusal so the session can go on.
    async fn send(&mut self, from: &str, to: &str, raw: &[u8]) -> String {
        let r = self.cmd(&format!("MAIL FROM:<{from}>")).await;
        if !r.starts_with("250") {
            return r;
        }
        let r = self.cmd(&format!("RCPT TO:<{to}>")).await;
        if !r.starts_with("250") {
            self.cmd("RSET").await;
            return r;
        }
        assert!(self.cmd("DATA").await.starts_with("354"));
        self.w.write_all(raw).await.unwrap();
        self.w.write_all(b"\r\n.\r\n").await.unwrap();
        self.reply().await
    }
}

const MSG: &[u8] = b"From: a@shop.test\r\nSubject: t\r\n\r\nhello";

#[tokio::test]
async fn accepts_and_spools() {
    let logs = Logs::capture();
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("250 2.0.0"), "{r}");
    assert_eq!(q.spool.usage().messages, 1);
    assert_eq!(
        q.spool.pending(&q.shop_id),
        1,
        "pending until the drain acks"
    );

    // Each step is at info under the message's id: end of DATA, why it wasn't handed over (no
    // drain is connected), and the spooling.
    let id = r.trim().rsplit(' ').next().unwrap();
    let end = logs.with_message("end of DATA");
    assert_eq!(end.len(), 1, "{end:?}");
    assert_eq!(end[0]["level"], "INFO");
    assert_eq!(end[0]["msg"], id);
    assert_eq!(end[0]["rcpts"], 1);
    let spill = logs.with_message("not handed over; spilling to the spool");
    assert_eq!(spill.len(), 1, "{spill:?}");
    assert_eq!(spill[0]["level"], "INFO");
    assert_eq!(spill[0]["reason"], "link_down");
    assert_eq!(spill[0]["span"]["msg"], id);
    let spooled = logs.with_message("spooled");
    assert_eq!(spooled[0]["span"]["msg"], id);
}

#[tokio::test]
async fn sessions_are_counted_once_at_their_first_accepted_mail() {
    let q = start("", Offline::default()).await;
    let plaintext = || {
        let labels = vec![("tls", "none".to_owned()), ("group", "none".to_owned())];
        q.metrics.sessions.get(&labels).map_or(0, |c| c.get())
    };

    // A session that never gets as far as an accepted MAIL isn't counted.
    let mut c = Client::connect(&q).await;
    assert!(c.cmd("RCPT TO:<shop@example.org>").await.starts_with("503"));
    assert!(c.cmd("QUIT").await.starts_with("221"));
    assert_eq!(plaintext(), 0);

    // One that sends two messages counts once.
    let mut c = Client::connect(&q).await;
    assert!(
        c.send("a@shop.test", "shop@example.org", MSG)
            .await
            .starts_with("250")
    );
    assert!(
        c.send("a@shop.test", "shop@example.org", MSG)
            .await
            .starts_with("250")
    );
    assert_eq!(plaintext(), 1);
}

/// One line of a reply, then the rest of it if it's multiline.
async fn read_reply<R: AsyncBufRead + Unpin>(r: &mut R) -> String {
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

async fn command<S: AsyncBufRead + AsyncWrite + Unpin>(s: &mut S, line: &str) -> String {
    s.write_all(format!("{line}\r\n").as_bytes()).await.unwrap();
    read_reply(s).await
}

fn fixture(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A config section that offers STARTTLS, and needs it if `require`.
fn with_tls(require: bool) -> String {
    format!(
        "[relay.tls]\ncert = \"{}\"\nkey = \"{}\"\nrequire = {require}\n[relay.limits]",
        fixture("smtp-cert.pem").display(),
        fixture("smtp-key.pem").display(),
    )
}

/// The TLS handshake on `s`, after the reply to STARTTLS.
async fn handshake(
    s: TcpStream,
    version: &'static rustls::SupportedProtocolVersion,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for c in hopmail_core::tls::load_certs(&fixture("smtp-cert.pem")).unwrap() {
        roots.add(c).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(hopmail_core::tls::provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("mx.example.org").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, s)
        .await
        .unwrap()
}

/// A fresh session as far as the reply to STARTTLS.
async fn before_tls(q: &Queue) -> TcpStream {
    let mut s = BufReader::new(TcpStream::connect(("127.0.0.1", q.port)).await.unwrap());
    assert!(read_reply(&mut s).await.starts_with("220"));
    assert!(
        command(&mut s, "EHLO client.test")
            .await
            .contains("STARTTLS")
    );
    assert!(command(&mut s, "STARTTLS").await.starts_with("220"));
    assert_eq!(s.buffer(), b"");
    s.into_inner()
}

async fn starttls(
    q: &Queue,
    version: &'static rustls::SupportedProtocolVersion,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    handshake(before_tls(q).await, version).await
}

#[tokio::test]
async fn a_starttls_session_is_counted_under_its_version_and_group() {
    let q = start(&with_tls(true), Offline::default()).await;
    let tls = starttls(&q, &rustls::version::TLS13).await;
    let (_, conn) = tls.get_ref();
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let group = format!("{:?}", conn.negotiated_key_exchange_group().unwrap().name());
    let mut s = BufReader::new(tls);
    assert!(command(&mut s, "EHLO client.test").await.starts_with("250"));
    assert!(
        command(&mut s, "MAIL FROM:<a@shop.test>")
            .await
            .starts_with("250")
    );

    let count = |tls: &str, group: &str| {
        let labels = vec![("tls", tls.to_owned()), ("group", group.to_owned())];
        q.metrics.sessions.get(&labels).map_or(0, |c| c.get())
    };
    assert_eq!(count("1.3", &group), 1);
    assert_eq!(count("none", "none"), 0);
}

#[tokio::test]
async fn unknown_recipient_is_refused() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "nobody@example.org", MSG).await;
    assert!(r.starts_with("550 5.1.1"), "{r}");
    let r = c.send("a@shop.test", "x@elsewhere.test", MSG).await;
    assert!(
        r.starts_with("550") || r.starts_with("554"),
        "not our domain: {r}"
    );
}

#[tokio::test]
async fn sender_syntax_is_checked() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    for from in ["\"a b\"@shop.test", "\"a;b\"@shop.test", "a@\"b c\".test"] {
        let r = c.cmd(&format!("MAIL FROM:<{from}>")).await;
        assert!(r.starts_with("553 5.1.7"), "{from}: {r}");
    }
    for from in ["", "a+b=c@shop.test", "a.b@shop.test", "o'neil@shop.test"] {
        let r = c.cmd(&format!("MAIL FROM:<{from}>")).await;
        assert!(r.starts_with("250"), "{from}: {r}");
        assert!(c.cmd("RSET").await.starts_with("250"));
    }
}

#[tokio::test]
async fn too_many_unknown_recipients_closes_with_a_refusal_line() {
    let logs = Logs::capture();
    let q = start(
        "[relay.limits]\nmax_unknown_recipients = 1",
        Offline::default(),
    )
    .await;
    let mut c = Client::connect(&q).await;
    assert!(c.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<x@example.org>").await.starts_with("550"));
    assert!(c.cmd("RCPT TO:<y@example.org>").await.starts_with("550"));
    let r = c.reply().await;
    assert!(r.starts_with("421 4.7.0"), "{r}");
    let refused = logs.refused();
    let last = refused.last().unwrap();
    assert_eq!(last["stage"], "rcpt");
    assert_eq!(last["code"], 421);
    assert_eq!(last["reason"], "unknown_limit");
    assert_eq!(last["rcpts"], q.hash.address("y@example.org"));
}

#[tokio::test]
async fn bare_lf_is_refused_and_nothing_is_kept() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c
        .send(
            "a@shop.test",
            "shop@example.org",
            b"Subject: t\r\n\r\nsmuggle\n.\nMAIL FROM:<x@y>",
        )
        .await;
    assert!(r.starts_with("550 5.6.0"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

/// The network may bring the last line end in two parts.
#[tokio::test]
async fn a_message_whose_last_line_end_comes_in_two_parts_is_accepted() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    c.w.as_ref().set_nodelay(true).unwrap();
    assert!(c.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<shop@example.org>").await.starts_with("250"));
    assert!(c.cmd("DATA").await.starts_with("354"));
    c.w.write_all(MSG).await.unwrap();
    c.w.write_all(b"\r\n.\r").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    c.w.write_all(b"\n").await.unwrap();
    let r = c.reply().await;
    assert!(r.starts_with("250 2.0.0"), "{r}");
    assert_eq!(&*spooled(&q).message, [MSG, b"\r\n"].concat());
    assert!(c.cmd("NOOP").await.starts_with("250"));
}

/// Endings that some servers take for the end of a message, each followed by a second message in
/// the same write, as SMTP smuggling sends it. Only `<CR><LF>.<CR><LF>` may end one, so the whole
/// is one message with a bare CR or LF: refused once, and the session closed.
#[tokio::test]
async fn a_false_end_of_data_smuggles_nothing() {
    for end in [
        "\n.\n",
        "\n.\r\n",
        "\n.\r",
        "\r.\r\n",
        "\r.\r",
        "\r\n.\n",
        "\r\n.\r",
        "\r\n.\r\r\n",
        "\r\r\n.\r\r\n",
    ] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        for (line, code) in [
            ("MAIL FROM:<a@shop.test>", "250"),
            ("RCPT TO:<shop@example.org>", "250"),
            ("DATA", "354"),
        ] {
            let r = c.cmd(line).await;
            assert!(r.starts_with(code), "{end:?}: {line}: {r}");
        }
        let raw = format!(
            "Subject: outer\r\n\r\nhello{end}MAIL FROM:<b@shop.test>\r\nRCPT TO:<shop@example.org>\r\n\
             DATA\r\nSubject: smuggled\r\n\r\nhello\r\n.\r\n"
        );
        c.w.write_all(raw.as_bytes()).await.unwrap();
        let mut replies = String::new();
        // Until the relay closes; a reset is a close too, and silence means it's still listening.
        let closed = loop {
            let line = c.r.read_line(&mut replies);
            match tokio::time::timeout(Duration::from_secs(2), line).await {
                Ok(Ok(n)) if n > 0 => {}
                Ok(_) => break true,
                Err(_) => break false,
            }
        };
        assert_eq!(q.spool.usage().messages, 0, "{end:?}: {replies}");
        assert!(replies.starts_with("550 5.6.0"), "{end:?}: {replies}");
        assert_eq!(replies.lines().count(), 1, "{end:?}: {replies}");
        assert!(closed, "{end:?}: still open after {replies}");
    }
}

/// The same after a message already refused for its size, whose content is no longer looked at.
#[tokio::test]
async fn a_false_end_after_too_big_a_message_smuggles_nothing() {
    let q = start(
        "[relay.limits]\nmax_message_size = \"64KiB\"",
        Offline::default(),
    )
    .await;
    let mut c = Client::connect(&q).await;
    let raw = format!(
        "Subject: outer\r\n\r\n{}\r\n.\r\r\nMAIL FROM:<b@shop.test>\r\nRCPT TO:<shop@example.org>\r\nDATA\r\n\
         Subject: smuggled\r\n\r\nhello",
        "hello\r\n".repeat(20_000)
    );
    let r = c
        .send("a@shop.test", "shop@example.org", raw.as_bytes())
        .await;
    assert!(r.starts_with("550 5.6.0"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

/// JSON log lines written while a [`Logs`] guard is held on this thread.
struct Logs {
    buf: Arc<std::sync::Mutex<Vec<u8>>>,
    _guard: tracing::subscriber::DefaultGuard,
}

impl Logs {
    /// Captures this thread's logs: on the current-thread test runtime, the queue's tasks too.
    fn capture() -> Self {
        let buf = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = {
            let buf = Arc::clone(&buf);
            move || LogWriter(Arc::clone(&buf))
        };
        let subscriber = tracing_subscriber::fmt()
            .json()
            .flatten_event(true)
            .with_max_level(tracing::Level::INFO)
            .with_writer(writer)
            .finish();
        Self {
            buf,
            _guard: tracing::subscriber::set_default(subscriber),
        }
    }

    /// The `refused` lines so far, oldest first.
    fn refused(&self) -> Vec<serde_json::Value> {
        self.with_message("refused")
    }

    /// The lines so far whose message is `message`, oldest first.
    fn with_message(&self, message: &str) -> Vec<serde_json::Value> {
        let out = String::from_utf8(self.buf.lock().unwrap().clone()).unwrap();
        out.lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .filter(|v| v["message"] == message)
            .collect()
    }
}

struct LogWriter(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn handoff_needs_the_class_sender() {
    let logs = Logs::capture();
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "duck@example.org", MSG).await;
    assert!(
        r.starts_with("550 5.7.1"),
        "no SPF or DKIM for duck.com: {r}"
    );
    assert_eq!(q.spool.usage().messages, 0);
    // A class with no DKIM fallback refuses at RCPT, before the body.
    let r = c.send("a@shop.test", "fwd@example.org", MSG).await;
    assert!(r.starts_with("550 5.7.1"), "no SPF for fwd.example: {r}");

    // Each refusal says what the sender presented, under the session's id.
    let refused = logs.refused();
    assert_eq!(refused.len(), 2, "{refused:?}");
    let (data, rcpt) = (&refused[0], &refused[1]);
    assert_eq!(data["level"], "INFO");
    assert_eq!(data["stage"], "data");
    assert_eq!(data["code"], 550);
    assert_eq!(data["reason"], "handoff");
    assert_eq!(data["rcpts"], q.hash.address("duck@example.org"));
    assert_eq!(data["spf"], "none");
    assert_eq!(data["spf_domain"], "shop.test");
    assert_eq!(data["dkim_pass"], "", "no DKIM signature verified");
    assert!(data["span"]["session"].is_string(), "{data}");
    assert_eq!(rcpt["stage"], "rcpt");
    assert_eq!(rcpt["reason"], "handoff");
    assert_eq!(rcpt["rcpts"], q.hash.address("fwd@example.org"));
    assert_eq!(rcpt["spf"], "none");
    assert_eq!(rcpt["spf_domain"], "shop.test");
    assert!(rcpt.get("dkim_pass").is_none(), "no body at RCPT: {rcpt}");
    assert_eq!(rcpt["span"]["session"], data["span"]["session"]);
    drop(logs);

    let spf = Spf {
        result: "pass",
        domain: "duck.com".into(),
        clause: "spf=pass".into(),
        raw: None,
    };
    let q = start(
        "",
        Offline {
            spf: Some(spf),
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("fwd@duck.com", "duck@example.org", MSG).await;
    assert!(r.starts_with("250"), "SPF passes for duck.com: {r}");

    let q = start(
        "",
        Offline {
            dkim_pass: vec!["duck.com".into()],
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("fwd@duck.com", "duck@example.org", MSG).await;
    assert!(r.starts_with("250"), "DKIM passes for duck.com: {r}");

    let logs = Logs::capture();
    let q = start(
        "",
        Offline {
            dkim_pass: vec!["other.example".into()],
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("fwd@duck.com", "duck@example.org", MSG).await;
    assert!(r.starts_with("550 5.7.1"), "DKIM for another domain: {r}");
    let refused = logs.refused();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["dkim_pass"], "other.example");
}

/// INB.2: when DNS fails where its answer decides, the sender is asked to come back.
#[tokio::test]
async fn inb_02_a_handoff_dns_cannot_decide_is_deferred() {
    let unsure = |domain: &str| Spf {
        result: "temperror",
        domain: domain.into(),
        clause: "spf=temperror".into(),
        raw: None,
    };
    for (to, verify) in [
        (
            "duck@example.org",
            Offline {
                dkim_unsure: vec!["duck.com".into()],
                ..Offline::default()
            },
        ),
        (
            "duck@example.org",
            Offline {
                spf: Some(unsure("duck.com")),
                ..Offline::default()
            },
        ),
        (
            "fwd@example.org",
            Offline {
                spf: Some(unsure("fwd.example")),
                ..Offline::default()
            },
        ),
    ] {
        let q = start("", verify).await;
        let mut c = Client::connect(&q).await;
        let r = c.send("a@shop.test", to, MSG).await;
        assert!(r.starts_with("451 4.4.3"), "{to}: {r}");
        assert_eq!(q.spool.usage().messages, 0);
    }
}

/// INB.11: a message whose checks take too long is neither accepted nor refused for good.
#[tokio::test]
async fn inb_11_checks_that_run_out_of_time_defer_the_message() {
    let verify = Offline {
        out_of_time: true,
        ..Offline::default()
    };
    let q = start("", verify).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("451 4.4.3"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

/// A forwarder qualifies on its MAIL FROM domain's SPF even when its HELO name's SPF fails.
#[cfg(feature = "fuzzing")]
#[tokio::test]
async fn handoff_spf_matches_mail_from_not_helo() {
    let dns = hopmail_relay::auth::Dns::fixed(
        "mx.example.org",
        &[
            ("client.test", "v=spf1 -all"),
            ("fwd.example", "v=spf1 ip4:127.0.0.1 -all"),
        ],
    );
    let q = start("", dns).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("bounce@fwd.example", "fwd@example.org", MSG).await;
    assert!(r.starts_with("250"), "SPF passes for fwd.example: {r}");
    assert_eq!(q.spool.usage().messages, 1);
    // The HELO name's own result doesn't stand in for MAIL FROM's.
    let r = c.send("bounce@client.test", "fwd@example.org", MSG).await;
    assert!(
        r.starts_with("550 5.7.1"),
        "client.test isn't fwd.example: {r}"
    );
}

/// INB.15: a failure under `reject`, or for a domain of ours, is refused only when nothing
/// authenticates. What is accepted although it failed is sealed with the junk mark.
#[tokio::test]
async fn inb_15_a_dmarc_failure_is_refused_only_when_nothing_authenticates() {
    const OFF: &str = "[relay.auth]\nenforce_dmarc_reject = false\n[relay.limits]";
    let spf = |result: &'static str| {
        Some(Spf {
            result,
            domain: "list.example".into(),
            clause: format!("spf={result}"),
            raw: None,
        })
    };
    // A failure for this author domain, under `reject`, `quarantine` or neither.
    let failed = |author: &str, policy: &str| Offline {
        dmarc_failed: Some(author.into()),
        dmarc_reject: policy == "reject",
        dmarc_quarantine: policy == "quarantine",
        ..Offline::default()
    };
    let list = || vec!["list.example".to_owned()];
    let (theirs, ours) = ("shop.test", "example.org");
    for (case, config, verify, code, junk) in [
        ("passes", "", Offline::default(), "250", false),
        ("reject", "", failed(theirs, "reject"), "550 5.7.1", false),
        ("ours, none", "", failed(ours, "none"), "550 5.7.1", false),
        ("none", "", failed(theirs, "none"), "250", false),
        ("quarantine", "", failed(theirs, "quarantine"), "250", true),
        (
            "below ours",
            "",
            failed("x.example.org", "none"),
            "250",
            false,
        ),
        (
            "reject, SPF passes",
            "",
            Offline {
                spf: spf("pass"),
                ..failed(theirs, "reject")
            },
            "250",
            true,
        ),
        (
            "reject, DKIM passes",
            "",
            Offline {
                dkim_pass: list(),
                // One answer is enough.
                spf: spf("temperror"),
                ..failed(theirs, "reject")
            },
            "250",
            true,
        ),
        (
            "ours, DKIM passes",
            "",
            Offline {
                dkim_pass: list(),
                ..failed(ours, "none")
            },
            "250",
            true,
        ),
        (
            "reject, SPF fails",
            "",
            Offline {
                spf: spf("fail"),
                ..failed(theirs, "reject")
            },
            "550 5.7.1",
            false,
        ),
        // DNS failed where its answer decides.
        (
            "reject, SPF unsure",
            "",
            Offline {
                spf: spf("temperror"),
                ..failed(theirs, "reject")
            },
            "451 4.4.3",
            false,
        ),
        (
            "reject, DKIM unsure",
            "",
            Offline {
                dkim_unsure: list(),
                ..failed(theirs, "reject")
            },
            "451 4.4.3",
            false,
        ),
        // The setting is about refusing only.
        ("reject, off", OFF, failed(theirs, "reject"), "250", true),
        ("ours, off", OFF, failed(ours, "none"), "250", true),
        // A From that is refused whatever DNS says isn't put off.
        (
            "unread, two From lines",
            "",
            Offline {
                dmarc_unsure: Some(theirs.into()),
                dmarc_unread: true,
                from_lines_differ: true,
                ..Offline::default()
            },
            "550 5.7.1",
            false,
        ),
    ] {
        let q = start(config, verify).await;
        let mut c = Client::connect(&q).await;
        let r = c.send("a@shop.test", "shop@example.org", MSG).await;
        assert!(r.starts_with(code), "{case}: {r}");
        if code == "250" {
            assert_eq!(spooled(&q).meta.junk, junk, "{case}");
        } else {
            assert_eq!(q.spool.usage().messages, 0, "{case}");
        }
    }
}

/// INB.15 with the real checks: list mail, whose author's domain says `reject`, is junk.
#[cfg(feature = "fuzzing")]
#[tokio::test]
async fn inb_15_list_mail_under_reject_is_marked_as_junk() {
    let dns = hopmail_relay::auth::Dns::fixed(
        "mx.example.org",
        &[
            ("list.example", "v=spf1 ip4:127.0.0.1 -all"),
            ("_dmarc.football.example.com", "v=DMARC1; p=reject"),
            ("_dmarc.example.org", "v=DMARC1; p=none"),
        ],
    );
    let q = start("", dns).await;
    let message = |from: &str| format!("From: <{from}>\r\nSubject: x\r\n\r\nhi");
    for author in ["joe@football.example.com", "me@EXAMPLE.org"] {
        let mut c = Client::connect(&q).await;
        let message = message(author);
        let r = c
            .send("x@other.example", "shop@example.org", message.as_bytes())
            .await;
        assert!(r.starts_with("550 5.7.1"), "{author}: {r}");
    }
    let mut c = Client::connect(&q).await;
    let message = message("joe@football.example.com");
    let r = c
        .send(
            "bounce@list.example",
            "shop@example.org",
            message.as_bytes(),
        )
        .await;
    assert!(r.starts_with("250"), "{r}");
    let meta = spooled(&q).meta;
    assert!(meta.junk);
    let results = &meta.authentication_results;
    assert!(results.contains("dmarc=fail"), "{results}");
}

/// NET.15 with the real checks: DNS fails for the author domain's own records. The sender is asked
/// to come back only if nothing authenticates and the answer would change what happens.
#[cfg(feature = "fuzzing")]
#[tokio::test]
async fn net_15_dns_failing_for_the_author_domain_defers_only_what_it_decides() {
    const OFF: &str = "[relay.auth]\nenforce_dmarc_reject = false\n[relay.limits]";
    const AUTHOR: &str = "shop.test";
    const POLICY: &str = "_dmarc.shop.test";
    const KEY: &str = "s._domainkey.shop.test";
    const LIST: &str = "list.example";
    for (case, config, author, sender, policy, failing, code, junk) in [
        (
            "SPF, reject",
            "",
            AUTHOR,
            AUTHOR,
            "reject",
            AUTHOR,
            "451 4.4.3",
            false,
        ),
        (
            "SPF, quarantine",
            "",
            AUTHOR,
            AUTHOR,
            "quarantine",
            AUTHOR,
            "451 4.4.3",
            false,
        ),
        (
            "SPF, none",
            "",
            AUTHOR,
            AUTHOR,
            "none",
            AUTHOR,
            "250",
            false,
        ),
        (
            "SPF, no record",
            "",
            AUTHOR,
            AUTHOR,
            "",
            AUTHOR,
            "250",
            false,
        ),
        (
            "SPF, off", OFF, AUTHOR, AUTHOR, "reject", AUTHOR, "250", true,
        ),
        (
            "key, reject",
            "",
            AUTHOR,
            "other.example",
            "reject",
            KEY,
            "451 4.4.3",
            false,
        ),
        (
            "key, none",
            "",
            AUTHOR,
            "other.example",
            "none",
            KEY,
            "250",
            false,
        ),
        (
            "key, list passes",
            "",
            AUTHOR,
            LIST,
            "reject",
            KEY,
            "250",
            true,
        ),
        (
            "key, list passes, none",
            "",
            AUTHOR,
            LIST,
            "none",
            KEY,
            "250",
            false,
        ),
        (
            "policy",
            "",
            AUTHOR,
            "other.example",
            "",
            POLICY,
            "451 4.4.3",
            false,
        ),
        (
            "policy, list passes",
            "",
            AUTHOR,
            LIST,
            "",
            POLICY,
            "250",
            false,
        ),
        (
            "policy, off",
            OFF,
            AUTHOR,
            "other.example",
            "",
            POLICY,
            "250",
            false,
        ),
        (
            "ours, SPF, none",
            "",
            "example.org",
            "example.org",
            "none",
            "example.org",
            "451 4.4.3",
            false,
        ),
        (
            "ours, policy, list passes",
            "",
            "example.org",
            LIST,
            "",
            "_dmarc.example.org",
            "250",
            true,
        ),
    ] {
        let name = format!("_dmarc.{author}");
        let record = format!("v=DMARC1; p={policy}");
        let mut records = vec![(LIST, "v=spf1 ip4:127.0.0.1 -all")];
        if !policy.is_empty() {
            records.push((&name, &record));
        }
        let dns = hopmail_relay::auth::Dns::fixed("mx.example.org", &records)
            .with_txt_failing(&[failing]);
        let q = start(config, dns).await;
        let message = format!(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d={author}; s=s; h=from;\r\n \
             bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=; b=AAAA\r\n\
             From: <joe@{author}>\r\nSubject: x\r\n\r\nHi.\r\n\r\n\
             We lost the game.  Are you hungry yet?\r\n\r\nJoe.\r\n"
        );
        let mut c = Client::connect(&q).await;
        let from = format!("bounce@{sender}");
        let r = c.send(&from, "shop@example.org", message.as_bytes()).await;
        assert!(r.starts_with(code), "{case}: {r}");
        if code == "250" {
            assert_eq!(spooled(&q).meta.junk, junk, "{case}");
        } else {
            assert_eq!(q.spool.usage().messages, 0, "{case}");
        }
    }
}

#[tokio::test]
async fn a_from_without_one_domain_is_refused() {
    let q = start(
        "",
        Offline {
            from_unusable: true,
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("550 5.7.1"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

/// The From check has a setting of its own; DMARC's stays on.
#[tokio::test]
async fn the_from_check_can_be_turned_off_alone() {
    const OFF: &str = "[relay.auth]\nenforce_single_from_domain = false\n[relay.limits]";
    for (dmarc_reject, code) in [(false, "250"), (true, "550")] {
        let verify = Offline {
            from_unusable: true,
            from_lines_differ: true,
            dmarc_reject,
            ..Offline::default()
        };
        let q = start(OFF, verify).await;
        let mut c = Client::connect(&q).await;
        let r = c.send("a@shop.test", "shop@example.org", MSG).await;
        assert!(r.starts_with(code), "{dmarc_reject}: {r}");
    }
}

/// The real checks, through a whole session: what another reader could show as the protected domain
/// is refused, from a null sender too; the bounces and names that real servers write are taken.
#[cfg(feature = "fuzzing")]
#[tokio::test]
async fn a_forged_author_is_refused_in_a_session() {
    let dns = hopmail_relay::auth::Dns::fixed(
        "mx.example.org",
        &[
            ("other.example", "v=spf1 ip4:127.0.0.1 -all"),
            ("_dmarc.football.example.com", "v=DMARC1; p=reject"),
        ],
    );
    let q = start("", dns).await;
    let message = |from: &str| format!("From: {from}\r\nSubject: x\r\n\r\nhi");
    let joe = "joe@football.example.com";
    for from in [
        format!("<{joe}\u{1}>, <x@other.example>"),
        format!("<{joe}\0>, <x@other.example>"),
        format!("<{joe}> <x@other.example>"),
        format!("<{joe},x@other.example>"),
        "<joe\u{ff20}football.example.com>, <x@other.example>".to_owned(),
        format!("<x@other.example>\r\nFrom\0: <{joe}>"),
        format!("<x@other.example>\r\n\u{b}From: <{joe}>"),
    ] {
        for sender in ["x@other.example", ""] {
            let mut c = Client::connect(&q).await;
            let r = c
                .send(sender, "shop@example.org", message(&from).as_bytes())
                .await;
            // Some of these aren't even header fields, which is found first.
            let refused = ["550 5.7.1", "550 5.6.0"].iter().any(|c| r.starts_with(c));
            assert!(refused, "{from:?} from {sender:?}: {r}");
        }
    }
    assert_eq!(q.spool.usage().messages, 0);
    for (sender, from) in [
        ("x@other.example", "Smith, John <john@other.example>"),
        ("", "=?utf-8?B?U3lzdGVt?= <>"),
        ("", "Mail Delivery <MAILER-DAEMON@>"),
    ] {
        let mut c = Client::connect(&q).await;
        let r = c
            .send(sender, "shop@example.org", message(from).as_bytes())
            .await;
        assert!(r.starts_with("250"), "{from:?} from {sender:?}: {r}");
    }
}

#[tokio::test]
async fn a_from_line_nobody_judged_is_refused() {
    let q = start(
        "",
        Offline {
            from_lines_differ: true,
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("550 5.7.1"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
    let labels = vec![
        ("stage", "data".to_owned()),
        ("code", "550".to_owned()),
        ("reason", "from_lines".to_owned()),
    ];
    assert_eq!(q.metrics.refusals.get(&labels).map_or(0, |c| c.get()), 1);
}

impl Client {
    /// What the relay still says before it closes, or panics if it stays open.
    async fn rest(&mut self) -> String {
        let mut out = String::new();
        loop {
            let line = self.r.read_line(&mut out);
            match tokio::time::timeout(Duration::from_secs(5), line).await {
                Ok(Ok(n)) if n > 0 => {}
                // A reset is a close too.
                Ok(_) => return out,
                Err(late) => panic!("still open after {out}: {late}"),
            }
        }
    }

    /// MAIL and RCPT to `shop@example.org`.
    async fn envelope(&mut self) {
        assert!(self.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
        let r = self.cmd("RCPT TO:<shop@example.org>").await;
        assert!(r.starts_with("250"), "{r}");
    }
}

#[tokio::test]
async fn connection_bare_cr_or_lf_in_a_command_closes() {
    for raw in [
        "NOOP\nNOOP\r\n",
        "NOOP\rNOOP\r\n",
        "NO\rOP\r\n",
        "NOOP\r\r\n",
    ] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        c.w.write_all(raw.as_bytes()).await.unwrap();
        let r = c.rest().await;
        assert!(r.starts_with("500 5.5.2"), "{raw:?}: {r}");
        assert_eq!(r.lines().count(), 1, "{raw:?}: {r}");
    }
    // In pieces, a CRLF is still one.
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    for piece in ["NO", "OP\r", "\n"] {
        c.w.write_all(piece.as_bytes()).await.unwrap();
        c.w.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(c.reply().await.starts_with("250"));
}

/// A command that is too long is one refusal, however it is cut up, and its end is looked at too.
#[tokio::test]
async fn connection_an_overlong_command_is_one_refusal() {
    let long = format!("NOOP {}", "x".repeat(5000));
    for (end, bare) in [("NOOP\r\n", false), ("\nNOOP\r\n", true)] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        for piece in [&long[..3000], &long[3000..], end] {
            c.w.write_all(piece.as_bytes()).await.unwrap();
            c.w.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let r = c.reply().await;
        assert!(r.starts_with("500"), "{r}");
        if bare {
            let r = c.rest().await;
            assert!(r.starts_with("500 5.5.2 Bare"), "{r}");
            assert_eq!(r.lines().count(), 1, "{r}");
        } else {
            let r = c.cmd("RSET").await;
            assert!(r.starts_with("250"), "{r}");
            assert!(
                c.cmd("QUIT").await.starts_with("221"),
                "no reply was left over"
            );
        }
    }
}

#[tokio::test]
async fn connection_bare_cr_or_lf_in_a_chunk_closes() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    c.envelope().await;
    c.w.write_all(b"BDAT 16 LAST\r\nFrom: a\r\n\r\nh\ni\r\nNOOP\r\n")
        .await
        .unwrap();
    let r = c.rest().await;
    assert!(r.starts_with("550 5.6.0"), "{r}");
    assert_eq!(r.lines().count(), 1, "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

#[tokio::test]
async fn connection_data_after_starttls_closes() {
    let q = start(&with_tls(false), Offline::default()).await;
    let mut c = Client::connect(&q).await;
    c.w.write_all(b"STARTTLS\r\nEHLO x.test\r\n").await.unwrap();
    let r = c.rest().await;
    assert!(r.starts_with("554 5.5.1"), "{r}");
    assert_eq!(r.lines().count(), 1, "{r}");
}

/// RFC 3207, 4.2, and RFC 5321, 4.1.4: both start over, a message in progress included.
#[tokio::test]
async fn connection_starttls_and_ehlo_start_over() {
    const PART: &str = "From: part@shop.test\r\n";
    let whole = String::from_utf8(MSG.to_vec()).unwrap();
    for tls in [false, true] {
        let q = start(&with_tls(false), Offline::default()).await;
        let mut c = Client::connect(&q).await;
        c.envelope().await;
        let r = c
            .cmd(&format!("BDAT {}\r\n{}", PART.len(), PART.trim_end()))
            .await;
        assert!(r.starts_with("250"), "{r}");
        let bdat = format!("BDAT {} LAST\r\n{whole}", whole.len());
        if tls {
            assert!(c.cmd("STARTTLS").await.starts_with("220"));
            let s = c.r.into_inner().reunite(c.w).unwrap();
            let mut s = BufReader::new(handshake(s, &rustls::version::TLS13).await);
            for line in [
                "EHLO client.test",
                "MAIL FROM:<a@shop.test>",
                "RCPT TO:<shop@example.org>",
            ] {
                let r = command(&mut s, line).await;
                assert!(r.starts_with("250"), "{line}: {r}");
            }
            s.write_all(bdat.as_bytes()).await.unwrap();
            assert!(read_reply(&mut s).await.starts_with("250"));
        } else {
            assert!(c.cmd("EHLO client.test").await.starts_with("250"));
            c.envelope().await;
            c.w.write_all(bdat.as_bytes()).await.unwrap();
            assert!(c.reply().await.starts_with("250"));
        }
        assert_eq!(&*spooled(&q).message, MSG, "tls: {tls}");
    }
}

#[tokio::test]
async fn connection_mixing_bdat_and_data_closes() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    c.envelope().await;
    assert!(c.cmd("BDAT 5\r\nFro").await.starts_with("250"));
    c.w.write_all(b"DATA\r\nNOOP\r\n").await.unwrap();
    let r = c.rest().await;
    assert!(r.starts_with("503 5.5.1"), "{r}");
    assert_eq!(r.lines().count(), 1, "{r}");
    assert_eq!(q.spool.usage().messages, 0);
}

#[tokio::test]
async fn connection_without_tls_is_refused() {
    let q = start(&with_tls(true), Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.cmd("MAIL FROM:<a@shop.test>").await;
    assert!(r.starts_with("530 5.7.0"), "{r}");
}

#[tokio::test]
async fn connection_below_tls_1_2_is_refused() {
    use tokio::io::AsyncReadExt as _;
    let q = start(&with_tls(true), Offline::default()).await;
    let mut s = before_tls(&q).await;
    // A TLS 1.1 ClientHello: version, random, no session, one suite, no compression, and the
    // signature algorithms, without which rustls looks no further.
    let mut hello = vec![3, 2];
    hello.extend([7; 32]);
    hello.extend([0, 0, 2, 0xc0, 0x13, 1, 0]);
    hello.extend([0, 10, 0, 13, 0, 6, 0, 4, 4, 3, 4, 1]);
    let mut record = vec![22, 3, 1, 0, 57, 1, 0, 0, 53];
    record.extend(hello);
    s.write_all(&record).await.unwrap();
    let mut alert = Vec::new();
    let _ = s.read_to_end(&mut alert).await;
    assert_eq!(alert.first(), Some(&21), "an alert: {alert:?}");
    assert_eq!(alert.last(), Some(&70), "protocol_version: {alert:?}");
}

#[tokio::test]
async fn connection_tls_1_2_is_accepted_and_counted() {
    let q = start(&with_tls(true), Offline::default()).await;
    let mut s = BufReader::new(starttls(&q, &rustls::version::TLS12).await);
    assert!(command(&mut s, "EHLO client.test").await.starts_with("250"));
    let r = command(&mut s, "MAIL FROM:<a@shop.test>").await;
    assert!(r.starts_with("250"), "{r}");
    let (_, conn) = s.get_ref().get_ref();
    let group = format!("{:?}", conn.negotiated_key_exchange_group().unwrap().name());
    let labels = vec![("tls", "1.2".to_owned()), ("group", group)];
    assert_eq!(q.metrics.sessions.get(&labels).map_or(0, |c| c.get()), 1);
}

#[tokio::test]
async fn connection_auth_is_refused() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    for line in [
        "AUTH PLAIN AGEAYg==",
        "AUTH LOGIN",
        "AUTH",
        "AUTH WHAT ever",
    ] {
        let r = c.cmd(line).await;
        assert!(r.starts_with("502 5.5.1"), "{line}: {r}");
    }
    assert!(c.cmd("NOOP").await.starts_with("250"), "one reply to each");
}

/// What EHLO lists, and what it leaves out.
#[tokio::test]
async fn envelope_extensions_offered() {
    let q = start(&with_tls(false), Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.cmd("EHLO client.test").await;
    let offered: Vec<&str> = r.lines().skip(1).map(|l| &l[4..]).collect();
    assert_eq!(
        offered,
        [
            "SIZE 26214400",
            "PIPELINING",
            "8BITMIME",
            "SMTPUTF8",
            "ENHANCEDSTATUSCODES",
            "CHUNKING",
            "LIMITS RCPTMAX=50",
            "STARTTLS",
        ]
    );
    for good in ["SIZE=100", "BODY=8BITMIME", "body=7bit size=9", "SMTPUTF8"] {
        let r = c.cmd(&format!("MAIL FROM:<a@shop.test> {good}")).await;
        assert!(r.starts_with("250"), "{good}: {r}");
        assert!(c.cmd("RSET").await.starts_with("250"));
    }
    let r = c.cmd("VRFY shop").await;
    assert!(r.starts_with("252"), "it confirms nothing: {r}");
}

/// INB.5: each parameter of an extension that isn't offered, and one nobody knows.
#[tokio::test]
async fn inb_05_parameters_not_offered_are_refused() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    for bad in [
        "BODY=BINARYMIME",
        "REQUIRETLS",
        "RET=FULL",
        "ENVID=x",
        "AUTH=<>",
        "MT-PRIORITY=0",
        "BY=9;R",
        "HOLDFOR=9",
        "SIZE=9 SOLICIT=x",
        "WHAT=ever",
        "WHAT",
    ] {
        let r = c.cmd(&format!("MAIL FROM:<a@shop.test> {bad}")).await;
        assert!(r.starts_with("555 5.5.4"), "{bad}: {r}");
    }
    assert!(c.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
    for bad in ["NOTIFY=NEVER", "ORCPT=rfc822;a@b.test", "WHAT=ever"] {
        let r = c.cmd(&format!("RCPT TO:<shop@example.org> {bad}")).await;
        assert!(r.starts_with("555 5.5.4"), "{bad}: {r}");
    }
    let r = c.cmd("RCPT TO:<shop@example.org>").await;
    assert!(r.starts_with("250"), "{r}");
}

#[tokio::test]
async fn envelope_postmaster_always_exists() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    assert!(c.cmd("MAIL FROM:<>").await.starts_with("250"));
    for to in [
        "postmaster",
        "Postmaster",
        "postmaster@example.org",
        "POSTMASTER@mx.example.org",
    ] {
        let r = c.cmd(&format!("RCPT TO:<{to}>")).await;
        assert!(r.starts_with("250"), "{to}: {r}");
    }
    let r = c.cmd("RCPT TO:<>").await;
    assert!(r.starts_with("550 5.1.1"), "nobody: {r}");
}

/// INB.4: an unknown recipient and a deleted or foreign one get the same reply.
#[tokio::test]
async fn envelope_unknown_recipients_get_one_reply() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    assert!(c.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
    let first = c.cmd("RCPT TO:<nobody@example.org>").await;
    assert!(first.starts_with("550 5.1.1"), "{first}");
    assert_eq!(c.cmd("RCPT TO:<x@elsewhere.test>").await, first);
}

#[tokio::test]
async fn envelope_null_mx_sender_is_refused() {
    for (answer, reply) in [
        (Ok(true), "550 5.7.27"),
        // INB.2: DNS trouble isn't the sender's fault.
        (Err("SERVFAIL".to_owned()), "451 4.4.3"),
        (Ok(false), "250"),
    ] {
        let verify = Offline {
            takes_no_mail: Some(answer),
            ..Offline::default()
        };
        let q = start("", verify).await;
        let mut c = Client::connect(&q).await;
        let r = c.cmd("MAIL FROM:<a@shop.test>").await;
        assert!(r.starts_with(reply), "{r}");
        c.cmd("RSET").await;
        let r = c.cmd("MAIL FROM:<>").await;
        assert!(r.starts_with("250"), "a bounce names no domain: {r}");
    }
}

#[tokio::test]
async fn envelope_over_the_size_limit_is_refused() {
    let q = start(
        "[relay.limits]\nmax_message_size = \"64KiB\"",
        Offline::default(),
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.cmd("MAIL FROM:<a@shop.test> SIZE=65537").await;
    assert!(r.starts_with("552 5.3.4"), "declared: {r}");
    let raw = format!("From: a@shop.test\r\n\r\n{}", "hello\r\n".repeat(10_000));
    let r = c
        .send("a@shop.test", "shop@example.org", raw.as_bytes())
        .await;
    assert!(r.starts_with("552 5.3.4"), "sent: {r}");
    assert_eq!(q.spool.usage().messages, 0);
}

#[tokio::test]
async fn envelope_over_the_recipient_limit_is_refused() {
    let q = start("[relay.limits]\nmax_recipients = 1", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    assert!(
        c.cmd("EHLO client.test")
            .await
            .contains("LIMITS RCPTMAX=1\r\n")
    );
    c.envelope().await;
    let r = c.cmd("RCPT TO:<postmaster@example.org>").await;
    assert!(r.starts_with("452 4.5.3"), "{r}");
}

#[tokio::test]
async fn envelope_over_the_source_limit_is_refused() {
    let limits = "[relay.limits]\nper_source = { connections = 1, rate = \"1000/min\" }";
    let q = start(limits, Offline::default()).await;
    // The harness's own probe may still be open.
    let _first = loop {
        let s = TcpStream::connect(("127.0.0.1", q.port)).await.unwrap();
        let mut s = BufReader::new(s);
        if read_reply(&mut s).await.starts_with("220") {
            break s;
        }
    };
    let mut second = BufReader::new(TcpStream::connect(("127.0.0.1", q.port)).await.unwrap());
    let r = read_reply(&mut second).await;
    assert!(r.starts_with("421 4.7.0"), "{r}");
}

#[tokio::test]
async fn envelope_empty_sender_is_accepted() {
    let q = start("", Offline::default()).await;
    let mut c = Client::connect(&q).await;
    let r = c.send("", "shop@example.org", MSG).await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(spooled(&q).meta.mail_from, "");
}

/// The mark travels inside the seal, with the address as it was written.
#[tokio::test]
async fn envelope_internationalized_mail_stays_marked() {
    const SHOP: &str = "shop@example.org";
    for (from, params, to, marked) in [
        ("j\u{fc}rgen@b\u{fc}cher.test", " SMTPUTF8", SHOP, true),
        ("j\u{fc}rgen@b\u{fc}cher.test", "", SHOP, true),
        ("a@shop.test", " SMTPUTF8", SHOP, true),
        ("a@shop.test", "", "sh\u{f6}p@example.org", true),
        ("a@shop.test", "", SHOP, false),
    ] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        let r = c.cmd(&format!("MAIL FROM:<{from}>{params}")).await;
        assert!(r.starts_with("250"), "{r}");
        let r = c.cmd(&format!("RCPT TO:<{to}>")).await;
        assert!(r.starts_with("250"), "{r}");
        assert!(c.cmd("DATA").await.starts_with("354"));
        c.w.write_all(MSG).await.unwrap();
        c.w.write_all(b"\r\n.\r\n").await.unwrap();
        assert!(c.reply().await.starts_with("250"));
        let meta = spooled(&q).meta;
        assert_eq!(meta.mail_from, from);
        assert_eq!(meta.recipients[0].original, to);
        assert_eq!(meta.smtputf8, marked, "{from}{params} {to}");
        let results = &meta.authentication_results;
        assert!(!results.contains("SMTPUTF8"), "{results}");
    }
}

/// The one message in the spool, opened: what the drain would get.
fn spooled(q: &Queue) -> hopmail_core::seal::Opened {
    let files: Vec<_> = walk(q.dir.path())
        .into_iter()
        .filter(|p| p.components().any(|c| c.as_os_str() == "spool"))
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    let frame = hopmail_core::secret::SecretVec::from_vec(std::fs::read(&files[0]).unwrap());
    hopmail_core::seal::parse_frame(&frame).unwrap()
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .flat_map(|p| if p.is_dir() { walk(&p) } else { vec![p] })
        .collect()
}

/// INB.12: results that name our host are gone, ours are beside the message for the drain to put on
/// top, and every other byte is as it came, in one piece or many.
#[tokio::test]
async fn inb_12_forged_results_are_removed_and_nothing_else_changes() {
    const BEFORE: &str = "Received: a\r\nAuthentication-Results: other.example; spf=pass\r\n";
    const FORGED: &str = "Authentication-Results: mx.example.org;\r\n\tdkim=pass header.d=x.example\r\n\
        authentication-results : (c) \"MX.example.org\" 1; dmarc=pass\r\n";
    const AFTER: &str = "From:  a@shop.test \r\nX-Odd:\t\u{fc}  \r\n fold\r\n\r\n\
        Authentication-Results: mx.example.org; in=body\r\n\r\n..\r\nhello \t\r\n";
    for pieces in [1, 7, 4096] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        assert!(c.cmd("MAIL FROM:<a@shop.test>").await.starts_with("250"));
        assert!(c.cmd("RCPT TO:<shop@example.org>").await.starts_with("250"));
        let message = format!("{BEFORE}{FORGED}{AFTER}");
        let size = message.len().div_ceil(pieces);
        let chunks: Vec<&[u8]> = message.as_bytes().chunks(size).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let last = if i + 1 == chunks.len() { " LAST" } else { "" };
            let line = format!("BDAT {}{last}\r\n", chunk.len());
            c.w.write_all(line.as_bytes()).await.unwrap();
            c.w.write_all(chunk).await.unwrap();
            let r = c.reply().await;
            assert!(r.starts_with("250"), "{r}");
        }
        let opened = spooled(&q);
        assert_eq!(
            String::from_utf8_lossy(&opened.message),
            format!("{BEFORE}{AFTER}")
        );
        let ours = &opened.meta.authentication_results;
        assert!(ours.starts_with("offline ("), "{ours}");
    }
}

/// A message that may not be: sent whole, each is refused with this reply, and nothing is kept.
#[tokio::test]
async fn message_that_programs_read_differently_is_refused() {
    let received = |n: usize| {
        let fields = "Received: from a by b\r\n".repeat(n);
        format!("{fields}From: a@shop.test\r\n\r\nhi")
    };
    for (raw, reply) in [
        (
            "From: a@shop.test\r\nSubject: a\0b\r\n\r\nhi".to_owned(),
            "550 5.6.0",
        ),
        ("From: a@shop.test\r\n\r\nh\0i".to_owned(), "550 5.6.0"),
        ("hello\r\n\r\nFrom: a@shop.test".to_owned(), "550 5.6.0"),
        ("\r\nFrom: a@shop.test\r\n\r\nhi".to_owned(), "550 5.6.0"),
        (
            "From: a@shop.test\r\nhello\r\nTo: b\r\n\r\nhi".to_owned(),
            "550 5.6.0",
        ),
        (" From: a@shop.test\r\n\r\nhi".to_owned(), "550 5.6.0"),
        (received(101), "554 5.4.6"),
        (received(100), "250"),
    ] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        let r = c
            .send("a@shop.test", "shop@example.org", raw.as_bytes())
            .await;
        assert!(r.starts_with(reply), "{raw:.60?}: {r}");
        let kept = u64::from(reply == "250");
        assert_eq!(q.spool.usage().messages, kept, "{raw:.60?}");
        // The session goes on.
        assert!(c.cmd("NOOP").await.starts_with("250"));
    }
}

/// Broken, but often genuine: taken unchanged, and written down for filters and people (INB.3).
#[tokio::test]
async fn message_that_is_odd_is_recorded_and_unchanged() {
    const WHOLE: &str = "From: a@shop.test\r\nDate: x\r\nMessage-ID: <x>\r\n";
    let line = |n: usize| format!("{WHOLE}\r\n{}\r\nhi", "x".repeat(n));
    for (params, raw, odd) in [
        ("", format!("{WHOLE}\r\nhi"), ""),
        (
            "",
            "From: a@shop.test\r\n\r\nhi".to_owned(),
            " (no Date, no Message-ID)",
        ),
        (
            "",
            format!("{WHOLE}Subject: a\r\nsubject: b\r\n\r\nhi"),
            " (Subject repeated)",
        ),
        ("", line(998), ""),
        ("", line(999), " (line over 998 bytes)"),
        (
            "",
            format!("{WHOLE}X: \u{fc}\r\n\r\nhi"),
            " (8-bit header without SMTPUTF8)",
        ),
        (" SMTPUTF8", format!("{WHOLE}X: \u{fc}\r\n\r\n\u{fc}"), ""),
        // Unknown fields, odd MIME and any character set are nothing to note.
        (
            "",
            format!(
                "{WHOLE}X-What: ?\r\nContent-Type: text/plain; charset=klingon; boundary\r\n\r\n\u{fc}"
            ),
            "",
        ),
    ] {
        let q = start("", Offline::default()).await;
        let mut c = Client::connect(&q).await;
        let r = c.cmd(&format!("MAIL FROM:<a@shop.test>{params}")).await;
        assert!(r.starts_with("250"), "{r}");
        assert!(c.cmd("RCPT TO:<shop@example.org>").await.starts_with("250"));
        assert!(c.cmd("DATA").await.starts_with("354"));
        c.w.write_all(format!("{raw}\r\n.\r\n").as_bytes())
            .await
            .unwrap();
        let r = c.reply().await;
        assert!(r.starts_with("250"), "{raw:.90?}: {r}");
        let opened = spooled(&q);
        assert_eq!(&*opened.message, format!("{raw}\r\n").as_bytes());
        let got = &opened.meta.authentication_results;
        assert_eq!(*got, format!("offline{odd}; spf=none"), "{raw:.90?}");
    }
}

#[tokio::test]
async fn full_queue_says_try_later() {
    let q = start(
        "[relay.limits]\nmax_messages = 2\nhigh_water = 0.5\nlow_water = 0.25",
        Offline::default(),
    )
    .await;
    let mut c = Client::connect(&q).await;
    assert!(
        c.send("a@shop.test", "shop@example.org", MSG)
            .await
            .starts_with("250")
    );
    let r = c.send("b@other.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("452"), "{r}");
}

#[tokio::test]
async fn a_client_that_talks_first_is_refused() {
    let q = start(
        "[relay.limits]\nbanner_delay = \"300ms\"",
        Offline::default(),
    )
    .await;
    let (r, mut w) = TcpStream::connect(("127.0.0.1", q.port))
        .await
        .unwrap()
        .into_split();
    w.write_all(b"EHLO eager.test\r\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await.unwrap();
    assert!(line.starts_with("554 5.5.1"), "{line}");

    // One that waits is greeted.
    let start = std::time::Instant::now();
    let _c = Client::connect(&q).await;
    assert!(start.elapsed() >= Duration::from_millis(300));
}
