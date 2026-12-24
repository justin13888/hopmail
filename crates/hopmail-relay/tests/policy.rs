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
    _dir: tempfile::TempDir,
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
        if class.is_none() {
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
        _dir: dir,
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

#[tokio::test]
async fn a_starttls_session_is_counted_under_its_version_and_group() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let cert = fixtures.join("smtp-cert.pem");
    let tls = format!(
        "[relay.tls]\ncert = \"{}\"\nkey = \"{}\"\nrequire = true\n[relay.limits]",
        cert.display(),
        fixtures.join("smtp-key.pem").display(),
    );
    let q = start(&tls, Offline::default()).await;

    let mut s = BufReader::new(TcpStream::connect(("127.0.0.1", q.port)).await.unwrap());
    assert!(read_reply(&mut s).await.starts_with("220"));
    assert!(
        command(&mut s, "EHLO client.test")
            .await
            .contains("STARTTLS")
    );
    assert!(command(&mut s, "STARTTLS").await.starts_with("220"));
    assert_eq!(s.buffer(), b"");

    let mut roots = rustls::RootCertStore::empty();
    for c in hopmail_core::tls::load_certs(&cert).unwrap() {
        roots.add(c).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(hopmail_core::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("mx.example.org").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, s.into_inner())
        .await
        .unwrap();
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

#[tokio::test]
async fn dmarc_reject_is_enforced() {
    let q = start(
        "",
        Offline {
            dmarc_reject: true,
            ..Offline::default()
        },
    )
    .await;
    let mut c = Client::connect(&q).await;
    let r = c.send("a@shop.test", "shop@example.org", MSG).await;
    assert!(r.starts_with("550 5.7.1"), "{r}");
    assert_eq!(q.spool.usage().messages, 0);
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
