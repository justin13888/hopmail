//! The whole path in one process: SMTP into the relay, sealed, offered to a drain over the QUIC
//! link, opened, and delivered to an LMTP sink.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::config::{DrainConfig, DrainFile, RelayConfig, RelayFile};
use hopmail_core::link::PublicKey;
use hopmail_core::secret::ExposeSecret as _;
use hopmail_drain::custody::Custody;
use hopmail_drain::metrics::DrainMetrics;
use hopmail_e2e::harness::{
    free_port, free_udp_port, link_key, lmtp_sink, send, send_from, wait_for_port, wait_until,
};
use hopmail_relay::aliases::{NewAlias, Note};
use hopmail_relay::model::{AliasState, User};
use hopmail_relay::spool::Spool;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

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
        if parts
            .aliases
            .store()
            .alias("shop@example.org")
            .unwrap()
            .is_none()
        {
            Self::add_alias(&parts).await;
        }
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

    /// Creates the user `local:me` and the alias `shop@example.org`.
    async fn add_alias(parts: &hopmail_relay::run::Parts) {
        let user = User {
            id: "local:me".into(),
            name: "me".into(),
            sealed_target: None,
            account_public: None,
            admin: true,
            chosen_alias_limit: 10,
            created_at: 0,
        };
        parts.aliases.ensure_user(user).await.unwrap();
        let alias = NewAlias {
            email: Some("shop@example.org".into()),
            state: Some(AliasState::Enabled),
            // Its own target, so it travels sealed to the drain (not `default_target`).
            targets: vec!["shop-box@mail.internal".into()],
            note: Note {
                for_domain: Some("shop.example".into()),
                tag: Some("shopping".into()),
                ..Note::default()
            },
            ..NewAlias::default()
        };
        parts.aliases.create("local:me", alias).await.unwrap();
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

/// How many recipient stanzas a stored sealed field carries.
fn stanzas(field: &str) -> usize {
    use base64::Engine as _;
    let sealed = base64::engine::general_purpose::STANDARD
        .decode(field)
        .unwrap();
    String::from_utf8_lossy(&sealed)
        .matches("\n-> mlkem768x25519 ")
        .count()
}

/// A key rotation as the README describes it: the relay gains a key, the drain accepts both
/// counts, and the stored target and note are sealed again to the new set over the link.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_rotation_reseals_stored_fields() {
    let mut w = World::new().await;
    // Before: the alias's target and note are sealed to the drain's key alone, under a key set
    // the relay recorded.
    {
        let mut reg = prometheus_client::registry::Registry::default();
        let parts = hopmail_relay::run::open(&w.relay(""), &mut reg).unwrap();
        World::add_alias(&parts).await;
        parts.aliases.store().set_sealed_to(1).unwrap();
    }
    let new_key = hopmail_core::seal::generate();
    let both = vec![w.recipient.clone(), new_key.recipient.clone()];
    let mut q = w.relay("");
    q.seal.recipients.clone_from(&both);
    let spool = w.start_relay(q).await;
    let store = spool.store().clone();
    let fields = || {
        let a = store.alias("shop@example.org").unwrap().unwrap();
        [a.sealed_target.unwrap(), a.sealed_note.unwrap()]
    };
    assert_eq!(fields().map(|f| stanzas(&f)), [1, 1]);

    let mut d = w.drain("drain-link.key");
    d.expect_stanzas = hopmail_core::config::ExpectStanzas::new(vec![1, 2]).unwrap();
    d.seal_recipients = both;
    let _ = w.start_drain(d);
    wait_until("the stored fields are sealed to both keys", || {
        fields().map(|f| stanzas(&f)) == [2, 2]
    })
    .await;
    wait_until("the relay recorded the new key set", || {
        store.sealed_to().unwrap() != Some(1)
    })
    .await;
    // The old count is no longer needed for them.
    let opener = hopmail_core::seal::Opener::load(&[w.p("drain.key")], &[2]).unwrap();
    for f in fields() {
        use base64::Engine as _;
        let sealed = base64::engine::general_purpose::STANDARD.decode(f).unwrap();
        opener.open(&sealed).unwrap();
    }

    // Mail sealed to both keys still reaches the alias's target, with its note's headers.
    let reply = send(w.smtp, "shop@example.org", "Subject: rotated\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "shop-box@mail.internal");
    assert!(msg.contains("X-Hopmail-Tag: shopping\r\n"), "{msg}");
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

/// Points `shop@example.org` at `targets`, in the store of a relay that isn't running yet.
async fn retarget(w: &World, targets: &[&str]) {
    let mut reg = prometheus_client::registry::Registry::default();
    let parts = hopmail_relay::run::open(&w.relay(""), &mut reg).unwrap();
    World::add_alias(&parts).await;
    let id = parts.aliases.store().alias("shop@example.org").unwrap();
    let patch = hopmail_relay::aliases::AliasPatch {
        targets: Some(targets.iter().map(|t| (*t).to_owned()).collect()),
        ..Default::default()
    };
    let id = id.unwrap().id;
    parts.aliases.update(None, &id, patch).await.unwrap();
}

/// The value of a drain delivery counter.
fn deliveries(m: &DrainMetrics, result: &str) -> u64 {
    use prometheus_client::metrics::family::Family;
    let f: &Family<_, prometheus_client::metrics::counter::Counter> = &m.deliveries;
    f.get_or_create(&vec![("result", result.into())]).get()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_recipient_goes_to_the_fallback_mailbox() {
    let mut w = World::new().await;
    retarget(&w, &["gone@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    let (_, metrics) = w.start_drain(d);
    let reply = send(w.smtp, "shop@example.org", "Subject: lost?\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "fallback@mail.internal");
    assert!(
        msg.contains("X-Hopmail-Original-To: shop@example.org\r\n"),
        "{msg}"
    );
    assert!(
        msg.contains("X-Hopmail-Fallback: refused; code=550 5.1.1\r\n"),
        "{msg}"
    );
    assert!(!msg.contains("gone@"), "the reply's text stays out: {msg}");
    wait_until("custody is empty", || custody(&w) == 0).await;
    assert_eq!(deliveries(&metrics, "fallback"), 1);
    assert_eq!(deliveries(&metrics, "delivered"), 0);
    assert!(w.delivered.try_recv().is_err(), "delivered once");
    w.stop.send(true).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fallback_delivery_forms() {
    let mut w = World::new().await;
    retarget(&w, &["a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    let (_, metrics) = w.start_drain(d);

    let body = "Subject: one\r\n\r\nbody";
    let r = send_from(w.smtp, "bad@shop.test", "shop@example.org", body).await;
    assert!(r.starts_with("250"), "{r}");
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "fallback@mail.internal");
    assert!(
        msg.contains("X-Hopmail-Original-From: bad@shop.test\r\n"),
        "{msg}"
    );
    assert!(msg.ends_with(&format!("{body}\r\n")), "unchanged: {msg}");

    let body = "Refuse: yes\r\nSubject: two\r\n\r\nbody";
    let r = send(w.smtp, "shop@example.org", body).await;
    assert!(r.starts_with("250"), "{r}");
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "fallback@mail.internal");
    let (cover, attached) = msg.split_once("\r\n\r\n").unwrap();
    assert!(
        cover.contains("Content-Type: application/octet-stream"),
        "{cover}"
    );
    assert!(
        !cover.contains("shop.test"),
        "nothing of the sender's in the cover: {cover}"
    );
    assert!(
        attached.contains("X-Hopmail-Original-To: shop@example.org\r\n"),
        "{attached}"
    );
    assert!(
        attached.ends_with(&format!("{body}\r\n")),
        "unchanged: {attached}"
    );

    wait_until("custody is empty", || custody(&w) == 0).await;
    assert_eq!(deliveries(&metrics, "fallback"), 2);
    assert_eq!(deliveries(&metrics, "permfail"), 0);
    assert_eq!(deliveries(&metrics, "tempfail"), 0);
    w.stop.send(true).unwrap();
}

/// A message the server keeps deferring while it takes others reaches the fallback; mail an outage
/// defers for far longer never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_message_deferred_on_its_own_counts_as_refused() {
    let mut w = World::new().await;
    retarget(&w, &["a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    d.deferred_max = hopmail_core::units::Span(std::time::Duration::from_secs(2));
    let (_, metrics) = w.start_drain(d);

    // An outage: everything is deferred, for longer than the limit.
    *w.sink_reply.lock().unwrap() = "451 4.3.0 broken";
    for n in 0..5 {
        let body = format!("Subject: outage {n}\r\n\r\nbody");
        assert!(
            send(w.smtp, "shop@example.org", &body)
                .await
                .starts_with("250")
        );
    }
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    assert!(deliveries(&metrics, "tempfail") >= 10);
    *w.sink_reply.lock().unwrap() = "250 2.0.0 delivered";
    for _ in 0..5 {
        assert_eq!(w.delivered().await.0, "a@mail.internal");
    }
    assert_eq!(deliveries(&metrics, "fallback"), 0);

    // One message alone, while others get through.
    let body = "Refuse: soon\r\nSubject: soon\r\n\r\nbody";
    assert!(
        send(w.smtp, "shop@example.org", body)
            .await
            .starts_with("250")
    );
    let caught = loop {
        assert!(
            send(w.smtp, "shop@example.org", "Subject: other\r\n\r\nbody")
                .await
                .starts_with("250")
        );
        let (to, msg) = w.delivered().await;
        if to == "fallback@mail.internal" {
            break msg;
        }
        assert!(msg.contains("Subject: other"), "{msg}");
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    };
    assert!(
        caught.contains("X-Hopmail-Fallback: refused; code=450 4.0.0"),
        "{caught}"
    );
    assert!(
        caught.ends_with(&format!("{body}\r\n")),
        "unchanged: {caught}"
    );
    assert_eq!(deliveries(&metrics, "fallback"), 1);
    w.stop.send(true).unwrap();
}

/// A mailbox that takes nothing keeps its mail waiting, whatever other mailboxes take.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_mailbox_never_sends_its_mail_elsewhere() {
    let mut w = World::new().await;
    retarget(&w, &["busy@mail.internal", "a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    d.deferred_max = hopmail_core::units::Span(std::time::Duration::from_millis(1));
    let (_, metrics) = w.start_drain(d);
    for _ in 0..5 {
        send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        assert_eq!(w.delivered().await.0, "a@mail.internal");
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    }
    // Nor does one that takes only some of its mail for now.
    send(w.smtp, "shop@example.org", "Refuse: large\r\n\r\nbody").await;
    for _ in 0..5 {
        send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        assert_eq!(w.delivered().await.0, "a@mail.internal");
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    }
    wait_until("deferrals", || deliveries(&metrics, "tempfail") >= 15).await;
    assert_eq!(deliveries(&metrics, "fallback"), 0);
    assert_eq!(custody(&w), 11);
    w.stop.send(true).unwrap();
}

/// One copy, also if the alias and the setting spell the fallback mailbox differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fallback_mailbox_is_one_mailbox_in_any_case() {
    for order in [
        ["gone@mail.internal", "fallback@mail.internal"],
        ["fallback@mail.internal", "gone@mail.internal"],
    ] {
        let mut w = World::new().await;
        retarget(&w, &order).await;
        let _spool = w.start_relay(w.relay("")).await;
        let mut d = w.drain("drain-link.key");
        d.deliver.fallback = Some("Fallback@mail.internal".into());
        let _drain = w.start_drain(d);
        send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        w.delivered().await;
        wait_until("custody is empty", || custody(&w) == 0).await;
        assert!(w.delivered.try_recv().is_err(), "one copy");
        w.stop.send(true).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_room_applies() {
    let mut w = World::new().await;
    retarget(&w, &["a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    d.deferred_room = hopmail_core::units::ByteSize(50_000);
    let (_, metrics) = w.start_drain(d);
    let big = format!(
        "Refuse: soon\r\n\r\n{}",
        "0123456789abcdef\r\n".repeat(2_000)
    );
    for _ in 0..2 {
        assert!(
            send(w.smtp, "shop@example.org", &big)
                .await
                .starts_with("250")
        );
    }
    // With no other mail at all.
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "fallback@mail.internal");
    assert!(msg.contains("code=450 4.0.0"), "{msg}");
    // Both may leave at once: each sees the other as what fills the room.
    wait_until("its record", || deliveries(&metrics, "fallback") >= 1).await;
    w.stop.send(true).unwrap();
}

/// The fallback mailbox may be the alias's own inbox, as with one user: it still gets the message in
/// a form it takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_that_is_the_inbox_itself_gets_the_other_forms() {
    let mut w = World::new().await;
    retarget(&w, &["a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("A@mail.internal".into());
    let (_, metrics) = w.start_drain(d);
    send(w.smtp, "shop@example.org", "Refuse: yes\r\n\r\nbody").await;
    let (_, msg) = w.delivered().await;
    assert!(msg.contains("filename=\"message.eml\""), "{msg}");
    wait_until("custody is empty", || custody(&w) == 0).await;
    assert_eq!(deliveries(&metrics, "fallback"), 1);
    w.stop.send(true).unwrap();
}

/// A server that answers `554` or `421` before it has seen a message refuses none: nothing is deleted
/// or sent to the fallback, however small the limits, and all of it arrives afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_server_refuses_no_message() {
    for closed in ["554 5.3.2 closed", "421 4.3.2 closed"] {
        let mut w = World::new().await;
        retarget(&w, &["a@mail.internal"]).await;
        let _spool = w.start_relay(w.relay("")).await;
        let mut d = w.drain("drain-link.key");
        d.deliver.fallback = Some("fallback@mail.internal".into());
        d.deferred_max = hopmail_core::units::Span(std::time::Duration::from_millis(1));
        d.deferred_room = hopmail_core::units::ByteSize(1);
        d.refused_max = Some(hopmail_core::units::ByteSize(1));
        let (_, metrics) = w.start_drain(d);
        *w.sink_reply.lock().unwrap() = closed;
        for _ in 0..3 {
            send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        }
        wait_until("deferrals", || deliveries(&metrics, "tempfail") >= 9).await;
        assert_eq!(deliveries(&metrics, "permfail"), 0);
        *w.sink_reply.lock().unwrap() = "250 2.0.0 delivered";
        for _ in 0..3 {
            assert_eq!(w.delivered().await.0, "a@mail.internal");
        }
        assert_eq!(deliveries(&metrics, "fallback"), 0);
        w.stop.send(true).unwrap();
    }
}

/// `refused_max` deletes nothing that got a `4xx`, in any form. The notice has a form
/// without addresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_what_is_refused_for_good_is_deleted() {
    let mut w = World::new().await;
    retarget(&w, &["a@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    d.deferred_max = hopmail_core::units::Span(std::time::Duration::from_millis(1));
    d.refused_max = Some(hopmail_core::units::ByteSize(1));
    let (_, metrics) = w.start_drain(d);
    send(w.smtp, "shop@example.org", "Refuse: later\r\n\r\nbody").await;
    // Until its deferrals count, and so the fallback was tried too.
    for _ in 0..8 {
        send(w.smtp, "shop@example.org", "Subject: other\r\n\r\nbody").await;
        assert_eq!(w.delivered().await.0, "a@mail.internal");
        tokio::time::sleep(std::time::Duration::from_millis(900)).await;
    }
    assert!(deliveries(&metrics, "tempfail") >= 3);
    assert_eq!(deliveries(&metrics, "permfail"), 0);
    assert_eq!(custody(&w), 1, "still there");

    // Nor what a full fallback mailbox would take later.
    let before = deliveries(&metrics, "tempfail");
    send(w.smtp, "shop@example.org", "Refuse: full\r\n\r\nbody").await;
    wait_until("it's tried", || deliveries(&metrics, "tempfail") > before).await;
    assert_eq!(custody(&w), 2, "still there");
    // Nor what the recipient's own mailbox would, whatever the fallback says.
    send(w.smtp, "shop@example.org", "Refuse: own full\r\n\r\nbody").await;
    wait_until("it's in custody", || custody(&w) == 3).await;
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    assert_eq!(deliveries(&metrics, "permfail"), 0);
    assert_eq!(custody(&w), 3, "still there");

    let body = "Refuse: always\r\n\r\nbody";
    send_from(w.smtp, "blocked@shop.test", "shop@example.org", body).await;
    let (to, msg) = w.delivered().await;
    assert_eq!(to, "fallback@mail.internal");
    assert!(msg.contains("so it was deleted"), "{msg}");
    assert!(!msg.contains("shop"), "no address in it: {msg}");
    wait_until("only those three are left", || custody(&w) == 3).await;
    w.stop.send(true).unwrap();
}

/// Past `refused_max`, a message refused in every form leaves a notice and is removed,
/// and other mail goes on. While the mailbox takes no notice either, nothing is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_mail_past_its_limit_leaves_a_notice() {
    for (fallback, kept) in [("fallback@mail.internal", 1), ("gone@fallback.internal", 3)] {
        let mut w = World::new().await;
        retarget(&w, &["a@mail.internal"]).await;
        let _spool = w.start_relay(w.relay("")).await;
        let mut d = w.drain("drain-link.key");
        d.deliver.fallback = Some(fallback.into());
        // Room for one of them.
        d.refused_max = Some(hopmail_core::units::ByteSize(60_000));
        let (_, metrics) = w.start_drain(d);
        let big = format!(
            "Refuse: always\r\n\r\n{}",
            "0123456789abcdef\r\n".repeat(2_000)
        );
        for n in 1..=3 {
            assert!(
                send(w.smtp, "shop@example.org", &big)
                    .await
                    .starts_with("250")
            );
            wait_until("a refusal", || deliveries(&metrics, "permfail") >= n).await;
            if n > 1 && kept == 1 {
                let (to, msg) = w.delivered().await;
                assert_eq!(to, fallback);
                assert!(msg.contains("From: sender@shop.test\r\n"), "{msg}");
                assert!(msg.contains("To: shop@example.org\r\n"), "{msg}");
                assert!(!msg.contains("0123456789abcdef"), "the notice only");
            }
        }
        wait_until("custody settles", || custody(&w) == kept).await;
        send(w.smtp, "shop@example.org", "Subject: hello\r\n\r\nbody").await;
        let (to, msg) = w.delivered().await;
        assert_eq!(to, "a@mail.internal");
        assert!(msg.contains("Subject: hello"), "{msg}");
        wait_until("only the refused are left", || custody(&w) == kept).await;
        w.stop.send(true).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deferred_recipient_never_goes_to_the_fallback() {
    let mut w = World::new().await;
    retarget(&w, &["busy@mail.internal"]).await;
    let _spool = w.start_relay(w.relay("")).await;
    let mut d = w.drain("drain-link.key");
    d.deliver.fallback = Some("fallback@mail.internal".into());
    let (_, metrics) = w.start_drain(d);
    send(w.smtp, "shop@example.org", "Subject: wait\r\n\r\nbody").await;
    wait_until("a deferral", || deliveries(&metrics, "tempfail") > 0).await;
    assert!(w.delivered.try_recv().is_err());
    assert_eq!(custody(&w), 1);
    w.stop.send(true).unwrap();
}

/// One alias, four inboxes: each accepted copy is delivered once and recorded, whatever the
/// others answer, and only the ones still owed are tried again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_inbox_of_an_alias_is_delivered_on_its_own() {
    let mut w = World::new().await;
    let inboxes = [
        "gone@mail.internal",
        "a@mail.internal",
        "busy@mail.internal",
        "b@mail.internal",
    ];
    retarget(&w, &inboxes).await;
    let _spool = w.start_relay(w.relay("")).await;
    let (_, metrics) = w.start_drain(w.drain("drain-link.key"));
    let reply = send(w.smtp, "shop@example.org", "Subject: all\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    let got = [w.delivered().await, w.delivered().await];
    assert_eq!(
        got.each_ref().map(|(to, _)| to.as_str()),
        ["a@mail.internal", "b@mail.internal"]
    );
    for (_, msg) in &got {
        assert!(
            msg.contains("X-Hopmail-Original-To: shop@example.org\r\n"),
            "{msg}"
        );
        for other in inboxes {
            assert!(!msg.contains(other), "one inbox names another: {msg}");
        }
    }
    // The deferred one brings the message round again; the two that have it don't get it twice.
    wait_until("a second attempt", || deliveries(&metrics, "tempfail") >= 2).await;
    assert_eq!(deliveries(&metrics, "delivered"), 2);
    assert!(w.delivered.try_recv().is_err(), "each delivered once");
    assert_eq!(custody(&w), 1, "kept for the inboxes still owed");
    w.stop.send(true).unwrap();
}

/// A fallback mailbox that refuses or defers too: nothing is lost, and nothing is called done.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fallback_that_refuses_or_defers_leaves_it_in_custody() {
    for (fallback, counted) in [
        ("gone@fallback.internal", "permfail"),
        ("busy@fallback.internal", "tempfail"),
    ] {
        let mut w = World::new().await;
        retarget(&w, &["gone@mail.internal", "a@mail.internal"]).await;
        let _spool = w.start_relay(w.relay("")).await;
        let mut d = w.drain("drain-link.key");
        d.deliver.fallback = Some(fallback.into());
        let (_, metrics) = w.start_drain(d);
        send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        assert_eq!(w.delivered().await.0, "a@mail.internal");
        wait_until("the outcome", || deliveries(&metrics, counted) > 0).await;
        assert_eq!(deliveries(&metrics, "fallback"), 0);
        assert_eq!(custody(&w), 1, "{fallback}: still in custody");
        assert!(w.delivered.try_recv().is_err(), "the other inbox once");
        w.stop.send(true).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fallback_mailbox_gets_one_copy() {
    for inboxes in [
        [
            "gone@a.internal",
            "gone@b.internal",
            "fallback@mail.internal",
        ],
        [
            "fallback@mail.internal",
            "gone@a.internal",
            "gone@b.internal",
        ],
    ] {
        let mut w = World::new().await;
        retarget(&w, &inboxes).await;
        let _spool = w.start_relay(w.relay("")).await;
        let mut d = w.drain("drain-link.key");
        d.deliver.fallback = Some("fallback@mail.internal".into());
        let _ = w.start_drain(d);
        send(w.smtp, "shop@example.org", "Subject: x\r\n\r\nbody").await;
        assert_eq!(w.delivered().await.0, "fallback@mail.internal");
        wait_until("custody is empty", || custody(&w) == 0).await;
        assert!(w.delivered.try_recv().is_err(), "{inboxes:?}: one copy");
        w.stop.send(true).unwrap();
    }
}

/// However large an alias's stored note, and however often its address is repeated, a message the
/// relay accepts is one the drain takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_oversized_note_never_strands_mail() {
    let mut w = World::new().await;
    let inboxes: Vec<String> = (0..8).map(|i| format!("i{i}@mail.internal")).collect();
    retarget(&w, &inboxes.iter().map(String::as_str).collect::<Vec<_>>()).await;
    let q = w.relay("");
    {
        // As stored before notes had a limit.
        let mut reg = prometheus_client::registry::Registry::default();
        let parts = hopmail_relay::run::open(&q, &mut reg).unwrap();
        let set = |a: &mut hopmail_relay::model::Alias| {
            a.sealed_note = Some("x".repeat(1_400_000));
            true
        };
        parts
            .aliases
            .store()
            .update_alias("shop@example.org", set)
            .unwrap();
    }
    let spool = w.start_relay(q).await;
    let _ = w.start_drain(w.drain("drain-link.key"));
    let to = ["shop@example.org"; 25].join(">\r\nRCPT TO:<");
    let reply = send(w.smtp, &to, "Subject: x\r\n\r\nbody").await;
    assert!(reply.starts_with("250"), "{reply}");
    let mut got = Vec::new();
    for _ in &inboxes {
        got.push(w.delivered().await.0);
    }
    got.sort();
    assert_eq!(
        got, inboxes,
        "each inbox once, however often the address was named"
    );
    wait_until("spool and custody are empty", || {
        spool.usage().messages == 0 && custody(&w) == 0
    })
    .await;
    assert!(w.delivered.try_recv().is_err());
    w.stop.send(true).unwrap();
}
