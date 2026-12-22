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
    free_port, free_udp_port, link_key, lmtp_sink, send, wait_for_port, wait_until,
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
