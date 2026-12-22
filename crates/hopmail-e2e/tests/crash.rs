//! SIGKILL the relay or the drain at each point where durability changes hands, restart it, and
//! check the guarantees: no `250` before the message is durable somewhere, nothing lost after it,
//! and neither side logging a `lost` error.
//!
//! The relay and the drain run as child processes: this test binary, re-run with
//! `HOPMAIL_E2E_CHILD` set, as the `child` test. `HOPMAIL_CRASH_AT` names the
//! [`hopmail_core::crash::point`] where the child kills itself.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hopmail_core::config::{DrainFile, RelayFile};
use hopmail_core::link::PublicKey;
use hopmail_core::secret::ExposeSecret as _;
use hopmail_e2e::harness::{
    free_port, free_udp_port, link_key, lmtp_sink, send, wait_for_port, wait_until,
};
use hopmail_relay::aliases::NewAlias;
use hopmail_relay::model::{AliasState, User};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

/// Runs a relay or a drain from the config at `HOPMAIL_E2E_CONFIG` when `HOPMAIL_E2E_CHILD`
/// says which; otherwise passes at once.
#[test]
fn child() {
    let Ok(role) = std::env::var("HOPMAIL_E2E_CHILD") else {
        return;
    };
    let text = std::fs::read_to_string(std::env::var("HOPMAIL_E2E_CONFIG").unwrap()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let (_stop, shutdown) = watch::channel(false);
    rt.block_on(async move {
        let mut reg = prometheus_client::registry::Registry::default();
        if role == "relay" {
            let f = RelayFile::parse(&text).unwrap();
            let _guard =
                hopmail_core::telemetry::init(&f.log, &f.telemetry, 0, "hopmail-relay").unwrap();
            let parts = hopmail_relay::run::open(&f.relay, &mut reg).unwrap();
            let me = User {
                id: "local:me".into(),
                name: "me".into(),
                sealed_target: None,
                account_public: None,
                admin: true,
                chosen_alias_limit: 10,
                created_at: 0,
            };
            parts.aliases.ensure_user(me).await.unwrap();
            let alias = NewAlias {
                email: Some("shop@example.org".into()),
                state: Some(AliasState::Enabled),
                targets: vec!["shop-box@mail.internal".into()],
                ..NewAlias::default()
            };
            // After a restart it's already there.
            let _ = parts.aliases.create("local:me", alias).await;
            let deps = hopmail_relay::run::Deps {
                verify: Arc::new(hopmail_relay::auth::Offline::default()),
            };
            hopmail_relay::run::run(parts, deps, reg, None, shutdown)
                .await
                .unwrap();
        } else {
            let f = DrainFile::parse(&text).unwrap();
            let _guard =
                hopmail_core::telemetry::init(&f.log, &f.telemetry, 0, "hopmail-drain").unwrap();
            let prepared = hopmail_drain::run::prepare(&f.drain, &mut reg).unwrap();
            hopmail_drain::run::run(f.drain, prepared, reg, None, shutdown)
                .await
                .unwrap();
        }
    });
}

/// Two config files, an LMTP sink, and the children running them.
struct Stack {
    dir: tempfile::TempDir,
    smtp: u16,
    delivered: mpsc::UnboundedReceiver<(String, String)>,
    relay: Option<Child>,
    relay_log: PathBuf,
    drain: Option<Child>,
    starts: u32,
}

impl Stack {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let p = |f: &str| dir.path().join(f);
        let kp = hopmail_core::seal::generate();
        std::fs::write(p("drain.key"), format!("{}\n", kp.identity.expose_secret())).unwrap();
        std::fs::write(
            p("directory.key"),
            hopmail_core::hash::HashKey::generate().to_hex().as_str(),
        )
        .unwrap();
        let relay_key: PublicKey = link_key(&p("relay-link.key"));
        let drain_key: PublicKey = link_key(&p("drain-link.key"));
        let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let (tx, delivered) = mpsc::unbounded_channel();
        tokio::spawn(lmtp_sink(
            sink,
            Arc::new(Mutex::new("250 2.0.0 delivered")),
            tx,
        ));
        let (smtp, link) = (free_port(), free_udp_port());
        std::fs::write(
            p("relay.toml"),
            format!(
                r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:{smtp}"
data_dir = "{data}"
directory_key_file = "{dkey}"
default_target = "me@mail.internal"
seal = {{ recipients = ["{rcpt}"] }}
limits = {{ banner_delay = "0s" }}

[relay.link]
listen = "127.0.0.1:{link}"
key = "{key}"
drain_key = "{drain_key}"
handoff_timeout = "1s"
timeout = "2s"
retry_interval = "300ms"
"#,
                data = p("relay-data").display(),
                dkey = p("directory.key").display(),
                rcpt = kp.recipient,
                key = p("relay-link.key").display(),
            ),
        )
        .unwrap();
        std::fs::write(
            p("drain.toml"),
            format!(
                r#"
[drain]
data_dir = "{data}"
retry_interval = "300ms"
identities = ["{id}"]
expect_stanzas = 1
deliver = {{ lmtp = "{sink_addr}", timeout = "5s" }}

[drain.link]
relay = "127.0.0.1:{link}"
key = "{key}"
relay_key = "{relay_key}"
"#,
                data = p("drain-data").display(),
                id = p("drain.key").display(),
                key = p("drain-link.key").display(),
            ),
        )
        .unwrap();
        Self {
            dir,
            smtp,
            delivered,
            relay: None,
            relay_log: PathBuf::new(),
            drain: None,
            starts: 0,
        }
    }

    fn p(&self, f: &str) -> PathBuf {
        self.dir.path().join(f)
    }

    /// Starts `role`, set to kill itself at `crash_at`; its log goes to `<role>-<n>.log`.
    fn spawn(&mut self, role: &str, crash_at: Option<&str>) -> Child {
        self.starts += 1;
        let path = self.p(&format!("{role}-{}.log", self.starts));
        let log = std::fs::File::create(&path).unwrap();
        if role == "relay" {
            self.relay_log = path;
        }
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "child", "--nocapture", "--quiet"])
            .env("HOPMAIL_E2E_CHILD", role)
            .env("HOPMAIL_E2E_CONFIG", self.p(&format!("{role}.toml")))
            .env_remove("HOPMAIL_CRASH_AT")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log);
        if let Some(point) = crash_at {
            cmd.env("HOPMAIL_CRASH_AT", point);
        }
        cmd.spawn().unwrap()
    }

    async fn start_relay(&mut self, crash_at: Option<&str>) {
        let c = self.spawn("relay", crash_at);
        self.relay = Some(c);
        wait_for_port(self.smtp).await;
    }

    fn start_drain(&mut self, crash_at: Option<&str>) {
        let c = self.spawn("drain", crash_at);
        self.drain = Some(c);
    }

    /// Waits until the drain is connected to the running relay.
    async fn linked(&self) {
        wait_until("the drain is connected", || {
            std::fs::read_to_string(&self.relay_log).is_ok_and(|l| l.contains("drain connected"))
        })
        .await;
    }

    /// Waits for the next delivery. A killed relay doesn't close the link, so a drain that was
    /// connected to it only notices at the idle timeout; until it reconnects, mail is spooled.
    async fn delivered(&mut self) -> String {
        let within = hopmail_core::link::IDLE_TIMEOUT + Duration::from_secs(15);
        tokio::time::timeout(within, self.delivered.recv())
            .await
            .expect("delivered within the idle timeout and 15s")
            .unwrap()
            .1
    }

    /// Asserts nothing more is delivered within two seconds.
    async fn nothing_more(&mut self) {
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(self.delivered.try_recv().is_err(), "nothing more delivered");
    }

    /// Relay spool files (not drafts).
    fn spooled(&self) -> usize {
        std::fs::read_dir(self.p("relay-data/spool")).map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().file_name() != "tmp")
                .count()
        })
    }

    /// Asserts no log so far has a `lost` error, then kills what's running.
    fn finish(mut self) {
        for c in [self.relay.take(), self.drain.take()].into_iter().flatten() {
            kill(c);
        }
        for e in std::fs::read_dir(self.dir.path()).unwrap() {
            let path = e.unwrap().path();
            if path.extension().is_some_and(|x| x == "log") {
                assert_no_lost(&path);
            }
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        for c in [self.relay.take(), self.drain.take()].into_iter().flatten() {
            kill(c);
        }
    }
}

fn kill(mut c: Child) {
    let _ = c.kill();
    let _ = c.wait();
}

/// Waits for `c` to die of SIGKILL at its crash point.
async fn killed(c: &mut Option<Child>) {
    let mut c = c.take().expect("running");
    for _ in 0..150 {
        if let Some(status) = c.try_wait().unwrap() {
            assert_eq!(
                status.signal(),
                Some(9),
                "killed at its crash point: {status}"
            );
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    kill(c);
    panic!("never reached its crash point");
}

fn assert_no_lost(log: &Path) {
    for line in std::fs::read_to_string(log).unwrap().lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        assert!(
            !(v["level"] == "ERROR" && v["kind"] == "lost"),
            "{}: {line}",
            log.display()
        );
    }
}

const MSG: &str = "Subject: crash\r\n\r\nbody";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_killed_during_data() {
    let mut s = Stack::new().await;
    s.start_drain(None);
    s.start_relay(Some("relay.data")).await;
    assert_eq!(send(s.smtp, "shop@example.org", MSG).await, "", "no 250");
    killed(&mut s.relay).await;

    s.start_relay(None).await;
    s.nothing_more().await;
    assert_eq!(s.spooled(), 0);
    // The sender retries, and that goes through.
    let reply = send(s.smtp, "shop@example.org", MSG).await;
    assert!(reply.starts_with("250"), "{reply}");
    assert!(s.delivered().await.contains("Subject: crash"));
    s.nothing_more().await;
    s.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_killed_during_a_spills_fsync() {
    let mut s = Stack::new().await;
    // No drain, so the message is spilled.
    s.start_relay(Some("relay.spill")).await;
    assert_eq!(send(s.smtp, "shop@example.org", MSG).await, "", "no 250");
    killed(&mut s.relay).await;

    s.start_relay(None).await;
    assert_eq!(s.spooled(), 0, "the unindexed spill isn't kept");
    let drafts = std::fs::read_dir(s.p("relay-data/spool/tmp"))
        .unwrap()
        .count();
    assert_eq!(drafts, 0, "the draft is cleaned up");
    s.start_drain(None);
    s.nothing_more().await;
    s.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_killed_between_durable_and_250() {
    let mut s = Stack::new().await;
    s.start_drain(None);
    s.start_relay(Some("relay.durable")).await;
    s.linked().await;
    assert_eq!(send(s.smtp, "shop@example.org", MSG).await, "", "no 250");
    killed(&mut s.relay).await;

    // The drain has it, so it's delivered, though the sender will most likely send it again.
    assert!(s.delivered().await.contains("Subject: crash"));
    s.start_relay(None).await;
    s.nothing_more().await;
    s.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_killed_between_fsync_and_durable() {
    let mut s = Stack::new().await;
    s.start_relay(None).await;
    s.start_drain(Some("drain.custody"));
    s.linked().await;
    let reply = send(s.smtp, "shop@example.org", MSG).await;
    assert!(
        reply.starts_with("250"),
        "spilled after handoff_timeout: {reply}"
    );
    killed(&mut s.drain).await;
    assert_eq!(s.spooled(), 1, "the relay kept it");

    s.start_drain(None);
    assert!(s.delivered().await.contains("Subject: crash"));
    wait_until("the relay's spool is empty", || s.spooled() == 0).await;
    s.nothing_more().await;
    s.finish();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_killed_between_2xx_and_recording_it() {
    let mut s = Stack::new().await;
    s.start_relay(None).await;
    s.start_drain(Some("drain.delivered"));
    s.linked().await;
    let reply = send(s.smtp, "shop@example.org", MSG).await;
    assert!(reply.starts_with("250"), "{reply}");
    let first = s.delivered().await;
    killed(&mut s.drain).await;

    // Delivered but not recorded, so it's delivered again: a duplicate, never a loss.
    s.start_drain(None);
    let second = s.delivered().await;
    let id = |m: &str| {
        m.lines()
            .find(|l| l.starts_with("X-Hopmail-Id:"))
            .unwrap()
            .to_owned()
    };
    assert_eq!(id(&first), id(&second), "the same message");
    s.nothing_more().await;
    s.finish();
}
