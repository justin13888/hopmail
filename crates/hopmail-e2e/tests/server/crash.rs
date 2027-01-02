//! Killed at each point where what's durable changes, the server keeps what it acknowledged, and
//! keeps it once (FLO.1, FLO.3, JRN.1).
//!
//! Every server here starts without dying, and is armed by a file once it's up: opening the volume
//! writes to the server's own journal, so the journal's points come by before any mail does. The
//! supervisor starts a store that died again, and the test then kills all of it and starts anew.

use serde_json::json;

use super::harness::Server;
use super::jmap::Jmap;
use super::message;

const ARMED: &str = "armed";

/// One server, and what it has acknowledged.
struct Crashes {
    server: Server,
    kept: Vec<String>,
}

impl Crashes {
    fn new() -> Self {
        let mut server = Server::new();
        let kept = vec![message("first", "First")];
        server.deliver(&kept[0]);
        server.stop();
        Self { server, kept }
    }

    /// Runs a server that will die at `points` once [`arm`](Self::arm) is called.
    fn start(&mut self, points: &str) {
        let armed = self.server.path(ARMED);
        let env = [
            ("HOPMAIL_CRASH_AT", points),
            ("HOPMAIL_CRASH_ONCE_THERE", armed.to_str().unwrap()),
        ];
        self.server.start(&env);
    }

    fn arm(&self) {
        std::fs::write(self.server.path(ARMED), "").unwrap();
    }

    /// Kills what's left, and starts one that doesn't die.
    fn restart(&mut self) {
        self.server.kill();
        std::fs::remove_file(self.server.path(ARMED)).unwrap();
        self.server.start(&[]);
    }

    /// Dies at `points` during a delivery, the store `deaths` times in all. The edge, which had no
    /// answer, sends the message again.
    fn delivery(&mut self, points: &str, deaths: usize) {
        println!("--- {points}");
        self.start(points);
        let mut lmtp = self.server.lmtp();
        // The store is there, and so is what was kept.
        assert_eq!(self.server.messages().len(), self.kept.len());
        self.arm();
        let mail = message(points, points);
        let answer = lmtp.send(&mail).unwrap_or_default();
        assert!(!answer.starts_with('2'), "{points}: {answer}");
        self.server.store_died(deaths);
        self.restart();
        self.server.deliver(&mail);
        self.kept.push(mail);
        let mut there = self.server.messages();
        let uids: Vec<_> = there.iter().map(|(uid, _)| *uid).collect();
        assert!(uids.is_sorted_by(|a, b| a < b), "{uids:?}");
        // In the order they came.
        let there: Vec<_> = there.drain(..).map(|(_, message)| message).collect();
        assert_eq!(there, self.kept, "{points}");
        self.server.stop();
    }
}

#[test]
fn killed_while_a_message_is_written() {
    let mut crashes = Crashes::new();
    for point in [
        "container.written",
        "container.synced",
        "container.renamed",
        "container.durable",
        "store.object",
    ] {
        crashes.delivery(point, 1);
    }
}

/// The first commit after a start begins a segment.
#[test]
fn killed_while_a_segment_is_begun() {
    let mut crashes = Crashes::new();
    for copy in [1, 2] {
        for step in ["written", "synced", "renamed", "durable"] {
            crashes.delivery(&format!("journal.segment.{copy}.{step}"), 1);
        }
    }
}

#[test]
fn killed_while_a_delivery_is_committed() {
    let mut crashes = Crashes::new();
    for point in [
        "journal.commit.1.written",
        "journal.commit.1.synced",
        "journal.commit.2.written",
        "journal.commit.2.synced",
        "store.committed",
    ] {
        crashes.delivery(point, 1);
    }
}

/// The store that's started after the first crash finds copies that differ, and dies repairing them.
#[test]
fn killed_again_while_it_recovers() {
    let mut crashes = Crashes::new();
    for step in ["written", "synced", "renamed", "durable"] {
        let points = format!("journal.commit.1.synced,journal.repair.{step}");
        crashes.delivery(&points, 2);
    }
}

/// FLO.6: a change is there whole or not at all, and what was acknowledged before it stays.
#[test]
fn killed_while_flags_change() {
    let mut crashes = Crashes::new();
    for copy in [1, 2] {
        for step in ["written", "synced"] {
            let point = format!("journal.commit.{copy}.{step}");
            println!("--- {point}");
            crashes.start(&point);
            let (mut imap, _) = crashes.server.inbox();
            let uid = imap.messages()[0].0;
            let kept = format!("kept{copy}{step}");
            imap.ok(&format!("UID STORE {uid} +FLAGS ({kept})"));
            crashes.arm();
            let store = format!("UID STORE {uid} +FLAGS (one{copy}{step} other{copy}{step})");
            let answer = imap.try_command(&store).unwrap_or_default();
            assert!(!answer.contains("t OK"), "{point}: {answer}");
            crashes.server.store_died(1);
            crashes.restart();
            let (mut imap, _) = crashes.server.inbox();
            let flags = imap.flags(uid);
            assert!(flags.contains(&kept), "{point}: {flags}");
            let [one, other] =
                ["one", "other"].map(|n| flags.contains(&format!("{n}{copy}{step}")));
            assert_eq!(one, other, "{point}: {flags}");
            imap.ok(&store);
            assert!(imap.flags(uid).contains(&format!("other{copy}{step}")));
            crashes.server.stop();
        }
    }
}

/// The same by JMAP. Whoever stays connected goes on once the store is back.
#[test]
fn killed_while_an_email_changes() {
    let mut crashes = Crashes::new();
    for copy in [1, 2] {
        for step in ["written", "synced"] {
            let point = format!("journal.commit.{copy}.{step}");
            println!("--- {point}");
            crashes.start(&point);
            let mut jmap = Jmap::new(&crashes.server);
            let id = jmap.call("Email/query", json!({}))["ids"][0].take();
            let id = id.as_str().unwrap();
            let name = |what: &str| format!("keywords/{what}{copy}{step}");
            let kept = json!({"update": {id: {name("kept"): true}}});
            assert_eq!(jmap.call("Email/set", kept)["updated"], json!({id: null}));
            crashes.arm();
            let both = json!({"update": {id: {name("one"): true, name("other"): true}}});
            let answer = jmap.try_call("Email/set", both.clone());
            let refused = answer.is_ok_and(|(name, _)| name == "error");
            assert!(refused, "{point}");
            crashes.server.store_died(1);
            crashes.restart();
            let mut jmap = Jmap::new(&crashes.server);
            let mut keywords = || {
                let get = json!({"ids": [id], "properties": ["keywords"]});
                let email = jmap.call("Email/get", get)["list"][0].take();
                ["kept", "one", "other"].map(|what| {
                    let name = format!("{what}{copy}{step}");
                    email["keywords"].get(name).is_some()
                })
            };
            let [kept, one, other] = keywords();
            assert!(kept, "{point}");
            assert_eq!(one, other, "{point}");
            let mut again = Jmap::new(&crashes.server);
            again.call("Email/set", both);
            assert_eq!(keywords(), [true; 3], "{point}");
            crashes.server.stop();
        }
    }
}

#[test]
fn killed_while_it_stops() {
    let mut crashes = Crashes::new();
    for copy in [1, 2] {
        for step in ["written", "synced"] {
            let point = format!("journal.close.{copy}.{step}");
            println!("--- {point}");
            crashes.start(&point);
            let mail = message(&point, &point);
            crashes.server.deliver(&mail);
            crashes.kept.push(mail);
            crashes.arm();
            // The server stops all the same. Its store had only the end of its journals left to
            // write.
            let log = crashes.server.stop();
            let died = log
                .lines()
                .find(|l| l.contains("a process didn't stop cleanly"));
            assert!(
                died.is_some_and(|l| l.contains(r#""role":"store""#)),
                "{log}"
            );
            crashes.server.start(&[]);
            std::fs::remove_file(crashes.server.path(ARMED)).unwrap();
            let there = crashes.server.messages();
            let there: Vec<_> = there.into_iter().map(|(_, message)| message).collect();
            assert_eq!(there, crashes.kept, "{point}");
            crashes.server.stop();
        }
    }
}

/// KEY.5: a volume that's half made is none, and is made again with another key.
#[test]
fn killed_while_the_volume_is_made() {
    let mut server = Server::without_volume();
    let at = [("HOPMAIL_CRASH_AT", "container.copy")];
    let (made, shown) = server.init(&at, |_| unreachable!("the store died first"));
    assert!(
        !made.success() && !shown.contains("HOPRECOVERY1-"),
        "{shown}"
    );
    let ran = server.command(&["run"]).output().unwrap();
    assert!(!ran.status.success());
    let (made, _) = server.init(&[], |key| vec![String::new(), key.to_owned()]);
    assert!(made.success());
    server.start(&[]);
    server.admin(&["account", "list"]);
}
