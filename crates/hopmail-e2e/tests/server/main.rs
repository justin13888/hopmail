//! hopmail-server as it runs: real processes in their sandboxes, a volume on disk, mail in by LMTP
//! and out by IMAP and JMAP.

#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::disallowed_macros,
    reason = "test code, and what it prints is shown when it fails"
)]

mod crash;
#[path = "../edge/mod.rs"]
mod edge;
mod harness;
mod jmap;

use serde_json::json;

use harness::{ADA, Ca, EDGE, RELAY, Server, files, signal, wait_for};
use jmap::Jmap;

/// A message with an edge's id, so that a repeat is known (INB.23).
fn message(id: &str, subject: &str) -> String {
    format!(
        "X-Hopmail-Id: {id}\r\nFrom: Bob <bob@shop.example>\r\nTo: <{ADA}>\r\n\
         Subject: {subject}\r\nMessage-ID: <{id}@shop.example>\r\n\r\nThe parcel is at the quay.\r\n"
    )
}

/// ACC.1, FLO.7.
#[test]
fn mail_that_arrives_by_lmtp_is_read_by_imap() {
    let server = Server::new();
    let (mut early, _) = server.inbox();
    let sent = message("one", "Parcel");
    server.deliver(&sent);
    let (mut one, _) = server.inbox();
    let all = one.messages();
    let [(uid, read)] = &all[..] else {
        panic!("{all:?}")
    };
    assert_eq!(*read, sent, "byte for byte");
    let envelope = one.ok("FETCH 1 (ENVELOPE BODYSTRUCTURE)");
    assert!(envelope.contains("\"Parcel\""), "it was parsed: {envelope}");

    // Who was there before is told, of the message and of what's done to it.
    assert!(early.ok("NOOP").contains("* 1 EXISTS"));
    one.ok(&format!("UID STORE {uid} +FLAGS (\\Flagged)"));
    let told = early.ok("NOOP");
    assert!(told.contains("\\Flagged"), "{told}");
    assert!(early.flags(*uid).contains("\\Flagged"));
}

/// IDX.1, and a clean stop leaves nothing to repair.
#[test]
fn a_restart_changes_nothing_a_client_remembers() {
    let mut server = Server::new();
    for id in ["one", "two"] {
        server.deliver(&message(id, id));
    }
    let (mut imap, _) = server.inbox();
    imap.ok("UID STORE 1:* +FLAGS (\\Seen)");
    let before = (imap.messages(), server.inbox().1);
    for clean in [true, false] {
        if clean {
            let log = server.stop();
            for level in ["ERROR", "WARN"] {
                assert!(!log.contains(&format!(r#""level":"{level}""#)), "{log}");
            }
        } else {
            server.kill();
        }
        server.start(&[]);
        let (mut imap, selected) = server.inbox();
        // UIDVALIDITY, UIDNEXT and HIGHESTMODSEQ are all in there.
        assert!(selected.contains("UIDVALIDITY") && selected.contains("HIGHESTMODSEQ"));
        assert_eq!((imap.messages(), selected), before);
        assert!(imap.flags(before.0[0].0).contains("\\Seen"));
    }
}

/// INB.20.
#[test]
fn only_a_known_name_from_the_right_ca_delivers() {
    let server = Server::new();
    let stranger = Ca::new();
    server.lmtp();
    assert!(
        server
            .lmtp_as(Some((&server.service, "web.example.org")))
            .is_none()
    );
    assert!(server.lmtp_as(Some((&stranger, EDGE))).is_none());
    assert!(server.lmtp_as(None).is_none());
    server.lmtp();
}

/// INB.31, NET.2: from the relay's port 25 through the drain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mail_the_drain_delivers_is_read_by_imap() {
    let server = Server::new();
    server.lmtp();
    // This client has the same certificate, but offers a classical key exchange first.
    assert!(server.lmtp_as(Some((&server.service, RELAY))).is_none());

    let (dir, deliver) = (tempfile::tempdir().unwrap(), server.drain_deliver());
    let (smtp, _, _stop) = edge::start(dir.path(), RELAY, ADA, &deliver).await;
    let text = "From: Bob <bob@shop.test>\r\nSubject: Parcel\r\n\r\nIt's at the quay.";
    let sent = hopmail_e2e::harness::send(smtp, "shop@example.org", text).await;
    assert!(sent.starts_with("250"), "{sent}");
    let read = wait_for("the message", || server.messages().pop());
    assert!(read.1.ends_with(&format!("{text}\r\n")), "{}", read.1);

    // The drain's mark for a disabled alias, which counts from no other peer.
    let sent = hopmail_e2e::harness::send(smtp, "old@example.org", text).await;
    assert!(sent.starts_with("250"), "{sent}");
    let junk = wait_for("the message in Junk", || {
        let (mut imap, _) = server.inbox();
        imap.ok("SELECT Junk");
        imap.messages().pop()
    });
    assert!(junk.1.contains("\r\nX-Spam-Flag: YES\r\n"), "{}", junk.1);
    assert_eq!(server.messages(), [read], "only the first is in the inbox");
}

/// PWD.8.
#[test]
fn a_revoked_app_password_closes_its_connections() {
    let server = Server::new();
    let (imap, _) = server.inbox();
    let listed = server.admin(&["password", "list", "ada"]);
    let id = listed.split('\t').next().unwrap();
    server.admin(&["password", "revoke", "ada", id]);
    let goodbye = imap.rest();
    assert!(goodbye.starts_with("* BYE "), "{goodbye}");
    let refused = server.imap().try_command(&server.login()).unwrap();
    assert!(refused.contains("[AUTHENTICATIONFAILED]"), "{refused}");
}

/// The process of the role with this name.
fn pid(roles: &[(String, u32)], name: &str) -> Option<u32> {
    let role = roles.iter().find(|(role, _)| role == name);
    role.map(|(_, pid)| *pid)
}

/// ARC.16.
#[test]
fn a_front_end_that_is_killed_comes_back_alone() {
    let server = Server::new();
    let (imap, _) = server.inbox();
    let mut lmtp = server.lmtp();
    let before = server.roles();
    signal("KILL", pid(&before, "imap").unwrap());
    assert_eq!(imap.rest(), "", "nobody was left to say goodbye");
    let taken = lmtp.send(&message("one", "Parcel")).unwrap();
    assert!(taken.starts_with("250 "), "{taken}");
    assert_eq!(server.messages().len(), 1);
    let after = server.roles();
    assert_ne!(pid(&after, "imap"), pid(&before, "imap"));
    for other in ["store", "lmtp", "jmap"] {
        assert_eq!(pid(&after, other), pid(&before, other), "{other}");
    }
}

/// STO.4, OBS.4.
#[test]
fn nothing_readable_reaches_the_disk_or_the_log() {
    let mut server = Server::new();
    server.stop();
    server.start(&[("RUST_LOG", "debug")]);
    server.deliver(&message("one", "Zanzibar"));
    assert_eq!(server.messages().len(), 1);
    let mut client = Jmap::new(&server);
    let found = client.call("Email/query", json!({"filter": {"text": "Zanzibar"}}));
    let ids = json!({"ids": found["ids"], "fetchTextBodyValues": true});
    let email = client.call("Email/get", ids)["list"][0].take();
    assert_eq!(email["subject"], "Zanzibar");
    client.upload(b"The quay is at Zanzibar.");
    let basic = client.basic.clone();
    drop(client);
    let log = server.stop();
    assert!(log.contains(r#""level":"DEBUG""#));
    // The secret half of the app password: its id may be shown.
    let secret = server.password().rsplit('_').next().unwrap();
    let private = [
        "Zanzibar",
        "parcel",
        "quay",
        "bob@shop",
        "ada@example",
        secret,
        &basic,
    ];
    for word in private {
        assert!(!log.contains(word), "`{word}` is in the log");
    }
    let all = files(&server.volume());
    assert!(all.len() > 5, "{all:?}");
    for file in all {
        let bytes = std::fs::read(&file).unwrap();
        for word in private {
            let found = bytes.windows(word.len()).any(|w| w == word.as_bytes());
            assert!(!found, "`{word}` is in {}", file.display());
        }
    }
}

/// KEY.5.
#[test]
fn it_runs_only_once_the_recovery_key_was_typed_back() {
    let mut server = Server::without_volume();
    let refused = |server: &Server| {
        let ran = server.command(&["run"]).output().unwrap();
        assert!(!ran.status.success());
        String::from_utf8(ran.stderr).unwrap()
    };
    assert!(refused(&server).contains("there's no volume"));
    let (made, _) = server.init(&[], |_| vec![String::new()]);
    assert!(!made.success(), "the person left");
    assert!(refused(&server).contains("KEY.5"));
    let (made, said) = server.init(&[], |key| {
        vec![
            String::new(),
            key.replace('-', " ").replace(' ', "x"),
            key.to_owned(),
        ]
    });
    assert!(made.success() && said.contains("typing error"), "{said}");
    server.start(&[]);
    assert_eq!(server.admin(&["account", "list"]), "");
}

/// ARC.14. That Landlock is on as well can't be seen from outside; a role that can't have it ends.
#[test]
fn every_role_is_in_its_sandbox() {
    let server = Server::new();
    server.deliver(&message("one", "Parcel"));
    let (_imap, _) = server.inbox();
    let expected = ["imap", "jmap", "lmtp", "parse", "store"];
    wait_for("every role to be confined", || {
        let roles = server.roles();
        let mut names: Vec<_> = roles.iter().map(|(role, _)| role.as_str()).collect();
        names.dedup();
        let confined = roles.iter().all(|(_, pid)| {
            // One that has just started isn't yet, and one that's ending has no threads.
            let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
                return false;
            };
            let mut threads = threads.flatten().map(|thread| {
                let status = std::fs::read_to_string(thread.path().join("status"));
                let status = status.unwrap_or_default();
                status.contains("\nNoNewPrivs:\t1\n") && status.contains("\nSeccomp:\t2\n")
            });
            threads.all(|confined| confined)
        });
        (names == expected && confined).then_some(())
    });
}
