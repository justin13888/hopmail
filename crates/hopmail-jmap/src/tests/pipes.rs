//! Whole connections over in-memory pipes: event sources, sessions that end, and stopping.

use std::time::Duration;

use hopmail_model::{Accounts as _, Keyword, Role};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::Setup;

/// A client's end of a connection.
struct Pipe {
    stream: DuplexStream,
    heard: String,
    served: JoinHandle<()>,
}

impl Pipe {
    fn open(setup: &Setup) -> Self {
        let (stream, server) = duplex(1 << 16);
        let (jmap, stop) = (setup.jmap.clone(), setup.stop.subscribe());
        Self {
            stream,
            heard: String::new(),
            served: tokio::spawn(async move { jmap.serve(server, stop).await }),
        }
    }

    async fn say(&mut self, text: &str) {
        self.stream.write_all(text.as_bytes()).await.unwrap();
    }

    async fn get(&mut self, setup: &Setup, path: &str, more: &str) {
        let password = setup.password();
        let head = format!("GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: {password}\r\n");
        self.say(&format!("{head}{more}\r\n")).await;
    }

    /// Reads on until `text` comes, and gives all up to there. `None` if it ends first.
    async fn hear(&mut self, text: &str) -> Option<String> {
        loop {
            if let Some(at) = self.heard.find(text) {
                let rest = self.heard.split_off(at + text.len());
                return Some(std::mem::replace(&mut self.heard, rest));
            }
            let mut some = [0; 4096];
            let n = timeout(Duration::from_secs(3600), self.stream.read(&mut some));
            match n.await.expect("something comes").unwrap() {
                0 => return None,
                n => self
                    .heard
                    .push_str(std::str::from_utf8(&some[..n]).unwrap()),
            }
        }
    }

    /// The next event's id, if it has one, its name and its data.
    async fn event(&mut self) -> Option<(Option<String>, String, Value)> {
        loop {
            let event = self.hear("\n\n").await?;
            let line = |name: &str| {
                let found = event.lines().find_map(|l| l.strip_prefix(name));
                found.map(|v| v.trim().to_owned())
            };
            if let Some(name) = line("event:") {
                let data = serde_json::from_str(&line("data:")?).ok()?;
                return Some((line("id:"), name, data));
            }
        }
    }
}

const SOURCE: &str = "/jmap/eventsource/?types=*&closeafter=no&ping=0";

#[tokio::test(start_paused = true)]
async fn an_event_source_tells_which_types_changed() {
    let setup = Setup::new().await;
    let mut pipe = Pipe::open(&setup);
    pipe.get(&setup, SOURCE, "").await;
    let head = pipe.hear("\r\n\r\n").await.unwrap();
    assert!(head.starts_with("HTTP/1.1 200"));
    assert!(
        head.to_lowercase()
            .contains("content-type: text/event-stream")
    );

    let id = setup.mail("one").await;
    let (at, name, data) = pipe.event().await.unwrap();
    let state = setup.state().await;
    assert_eq!(at.as_ref(), Some(&state));
    assert_eq!(name, "state");
    let all = json!({"Mailbox": state, "Thread": state, "Email": state, "EmailDelivery": state});
    let all = json!({"@type": "StateChange", "changed": {setup.account(): all}});
    assert_eq!(data, all);

    // No new mail. A thread might have another email: the store doesn't say that it hasn't.
    setup.desk.mark(id, &[Keyword::SEEN]).await;
    let (_, _, data) = pipe.event().await.unwrap();
    let state = setup.state().await;
    let changed = json!({"Mailbox": state, "Thread": state, "Email": state});
    assert_eq!(data["changed"][setup.account()], changed);
}

#[tokio::test(start_paused = true)]
async fn an_event_source_tells_only_what_is_wanted_and_may_close() {
    let setup = Setup::new().await;
    let mut pipe = Pipe::open(&setup);
    let path = "/jmap/eventsource/?types=EmailDelivery,Foo&closeafter=state&ping=0";
    pipe.get(&setup, path, "Connection: close\r\n").await;
    pipe.hear("\r\n\r\n").await.unwrap();
    setup.desk.make_mailbox("Work").await;
    setup.mail("one").await;
    let (_, _, data) = pipe.event().await.unwrap();
    let changed = json!({"EmailDelivery": setup.state().await});
    assert_eq!(data["changed"][setup.account()], changed);
    assert_eq!(pipe.event().await, None);
    pipe.served.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_client_that_comes_back_is_told_what_it_missed() {
    let setup = Setup::new().await;
    let before = setup.state().await;
    setup.desk.make_mailbox("Work").await;
    let now = setup.state().await;
    let mut pipe = Pipe::open(&setup);
    let last = format!("Last-Event-ID: {before}\r\n");
    pipe.get(&setup, SOURCE, &last).await;
    let (at, _, data) = pipe.event().await.unwrap();
    assert_eq!(at, Some(now.clone()));
    assert_eq!(data["changed"][setup.account()], json!({"Mailbox": now}));

    // Nobody knows any more what has changed since, so everything may have.
    setup.store.forget_changes();
    let mut pipe = Pipe::open(&setup);
    pipe.get(&setup, SOURCE, &last).await;
    let (_, _, data) = pipe.event().await.unwrap();
    assert_eq!(
        data["changed"][setup.account()].as_object().unwrap().len(),
        4
    );
}

#[tokio::test(start_paused = true)]
async fn an_event_source_pings_as_often_as_asked_within_limits() {
    let setup = Setup::new().await;
    for (asked, kept) in [(1, 30), (300, 300), (1_000_000, 900)] {
        let mut pipe = Pipe::open(&setup);
        let path = format!("/jmap/eventsource/?types=*&closeafter=no&ping={asked}");
        pipe.get(&setup, &path, "").await;
        pipe.hear("\r\n\r\n").await.unwrap();
        let start = tokio::time::Instant::now();
        for n in 1..=2 {
            let ping = pipe.event().await.unwrap();
            assert_eq!(ping, (None, "ping".into(), json!({"interval": kept})));
            assert_eq!(start.elapsed().as_secs(), kept * n);
        }
    }
}

/// PWD.8.
#[tokio::test(start_paused = true)]
async fn an_event_source_closes_when_its_password_is_revoked() {
    let setup = Setup::new().await;
    let mut pipe = Pipe::open(&setup);
    pipe.get(&setup, SOURCE, "").await;
    pipe.hear("\r\n\r\n").await.unwrap();
    let ada = &setup.desk.ada;
    let revoked = setup
        .store
        .revoke_app_password(ada.account, &ada.password_id);
    revoked.await.unwrap();
    assert_eq!(pipe.event().await, None, "it's over");
    // The connection is still there, but no use.
    pipe.heard.clear();
    let mut pipe = Pipe::open(&setup);
    pipe.get(&setup, "/.well-known/jmap", "").await;
    assert!(pipe.hear("\r\n").await.unwrap().contains("401"));
}

#[tokio::test]
async fn a_signed_in_connection_is_over_once_its_password_is_revoked() {
    let setup = Setup::new().await;
    let client = setup.connect();
    let status = async || {
        let sent = client.get("/.well-known/jmap");
        let sent = sent.header("authorization", &setup.password()).send();
        sent.await.status().as_u16()
    };
    assert_eq!(status().await, 200);
    let ada = &setup.desk.ada;
    let revoked = setup
        .store
        .revoke_app_password(ada.account, &ada.password_id);
    revoked.await.unwrap();
    assert_eq!(status().await, 401);
}

#[tokio::test(start_paused = true)]
async fn only_so_many_event_sources_are_open() {
    let setup = Setup::with(|limits| limits.event_sources = 1).await;
    let mut first = Pipe::open(&setup);
    first.get(&setup, SOURCE, "").await;
    assert!(first.hear("\r\n").await.unwrap().contains("200"));
    let mut second = Pipe::open(&setup);
    second.get(&setup, SOURCE, "").await;
    assert!(second.hear("\r\n").await.unwrap().contains("429"));
    drop(first);
    let mut third = Pipe::open(&setup);
    third.get(&setup, SOURCE, "").await;
    assert!(third.hear("\r\n").await.unwrap().contains("200"));
}

#[tokio::test(start_paused = true)]
async fn stopping_ends_event_sources_and_idle_connections() {
    let setup = Setup::new().await;
    let mut source = Pipe::open(&setup);
    source.get(&setup, SOURCE, "").await;
    source.hear("\r\n\r\n").await.unwrap();
    let mut idle = Pipe::open(&setup);
    idle.get(&setup, "/.well-known/jmap", "").await;
    idle.hear("\r\n\r\n").await.unwrap();
    setup.stop.send_replace(true);
    assert_eq!(source.event().await, None);
    source.served.await.unwrap();
    idle.served.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn stopping_waits_for_what_is_under_way() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let big = vec![b'a'; 900_000];
    let object = setup.desk.append(inbox, big.clone()).await.object;
    let mut pipe = Pipe::open(&setup);
    let path = format!("/jmap/download/{}/{object}/x?type=", setup.account());
    pipe.get(&setup, &path, "").await;
    pipe.hear("\r\n\r\n").await.unwrap();
    setup.stop.send_replace(true);
    // A slow reader, with a pipe that holds less than the file.
    let mut got = pipe.heard.len();
    let mut some = vec![0; 50_000];
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        match pipe.stream.read(&mut some).await.unwrap() {
            0 => break,
            n => got += n,
        }
    }
    assert_eq!(got, big.len());
    pipe.served.await.unwrap();
}

#[tokio::test]
async fn one_connection_serves_request_after_request() {
    let setup = Setup::new().await;
    let mut pipe = Pipe::open(&setup);
    for _ in 0..3 {
        pipe.get(&setup, "/.well-known/jmap", "").await;
        let head = pipe.hear("\r\n\r\n").await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"));
        pipe.hear("\"username\":\"ada@example.org\"}")
            .await
            .unwrap();
    }
}
