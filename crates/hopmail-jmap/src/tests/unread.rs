//! Answers that the client leaves unread. Over HTTP/2 it can leave any number of them, by giving
//! none of them room, and go on asking.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hopmail_model::contract::person;
use hopmail_model::{Accounts as _, Role};
use serde_json::{Value, json};
use tokio::io::{
    AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadHalf, WriteHalf, duplex, split,
};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use super::{CORE, Setup, basic};

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const WINDOW_UPDATE: u8 = 8;
const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;

/// What one frame carries, and where it came.
struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: Vec<u8>,
}

/// As much of an HTTP/2 client as this takes. It answers pings, as one that's alive does, but gives
/// no answer any room by itself.
struct Client {
    write: Arc<Mutex<WriteHalf<DuplexStream>>>,
    frames: mpsc::UnboundedReceiver<Frame>,
    served: JoinHandle<()>,
    authorization: String,
    next: u32,
}

async fn write(to: &Mutex<WriteHalf<DuplexStream>>, kind: u8, flags: u8, stream: u32, what: &[u8]) {
    let mut frame = u32::try_from(what.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(what);
    // The server may have left.
    let _ = to.lock().await.write_all(&frame).await;
}

async fn read(from: &mut ReadHalf<DuplexStream>) -> std::io::Result<Frame> {
    let mut head = [0; 9];
    from.read_exact(&mut head).await?;
    let size = u32::from_be_bytes([0, head[0], head[1], head[2]]);
    let mut payload = vec![0; size as usize];
    from.read_exact(&mut payload).await?;
    Ok(Frame {
        kind: head[3],
        flags: head[4],
        stream: u32::from_be_bytes(head[5..].try_into().unwrap()),
        payload,
    })
}

/// A header as HPACK has it when nothing is made shorter (RFC 7541 section 6.2.2).
fn header(block: &mut Vec<u8>, name: &str, value: &str) {
    block.push(0);
    for text in [name, value] {
        match u8::try_from(text.len()).unwrap().checked_sub(127) {
            None => block.push(u8::try_from(text.len()).unwrap()),
            Some(more) if more < 128 => block.extend([127, more]),
            Some(more) => block.extend([127, more, 1]),
        }
        block.extend(text.as_bytes());
    }
}

impl Client {
    async fn connect(setup: &Setup) -> Self {
        let (stream, server) = duplex(1 << 16);
        let (jmap, stop) = (setup.jmap.clone(), setup.stop.subscribe());
        let served = tokio::spawn(async move { jmap.serve(server, stop).await });
        let (mut from, to) = split(stream);
        let to = Arc::new(Mutex::new(to));
        let (heard, frames) = mpsc::unbounded_channel();
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        to.lock().await.write_all(preface).await.unwrap();
        // SETTINGS_INITIAL_WINDOW_SIZE is 0.
        write(&to, SETTINGS, 0, 0, &[0, 4, 0, 0, 0, 0]).await;
        let answers = to.clone();
        tokio::spawn(async move {
            while let Ok(frame) = read(&mut from).await {
                if matches!(frame.kind, SETTINGS | PING) && frame.flags & ACK == 0 {
                    let same = if frame.kind == PING {
                        &*frame.payload
                    } else {
                        &[]
                    };
                    write(&answers, frame.kind, ACK, 0, same).await;
                }
                if heard.send(frame).is_err() {
                    return;
                }
            }
        });
        Self {
            write: to,
            frames,
            served,
            authorization: setup.password(),
            next: 1,
        }
    }

    /// Asks for something, and gives the number of its stream.
    async fn ask(&mut self, method: &str, path: &str, body: &[u8]) -> u32 {
        let stream = self.begin(method, path, body).await;
        write(&self.write, DATA, END_STREAM, stream, b"").await;
        stream
    }

    /// The same without an end to what it sends.
    async fn begin(&mut self, method: &str, path: &str, body: &[u8]) -> u32 {
        let stream = self.next;
        self.next += 2;
        let mut block = Vec::new();
        for (name, value) in [
            (":method", method),
            (":scheme", "https"),
            (":authority", "x"),
            (":path", path),
            ("authorization", &self.authorization),
            ("content-type", "application/json"),
        ] {
            header(&mut block, name, value);
        }
        write(&self.write, HEADERS, END_HEADERS, stream, &block).await;
        for some in body.chunks(1 << 14) {
            write(&self.write, DATA, 0, stream, some).await;
        }
        stream
    }

    /// Signs someone in anew so often that nobody else stays signed in by this connection. Gives
    /// the streams of the answers, which are left.
    async fn push_out(&mut self, other: &str) -> Vec<u32> {
        let own = std::mem::take(&mut self.authorization);
        let mut streams = Vec::new();
        for n in 0..8 {
            self.authorization = spelled(other, n);
            let stream = self.ask("GET", "/.well-known/jmap", b"").await;
            assert_eq!(self.answered(&[stream]).await, [stream]);
            streams.push(stream);
        }
        self.authorization = own;
        streams
    }

    /// Wants nothing more of `stream`.
    async fn reset(&self, stream: u32) {
        write(&self.write, RESET, 0, stream, &8_u32.to_be_bytes()).await;
    }

    async fn echo(&mut self, size: usize) -> u32 {
        let calls = json!([["Core/echo", {"a": "a".repeat(size)}, "0"]]);
        let request = json!({"using": [CORE], "methodCalls": calls});
        let request = request.to_string();
        self.ask("POST", "/jmap/api/", request.as_bytes()).await
    }

    /// The next frame about an answer.
    async fn frame(&mut self) -> Option<Frame> {
        loop {
            let frame = timeout(Duration::from_secs(3600), self.frames.recv());
            let frame = frame.await.expect("something comes")?;
            if matches!(frame.kind, DATA | HEADERS | RESET) {
                return Some(frame);
            }
        }
    }

    /// Waits for the heads of `streams`, and gives those that were answered 200.
    async fn answered(&mut self, streams: &[u32]) -> Vec<u32> {
        let mut heads = BTreeMap::new();
        while heads.len() < streams.len() {
            let frame = self.frame().await.expect("the connection is open");
            assert_eq!(frame.kind, HEADERS, "nothing else has any room");
            assert!(streams.contains(&frame.stream));
            // `:status: 200` is the eighth of what HPACK knows by number.
            heads.insert(frame.stream, frame.payload[0] == 0x88);
        }
        let good = heads.into_iter().filter(|(_, good)| *good);
        good.map(|(stream, _)| stream).collect()
    }

    /// Gives `stream` room for `size` bytes more.
    async fn take(&self, stream: u32, size: u32) {
        for of in [0, stream] {
            write(&self.write, WINDOW_UPDATE, 0, of, &size.to_be_bytes()).await;
        }
    }

    /// Takes the answer on `stream`, `size` bytes at a time, each after `pause`.
    async fn body(&mut self, stream: u32, size: u32, pause: Duration) -> Vec<u8> {
        let mut body = Vec::new();
        let mut room = 0;
        loop {
            if room == body.len() {
                sleep(pause).await;
                self.take(stream, size).await;
                room += size as usize;
            }
            let frame = self.frame().await.expect("the connection is open");
            assert_eq!((frame.kind, frame.stream), (DATA, stream));
            body.extend(frame.payload);
            if frame.flags & END_STREAM != 0 {
                return body;
            }
        }
    }
}

/// The `n`th way to write an `Authorization`, of 32. To the server each is another sign-in.
fn spelled(authorization: &str, n: usize) -> String {
    let (scheme, token) = authorization.split_once(' ').unwrap();
    let scheme = scheme.char_indices().map(|(at, c)| match n >> at & 1 {
        0 => c.to_ascii_lowercase(),
        _ => c.to_ascii_uppercase(),
    });
    format!("{} {token}", scheme.collect::<String>())
}

/// Someone else's `Authorization`.
async fn another(setup: &Setup) -> String {
    let bob = person(&*setup.store, "bob").await;
    basic(bob.address.as_str(), bob.password.expose())
}

/// Everything that the account can hold for its answers is free.
fn nothing_is_held(setup: &Setup) -> bool {
    let share = setup.jmap.0.load.find(setup.desk.ada.account);
    share.is_none_or(|share| share.is_idle())
}

#[tokio::test(start_paused = true)]
async fn answers_left_unread_are_only_so_many_and_keep_no_other_connection_waiting() {
    let setup = Setup::with(|limits| {
        limits.requests = 2;
        limits.unread_kib = 128;
    })
    .await;
    let mut client = Client::connect(&setup).await;
    // Once more at the end, because what was taken is given back.
    for _ in 0..2 {
        let mut asked = Vec::new();
        for _ in 0..8 {
            asked.push(client.echo(50_000).await);
        }
        // There's room for two. Two more are this connection's turns.
        let good = client.answered(&asked).await;
        assert_eq!(good.len(), 4);
        assert!(!nothing_is_held(&setup));

        // Nobody else's are, nor is there a limit on what's read at once.
        let mut other = Client::connect(&setup).await;
        for _ in 0..3 {
            let stream = other.echo(50_000).await;
            assert_eq!(other.answered(&[stream]).await, [stream]);
            let body = other.body(stream, 1 << 20, Duration::ZERO).await;
            assert!(serde_json::from_slice::<Value>(&body).is_ok());
        }

        client.take(0, 1 << 20).await;
        for &stream in &asked {
            let size = (1_u32 << 20).to_be_bytes();
            write(&client.write, WINDOW_UPDATE, 0, stream, &size).await;
        }
        let mut open = asked.len();
        let mut bodies = BTreeMap::<u32, Vec<u8>>::new();
        while open > 0 {
            let frame = client.frame().await.unwrap();
            assert_eq!(frame.kind, DATA);
            bodies
                .entry(frame.stream)
                .or_default()
                .extend(frame.payload);
            open -= usize::from(frame.flags & END_STREAM);
        }
        for (stream, body) in bodies {
            let body: Value = serde_json::from_slice(&body).unwrap();
            if good.contains(&stream) {
                let echoed = body["methodResponses"][0][1]["a"].as_str();
                assert_eq!(echoed.map(str::len), Some(50_000));
            } else {
                assert_eq!(body["limit"], "maxConcurrentRequests");
            }
        }
        sleep(Duration::from_secs(1)).await;
        assert!(nothing_is_held(&setup));
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_leaves_any_answer_for_too_long_is_cut_off() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let object = setup.desk.append(inbox, vec![b'a'; 900_000]).await.object;
    let file = format!("/jmap/download/{}/{object}/x?type=", setup.account());
    let source = "/jmap/eventsource/?types=*&closeafter=no&ping=0";
    for (method, path, body, good) in [
        ("GET", "/.well-known/jmap", "", true),
        ("POST", "/jmap/api/", "no JSON", false),
        ("GET", "/nowhere", "", false),
        ("GET", file.as_str(), "", true),
        ("GET", source, "", true),
    ] {
        let mut client = Client::connect(&setup).await;
        let stream = client.ask(method, path, body.as_bytes()).await;
        let answered = client.answered(&[stream]).await;
        assert_eq!(answered.len(), usize::from(good), "{path}");
        if path == source {
            // An event source with nothing to tell isn't left: there's nothing to take.
            sleep(Duration::from_mins(50)).await;
            setup.mail("one").await;
        }
        let start = Instant::now();
        assert!(client.frame().await.is_none(), "{path}");
        assert_eq!(start.elapsed().as_secs(), 300, "{path}");
        client.served.await.unwrap();
        assert!(nothing_is_held(&setup), "{path}");
    }

    let mut client = Client::connect(&setup).await;
    let stream = client.echo(50_000).await;
    client.answered(&[stream]).await;
    assert!(!nothing_is_held(&setup));
    assert!(client.frame().await.is_none());
    client.served.await.unwrap();
    assert!(nothing_is_held(&setup));
}

#[tokio::test(start_paused = true)]
async fn a_slow_client_gets_all_of_its_answer() {
    let setup = Setup::new().await;
    let mut client = Client::connect(&setup).await;
    let stream = client.echo(50_000).await;
    client.answered(&[stream]).await;
    let body = client.body(stream, 1 << 14, Duration::from_secs(250));
    let start = Instant::now();
    let body: Value = serde_json::from_slice(&body.await).unwrap();
    assert!(start.elapsed() > Duration::from_mins(15));
    let echoed = body["methodResponses"][0][1]["a"].as_str();
    assert_eq!(echoed.map(str::len), Some(50_000));
}

/// Over HTTP/1.1 it's the connection that takes nothing.
#[tokio::test(start_paused = true)]
async fn a_client_that_stops_reading_is_cut_off() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let object = setup.desk.append(inbox, vec![b'a'; 900_000]).await.object;
    let (mut stream, server) = duplex(1 << 12);
    let (jmap, stop) = (setup.jmap.clone(), setup.stop.subscribe());
    let served = tokio::spawn(async move { jmap.serve(server, stop).await });
    let (account, password) = (setup.account(), setup.password());
    let request = format!(
        "GET /jmap/download/{account}/{object}/x?type= HTTP/1.1\r\n\
         Host: x\r\nAuthorization: {password}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let start = Instant::now();
    served.await.unwrap();
    assert_eq!(start.elapsed().as_secs(), 300);
    assert!(nothing_is_held(&setup));
}

/// Signing in anew is no way to more than the account may have: what's unread still counts.
#[tokio::test(start_paused = true)]
async fn whoever_signs_in_anew_still_has_their_unread_answers() {
    let setup = Setup::with(|limits| {
        limits.requests = 2;
        limits.unread_kib = 128;
    })
    .await;
    let other = another(&setup).await;
    let account = setup.desk.ada.account;
    let mut client = Client::connect(&setup).await;
    let mut good = 0;
    for round in 0..5 {
        let mut asked = Vec::new();
        for _ in 0..8 {
            asked.push(client.echo(50_000).await);
        }
        good += client.answered(&asked).await.len();
        if round % 2 == 0 {
            client.push_out(&other).await;
        } else {
            setup.store.set_suspended(account, true).await.unwrap();
            setup.store.set_suspended(account, false).await.unwrap();
        }
    }
    assert_eq!(good, 4);
}

/// Nor is signing in twice. What a connection may have of the account's turns, it has once.
#[tokio::test(start_paused = true)]
async fn a_connection_that_signs_in_twice_has_no_more_turns() {
    let setup = Setup::with(|limits| {
        limits.requests = 2;
        limits.unread_kib = 1;
        limits.connections = 2;
    })
    .await;
    let mut client = Client::connect(&setup).await;
    let own = setup.password();
    let mut asked = Vec::new();
    for n in 0..6 {
        client.authorization = spelled(&own, n);
        asked.push(client.echo(50_000).await);
    }
    assert_eq!(client.answered(&asked).await.len(), 2);
    // It's one connection too, and the two spare turns are for another.
    let mut second = Client::connect(&setup).await;
    let asked = [second.echo(50_000).await, second.echo(50_000).await];
    assert_eq!(second.answered(&asked).await, asked);
}

/// A connection is the account's for as long as anything of the account is left on it.
#[tokio::test(start_paused = true)]
async fn a_connection_counts_until_its_last_answer_is_gone() {
    let setup = Setup::with(|limits| limits.connections = 1).await;
    let other = another(&setup).await;
    let mut client = Client::connect(&setup).await;
    let left = client.echo(50_000).await;
    client.answered(&[left]).await;
    client.push_out(&other).await;
    let mut second = Client::connect(&setup).await;
    for good in [0, 1] {
        let stream = second.echo(1).await;
        assert_eq!(second.answered(&[stream]).await.len(), good);
        client.reset(left).await;
    }
}

/// Whatever is left of an account on a connection, and however its sign-in ended, the account is
/// remembered until that's gone, and no longer.
#[tokio::test(start_paused = true)]
async fn an_account_is_remembered_until_nothing_of_it_is_left() {
    let setup = Setup::new().await;
    let other = another(&setup).await;
    let account = setup.desk.ada.account;
    let inbox = setup.desk.role(Role::Inbox).await;
    let object = setup.desk.append(inbox, vec![b'a'; 900_000]).await.object;
    let file = |name: &str| format!("/jmap/download/{account}/{object}/{name}?type=");
    let upload = format!("/jmap/upload/{account}/");
    let source = "/jmap/eventsource/?types=*&closeafter=no&ping=0";
    let echo = json!({"using": [CORE], "methodCalls": [["Core/echo", {}, "0"]]}).to_string();
    let remembered = || {
        let share = setup.jmap.0.load.find(account);
        share.map(|share| Arc::as_ptr(&share))
    };
    for (method, path, body, whole) in [
        ("GET", "/.well-known/jmap", "", true),
        ("POST", "/jmap/api/", &*echo, true),
        // Refused by a handler, and by what comes before it.
        ("POST", "/jmap/api/", "no JSON", true),
        ("GET", &*file("%FF"), "", true),
        ("GET", &*file("x"), "", true),
        ("GET", source, "", true),
        ("POST", &*upload, "x", true),
        // Still running.
        ("POST", "/jmap/api/", &*echo, false),
        ("POST", &*upload, "x", false),
    ] {
        for (pushed_out, reset) in [(true, true), (true, false), (false, true), (false, false)] {
            let case = format!("{path} {body} {whole} {pushed_out} {reset}");
            let mut client = Client::connect(&setup).await;
            let stream = if whole {
                let stream = client.ask(method, path, body.as_bytes()).await;
                client.answered(&[stream]).await;
                stream
            } else {
                client.begin(method, path, body.as_bytes()).await
            };
            sleep(Duration::from_secs(1)).await;
            let share = remembered();
            assert!(share.is_some(), "{case}");
            if pushed_out {
                client.push_out(&other).await;
            } else {
                setup.store.set_suspended(account, true).await.unwrap();
                setup.store.set_suspended(account, false).await.unwrap();
                // The end is heard of with the next request, whoever it's from.
                let own = std::mem::replace(&mut client.authorization, other.clone());
                let stream = client.ask("GET", "/.well-known/jmap", b"").await;
                // An event source ends by itself.
                while client.frame().await.unwrap().stream != stream {}
                client.authorization = own;
            }
            sleep(Duration::from_secs(1)).await;
            if path != source || pushed_out {
                assert_eq!(remembered(), share, "{case}");
            }
            if reset {
                client.reset(stream).await;
                sleep(Duration::from_secs(1)).await;
            } else {
                // The client leaves.
                let Client { write, frames, .. } = client;
                write.lock().await.shutdown().await.unwrap();
                drop(frames);
                client.served.await.unwrap();
            }
            assert_eq!(remembered(), None, "{case}");
        }
    }
}
