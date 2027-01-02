//! Answers that the client leaves unread. Over HTTP/2 it can leave any number of them, by giving
//! none of them room, and go on asking.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use hopmail_model::Role;
use serde_json::{Value, json};
use tokio::io::{
    AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, ReadHalf, WriteHalf, duplex, split,
};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

use super::{CORE, Setup};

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
        write(&self.write, DATA, END_STREAM, stream, b"").await;
        stream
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

/// Everything that the account can hold for its answers is free.
fn nothing_is_held(setup: &Setup) -> bool {
    let front = &setup.jmap.0;
    let share = front.load.share(setup.desk.ada.account, &front.limits);
    let all = |kib: u32| u64::from(kib) * 1024;
    let unread = share.unread.room_now(all(front.limits.unread_kib));
    let held = share.held.room_now(all(front.limits.held_kib));
    unread.is_some() && held.is_some()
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
