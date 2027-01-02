//! Parsers in processes of their own (ARC.12): [`Processes`] for whoever needs one, [`serve`] inside
//! the process.
//!
//! A parser belongs to one account for as long as its process lives. The process starts with the
//! first thing to read, ends after a while without any, and is never given to another account. One
//! that dies or hangs is an answer, [`Problem::Crashed`], and the next call starts a fresh one.

use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use hopmail_model::{
    Decoded, HeaderForm, HeaderValue, Outcome, Parsed, Parser, Parsers, Part, Plaintext, Problem,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::store::max_frame;
use crate::wire::{self, CallError, Service, Speaks, Stream, WireError, encode};

/// Raise the version with any change to `Request` or to a type in it or in an answer.
pub const SPEAKS: Speaks = Speaks {
    service: b'P',
    version: 2,
};

/// How long one call may take, starting a process included.
const PATIENCE: Duration = Duration::from_secs(60);
/// How long a process is kept without anything to read.
const IDLE: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
enum Request {
    Parse(Plaintext),
    Decode(Box<Part>, Plaintext),
    Header(HeaderForm, Plaintext),
    Words(String),
}

/// Where a process that has seen nothing yet comes from: the supervisor.
#[async_trait]
pub trait Source: Send + Sync {
    /// The socket of a new one. It ends when the socket is closed.
    async fn start(&self) -> std::io::Result<Box<dyn Stream>>;
}

/// Parsers, each in a process of its own.
pub struct Processes {
    source: Arc<dyn Source>,
    max: usize,
}

impl Processes {
    /// Parsers from `source`, for messages of at most `message` bytes.
    pub fn new(source: Arc<dyn Source>, message: u64) -> Self {
        let max = max_frame(message);
        Self { source, max }
    }
}

impl Parsers for Processes {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(Remote(Arc::new(Slot {
            source: self.source.clone(),
            max: self.max,
            process: Mutex::default(),
        })))
    }
}

struct Slot {
    source: Arc<dyn Source>,
    max: usize,
    process: Mutex<Option<Process>>,
}

struct Process {
    client: wire::Client,
    last_use: Instant,
}

impl Slot {
    /// This parser's process, started if there's none.
    async fn client(self: &Arc<Self>) -> Option<wire::Client> {
        let mut process = self.process.lock().await;
        let last_use = Instant::now();
        if let Some(running) = process.as_mut().filter(|p| !p.client.is_lost()) {
            running.last_use = last_use;
            return Some(running.client.clone());
        }
        let stream = self.source.start().await.ok()?;
        let client = wire::Client::connect(stream, SPEAKS, self.max).await.ok()?;
        let running = client.clone();
        if process.replace(Process { client, last_use }).is_none() {
            tokio::spawn(end_when_idle(Arc::downgrade(self)));
        }
        Some(running)
    }
}

/// Lets the process go once nothing was read for a while. A call in progress keeps its socket.
async fn end_when_idle(slot: Weak<Slot>) {
    let mut until = Instant::now() + IDLE;
    loop {
        tokio::time::sleep_until(until).await;
        let Some(slot) = slot.upgrade() else { return };
        let mut process = slot.process.lock().await;
        let Some(running) = &*process else { return };
        until = running.last_use + IDLE;
        if until <= Instant::now() {
            *process = None;
            return;
        }
    }
}

struct Remote(Arc<Slot>);

impl Remote {
    async fn ask<A: DeserializeOwned>(&self, request: Request) -> Result<A, Problem> {
        let asked = async {
            let client = self.0.client().await.ok_or(Problem::Crashed)?;
            client.call(&request).await.map_err(|e| match e {
                CallError::Lost => Problem::Crashed,
                CallError::TooLarge(_) => Problem::Limit,
            })
        };
        if let Ok(answer) = tokio::time::timeout(PATIENCE, asked).await {
            return answer;
        }
        // It hangs, or none could be started. Closing the socket ends it.
        if let Ok(mut process) = self.0.process.try_lock() {
            *process = None;
        }
        Err(Problem::Crashed)
    }
}

#[async_trait]
impl Parser for Remote {
    async fn parse(&self, message: Plaintext) -> Parsed {
        let parsed = self.ask(Request::Parse(message)).await;
        parsed.unwrap_or_else(|problem| Parsed {
            outcome: Outcome::Failed(problem),
            ..Parsed::default()
        })
    }

    async fn decode(&self, part: &Part, body: Plaintext) -> Decoded {
        let decoded = self
            .ask(Request::Decode(Box::new(part.clone()), body))
            .await;
        decoded.unwrap_or_else(|_| Decoded {
            encoding_problem: true,
            ..Decoded::default()
        })
    }

    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
        let read = self.ask(Request::Header(form, raw)).await;
        read.unwrap_or_else(HeaderValue::Failed)
    }

    async fn words(&self, text: &str) -> Vec<String> {
        let words = self.ask(Request::Words(text.to_owned())).await;
        words.unwrap_or_default()
    }
}

struct Inside(Arc<dyn Parser>);

#[async_trait]
impl Service for Inside {
    type Request = Request;

    /// Nobody knows before it's read, so as long as any: two at a time, as there are threads.
    async fn room(&self, _: &Request) -> usize {
        usize::MAX
    }

    async fn answer(&self, request: Request) -> hopmail_core::secret::SecretVec {
        match request {
            Request::Parse(message) => encode(&self.0.parse(message).await),
            Request::Decode(part, body) => encode(&self.0.decode(&part, body).await),
            Request::Header(form, raw) => encode(&self.0.header(form, raw).await),
            Request::Words(text) => encode(&self.0.words(&text).await),
        }
    }
}

/// Reads for one account until whoever asks closes the socket.
pub async fn serve<S: Stream>(
    stream: S,
    parser: Arc<dyn Parser>,
    message: u64,
) -> Result<(), WireError> {
    wire::serve(stream, SPEAKS, max_frame(message), Arc::new(Inside(parser))).await
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use hopmail_model::contract::message;
    use hopmail_model::memory::FakeParser;

    use super::*;

    /// Hangs on a message or a header field that says so.
    struct Fragile;

    #[async_trait]
    impl Parser for Fragile {
        async fn parse(&self, message: Plaintext) -> Parsed {
            match &message[..] {
                b"hang" => std::future::pending().await,
                _ => FakeParser.parse(message).await,
            }
        }
        async fn decode(&self, part: &Part, body: Plaintext) -> Decoded {
            FakeParser.decode(part, body).await
        }
        async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
            match &raw[..] {
                b"hang" => std::future::pending().await,
                _ => FakeParser.header(form, raw).await,
            }
        }
        async fn words(&self, text: &str) -> Vec<String> {
            FakeParser.words(text).await
        }
    }

    /// "Processes" that are tasks.
    #[derive(Default)]
    struct Tasks {
        started: AtomicUsize,
        running: Arc<AtomicUsize>,
        refuse: std::sync::atomic::AtomicBool,
        last: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
    }

    struct Running(Arc<AtomicUsize>);
    impl Drop for Running {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[async_trait]
    impl Source for Tasks {
        async fn start(&self) -> std::io::Result<Box<dyn Stream>> {
            if self.refuse.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("no more processes"));
            }
            self.started.fetch_add(1, Ordering::SeqCst);
            self.running.fetch_add(1, Ordering::SeqCst);
            let running = Running(self.running.clone());
            let (ours, theirs) = tokio::io::duplex(1 << 16);
            let task = tokio::spawn(async move {
                let _running = running;
                let _ = serve(theirs, Arc::new(Fragile), 1 << 20).await;
            });
            *self.last.lock().unwrap() = Some(task.abort_handle());
            Ok(Box::new(ours))
        }
    }

    fn started(tasks: &Tasks) -> (usize, usize) {
        let running = tasks.running.load(Ordering::SeqCst);
        (tasks.started.load(Ordering::SeqCst), running)
    }

    fn hello() -> Plaintext {
        message(&["Subject: hello"], "hi").into()
    }

    #[tokio::test]
    async fn answers_as_the_parser_inside_does() {
        let tasks = Arc::new(Tasks::default());
        let parser = Processes::new(tasks, 1 << 20).parser();
        let parsed = parser.parse(hello()).await;
        assert_eq!(parsed, FakeParser.parse(hello()).await);
        assert_eq!(parsed.summary.subject.as_deref(), Some("hello"));
        let part = parsed.root.unwrap();
        let body = hello().slice(part.body);
        let decoded = parser.decode(&part, body.clone()).await;
        assert_eq!(decoded, FakeParser.decode(&part, body).await);
        let words = parser.words("Two Words").await;
        assert_eq!(words, FakeParser.words("Two Words").await);
        let raw = Plaintext::from(&b" <a@b>\r\n"[..]);
        for form in [HeaderForm::Text, HeaderForm::MessageIds, HeaderForm::Date] {
            let read = parser.header(form, raw.clone()).await;
            assert_eq!(read, FakeParser.header(form, raw.clone()).await);
        }
    }

    /// ARC.12.
    #[tokio::test]
    async fn every_account_has_a_process_of_its_own() {
        let tasks = Arc::new(Tasks::default());
        let parsers = Processes::new(tasks.clone(), 1 << 20);
        let (ada, bob) = (parsers.parser(), parsers.parser());
        assert_eq!(
            started(&tasks),
            (0, 0),
            "none before there's something to read"
        );
        for _ in 0..3 {
            ada.parse(hello()).await;
            bob.parse(hello()).await;
        }
        assert_eq!(started(&tasks), (2, 2));
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_process_ends_and_a_new_one_starts() {
        let tasks = Arc::new(Tasks::default());
        let parser = Processes::new(tasks.clone(), 1 << 20).parser();
        parser.parse(hello()).await;
        tokio::time::sleep(IDLE / 2).await;
        parser.parse(hello()).await;
        tokio::time::sleep(IDLE * 3 / 4).await;
        assert_eq!(started(&tasks), (1, 1), "used since");
        tokio::time::sleep(IDLE).await;
        assert_eq!(started(&tasks), (1, 0));
        assert_eq!(parser.parse(hello()).await.outcome, Outcome::Whole);
        assert_eq!(started(&tasks), (2, 1));
        drop(parser);
        tokio::time::sleep(IDLE).await;
        assert_eq!(started(&tasks), (2, 0));
    }

    /// FLO.4, ARC.16.
    #[tokio::test(start_paused = true)]
    async fn a_process_that_hangs_or_dies_is_an_answer() {
        let tasks = Arc::new(Tasks::default());
        let parser = Processes::new(tasks.clone(), 1 << 20).parser();
        let crashed = Outcome::Failed(Problem::Crashed);
        let hung = parser.parse(Plaintext::from(&b"hang"[..])).await;
        assert_eq!(hung.outcome, crashed);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(started(&tasks), (1, 0), "a hung one isn't kept");

        let dying = tokio::spawn({
            let parser = parser.clone();
            async move { parser.parse(Plaintext::from(&b"hang"[..])).await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        tasks.last.lock().unwrap().take().unwrap().abort();
        assert_eq!(dying.await.unwrap().outcome, crashed);

        assert_eq!(parser.parse(hello()).await.outcome, Outcome::Whole);
        tasks.refuse.store(true, Ordering::SeqCst);
        tasks.last.lock().unwrap().take().unwrap().abort();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(parser.parse(hello()).await.outcome, crashed);
        assert_eq!(parser.words("hi").await, Vec::<String>::new());
    }

    /// FLO.4: nobody takes a field that wasn't read for one that says nothing.
    #[tokio::test(start_paused = true)]
    async fn a_field_that_was_not_read_is_not_an_empty_one() {
        let tasks = Arc::new(Tasks::default());
        let parser = Processes::new(tasks.clone(), 1 << 20).parser();
        let crashed = HeaderValue::Failed(Problem::Crashed);
        let hang = || Plaintext::from(&b"hang"[..]);
        for form in [
            HeaderForm::Text,
            HeaderForm::Addresses,
            HeaderForm::MessageIds,
            HeaderForm::Date,
            HeaderForm::Urls,
        ] {
            assert!(parser.header(form, hang()).await == crashed, "{form:?}");
        }

        let dying = tokio::spawn({
            let parser = parser.clone();
            async move { parser.header(HeaderForm::Text, hang()).await }
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        tasks.last.lock().unwrap().take().unwrap().abort();
        assert_eq!(dying.await.unwrap(), crashed);

        let empty = parser.header(HeaderForm::Text, Plaintext::from(&b" \r\n"[..]));
        assert_eq!(empty.await, HeaderValue::Text(String::new()));
    }
}
