//! Scripted conversations over in-memory pipes, against the in-memory store.

#![allow(
    clippy::unwrap_used,
    reason = "a failed expectation is how a test reports"
)]

use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hopmail_lmtp::{CHECK_HEADER, Lmtp, Peer, Role, Settings, check_message};
use hopmail_model::contract::{Desk, address, person};
use hopmail_model::memory::{FakeParser, MemoryStore};
use hopmail_model::{
    Address, CheckToken, Decoded, Delivered, Delivery, DeliveryFacts, EdgeCheck, EdgeChecks,
    EdgeName, Error, Filter, HeaderForm, HeaderValue, Inbound, MessageId, Outcome, Parsed, Parser,
    Parsers, Part, Plaintext, Problem, Query, Result, Role as MailboxRole,
};
use hopmail_parse::MessageReader;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

const MX: &str = "mx.example.org";
const MX2: &str = "mx2.example.org";
const DRAIN: &str = "drain.example.org";
const MTA: &str = "mta.example.org";

/// The in-memory store, with faults.
struct Store {
    inner: Arc<dyn hopmail_model::Store>,
    /// Said of these addresses instead of storing.
    answers: Mutex<Vec<(Address, Error)>>,
    /// Said of every question about recipients and checks.
    broken: Mutex<Option<Error>>,
    /// Whether it can't complete a check.
    forgetful: AtomicBool,
    /// Whether a delivery waits for `go`, and says so through `waits`.
    slow: AtomicBool,
    waits: Notify,
    go: Notify,
    /// Whether it forgets to answer.
    mute: AtomicBool,
}

impl Store {
    fn fault(&self) -> Result<()> {
        self.broken.lock().unwrap().clone().map_or(Ok(()), Err)
    }
}

#[async_trait]
impl Delivery for Store {
    async fn recipient_exists(&self, address: &Address) -> Result<bool> {
        self.fault()?;
        self.inner.recipient_exists(address).await
    }

    async fn deliver(&self, mail: &Inbound, recipients: &[Address]) -> Vec<Result<Delivered>> {
        if self.slow.load(Ordering::Relaxed) {
            self.waits.notify_one();
            self.go.notified().await;
        }
        let mut answers = Vec::new();
        for recipient in recipients {
            let one = std::slice::from_ref(recipient);
            let planned = self
                .answers
                .lock()
                .unwrap()
                .iter()
                .find(|(a, _)| a == recipient)
                .cloned();
            answers.push(match planned {
                Some((_, error)) => Err(error),
                None => self.inner.deliver(mail, one).await.remove(0),
            });
        }
        if self.mute.load(Ordering::Relaxed) {
            answers.clear();
        }
        answers
    }
}

#[async_trait]
impl EdgeChecks for Store {
    async fn start_edge_check(&self, edge: &EdgeName) -> Result<CheckToken> {
        self.inner.start_edge_check(edge).await
    }

    async fn complete_edge_check(
        &self,
        edge: &EdgeName,
        token: &CheckToken,
        clean: bool,
    ) -> Result<EdgeCheck> {
        if self.forgetful.load(Ordering::Relaxed) {
            return Err(Error::Unavailable);
        }
        self.inner.complete_edge_check(edge, token, clean).await
    }

    async fn edge_check(&self, edge: &EdgeName) -> Result<EdgeCheck> {
        self.fault()?;
        self.inner.edge_check(edge).await
    }
}

/// A parser whose process dies, and what its client then answers.
#[derive(Clone, Default)]
struct Dying {
    /// What a parse comes to, instead of the truth.
    outcome: Option<Outcome>,
    /// What it says of that header value, instead of having died.
    problem: Option<Problem>,
    /// The start of the header value it dies of.
    header: Arc<Mutex<Option<&'static str>>>,
}

impl Parsers for Dying {
    fn parser(&self) -> Arc<dyn Parser> {
        Arc::new(self.clone())
    }
}

#[async_trait]
impl Parser for Dying {
    async fn parse(&self, message: Plaintext) -> Parsed {
        match self.outcome {
            Some(outcome) => Parsed {
                outcome,
                ..Parsed::default()
            },
            None => FakeParser.parse(message).await,
        }
    }

    async fn decode(&self, part: &Part, body: Plaintext) -> Decoded {
        FakeParser.decode(part, body).await
    }

    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue {
        let fatal = *self.header.lock().unwrap();
        if fatal.is_some_and(|start| raw.trim_ascii().starts_with(start.as_bytes())) {
            return HeaderValue::Failed(self.problem.unwrap_or(Problem::Crashed));
        }
        FakeParser.header(form, raw).await
    }

    async fn words(&self, text: &str) -> Vec<String> {
        FakeParser.words(text).await
    }
}

/// A front end before a store where Ada has an account.
struct Office {
    desk: Desk,
    store: Arc<Store>,
    lmtp: Arc<Lmtp>,
    stop: watch::Sender<bool>,
}

fn settings() -> Settings {
    let peer = |name: &str, role| Peer {
        name: name.to_owned(),
        role,
    };
    let peers = vec![
        peer(MX, Role::Edge),
        peer(MX2, Role::Edge),
        peer(DRAIN, Role::Drain),
        peer(MTA, Role::Mta),
    ];
    let mut settings = Settings::new("mail.example.org", peers, 100_000);
    settings.domains = vec!["example.org".to_owned()];
    settings
}

async fn office() -> Office {
    Office::new(settings(), Arc::new(FakeParser)).await
}

impl Office {
    async fn new(settings: Settings, parsers: Arc<dyn Parsers>) -> Self {
        let desk = Desk::new(Arc::new(MemoryStore::new(parsers.clone()))).await;
        let store = Arc::new(Store {
            inner: desk.store.clone(),
            answers: Mutex::default(),
            broken: Mutex::default(),
            forgetful: AtomicBool::default(),
            slow: AtomicBool::default(),
            waits: Notify::new(),
            go: Notify::new(),
            mute: AtomicBool::default(),
        });
        let lmtp = Lmtp::new(settings, store.clone(), store.clone(), parsers);
        Self {
            desk,
            store,
            lmtp: Arc::new(lmtp),
            stop: watch::Sender::new(false),
        }
    }

    /// A connection from whoever has a certificate with these names.
    fn connect(&self, names: &[&str]) -> Client {
        let (ours, theirs) = tokio::io::duplex(1 << 20);
        let (lmtp, stop) = (self.lmtp.clone(), self.stop.subscribe());
        let names: Vec<_> = names.iter().map(ToString::to_string).collect();
        let served = tokio::spawn(async move { lmtp.serve(theirs, &names, stop).await });
        Client {
            pipe: BufReader::new(ours),
            served,
        }
    }

    /// A connection that has said hello.
    async fn peer(&self, name: &str) -> Client {
        let mut client = self.connect(&[name]);
        client.expect("220").await;
        client.ask("LHLO client", "250").await;
        client
    }

    /// Sends Ada a message from `peer`, and gives the answer.
    async fn send(&self, peer: &str, message: &str) -> String {
        let mut client = self.peer(peer).await;
        client.start(&["ada@example.org"]).await;
        client.message(message).await;
        client.hear().await
    }

    /// Sends Ada a message from `peer`, and gives where it went and what was kept beside it.
    async fn deliver(&self, peer: &str, message: &str) -> (MailboxRole, DeliveryFacts) {
        let before = self.all().await;
        let answer = self.send(peer, message).await;
        assert!(answer.starts_with("250 "), "{answer}");
        let mut new = self.all().await;
        new.retain(|id| !before.contains(id));
        assert_eq!(new.len(), 1);
        let stored = self.desk.message(new[0]).await;
        let facts = self.desk.mail().delivery(new[0]).await.unwrap().unwrap();
        let mut role = MailboxRole::Inbox;
        if stored
            .places
            .contains_key(&self.desk.role(MailboxRole::Junk).await)
        {
            role = MailboxRole::Junk;
        }
        assert_eq!(stored.places.len(), 1);
        (role, facts)
    }

    async fn is_junk(&self, peer: &str, message: &str) -> bool {
        self.deliver(peer, message).await.0 == MailboxRole::Junk
    }

    /// Everything Ada has.
    async fn all(&self) -> Vec<MessageId> {
        self.desk.query(&Query::new(Filter::ALL)).await.unwrap()
    }

    /// Passes the deployment check of `peer`.
    async fn trust(&self, peer: &str) {
        let edge = EdgeName(peer.to_owned());
        let token = self.store.start_edge_check(&edge).await.unwrap();
        self.store
            .complete_edge_check(&edge, &token, true)
            .await
            .unwrap();
    }
}

struct Client {
    pipe: BufReader<DuplexStream>,
    served: JoinHandle<()>,
}

impl Client {
    async fn say(&mut self, bytes: impl AsRef<[u8]>) {
        self.pipe.get_mut().write_all(bytes.as_ref()).await.unwrap();
    }

    /// One answer, all of its lines. Empty once the connection is closed.
    async fn hear(&mut self) -> String {
        let mut answer = String::new();
        loop {
            let from = answer.len();
            let n = self.pipe.read_line(&mut answer).await.unwrap();
            if n == 0 || answer.as_bytes().get(from + 3) != Some(&b'-') {
                return answer;
            }
        }
    }

    async fn expect(&mut self, start: &str) -> String {
        let answer = self.hear().await;
        assert!(
            answer.starts_with(start) && answer.ends_with("\r\n"),
            "not {start}: {answer:?}"
        );
        answer
    }

    async fn ask(&mut self, line: &str, start: &str) -> String {
        self.say(format!("{line}\r\n")).await;
        self.expect(start).await
    }

    /// Everything up to the answer to `DATA`.
    async fn start(&mut self, recipients: &[&str]) {
        self.ask("MAIL FROM:<eve@example.com>", "250 2.1.0").await;
        for recipient in recipients {
            self.ask(&format!("RCPT TO:<{recipient}>"), "250 2.1.5")
                .await;
        }
        self.ask("DATA", "354 ").await;
    }

    /// A message, which starts no line with a dot, and its end.
    async fn message(&mut self, message: &str) {
        self.say(format!("{message}.\r\n")).await;
    }

    async fn expect_closed(mut self) {
        assert_eq!(self.hear().await, "");
        self.served.await.unwrap();
    }
}

const HELLO: &str = "Subject: hi\r\n\r\nhello\r\n";

/// INB.24.
#[tokio::test]
async fn offers_what_keeps_a_message_whole() {
    let office = office().await;
    let mut client = office.connect(&[MX]);
    assert_eq!(client.hear().await, "220 mail.example.org LMTP hopmail\r\n");
    client.ask("MAIL FROM:<>", "503 5.5.1").await;
    client.ask("EHLO client", "500 5.5.1").await;
    client.ask("HELO client", "500 5.5.1").await;
    let offers = client.ask("lhlo client", "250-").await;
    assert_eq!(
        offers,
        "250-mail.example.org\r\n250-SIZE 100000\r\n250-PIPELINING\r\n250-8BITMIME\r\n\
         250-SMTPUTF8\r\n250 ENHANCEDSTATUSCODES\r\n"
    );
    client.ask("RCPT TO:<ada@example.org>", "503 5.5.1").await;
    client.ask("DATA", "503 5.5.1").await;
    client.ask("NOOP", "250 2.0.0").await;
    client.ask("VRFY ada", "252 2.5.0").await;
    client.ask("MAIL FROM:<eve@example.com>", "250 2.1.0").await;
    client.ask("MAIL FROM:<eve@example.com>", "503 5.5.1").await;
    // Nobody to deliver to (RFC 2033 section 4.2).
    client.ask("DATA", "503 5.5.1").await;
    client.ask("RSET", "250 2.0.0").await;
    client.ask("MAIL FROM:<eve@example.com>", "250 2.1.0").await;
    client.ask("QUIT", "221 2.0.0").await;
    client.expect_closed().await;
}

/// INB.24: eight bits, other alphabets, and nothing changed.
#[tokio::test]
async fn stores_the_bytes_it_was_given() {
    let office = office().await;
    let ada = office.desk.ada.account;
    let both = [address("ada@example.org"), address("ad\u{e9}@example.org")];
    office.desk.store.set_addresses(ada, &both).await.unwrap();
    let mut client = office.peer(MX).await;
    let mail = "MAIL FROM:<\u{e8}ve@example.com> SIZE=60 BODY=8BITMIME SMTPUTF8";
    client.ask(mail, "250 2.1.0").await;
    client
        .ask("RCPT TO:<ad\u{e9}@example.org>", "250 2.1.5")
        .await;
    client.ask("DATA", "354 ").await;
    client
        .say(b"Subject: \xc3\xa9\r\n\r\n..dot\r\n\0\xff \r\n.\r\n")
        .await;
    client.expect("250 2.0.0").await;
    let id = office.all().await[0];
    assert_eq!(
        office.desk.bytes(id).await,
        b"Subject: \xc3\xa9\r\n\r\n.dot\r\n\0\xff \r\n"
    );
    let facts = office.desk.mail().delivery(id).await.unwrap().unwrap();
    assert!(facts.internationalized);
    assert_eq!(facts.sender, Some(address("\u{e8}ve@example.com")));
    assert_eq!(facts.recipient, both[1]);
    assert_eq!(facts.edge, EdgeName(MX.to_owned()));

    // A second one on the same connection, from nobody.
    client.ask("MAIL FROM:<>", "250 2.1.0").await;
    client.ask("RCPT TO:<ada@example.org>", "250 2.1.5").await;
    client.ask("DATA", "354 ").await;
    client.message(HELLO).await;
    client.expect("250 2.0.0").await;
    let id = office.all().await.into_iter().find(|i| *i != id).unwrap();
    let facts = office.desk.mail().delivery(id).await.unwrap().unwrap();
    assert!(!facts.internationalized && facts.sender.is_none());

    // An edge that forgot to mark it.
    client.ask("MAIL FROM:<>", "250 2.1.0").await;
    client
        .ask("RCPT TO:<ad\u{e9}@example.org>", "250 2.1.5")
        .await;
    client.ask("DATA", "354 ").await;
    let before = office.all().await;
    client.message(HELLO).await;
    client.expect("250 2.0.0").await;
    let mut new = office.all().await;
    new.retain(|id| !before.contains(id));
    let facts = office.desk.mail().delivery(new[0]).await.unwrap();
    assert!(facts.unwrap().internationalized);
}

/// INB.20.
#[tokio::test]
async fn only_a_known_peer_is_served() {
    let office = office().await;
    for known in [&[MX][..], &["MX.Example.Org", "other.example"]] {
        office.connect(known).expect("220").await;
    }
    for unknown in [
        &[][..],
        &["example.org"],
        &["*.example.org"],
        &["mx.example.org.evil.example"],
        // Which of the two it is can't be told.
        &[MX, DRAIN],
    ] {
        let mut client = office.connect(unknown);
        client.expect("421 4.7.0").await;
        client.expect_closed().await;
    }
}

/// INB.21, INB.4, INB.2.
#[tokio::test]
async fn an_unknown_recipient_is_refused_when_named() {
    let office = office().await;
    let mut client = office.peer(MX).await;
    client.ask("MAIL FROM:<eve@example.com>", "250").await;
    let nobody = client
        .ask("RCPT TO:<nobody@example.org>", "550 5.1.1")
        .await;
    let elsewhere = client
        .ask("RCPT TO:<ada@elsewhere.example>", "550 5.1.1")
        .await;
    assert_eq!(nobody, elsewhere, "the answer doesn't say why");
    client.ask("RCPT TO:<postmaster>", "550 5.1.1").await;
    client.ask("RCPT TO:<ada>", "501 5.1.3").await;
    client.ask("RCPT TO:<>", "501 5.1.3").await;
    client.ask("DATA", "503 5.5.1").await;
    client.ask("RCPT TO:<ADA@example.org>", "250 2.1.5").await;

    for (error, answer) in [
        (Error::Unavailable, "451 4.3.0"),
        (Error::NotReady, "451 4.3.0"),
        (Error::Unsupported, "554 5.3.0"),
    ] {
        *office.store.broken.lock().unwrap() = Some(error);
        client.ask("RCPT TO:<ada@example.org>", answer).await;
    }
    *office.store.broken.lock().unwrap() = None;

    let both = [
        address("ada@example.org"),
        address("postmaster@example.org"),
    ];
    let changed = office
        .desk
        .store
        .set_addresses(office.desk.ada.account, &both);
    changed.await.unwrap();
    client.ask("RCPT TO:<Postmaster>", "250 2.1.5").await;
}

/// FLO.2, INB.2.
#[tokio::test]
async fn each_recipient_gets_its_own_answer() {
    let office = office().await;
    let mut to = vec!["ada@example.org".to_owned()];
    let faults = [
        ("full", Error::Full, "452 4.3.1"),
        ("gone", Error::UnknownRecipient, "550 5.1.1"),
        ("large", Error::TooLarge { max: 1 }, "552 5.3.4"),
        ("down", Error::Unavailable, "451 4.3.0"),
        ("odd", Error::Unsupported, "554 5.3.0"),
    ];
    for (name, error, _) in &faults {
        let person = person(&*office.desk.store, name).await;
        to.push(person.address.as_str().to_owned());
        office
            .store
            .answers
            .lock()
            .unwrap()
            .push((person.address, error.clone()));
    }
    // Named twice, delivered once, and answered as often as it was named.
    to.push("Ada@Example.org".to_owned());
    let mut client = office.peer(MX).await;
    client
        .start(&to.iter().map(String::as_str).collect::<Vec<_>>())
        .await;
    client.message(HELLO).await;
    client.expect("250 2.0.0").await;
    for (_, _, answer) in &faults {
        client.expect(answer).await;
    }
    client.expect("250 2.0.0").await;
    client.ask("NOOP", "250 2.0.0").await;
    assert_eq!(office.all().await.len(), 1);

    office.store.mute.store(true, Ordering::Relaxed);
    let answer = office.send(MX, HELLO).await;
    assert!(answer.starts_with("451 4.3.0"), "{answer}");
}

/// FLO.1.
#[tokio::test]
async fn nothing_is_answered_before_it_is_stored() {
    let office = office().await;
    office.store.slow.store(true, Ordering::Relaxed);
    let mut client = office.peer(MX).await;
    client.start(&["ada@example.org"]).await;
    client.message(HELLO).await;
    office.store.waits.notified().await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
    let early = tokio::time::timeout(Duration::from_millis(20), client.pipe.fill_buf()).await;
    assert!(early.is_err(), "an answer came early");
    office.store.go.notify_one();
    client.expect("250 2.0.0").await;
    assert_eq!(office.all().await.len(), 1);
}

/// FLO.3.
#[tokio::test]
async fn a_connection_lost_before_the_end_leaves_nothing() {
    let office = office().await;
    for cut in [
        "",
        "Subject: hi\r\n",
        "Subject: hi\r\n\r\nhello\r\n",
        "a: b\r\n\r\n.\r",
    ] {
        let mut client = office.peer(MX).await;
        client.start(&["ada@example.org"]).await;
        client.say(cut).await;
        drop(client.pipe);
        client.served.await.unwrap();
    }
    assert_eq!(office.all().await, []);
}

/// FLO.3.
#[tokio::test]
async fn a_connection_lost_after_the_end_is_made_good_by_a_repeat() {
    let office = office().await;
    let message = format!("Received: by mx with LMTP id 4XyZ; now\r\n{HELLO}");
    office.store.slow.store(true, Ordering::Relaxed);
    let mut client = office.peer(MX).await;
    client.start(&["ada@example.org"]).await;
    client.message(&message).await;
    office.store.waits.notified().await;
    drop(client.pipe);
    office.store.slow.store(false, Ordering::Relaxed);
    office.store.go.notify_one();
    client.served.await.unwrap();
    assert_eq!(office.all().await.len(), 1);

    let again = office.send(MX, &message).await;
    assert!(again.starts_with("250 2.0.0"), "{again}");
    assert_eq!(office.all().await.len(), 1);
}

/// INB.23, FLO.3.
#[tokio::test]
async fn a_repeat_is_the_same_edge_id_and_message() {
    let office = office().await;
    let received = |id: &str| format!("Received: by mx with LMTP id {id}; now\r\n");
    let first = format!("{}{HELLO}", received("4XyZ"));
    let (_, facts) = office.deliver(MX, &first).await;
    assert_eq!(facts.edge_id.as_deref(), Some("4XyZ"));
    office.send(MX, &first).await;
    assert_eq!(office.all().await.len(), 1);

    // The same id with another message, and the same message from another edge.
    office.deliver(MX, &format!("{first}more\r\n")).await;
    office.deliver(MX2, &first).await;

    // Ours comes first, and whatever the message brought along is below.
    let ours = format!("X-Hopmail-Id: 01ABC\r\n{}{first}", received("new"));
    assert_eq!(
        office.deliver(DRAIN, &ours).await.1.edge_id.as_deref(),
        Some("01ABC")
    );
    let below = format!("{}{first}", received("new"));
    assert_eq!(
        office.deliver(MX, &below).await.1.edge_id.as_deref(),
        Some("new")
    );
    // One that can't be an id isn't one.
    let long = format!(
        "X-Hopmail-Id: {}\r\n{}{HELLO}",
        "1".repeat(300),
        received("5A")
    );
    assert_eq!(
        office.deliver(MX, &long).await.1.edge_id.as_deref(),
        Some("5A")
    );
    assert_eq!(office.deliver(MX, HELLO).await.1.edge_id, None);
}

fn results(server: &str, dmarc: &str) -> String {
    format!(
        "Authentication-Results: {server}; spf=pass;\r\n\tdmarc={dmarc} policy.dmarc=reject\r\n"
    )
}

/// INB.22, INB.30, FIL.5.
#[tokio::test]
async fn only_the_topmost_result_counts_and_only_the_edges_own() {
    let office = office().await;
    office.trust(MX).await;
    let (pass, fail) = (results(MX, "pass"), results(MX, "fail"));
    let (other_pass, other_fail) = (results("eve", "pass"), results("eve", "fail"));
    let own = |dmarc: &str| {
        Some(format!(
            "{MX}; spf=pass;\tdmarc={dmarc} policy.dmarc=reject"
        ))
    };
    for (top, junk, kept) in [
        (pass.clone(), false, own("pass")),
        (fail.clone(), true, own("fail")),
        (results("MX.example.ORG", "fail"), true, None),
        // Forged below the edge's own: not read.
        (format!("{fail}{pass}"), true, own("fail")),
        (format!("{pass}{other_fail}"), false, own("pass")),
        // Forged above it: then there is none.
        (format!("{other_pass}{fail}"), false, None),
        (other_fail.clone(), false, None),
        (results(&format!("{MX}.evil.example"), "fail"), false, None),
        (String::new(), false, None),
    ] {
        let (role, facts) = office.deliver(MX, &format!("{top}{HELLO}")).await;
        assert_eq!(role == MailboxRole::Junk, junk, "{top}");
        if !top.contains("ORG") {
            assert_eq!(facts.results, kept, "{top}");
        }
    }
    // Another edge's name isn't this one's, even if that one is believed too.
    office.trust(MX2).await;
    let (role, facts) = office.deliver(MX2, &format!("{fail}{HELLO}")).await;
    assert_eq!((role, facts.results), (MailboxRole::Inbox, None));
}

/// FIL.5: only what the domain asked for, and INB.15 knows no more.
#[tokio::test]
async fn a_failure_is_junk_under_reject_and_quarantine_only() {
    let office = office().await;
    office.trust(MX).await;
    for (dmarc, junk) in [
        ("fail policy.dmarc=reject", true),
        ("fail policy.dmarc=quarantine", true),
        ("fail policy.dmarc=none", false),
        ("fail", false),
        ("none", false),
        ("temperror policy.dmarc=reject", false),
    ] {
        let message = format!("Authentication-Results: {MX}; spf=fail; dmarc={dmarc}\r\n{HELLO}");
        assert_eq!(office.is_junk(MX, &message).await, junk, "{dmarc}");
    }
}

/// INB.25.
#[tokio::test]
async fn results_count_for_nothing_before_the_check() {
    let office = office().await;
    let edge = EdgeName(MX.to_owned());
    let message = format!("{}{HELLO}", results(MX, "fail"));
    let believed = async || office.deliver(MX, &message).await.1.results.is_some();
    assert!(!believed().await, "never checked");
    office.store.start_edge_check(&edge).await.unwrap();
    assert!(!believed().await, "still waiting");
    office.trust(MX).await;
    assert!(believed().await);
    let token = office.store.start_edge_check(&edge).await.unwrap();
    assert!(!believed().await, "asked again");
    office
        .store
        .complete_edge_check(&edge, &token, false)
        .await
        .unwrap();
    assert!(!believed().await, "failed");

    // Nobody can say: the message waits, and isn't filed as if nothing were wrong with it.
    let mut client = office.peer(MX).await;
    client.start(&["ada@example.org"]).await;
    *office.store.broken.lock().unwrap() = Some(Error::Unavailable);
    client.message(&message).await;
    client.expect("451 4.3.0").await;
}

/// The message `hopmail-server edge check` prints: the planted result, and the rest.
fn test_message(edge: &str, token: &CheckToken) -> (String, String) {
    let message = check_message(edge, "example.org", token).replace('\n', "\r\n");
    let (planted, rest) = message.split_at(message.find(CHECK_HEADER).unwrap());
    (planted.to_owned(), rest.to_owned())
}

/// INB.25, with both parsers.
#[tokio::test]
async fn an_edge_passes_if_the_planted_result_is_gone() {
    let parsers: [Arc<dyn Parsers>; 2] = [Arc::new(FakeParser), Arc::new(MessageReader::new())];
    for parsers in parsers {
        let office = Office::new(settings(), parsers).await;
        let edge = EdgeName(MX.to_owned());
        let received = "Received: from client by mx.example.org\r\n\tid 4XyZ; now\r\n";
        let own =
            format!("Authentication-Results: {MX}; spf=none; dmarc=fail policy.dmarc=none\r\n");
        for (what, passed) in [
            ("{received}{own}{rest}", true),
            ("{own}{received}{rest}", true),
            ("{received}{rest}", true),
            ("{received}{other}{rest}", true),
            ("{rest}", true),
            ("{planted}{rest}", false),
            ("{received}{planted}{rest}", false),
            ("{own}{received}{planted}{rest}", false),
            ("{planted}{received}{own}{rest}", false),
            ("{folded}{rest}", false),
            // Changed, but there.
            ("{own}{own}{rest}", false),
        ] {
            let token = office.store.start_edge_check(&edge).await.unwrap();
            let (planted, rest) = test_message(MX, &token);
            let folded = planted
                .replace("; ", ";\r\n ")
                .replace("mx.example", "MX.Example");
            let message = what
                .replace("{received}", received)
                .replace("{own}", &own)
                .replace(
                    "{other}",
                    "Authentication-Results: other.example; spf=pass\r\n",
                )
                .replace("{planted}", &planted)
                .replace("{folded}", &folded)
                .replace("{rest}", &rest);
            let (role, facts) = office.deliver(MX, &message).await;
            assert_eq!((role, facts.results), (MailboxRole::Inbox, None), "{what}");
            let check = office.store.edge_check(&edge).await.unwrap();
            assert_eq!(check.passed(), passed, "{what}");
            assert!(!matches!(check, EdgeCheck::Waiting { .. }), "{what}");
        }
    }
}

/// INB.25: the edge sends it again, so the check isn't lost.
#[tokio::test]
async fn a_test_message_waits_until_its_check_can_be_completed() {
    let office = office().await;
    let edge = EdgeName(MX.to_owned());
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (_, rest) = test_message(MX, &token);
    office.store.forgetful.store(true, Ordering::Relaxed);
    let answer = office.send(MX, &rest).await;
    assert!(answer.starts_with("451 4.3.0"), "{answer}");
    office.store.forgetful.store(false, Ordering::Relaxed);
    office.deliver(MX, &rest).await;
    assert!(office.store.edge_check(&edge).await.unwrap().passed());
}

/// INB.25: a field that can't be read isn't one that says nothing.
#[tokio::test]
async fn a_test_message_waits_if_the_parser_dies_of_a_field() {
    let parser = Dying::default();
    let office = Office::new(settings(), Arc::new(parser.clone())).await;
    let edge = EdgeName(MX.to_owned());
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (planted, rest) = test_message(MX, &token);
    // The planted result, and then the token, whose message has nothing planted.
    let token: &'static str = token.0.clone().leak();
    for (fatal, message) in [(MX, format!("{planted}{rest}")), (token, rest.clone())] {
        *parser.header.lock().unwrap() = Some(fatal);
        let answer = office.send(MX, &message).await;
        assert!(answer.starts_with("451 4.3.0"), "{fatal}: {answer}");
        let check = office.store.edge_check(&edge).await.unwrap();
        assert!(matches!(check, EdgeCheck::Waiting { .. }), "{check:?}");
    }
    *parser.header.lock().unwrap() = None;
    // One that is blank does say nothing.
    let blank = format!("Authentication-Results: \r\n{rest}");
    office.deliver(MX, &blank).await;
    assert!(office.store.edge_check(&edge).await.unwrap().passed());
}

/// What the real parser finds nothing in, though it isn't blank.
const EMPTY: [&str; 2] = ["=?utf-8?Q??=", "\u{1}"];

/// INB.25: a field that was read and says nothing is an answer.
#[tokio::test]
async fn a_message_with_an_empty_field_is_stored_while_a_check_waits() {
    let office = Office::new(settings(), Arc::new(MessageReader::new())).await;
    let edge = EdgeName(MX.to_owned());
    for empty in EMPTY {
        let token = office.store.start_edge_check(&edge).await.unwrap();
        // Anybody's, in place of the token.
        let message = format!("{CHECK_HEADER}: {empty}\r\n{HELLO}");
        office.deliver(MX, &message).await;
        let check = office.store.edge_check(&edge).await.unwrap();
        assert!(matches!(check, EdgeCheck::Waiting { .. }), "{check:?}");

        // The test message itself, with nothing planted.
        let (_, rest) = test_message(MX, &token);
        let message = format!("Authentication-Results: {empty}\r\n{rest}");
        office.deliver(MX, &message).await;
        let check = office.store.edge_check(&edge).await.unwrap();
        assert!(check.passed(), "{empty:?}: {check:?}");
    }
}

/// INB.25: reading it again wouldn't help, and it may be the planted result.
#[tokio::test]
async fn a_test_message_with_a_field_past_a_limit_passes_no_edge() {
    let parser = Dying {
        problem: Some(Problem::Limit),
        ..Dying::default()
    };
    let office = Office::new(settings(), Arc::new(parser.clone())).await;
    let edge = EdgeName(MX.to_owned());
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (planted, rest) = test_message(MX, &token);
    *parser.header.lock().unwrap() = Some(MX);
    office.deliver(MX, &format!("{planted}{rest}")).await;
    let check = office.store.edge_check(&edge).await.unwrap();
    assert!(matches!(check, EdgeCheck::Failed { .. }), "{check:?}");
}

/// INB.25: nobody can tell whose token it is, and reading it again wouldn't help.
#[tokio::test]
async fn a_message_with_a_token_past_a_limit_leaves_the_check_waiting() {
    let parser = Dying {
        problem: Some(Problem::Limit),
        ..Dying::default()
    };
    let office = Office::new(settings(), Arc::new(parser.clone())).await;
    let edge = EdgeName(MX.to_owned());
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (_, rest) = test_message(MX, &token);
    *parser.header.lock().unwrap() = Some(token.0.clone().leak());
    office.deliver(MX, &rest).await;
    let check = office.store.edge_check(&edge).await.unwrap();
    assert!(matches!(check, EdgeCheck::Waiting { .. }), "{check:?}");
    // With its token read, it does pass the edge.
    *parser.header.lock().unwrap() = None;
    office.deliver(MX, &format!("{rest}again\r\n")).await;
    assert!(office.store.edge_check(&edge).await.unwrap().passed());
}

/// INB.25: what wasn't read may hold the planted result.
#[tokio::test]
async fn a_test_message_read_in_part_passes_no_edge() {
    let office = Office::new(settings(), Arc::new(MessageReader::new())).await;
    let edge = EdgeName(MX.to_owned());
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (planted, rest) = test_message(MX, &token);
    let many = "X: y\r\n".repeat(hopmail_parse::limits::MAX_FIELDS);
    let (token, rest) = rest.split_once('\n').unwrap();
    let message = format!("{token}\n{many}{planted}{rest}");
    office.deliver(MX, &message).await;
    let check = office.store.edge_check(&edge).await.unwrap();
    assert!(matches!(check, EdgeCheck::Failed { .. }), "{check:?}");
}

/// INB.25.
#[tokio::test]
async fn a_stray_test_message_decides_nothing() {
    let office = office().await;
    let (edge, other) = (EdgeName(MX.to_owned()), EdgeName(MX2.to_owned()));
    let old = office.store.start_edge_check(&edge).await.unwrap();
    office.store.start_edge_check(&edge).await.unwrap();
    let others = office.store.start_edge_check(&other).await.unwrap();
    for token in [
        &old,
        &others,
        &CheckToken("guess".into()),
        &CheckToken(String::new()),
    ] {
        let (_, rest) = test_message(MX, token);
        office.deliver(MX, &rest).await;
        let check = office.store.edge_check(&edge).await.unwrap();
        assert!(matches!(check, EdgeCheck::Waiting { .. }));
    }
    // One that can't be read says nothing either way.
    let (_, rest) = test_message(MX2, &others);
    office
        .deliver(MX2, &format!("X-Fake-Parse: fail\r\n{rest}"))
        .await;
    let check = office.store.edge_check(&other).await.unwrap();
    assert!(matches!(check, EdgeCheck::Waiting { .. }));
}

/// What the drain puts on top of a message for a disabled alias.
const MARKED: &str = "Received: from client ([192.0.2.1])\r\n\tby mx.example.org (hopmail) with ESMTPS\r\n\tid 01ABC for <shop@example.org>;\r\n\tnow\r\n\
    Authentication-Results: mx.example.org; dmarc=pass\r\n\
    X-Hopmail-Id: 01ABC\r\nX-Hopmail-Original-To: shop@example.org\r\n\
    X-Hopmail-Tag: shopping\r\nX-Spam-Flag: YES\r\n";

/// INB.31.
#[tokio::test]
async fn only_the_drain_marks_junk() {
    let parsers: [Arc<dyn Parsers>; 2] = [Arc::new(FakeParser), Arc::new(MessageReader::new())];
    for parsers in parsers {
        let office = Office::new(settings(), parsers).await;
        let marked = format!("{MARKED}Received: by eve id x; now\r\n{HELLO}");
        assert!(office.is_junk(DRAIN, &marked).await, "checked or not");
        office.trust(DRAIN).await;
        assert!(office.is_junk(DRAIN, &format!("{marked}again\r\n")).await);
        for peer in [MX, MX2] {
            office.trust(peer).await;
            assert!(!office.is_junk(peer, &marked).await, "{peer}");
        }
        // The drain's own results count as an edge's do.
        let forged = format!("{}{HELLO}", results(DRAIN, "fail"));
        assert!(office.is_junk(DRAIN, &forged).await);

        // The sender's own mark comes through the drain too, and isn't the drain's.
        let unmarked = MARKED.replace("X-Spam-Flag: YES\r\n", "");
        for message in [
            format!("{unmarked}Received: by eve id x; now\r\nX-Spam-Flag: YES\r\n{HELLO}"),
            format!("{unmarked}Subject: x\r\nX-Hopmail-Id: 1\r\nX-Spam-Flag: YES\r\n\r\n"),
            format!("X-Spam-Flag: YES\r\n{HELLO}"),
            format!("Received: by mx id x; now\r\nX-Spam-Flag: YES\r\n{HELLO}"),
            format!("{unmarked}X-Spam-Flag: NO\r\n{HELLO}"),
            format!("{unmarked}{HELLO}X-Spam-Flag: YES\r\n"),
        ] {
            assert!(!office.is_junk(DRAIN, &message).await, "{message}");
        }
        // Except at the very top of its message, where nothing tells the two apart.
        let top = format!("{unmarked}X-Spam-Flag: YES\r\nReceived: by eve id y; now\r\n{HELLO}");
        assert!(office.is_junk(DRAIN, &top).await);
    }
}

/// INB.31: a mark that says nothing isn't the drain's, and doesn't hold the message up.
#[tokio::test]
async fn a_message_with_an_empty_mark_is_stored() {
    let office = Office::new(settings(), Arc::new(MessageReader::new())).await;
    for empty in EMPTY {
        let marked = MARKED.replace("X-Spam-Flag: YES", &format!("X-Spam-Flag: {empty}"));
        let message = format!("{marked}{HELLO}");
        assert!(!office.is_junk(DRAIN, &message).await, "{empty:?}");
    }
}

/// INB.31: reading the mark again wouldn't help, so the message is stored without it.
#[tokio::test]
async fn a_message_with_a_mark_past_a_limit_is_stored_unmarked() {
    let parser = Dying {
        problem: Some(Problem::Limit),
        ..Dying::default()
    };
    let office = Office::new(settings(), Arc::new(parser.clone())).await;
    *parser.header.lock().unwrap() = Some("YES");
    assert!(!office.is_junk(DRAIN, &format!("{MARKED}{HELLO}")).await);
}

/// INB.31: the mark isn't lost with the parser.
#[tokio::test]
async fn a_marked_message_waits_if_the_parser_dies_of_the_mark() {
    let parser = Dying::default();
    let office = Office::new(settings(), Arc::new(parser.clone())).await;
    let marked = format!("{MARKED}{HELLO}");
    *parser.header.lock().unwrap() = Some("YES");
    let answer = office.send(DRAIN, &marked).await;
    assert!(answer.starts_with("451 4.3.0"), "{answer}");
    *parser.header.lock().unwrap() = None;
    assert!(office.is_junk(DRAIN, &marked).await);
}

/// INB.32.
#[tokio::test]
async fn the_mta_delivers_reports_and_nothing_else() {
    let office = Office::new(settings(), Arc::new(MessageReader::new())).await;
    let report = "Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n\r\n\
        --b\r\n\r\nSorry.\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\n\
        Reporting-MTA: dns; mta.example.org\r\n--b--\r\n";
    let (role, facts) = office.deliver(MTA, report).await;
    assert_eq!((role, facts.results), (MailboxRole::Inbox, None));
    let pretends = HELLO.replace("Subject", "Content-Type: multipart/report\r\nSubject");
    for other in [HELLO, &pretends, "not a message\r\n"] {
        let answer = office.send(MTA, other).await;
        assert!(answer.starts_with("550 5.7.1"), "{answer}");
    }
    assert_eq!(office.all().await.len(), 1);

    // Nothing it says about results or junk is believed, whatever is in the store.
    office.trust(MTA).await;
    let planted = format!("{}{MARKED}{report}", results(MTA, "fail"));
    let (role, facts) = office.deliver(MTA, &planted).await;
    assert_eq!((role, facts.results), (MailboxRole::Inbox, None));
}

/// INB.32, INB.2: what couldn't be read may be a report.
#[tokio::test]
async fn a_message_from_the_mta_waits_if_the_parser_died() {
    for (outcome, answer) in [
        (Outcome::Failed(Problem::Crashed), "451 4.3.0"),
        (Outcome::Partly(Problem::Crashed), "451 4.3.0"),
        (Outcome::Failed(Problem::Malformed), "550 5.7.1"),
        (Outcome::Partly(Problem::Limit), "550 5.7.1"),
    ] {
        let parser = Dying {
            outcome: Some(outcome),
            ..Dying::default()
        };
        let office = Office::new(settings(), Arc::new(parser)).await;
        let said = office.send(MTA, HELLO).await;
        assert!(said.starts_with(answer), "{outcome:?}: {said}");
        assert_eq!(office.all().await, []);
    }
}

/// FLO.4.
#[tokio::test]
async fn a_message_nobody_can_read_is_stored_all_the_same() {
    let office = office().await;
    office.trust(MX).await;
    for strange in [
        "X-Fake-Parse: fail\r\n\r\nhi\r\n",
        "no header at all\r\n",
        "",
    ] {
        let (role, facts) = office.deliver(MX, strange).await;
        assert_eq!((role, facts.results), (MailboxRole::Inbox, None));
    }
}

#[tokio::test]
async fn a_bare_line_end_ends_the_connection() {
    let office = office().await;
    for command in [
        "NOOP\n",
        "NOOP\rNOOP\r\n",
        "MAIL FROM:<a@b>\n",
        "\n",
        "\rQUIT\r\n",
    ] {
        let mut client = office.peer(MX).await;
        client.say(command).await;
        client.expect("500 5.5.2").await;
        client.expect_closed().await;
    }
    for message in [
        "a: b\r\n\r\nx\n.\nMAIL FROM:<eve@example.com>\r\n.\r\n",
        "a: b\r\n\r\nx\r\n.\nQUIT\r\n.\r\n",
        "a: b\r\n\r\nx\ry\r\n.\r\n",
        "a: b\r\n\r\n.\r\r\n",
    ] {
        let mut client = office.peer(MX).await;
        client.start(&["ada@example.org", "ada@example.org"]).await;
        client.say(format!("{message}NOOP\r\n")).await;
        client.expect("550 5.6.0").await;
        client.expect("550 5.6.0").await;
        client.expect_closed().await;
    }
    assert_eq!(office.all().await, []);
}

/// INB.24.
#[tokio::test]
async fn commands_may_come_all_at_once() {
    let office = office().await;
    let one = format!(
        "MAIL FROM:<eve@example.com>\r\nRCPT TO:<nobody@example.org>\r\n\
         RCPT TO:<ada@example.org>\r\nDATA\r\n{HELLO}.\r\n"
    );
    let script = format!("LHLO client\r\n{one}{one}RSET\r\nQUIT\r\n");
    // Cut anywhere, it means the same.
    for size in [1, 2, 7, script.len()] {
        let before = office.all().await.len();
        let mut client = office.connect(&[MX]);
        client.expect("220").await;
        for piece in script.as_bytes().chunks(size) {
            client.say(piece).await;
            tokio::task::yield_now().await;
        }
        client.expect("250-").await;
        for _ in 0..2 {
            for answer in ["250 2.1.0", "550 5.1.1", "250 2.1.5", "354 ", "250 2.0.0"] {
                client.expect(answer).await;
            }
        }
        client.expect("250 2.0.0").await;
        client.expect("221 2.0.0").await;
        client.expect_closed().await;
        assert_eq!(office.all().await.len(), before + 2, "{size}");
    }
}

#[tokio::test]
async fn a_message_over_the_limit_is_refused() {
    let office = office().await;
    let mut client = office.peer(MX).await;
    client
        .ask("MAIL FROM:<a@b.example> SIZE=100001", "552 5.3.4")
        .await;
    client
        .ask("MAIL FROM:<a@b.example> SIZE=100000", "250")
        .await;
    client.ask("RSET", "250").await;
    let of = |size: usize| format!("{}\r\n", "x".repeat(size - 2));
    client.start(&["ada@example.org", "ada@example.org"]).await;
    client.message(&of(100_001)).await;
    client.expect("552 5.3.4").await;
    client.expect("552 5.3.4").await;
    // The connection goes on.
    client.start(&["ada@example.org"]).await;
    client.message(&of(100_000)).await;
    client.expect("250 2.0.0").await;
    assert_eq!(office.all().await.len(), 1);
}

#[tokio::test]
async fn messages_share_a_bounded_memory() {
    let mut settings = settings();
    settings.max_memory = 0;
    let office = Office::new(settings, Arc::new(FakeParser)).await;
    let mut waiting = Vec::new();
    for _ in 0..2 {
        let mut client = office.peer(MX).await;
        client
            .ask("MAIL FROM:<a@b.example> SIZE=100000", "250")
            .await;
        client.ask("RCPT TO:<ada@example.org>", "250").await;
        client.ask("DATA", "354 ").await;
        waiting.push(client);
    }
    let mut third = office.peer(MX).await;
    third.ask("MAIL FROM:<a@b.example>", "250").await;
    third.ask("RCPT TO:<ada@example.org>", "250").await;
    third.ask("DATA", "452 4.3.1").await;
    waiting[0].message(HELLO).await;
    waiting[0].expect("250 2.0.0").await;
    third.start(&["ada@example.org"]).await;
    third.message(HELLO).await;
    third.expect("250 2.0.0").await;
}

#[tokio::test]
async fn recipients_lines_and_errors_are_limited() {
    let mut settings = settings();
    settings.max_recipients = 2;
    let office = Office::new(settings, Arc::new(FakeParser)).await;
    let mut client = office.peer(MX).await;
    client.ask("MAIL FROM:<eve@example.com>", "250").await;
    for answer in ["250", "250", "452 4.5.3"] {
        client.ask("RCPT TO:<ada@example.org>", answer).await;
    }
    let fits = format!("NOOP {}", "x".repeat(4096 - 7));
    client.ask(&fits, "250 2.0.0").await;
    client.ask(&format!("{fits}x"), "500 5.5.6").await;
    client.ask(&fits.repeat(20), "500 5.5.6").await;
    for _ in 0..7 {
        client.ask("WHAT", "500 5.5.1").await;
    }
    client.ask("WHAT", "500 5.5.1").await;
    client.expect("421 4.7.0").await;
    client.expect_closed().await;
}

/// INB.5.
#[tokio::test]
async fn what_was_not_offered_is_refused() {
    let office = office().await;
    let mut client = office.peer(MX).await;
    for (line, answer) in [
        ("MAIL FROM:<a@b.example> RET=HDRS", "555 5.5.4"),
        ("MAIL FROM:<a@b.example> BODY=BINARYMIME", "555 5.5.4"),
        ("MAIL FROM:<a@b.example> REQUIRETLS", "555 5.5.4"),
        ("MAIL FROM:<postmaster>", "501 5.1.7"),
        ("AUTH PLAIN AAAA", "502 5.5.1"),
        ("STARTTLS", "502 5.5.1"),
        ("MAIL FROM:<a@b.example>", "250"),
        ("RCPT TO:<ada@example.org> NOTIFY=NEVER", "555 5.5.4"),
    ] {
        client.ask(line, answer).await;
    }
    // The chunk would be taken for commands, also if its size can't be read.
    for chunk in ["BDAT 6 LAST", "BDAT 6x LAST", "BDAT"] {
        let mut client = office.peer(MX).await;
        client.say(format!("{chunk}\r\nQUIT\r\n")).await;
        client.expect("502 5.5.1").await;
        client.expect_closed().await;
    }
}

/// What's quoted in an address neither ends it nor is a parameter.
#[tokio::test]
async fn a_quoted_address_is_read_to_its_end() {
    let office = office().await;
    let mut client = office.peer(MX).await;
    for from in [r#"<"a>b c"@example.com>"#, r#"<"a\">b c"@example.com>"#] {
        client.ask(&format!("MAIL FROM:{from}"), "250 2.1.0").await;
        for to in [r#"<"a>b c"@example.org>"#, r#"<"a\">b c"@example.org>"#] {
            // Nobody's, but understood.
            client.ask(&format!("RCPT TO:{to}"), "550 5.1.1").await;
            let more = format!("RCPT TO:{to} NOTIFY=NEVER");
            client.ask(&more, "555 5.5.4").await;
        }
        client.ask("RSET", "250 2.0.0").await;
    }
}

#[tokio::test(start_paused = true)]
async fn time_is_limited() {
    let office = office().await;
    let minutes = Duration::from_mins;
    let mut client = office.peer(MX).await;
    let began = tokio::time::Instant::now();
    client.expect("421 4.4.2").await;
    assert_eq!(began.elapsed(), minutes(5), "idle");
    client.expect_closed().await;

    // Never silent for long, and never done.
    for (message, allowed) in [(true, 15), (false, 60)] {
        let mut client = office.peer(MX).await;
        if message {
            client.start(&["ada@example.org"]).await;
        }
        let began = tokio::time::Instant::now();
        let answer = loop {
            if let Ok(answer) = tokio::time::timeout(minutes(4), client.hear()).await {
                break answer;
            }
            client.say("x").await;
        };
        assert!(answer.starts_with("421 4.4.2"), "{answer}");
        assert_eq!(began.elapsed().as_secs(), minutes(allowed).as_secs());
        client.expect_closed().await;
    }
    assert_eq!(office.all().await, []);
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_takes_no_answer_is_left() {
    let office = office().await;
    let (mut ours, theirs) = tokio::io::duplex(16);
    let (lmtp, stop) = (office.lmtp.clone(), office.stop.subscribe());
    let names = [MX.to_owned()];
    let served = tokio::spawn(async move { lmtp.serve(theirs, &names, stop).await });
    ours.write_all(b"NOOP\r\nNOOP\r\n").await.unwrap();
    served.await.unwrap();
}

#[tokio::test]
async fn stopping_waits_for_the_message_in_hand() {
    let office = office().await;
    let mut idle = office.peer(MX).await;
    let mut busy = office.peer(MX).await;
    busy.start(&["ada@example.org"]).await;
    office.stop.send_replace(true);
    idle.expect("421 4.3.2").await;
    idle.expect_closed().await;
    busy.message(HELLO).await;
    busy.expect("250 2.0.0").await;
    busy.expect("421 4.3.2").await;
    busy.expect_closed().await;
    assert_eq!(office.all().await.len(), 1);
}

/// Keeps what's logged, as text.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<(tracing::Level, String)>>>);

impl tracing::Subscriber for Log {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.target().starts_with("hopmail")
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                let _ = write!(line, "{field}={value:?} ");
            },
        );
        self.0
            .lock()
            .unwrap()
            .push((*event.metadata().level(), line));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// OBS.4.
#[tokio::test]
async fn logs_carry_a_kind_and_no_address() {
    let log = Log::default();
    let _guard = tracing::subscriber::set_default(log.clone());
    let office = office().await;
    let edge = EdgeName(MX.to_owned());
    office.connect(&["stranger.example"]).expect("421").await;
    office.send(MX, HELLO).await;
    office.send(MX, "X-Fake-Parse: fail\r\n\r\n").await;
    office.send(MTA, HELLO).await;
    let token = office.store.start_edge_check(&edge).await.unwrap();
    let (planted, rest) = test_message(MX, &token);
    office.send(MX, &format!("{planted}{rest}")).await;
    let ada = address("ada@example.org");
    office
        .store
        .answers
        .lock()
        .unwrap()
        .push((ada, Error::Full));
    office.send(MX, HELLO).await;
    let mut client = office.peer(MX).await;
    client.ask("MAIL FROM:<eve@example.com>", "250").await;
    *office.store.broken.lock().unwrap() = Some(Error::Unavailable);
    client.ask("RCPT TO:<ada@example.org>", "451").await;

    let lines = log.0.lock().unwrap().clone();
    assert!(lines.len() >= 9, "{lines:#?}");
    for (level, line) in &lines {
        for secret in ["ada", "eve", "check@", "Subject", "hello", &token.0] {
            assert!(!line.contains(secret), "{line}");
        }
        assert!(
            *level > tracing::Level::WARN || line.contains("kind="),
            "{line}"
        );
    }
}
