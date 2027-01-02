//! A store that loses answers, writes something else just before, refuses what another would, or is
//! full.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hopmail_model::contract::message;
use hopmail_model::{
    ByteRange, Client, Commit, Credential, DeliveryFacts, Ended, Error, Filter, Listing, Mail,
    MailChange, MailChanges, MailWrite, MailboxId, Mailboxes, Message, MessageId, NewMailbox,
    NewMessage, ObjectId, ObjectInfo, Objects, OnRefusal, Plaintext, Profile, Protocol, Query,
    QueryAnswer, Refusal, Result, Role, Session, SignIn, Snippet, State, Summary, Thread, ThreadId,
    Uid, WriteId, Written,
};
use hopmail_parse::MessageReader;
use serde_json::json;
use tokio::sync::watch;

use super::Setup;
use crate::{Jmap, Limits};

/// Which changes are refused, and why.
type Judge = Box<dyn Fn(&MailChange) -> Option<Refusal> + Send + Sync>;

#[derive(Default)]
struct Trouble {
    /// How many answers to writes and uploads are still to be lost.
    lose: AtomicUsize,
    /// How many writes are still to come second.
    late: AtomicUsize,
    /// What comes before the last of those. Otherwise a mailbox is made.
    last: Mutex<Option<MailChange>>,
    writes: Mutex<Vec<WriteId>>,
    /// How often an object was read.
    reads: AtomicUsize,
    /// Refuses changes that the store itself would make.
    judge: Mutex<Option<Judge>>,
    /// What every upload is answered.
    no_upload: Mutex<Option<Error>>,
    /// How often the store has started again, which ends every session before that.
    restarts: watch::Sender<usize>,
    /// Whether nobody has heard yet that it did.
    unheard: watch::Sender<bool>,
}

impl Trouble {
    fn next(counter: &AtomicUsize) -> bool {
        let left = counter.load(SeqCst);
        counter.store(left.saturating_sub(1), SeqCst);
        left > 0
    }

    fn refuse(&self, judge: impl Fn(&MailChange) -> Option<Refusal> + Send + Sync + 'static) {
        *self.judge.lock().unwrap() = Some(Box::new(judge));
    }

    /// Why each change is refused, if any is.
    fn refusals(&self, changes: &[MailChange]) -> Option<Vec<Option<Refusal>>> {
        let judge = self.judge.lock().unwrap();
        let all: Vec<_> = changes.iter().map(judge.as_ref()?).collect();
        all.iter().any(Option::is_some).then_some(all)
    }

    fn answer<T>(&self, id: WriteId, answer: Result<T>) -> Result<T> {
        self.writes.lock().unwrap().push(id);
        if Self::next(&self.lose) {
            Err(Error::Unavailable)
        } else {
            answer
        }
    }
}

struct Troubled {
    session: Arc<dyn Session>,
    trouble: Arc<Trouble>,
    /// The restarts before it.
    since: usize,
}

struct Door(Arc<dyn SignIn>, Arc<Trouble>);

#[async_trait]
impl SignIn for Door {
    async fn sign_in(
        &self,
        who: &Credential,
        what: Protocol,
        from: &Client,
    ) -> Result<Arc<dyn Session>> {
        let session = self.0.sign_in(who, what, from).await?;
        let trouble = self.1.clone();
        let since = *trouble.restarts.borrow();
        Ok(Arc::new(Troubled {
            session,
            trouble,
            since,
        }))
    }
}

#[async_trait]
impl Session for Troubled {
    fn protocol(&self) -> Protocol {
        self.session.protocol()
    }
    async fn profile(&self) -> Result<Profile> {
        if *self.trouble.restarts.borrow() > self.since {
            return Err(Error::SessionEnded(Ended::Closed));
        }
        self.session.profile().await
    }
    async fn ended(&self) -> Ended {
        // Another process has to be asked, so it's never there at once.
        tokio::task::yield_now().await;
        let mut restarts = self.trouble.restarts.subscribe();
        let mut unheard = self.trouble.unheard.subscribe();
        tokio::select! {
            ended = self.session.ended() => ended,
            _ = async {
                let _ = restarts.wait_for(|n| *n > self.since).await;
                unheard.wait_for(|unheard| !unheard).await.is_ok()
            } => Ended::Closed,
        }
    }
    async fn state(&self) -> Result<State> {
        self.session.state().await
    }
    async fn changed(&self, after: Commit) -> Result<Commit> {
        self.session.changed(after).await
    }
    fn objects(&self) -> &dyn Objects {
        self
    }
    fn mail(&self) -> Result<&dyn Mail> {
        Ok(self)
    }
}

#[async_trait]
impl Objects for Troubled {
    async fn upload(&self, id: WriteId, bytes: Plaintext) -> Result<ObjectInfo> {
        let refused = self.trouble.no_upload.lock().unwrap().clone();
        if let Some(error) = refused {
            return Err(error);
        }
        let answer = self.session.objects().upload(id, bytes).await;
        self.trouble.answer(id, answer)
    }
    async fn info(&self, object: ObjectId) -> Result<ObjectInfo> {
        self.session.objects().info(object).await
    }
    async fn read(&self, object: ObjectId, range: ByteRange) -> Result<Plaintext> {
        self.trouble.reads.fetch_add(1, SeqCst);
        self.session.objects().read(object, range).await
    }
}

#[async_trait]
impl Mail for Troubled {
    async fn mailboxes(&self) -> Result<Mailboxes> {
        self.session.mail()?.mailboxes().await
    }
    async fn list(&self, mailbox: MailboxId, after: Option<Uid>, limit: usize) -> Result<Listing> {
        self.session.mail()?.list(mailbox, after, limit).await
    }
    async fn messages(&self, ids: &[MessageId]) -> Result<Vec<Option<Message>>> {
        self.session.mail()?.messages(ids).await
    }
    /// An answer for more than two doesn't fit.
    async fn summaries(&self, ids: &[MessageId]) -> Result<Vec<Option<Summary>>> {
        if ids.len() > 2 {
            return Err(Error::TooLarge { max: 2 });
        }
        self.session.mail()?.summaries(ids).await
    }
    async fn threads(&self, ids: &[ThreadId]) -> Result<Vec<Option<Thread>>> {
        self.session.mail()?.threads(ids).await
    }
    async fn holding(&self, objects: &[ObjectId]) -> Result<Vec<Vec<MessageId>>> {
        self.session.mail()?.holding(objects).await
    }
    async fn delivery(&self, message: MessageId) -> Result<Option<DeliveryFacts>> {
        self.session.mail()?.delivery(message).await
    }
    async fn changes(&self, since: State, limit: Option<usize>) -> Result<MailChanges> {
        self.session.mail()?.changes(since, limit).await
    }
    async fn query(&self, query: &Query) -> Result<QueryAnswer> {
        self.session.mail()?.query(query).await
    }
    async fn snippets(&self, filter: &Filter, ids: &[MessageId]) -> Result<Vec<Option<Snippet>>> {
        self.session.mail()?.snippets(filter, ids).await
    }
    async fn write(&self, write: &MailWrite) -> Result<Written> {
        let mail = self.session.mail()?;
        if Trouble::next(&self.trouble.late) {
            let name = WriteId::random().to_string().parse().unwrap();
            let mut other = MailChange::CreateMailbox(NewMailbox::new(name));
            if self.trouble.late.load(SeqCst) == 0 {
                let last = self.trouble.last.lock().unwrap().take();
                other = last.unwrap_or(other);
            }
            mail.write(&MailWrite::new(vec![other])).await?;
        }
        let Some(refusals) = self.trouble.refusals(&write.changes) else {
            return self.trouble.answer(write.id, mail.write(write).await);
        };
        if write.on_refusal == OnRefusal::MakeNone {
            let answers = refusals.into_iter();
            return Ok(Written {
                state: mail.mailboxes().await?.state,
                answers: answers
                    .map(|why| Err(why.unwrap_or(Refusal::Abandoned)))
                    .collect(),
            });
        }
        let mut rest = write.clone();
        let mut judged = refusals.iter();
        rest.changes
            .retain(|_| judged.next().is_some_and(Option::is_none));
        let written = mail.write(&rest).await?;
        let mut answers = written.answers.into_iter();
        let answers = refusals.into_iter().map(|why| match why {
            Some(why) => Err(why),
            None => answers.next().unwrap(),
        });
        Ok(Written {
            state: written.state,
            answers: answers.collect(),
        })
    }
}

async fn troubled() -> (Setup, Arc<Trouble>) {
    let mut setup = Setup::new().await;
    let trouble = Arc::new(Trouble::default());
    let door = Arc::new(Door(setup.store.clone(), trouble.clone()));
    let parsers = Arc::new(MessageReader::new());
    setup.jmap = Jmap::new("https://x", Limits::new(1 << 20), door, parsers);
    (setup, trouble)
}

/// FLO.9: an answer that was lost is asked for again, and nothing is done twice.
#[tokio::test]
async fn a_lost_answer_is_asked_for_again() {
    let (setup, trouble) = troubled().await;
    trouble.lose.store(1, SeqCst);
    let args = json!({"create": {"a": {"name": "A"}}});
    let set = setup.call("Mailbox/set", args).await;
    assert!(set["created"]["a"]["id"].is_string(), "{set}");
    let writes = std::mem::take(&mut *trouble.writes.lock().unwrap());
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0], writes[1]);

    trouble.lose.store(1, SeqCst);
    let args = json!({"create": {"b": {"data": [{"data:asText": "x"}]}}});
    let made = setup.call("Blob/upload", args).await;
    assert!(made["created"]["b"]["id"].is_string());
    let writes = std::mem::take(&mut *trouble.writes.lock().unwrap());
    assert_eq!(writes[0], writes[1]);

    // Twice is more than bad luck.
    trouble.lose.store(2, SeqCst);
    let args = json!({"create": {"a": {"name": "B"}}});
    assert_eq!(setup.fails("Mailbox/set", args).await, "serverUnavailable");
}

/// Who stays connected is signed in again, and never told that the password is wrong.
#[tokio::test]
async fn a_connection_outlives_the_sessions_of_a_store_that_starts_again() {
    let (setup, trouble) = troubled().await;
    let client = setup.connect();
    let status = async || {
        let sent = client.get("/.well-known/jmap");
        let sent = sent.header("authorization", &setup.password()).send();
        sent.await.status().as_u16()
    };
    for _ in 0..3 {
        assert_eq!(status().await, 200);
        trouble.restarts.send_modify(|n| *n += 1);
    }
}

/// A request can meet the end of its session before anyone has heard of it. Nothing is wrong with
/// the password then, so the client is only told to come back.
#[tokio::test]
async fn a_session_found_closed_before_its_end_is_heard_of_is_no_wrong_password() {
    let (setup, trouble) = troubled().await;
    let client = setup.connect();
    let ask = async || {
        let sent = client.get("/.well-known/jmap");
        let sent = sent.header("authorization", &setup.password());
        sent.send().await
    };
    assert_eq!(ask().await.status().as_u16(), 200);
    trouble.unheard.send_replace(true);
    trouble.restarts.send_modify(|n| *n += 1);
    for _ in 0..2 {
        let answer = ask().await;
        assert_eq!(answer.status().as_u16(), 503);
        assert_eq!(answer.header("retry-after"), Some("1"));
        assert_eq!(answer.header("www-authenticate"), None);
    }
    trouble.unheard.send_replace(false);
    assert_eq!(ask().await.status().as_u16(), 200);
}

/// FLO.6: the old state is the one right before, also if something else came in between.
#[tokio::test]
async fn a_write_that_comes_second_is_planned_anew() {
    let (setup, trouble) = troubled().await;
    let id = setup.mail("one").await.to_string();
    for late in [1, 6, 7] {
        trouble.late.store(late, SeqCst);
        let args = json!({"update": {&id: {format!("keywords/k{late}"): true}}});
        let set = setup.call("Email/set", args).await;
        assert_eq!(set["updated"], json!({&id: null}));
        assert_eq!(set["newState"], setup.state().await);
        let old = set["oldState"].as_str();
        assert_eq!(
            old.is_some(),
            late < 7,
            "the eighth try goes ahead without knowing the old state"
        );
        if let Some(old) = old {
            let args = json!({"sinceState": old});
            let boxes = setup.call("Mailbox/changes", args.clone()).await;
            assert_eq!(boxes["created"], json!([]));
            let emails = setup.call("Email/changes", args).await;
            assert_eq!(emails["updated"], json!([&id]));
        }
    }
    // Mailboxes that were made meanwhile make the state of no email stale, but that of mailboxes.
    trouble.late.store(1, SeqCst);
    let state = setup.state().await;
    let args = json!({"ifInState": state, "update": {&id: {"keywords": {}}}});
    setup.call("Email/set", args).await;
    trouble.late.store(1, SeqCst);
    let state = setup.state().await;
    let args = json!({"ifInState": state, "create": {"a": {"name": "A"}}});
    assert_eq!(setup.fails("Mailbox/set", args).await, "stateMismatch");
}

/// However many properties an update names, its message is read and parsed once.
#[tokio::test]
async fn an_update_reads_its_message_once() {
    let (setup, trouble) = troubled().await;
    let id = setup.mail("one").await.to_string();
    let names = (0..40).map(|n| (format!("header:X-{n}"), json!(null)));
    let patch: serde_json::Value = names.collect();
    let set = setup.call("Email/set", json!({"update": {&id: patch}}));
    assert_eq!(set.await["updated"], json!({&id: null}));
    assert_eq!(trouble.reads.load(SeqCst), 1);
}

/// So is one that an email to create has many parts of. Only so many may be read in a request.
#[tokio::test]
async fn an_email_reads_the_message_its_parts_are_of_once() {
    let (setup, trouble) = troubled().await;
    let object = setup.desk.upload(b"\r\nx".to_vec()).await;
    let parts = (1..=40).map(|n| json!({"blobId": format!("{object}-{n}")}));
    let inbox = setup.desk.role(Role::Inbox).await.to_string();
    let email = json!({"mailboxIds": {inbox: true}, "attachments": parts.collect::<Vec<_>>()});
    let create = json!({"create": {"a": email}});
    let set = setup.call("Email/set", create).await;
    let missing = set["notCreated"]["a"]["notFound"].as_array();
    assert_eq!(missing.map(Vec::len), Some(39), "{set}");
    assert_eq!(trouble.reads.load(SeqCst), 1);

    let setup = Setup::with(|limits| limits.answer_size = 24).await;
    let object = setup.desk.upload(b"\r\nx".to_vec()).await;
    let email = json!({"attachments": [{"blobId": format!("{object}-1")}]});
    let create: serde_json::Value = (0..9).map(|n| (n.to_string(), email.clone())).collect();
    let set = setup.call("Email/set", json!({"create": create})).await;
    assert_eq!(set["notCreated"]["8"]["type"], "requestTooLarge", "{set}");
}

#[tokio::test]
async fn what_does_not_fit_one_answer_is_asked_for_in_halves() {
    let (setup, _) = troubled().await;
    for n in 0..5 {
        setup.mail(&n.to_string()).await;
    }
    let got = setup
        .call("Email/get", json!({"properties": ["subject"]}))
        .await;
    let list = got["list"].as_array().unwrap();
    let mut subjects: Vec<_> = list
        .iter()
        .map(|e| e["subject"].as_str().unwrap())
        .collect();
    subjects.sort_unstable();
    assert_eq!(subjects, ["0", "1", "2", "3", "4"]);
}

/// RFC 8621 sections 2.5, 4.6 and 4.8, and RFC 8620 section 5.3.
#[tokio::test]
async fn a_limit_of_the_store_is_told_by_its_name() {
    let (setup, trouble) = troubled().await;
    let id = setup.mail("one").await.to_string();
    let blob = setup.desk.upload(message(&["Subject: x"], "x")).await;
    let role = async |role| setup.desk.role(role).await.to_string();
    let (inbox, trash) = (role(Role::Inbox).await, role(Role::Trash).await);
    trouble.refuse(|_| Some(Refusal::OverLimit));
    for (mailboxes, keywords, kind) in [
        (json!({&inbox: true}), json!({"a": true}), "tooManyKeywords"),
        (
            json!({&inbox: true, &trash: true}),
            json!({}),
            "tooManyMailboxes",
        ),
        (json!({&inbox: true}), json!({}), "overQuota"),
    ] {
        let new = json!({"mailboxIds": mailboxes, "keywords": keywords});
        let set = setup.call("Email/set", json!({"create": {"a": new}})).await;
        assert_eq!(set["notCreated"]["a"]["type"], kind);
        let mut new = new;
        new["blobId"] = json!(blob.to_string());
        let set = setup
            .call("Email/import", json!({"emails": {"a": new}}))
            .await;
        assert_eq!(set["notCreated"]["a"]["type"], kind);
    }
    for (patch, kind) in [
        (json!({"keywords/a": true}), "tooManyKeywords"),
        (
            json!({format!("mailboxIds/{trash}"): true}),
            "tooManyMailboxes",
        ),
    ] {
        let set = setup
            .call("Email/set", json!({"update": {&id: patch}}))
            .await;
        assert_eq!(set["notUpdated"][&id]["type"], kind);
    }
    let args = json!({"create": {"a": {"name": "A"}}, "update": {&trash: {"name": "B"}}});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notCreated"]["a"]["type"], "overQuota");
    assert_eq!(set["notUpdated"][&trash]["type"], "overQuota");
}

#[tokio::test]
async fn what_cannot_be_kept_is_refused_alone() {
    let (setup, trouble) = troubled().await;
    let inbox = setup.desk.role(Role::Inbox).await.to_string();
    let inner = [
        "Content-Type: multipart/mixed; boundary=b",
        "",
        "--b",
        "Content-Type: message/rfc822",
        "",
        "Subject: inner",
        "",
        "x",
        "--b--",
    ];
    let outer = setup.desk.upload(inner.join("\r\n").into_bytes()).await;
    for (error, kind) in [
        (Error::Full, "overQuota"),
        (Error::TooLarge { max: 1 }, "tooLarge"),
    ] {
        *trouble.no_upload.lock().unwrap() = Some(error);
        let new = json!({"mailboxIds": {&inbox: true}});
        let set = setup.call("Email/set", json!({"create": {"a": new}})).await;
        assert_eq!(set["notCreated"]["a"]["type"], kind);
        // One that's attached to another has to be kept as an object of its own first.
        let mut new = new;
        new["blobId"] = json!(format!("{outer}-1"));
        let set = setup
            .call("Email/import", json!({"emails": {"a": new}}))
            .await;
        assert_eq!(set["notCreated"]["a"]["type"], kind);
        let args = json!({"create": {"a": {"data": [{"data:asText": "x"}]}}});
        let set = setup.call("Blob/upload", args).await;
        assert_eq!(set["notCreated"]["a"]["type"], kind);
    }
}

/// Mail that comes while a mailbox is destroyed isn't destroyed with it unasked.
#[tokio::test]
async fn a_mailbox_is_kept_if_mail_comes_at_the_last_moment() {
    let (setup, trouble) = troubled().await;
    for late in [1, 7, 8] {
        let work = setup.desk.make_mailbox(&format!("Work {late}")).await;
        let object = setup.desk.upload(message(&["Subject: x"], "x")).await;
        let new = NewMessage::new(object, work);
        let id = new.id;
        *trouble.last.lock().unwrap() = Some(MailChange::AddMessage(new));
        trouble.late.store(late, SeqCst);
        let work = work.to_string();
        let args = json!({"destroy": [&work]});
        let set = setup.call("Mailbox/set", args).await;
        assert_eq!(
            set["notDestroyed"][&work]["type"], "mailboxHasEmail",
            "{late}"
        );
        assert!(setup.desk.find(id).await.is_some());
    }
}

/// Mailboxes that swap go through names and roles made up on the way. Nobody is left there.
#[tokio::test]
async fn a_refusal_leaves_no_mailbox_halfway_through_a_swap() {
    let (setup, trouble) = troubled().await;
    let state = async || {
        let all = setup.desk.mail().mailboxes().await.unwrap().mailboxes;
        let mut all: Vec<_> = all
            .into_iter()
            .map(|m| (m.name.as_str().to_owned(), m.role))
            .collect();
        all.sort();
        all
    };
    let before = state().await;
    let archive = setup.desk.role(Role::Archive).await.to_string();
    let sent = setup.desk.role(Role::Sent).await.to_string();
    let swap = |name: &str| {
        json!({
            &archive: {"role": "sent", "name": name},
            &sent: {"role": "archive"},
        })
    };
    // A name that's kept for the inbox can be told before.
    let args = json!({"update": swap("InBox")});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notUpdated"].as_object().unwrap().len(), 2);
    assert_eq!(set["oldState"], set["newState"]);
    assert_eq!(state().await, before);

    // What only the store knows can't. The rest of the call is done all the same.
    trouble.refuse(|change| match change {
        MailChange::UpdateMailbox(update) => {
            let name = update.name.as_ref()?;
            (name.as_str() == "Full").then_some(Refusal::OverLimit)
        }
        _ => None,
    });
    let args = json!({"update": swap("Full"), "create": {"n": {"name": "New"}}});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notUpdated"][&archive]["type"], "overQuota");
    assert_eq!(set["notUpdated"][&sent]["type"], "invalidProperties");
    assert!(set["created"]["n"]["id"].is_string());
    let mut with_new = before.clone();
    with_new.push(("New".to_owned(), None));
    with_new.sort();
    assert_eq!(state().await, with_new);

    // Nor is anything tried for ever if it's the step aside that's refused.
    trouble.refuse(|change| match change {
        MailChange::UpdateMailbox(update) => {
            let name = update.name.as_ref()?;
            (name.as_str().len() > 20).then_some(Refusal::OverLimit)
        }
        _ => None,
    });
    let set = setup
        .call("Mailbox/set", json!({"update": swap("Else")}))
        .await;
    assert_eq!(set["notUpdated"].as_object().unwrap().len(), 2);
    assert_eq!(state().await, with_new);
}
