//! Tests over the in-memory store and the real parser. Most call the service directly; what's about
//! connections goes over in-memory pipes.

mod blobs;
mod changes;
mod emails;
mod http;
mod mailboxes;
mod pipes;
mod queries;
mod requests;
mod room;
mod trouble;
mod unread;
mod writing;

use std::sync::Arc;

use hopmail_model::contract::Desk;
use hopmail_model::memory::MemoryStore;
use hopmail_model::{Credential, MessageId};
use hopmail_parse::MessageReader;
use kynos::test::TestClient;
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::http::Connection;
use crate::{Jmap, Limits};

const CORE: &str = "urn:ietf:params:jmap:core";
const MAIL: &str = "urn:ietf:params:jmap:mail";
const BLOB: &str = "urn:ietf:params:jmap:blob";

/// A person with mail, and a JMAP server in front of it.
struct Setup {
    store: Arc<MemoryStore>,
    desk: Desk,
    jmap: Jmap,
    stop: watch::Sender<bool>,
}

/// Turns the answer to one method into its name and arguments.
fn response(all: &Value, n: usize) -> (&str, &Value) {
    (all[n][0].as_str().unwrap(), &all[n][1])
}

impl Setup {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(limit: impl FnOnce(&mut Limits)) -> Self {
        let store = Arc::new(MemoryStore::new(Arc::new(MessageReader::new())));
        let desk = Desk::new(store.clone()).await;
        let mut limits = Limits::new(1 << 20);
        limit(&mut limits);
        let origin = "https://mail.example.org";
        let parsers = Arc::new(MessageReader::new());
        Self {
            jmap: Jmap::new(origin, limits, store.clone(), parsers),
            store,
            desk,
            stop: watch::Sender::new(false),
        }
    }

    fn account(&self) -> String {
        self.desk.ada.account.to_string()
    }

    /// A new connection.
    fn connect(&self) -> TestClient<Connection> {
        let service = self.jmap.service(self.stop.subscribe(), Arc::default());
        TestClient::new(service.unwrap())
    }

    /// What the person's device sends as `Authorization`.
    fn password(&self) -> String {
        let Credential::AppPassword { user, password } = self.desk.ada.credential() else {
            unreachable!()
        };
        basic(&user, password.expose())
    }

    /// Posts a whole request, and gives the status and the answer.
    async fn post(&self, request: &Value) -> (u16, Value) {
        let client = self.connect();
        let sent = client
            .post("/jmap/api/")
            .header("authorization", &self.password());
        let sent = sent.body("application/json", request.to_string());
        let answer = sent.send().await;
        (answer.status().as_u16(), answer.json())
    }

    /// Makes method calls, and gives the responses.
    async fn calls(&self, calls: Value) -> Value {
        let request = json!({"using": [CORE, MAIL, BLOB], "methodCalls": calls});
        let (status, mut answer) = self.post(&request).await;
        assert_eq!(status, 200, "{answer}");
        answer["methodResponses"].take()
    }

    /// Calls one method for the account, and gives what it's answered: its name or `error`, and
    /// the arguments.
    async fn answer(&self, name: &str, mut args: Value) -> (String, Value) {
        let args_of = args.as_object_mut().unwrap();
        args_of
            .entry("accountId")
            .or_insert_with(|| json!(self.account()));
        let all = self.calls(json!([[name, args, "0"]])).await;
        assert_eq!(all[0][2], "0");
        let (name, args) = response(&all, 0);
        (name.to_owned(), args.clone())
    }

    /// The same for one that works.
    async fn call(&self, name: &str, args: Value) -> Value {
        let (answered, args) = self.answer(name, args).await;
        assert_eq!(answered, name, "{args}");
        args
    }

    /// The same for one that doesn't, giving the error's type.
    async fn fails(&self, name: &str, args: Value) -> String {
        let (answered, args) = self.answer(name, args).await;
        assert_eq!(answered, "error", "{args}");
        args["type"].as_str().unwrap().to_owned()
    }

    /// Delivers a message with this subject.
    async fn mail(&self, subject: &str) -> MessageId {
        let subject = format!("Subject: {subject}");
        let headers = ["From: Bob <bob@example.net>", &subject];
        self.desk.deliver(&headers, "Hello").await
    }

    /// The account's state.
    async fn state(&self) -> String {
        self.desk.session.state().await.unwrap().to_string()
    }
}

/// An `Authorization` by HTTP Basic.
fn basic(user: &str, password: &str) -> String {
    let token = data_encoding::BASE64.encode(format!("{user}:{password}").as_bytes());
    format!("Basic {token}")
}
