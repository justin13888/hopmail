//! The server by JMAP, over its real port: the same mail as by IMAP, and what becomes of a client
//! when a process or a password goes.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

use super::harness::{ADA, Line, Server, signal, wait_for};
use super::{message, pid};

/// Where the session says everything is.
const ORIGIN: &str = "https://localhost";

/// A client with one connection by HTTP/1.1, which it keeps.
pub struct Jmap {
    line: Line,
    /// What it signs in with.
    pub basic: String,
    session: Value,
}

impl Jmap {
    /// Connects, and finds out what's where. Right after the server started, the store may still be
    /// on its way.
    pub fn new(server: &Server) -> Self {
        let basic = STANDARD.encode(format!("{ADA}:{}", server.password()));
        let line = Line(server.connect(server.jmap, None, &["http/1.1"]));
        let session = Value::Null;
        let mut jmap = Self {
            line,
            basic,
            session,
        };
        jmap.session = wait_for("a session", || jmap.found().unwrap());
        jmap
    }

    /// The session, or `None` for now.
    fn found(&mut self) -> Result<Option<Value>, u16> {
        match self.ask("GET", "/.well-known/jmap", "", b"") {
            Some((200, session)) => Ok(Some(serde_json::from_slice(&session).unwrap())),
            Some((503, _)) => Ok(None),
            Some((other, _)) => Err(other),
            None => Err(0),
        }
    }

    fn send(&mut self, method: &str, path: &str, more: &str, body: &[u8]) -> Option<()> {
        let (basic, length) = (&self.basic, body.len());
        // No test sends anything but text.
        let body = std::str::from_utf8(body).unwrap();
        self.line.write(&format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic {basic}\r\n\
             Content-Length: {length}\r\n{more}\r\n{body}"
        ))
    }

    /// The status of an answer, and its header in lower case.
    fn head(&mut self) -> Option<(u16, String)> {
        let first = self.line.line()?;
        let status = first.strip_prefix("HTTP/1.1 ").unwrap()[..3].parse();
        let mut header = String::new();
        loop {
            let line = self.line.line()?;
            if line == "\r\n" {
                return Some((status.unwrap(), header));
            }
            header += &line.to_ascii_lowercase();
        }
    }

    /// One request, and its answer. `None` if the connection ended.
    fn ask(&mut self, method: &str, path: &str, more: &str, body: &[u8]) -> Option<(u16, Vec<u8>)> {
        self.send(method, path, more, body)?;
        let (status, header) = self.head()?;
        let length = header
            .lines()
            .find_map(|l| l.strip_prefix("content-length: "));
        let mut body = vec![0; length.unwrap().parse().unwrap()];
        Line::read(std::io::Read::read_exact(&mut self.line.0, &mut body))?;
        Some((status, body))
    }

    /// The path of a URL in the session, for this account.
    fn path(&self, url: &str) -> String {
        let account = self.session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str();
        let url = self.session[url].as_str().unwrap();
        let path = url.strip_prefix(ORIGIN).unwrap();
        path.replace("{accountId}", account.unwrap())
    }

    /// Calls a method for the account. Gives what it's answered, which is called `error` if it
    /// wasn't done, or the HTTP status if nothing was.
    pub fn try_call(&mut self, name: &str, mut args: Value) -> Result<(String, Value), u16> {
        let mail = "urn:ietf:params:jmap:mail";
        args["accountId"] = self.session["primaryAccounts"][mail].clone();
        let using = ["urn:ietf:params:jmap:core", mail];
        let request = json!({"using": using, "methodCalls": [[name, args, "0"]]});
        let kind = "Content-Type: application/json\r\n";
        let (path, request) = (self.path("apiUrl"), request.to_string());
        let answer = self.ask("POST", &path, kind, request.as_bytes());
        match answer.expect("an answer") {
            (200, answer) => {
                let mut answer: Value = serde_json::from_slice(&answer).unwrap();
                let mut one = answer["methodResponses"][0].take();
                Ok((one[0].as_str().unwrap().to_owned(), one[1].take()))
            }
            (status, _) => Err(status),
        }
    }

    /// The same for one that has to work.
    pub fn call(&mut self, name: &str, args: Value) -> Value {
        let (answered, answer) = self.try_call(name, args).unwrap();
        assert_eq!(answered, name, "{answer}");
        answer
    }

    /// Every email, the oldest first, with these properties.
    fn emails(&mut self, properties: &[&str]) -> Vec<Value> {
        let sort = json!([{"property": "receivedAt"}]);
        let found = self.call("Email/query", json!({"sort": sort}));
        let get = json!({"ids": found["ids"], "properties": properties});
        let mut got = self.call("Email/get", get);
        serde_json::from_value(got["list"].take()).unwrap()
    }

    /// Uploads a file, and gives its blob's id.
    pub fn upload(&mut self, bytes: &[u8]) -> Value {
        let path = self.path("uploadUrl");
        let (status, answer) = self.ask("POST", &path, "", bytes).unwrap();
        assert_eq!(status, 201);
        serde_json::from_slice::<Value>(&answer).unwrap()["blobId"].take()
    }

    fn download(&mut self, blob: &Value) -> String {
        let path = self.path("downloadUrl");
        let path = path.replace("{blobId}", blob.as_str().unwrap());
        let path = path.replace("{name}", "x").replace("{type}", "");
        let (status, bytes) = self.ask("GET", &path, "", b"").unwrap();
        assert_eq!(status, 200);
        String::from_utf8(bytes).unwrap()
    }

    /// Uses this connection to hear what changes.
    fn events(mut self) -> Events {
        let path = self.path("eventSourceUrl");
        let path = path.replace("{types}", "*").replace("{closeafter}", "no");
        let path = path.replace("{ping}", "0");
        self.send("GET", &path, "Connection: close\r\n", b"");
        assert_eq!(self.head().unwrap().0, 200);
        Events(self.line)
    }
}

/// An event source.
struct Events(Line);

impl Events {
    /// What the next event says. `None` once it's closed.
    fn next(&mut self) -> Option<Value> {
        loop {
            let line = self.0.line()?;
            if let Some(data) = line.strip_prefix("data: ") {
                return Some(serde_json::from_str(data).unwrap());
            }
        }
    }
}

/// ACC.1, ACC.4, FLO.7.
#[test]
fn jmap_and_imap_show_the_same_mail() {
    let server = Server::new();
    let (mut imap, _) = server.inbox();
    let mut jmap = Jmap::new(&server);
    let mut events = Jmap::new(&server).events();
    let sent = message("one", "Parcel");
    server.deliver(&sent);
    let account = jmap.session["username"].as_str().unwrap();
    assert_eq!(account, ADA);
    assert!(events.next().unwrap()["changed"].is_object());

    let email = jmap.emails(&["id", "blobId", "subject", "keywords", "size"]);
    let [email] = &email[..] else {
        panic!("{email:?}")
    };
    assert_eq!(email["subject"], "Parcel");
    assert_eq!(email["size"], sent.len());
    assert_eq!(email["keywords"], json!({}));
    assert_eq!(jmap.download(&email["blobId"]), sent, "byte for byte");
    imap.ok("NOOP");
    let uid = imap.messages()[0].0;
    assert_eq!(imap.messages(), [(uid, sent)]);

    // Flagged in one, and seen in the other.
    imap.ok(&format!("UID STORE {uid} +FLAGS (\\Flagged)"));
    assert!(events.next().unwrap()["changed"].is_object());
    let keywords = |jmap: &mut Jmap| jmap.emails(&["keywords"])[0]["keywords"].take();
    assert_eq!(keywords(&mut jmap), json!({"$flagged": true}));
    let id = email["id"].as_str().unwrap();
    let change = json!({"keywords/$seen": true, "keywords/$flagged": null});
    let set = jmap.call("Email/set", json!({"update": {id: change}}));
    assert_eq!(set["updated"], json!({id: null}));
    let told = imap.ok("NOOP");
    assert!(told.contains("\\Seen"), "{told}");
    let flags = imap.flags(uid);
    assert!(
        flags.contains("\\Seen") && !flags.contains("\\Flagged"),
        "{flags}"
    );

    // What comes in by JMAP is there for IMAP too.
    let other = message("two", "Crate");
    let blob = jmap.upload(other.as_bytes());
    let mailboxes = jmap.call("Mailbox/get", json!({}));
    let mut mailboxes = mailboxes["list"].as_array().unwrap().iter();
    let inbox = mailboxes.find(|m| m["role"] == "inbox").unwrap()["id"].clone();
    let inbox = json!({inbox.as_str().unwrap(): true});
    let import = json!({"emails": {"a": {"blobId": blob, "mailboxIds": inbox}}});
    let made = jmap.call("Email/import", import);
    assert!(made["created"]["a"]["id"].is_string(), "{made}");
    assert!(imap.ok("NOOP").contains("* 2 EXISTS"));
    assert_eq!(imap.messages()[1].1, other);
}

/// A client may choose HTTP/2, and is refused if it came for something else (RFC 7301).
#[test]
fn the_port_speaks_both_versions_of_http() {
    let server = Server::new();
    for (offers, taken) in [
        (&["h2", "http/1.1"][..], Some("h2")),
        (&["http/1.1"], Some("http/1.1")),
        (&["imap"], None),
    ] {
        let mut line = Line(server.connect(server.jmap, None, offers));
        // The handshake comes with the first bytes.
        let said = line.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        let spoken = line.0.get_ref().conn.alpn_protocol();
        let spoken = said.and(spoken).map(|p| std::str::from_utf8(p).unwrap());
        assert_eq!(spoken, taken);
    }
}

/// IDX.1: a client that comes back asks for what has changed, and that's only what has.
#[test]
fn a_restart_changes_no_state() {
    let mut server = Server::new();
    for id in ["one", "two"] {
        server.deliver(&message(id, id));
    }
    let all = |server: &Server| {
        let mut jmap = Jmap::new(server);
        let emails = jmap.call("Email/get", json!({"ids": []}))["state"].take();
        let mailboxes = jmap.call("Mailbox/get", json!({}));
        let ids = jmap.emails(&["id", "blobId", "threadId", "mailboxIds", "keywords"]);
        (jmap.session["state"].take(), emails, mailboxes, ids)
    };
    let before = all(&server);
    let state = &before.1;
    for (n, clean) in [true, false].into_iter().enumerate() {
        if clean {
            server.stop();
        } else {
            server.kill();
        }
        server.start(&[]);
        let mut jmap = Jmap::new(&server);
        let changes = jmap.call("Email/changes", json!({"sinceState": state}));
        if n == 0 {
            assert_eq!(all(&server), before);
            assert_eq!(&changes["newState"], state);
            server.deliver(&message("three", "three"));
        } else {
            let created = changes["created"].as_array().unwrap();
            let id = &jmap.emails(&["id"])[2]["id"];
            assert_eq!(created, std::slice::from_ref(id));
        }
        let rest = (&changes["updated"], &changes["destroyed"]);
        assert_eq!(rest, (&json!([]), &json!([])));
    }
}

/// PWD.8.
#[test]
fn a_revoked_app_password_ends_what_it_opened() {
    let server = Server::new();
    let mut jmap = Jmap::new(&server);
    let mut events = Jmap::new(&server).events();
    let listed = server.admin(&["password", "list", "ada"]);
    let id = listed.split('\t').next().unwrap();
    server.admin(&["password", "revoke", "ada", id]);
    assert_eq!(events.next(), None);
    assert_eq!(jmap.found(), Err(401), "on the connection that was open");
}

/// ARC.16.
#[test]
fn a_killed_jmap_front_end_comes_back_alone() {
    let server = Server::new();
    let (mut imap, _) = server.inbox();
    let mut lmtp = server.lmtp();
    let mut events = Jmap::new(&server).events();
    let before = server.roles();
    signal("KILL", pid(&before, "jmap").unwrap());
    assert_eq!(events.next(), None);
    let taken = lmtp.send(&message("one", "Parcel")).unwrap();
    assert!(taken.starts_with("250 "), "{taken}");
    assert!(imap.ok("NOOP").contains("* 1 EXISTS"));
    assert_eq!(Jmap::new(&server).emails(&["id"]).len(), 1);
    let after = server.roles();
    assert_ne!(pid(&after, "jmap"), pid(&before, "jmap"));
    for other in ["store", "lmtp", "imap"] {
        assert_eq!(pid(&after, other), pid(&before, other), "{other}");
    }
}

/// A client that stays connected is never told that its password is wrong.
#[test]
fn a_connection_outlives_a_killed_store() {
    let server = Server::new();
    server.deliver(&message("one", "Parcel"));
    let mut jmap = Jmap::new(&server);
    signal("KILL", pid(&server.roles(), "store").unwrap());
    server.store_died(1);
    wait_for("the store to be back", || jmap.found().unwrap());
    assert_eq!(jmap.emails(&["id"]).len(), 1);
}
