//! `Email/get` and `Email/parse` (RFC 8621 sections 4.1, 4.2 and 4.9).

use hopmail_model::Role;
use hopmail_model::contract::message;
use serde_json::{Value, json};

use super::{Setup, response};

const NONE: Value = Value::Null;

impl Setup {
    /// Puts a message in the inbox as it is, and gives its id.
    pub(super) async fn put(&self, bytes: impl Into<Vec<u8>>) -> String {
        let inbox = self.desk.role(Role::Inbox).await;
        self.desk.append(inbox, bytes.into()).await.id.to_string()
    }

    /// One email with these properties, and more arguments.
    pub(super) async fn email(&self, id: &str, properties: Value, more: Value) -> Value {
        let mut args = json!({"ids": [id], "properties": properties});
        args.as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        self.call("Email/get", args).await["list"][0].take()
    }

    /// One property of an email.
    pub(super) async fn value(&self, id: &str, property: &str) -> Value {
        self.email(id, json!([property]), json!({})).await[property].take()
    }
}

/// Lines as they're in a message.
fn lines(text: &str) -> String {
    text.replace('\n', "\r\n")
}

fn plain() -> Vec<u8> {
    let headers = [
        "Received: by mx; Thu, 30 Oct 2014 06:12:30 +0000",
        "Message-ID: <1@example.net>",
        "In-Reply-To: <0@example.net>",
        "References: <a@example.net> <0@example.net>",
        "Date: Thu, 30 Oct 2014 14:12:00 +0800",
        "From: \"  James Smythe\" <james@example.com>",
        "To: Friends: jane@example.com, =?UTF-8?Q?John_Sm=C3=AEth?= <john@example.com>;",
        "Subject: =?UTF-8?Q?For=C3=AAt?=",
        " today",
        "Content-Type: text/plain; charset=utf-8",
    ];
    message(&headers, "Hello\r\nthere")
}

#[tokio::test]
async fn an_email_has_what_a_list_shows() {
    let setup = Setup::new().await;
    let bytes = plain();
    let id = setup.put(bytes.clone()).await;
    let all = json!([
        "blobId",
        "threadId",
        "mailboxIds",
        "keywords",
        "size",
        "receivedAt",
        "messageId",
        "inReplyTo",
        "references",
        "sender",
        "from",
        "to",
        "cc",
        "bcc",
        "replyTo",
        "subject",
        "sentAt",
        "hasAttachment",
        "preview",
    ]);
    let quick = setup.email(&id, all.clone(), json!({})).await;
    let stored = setup.desk.message(id.parse().unwrap()).await;
    let inbox = setup.desk.role(Role::Inbox).await.to_string();
    let mut expected = json!({
        "id": id,
        "blobId": stored.object.to_string(),
        "threadId": stored.thread.to_string(),
        "mailboxIds": {inbox: true},
        "keywords": {},
        "size": bytes.len(),
        "receivedAt": null,
        "messageId": ["1@example.net"],
        "inReplyTo": ["0@example.net"],
        "references": ["a@example.net", "0@example.net"],
        "sender": null,
        "from": [{"name": "James Smythe", "email": "james@example.com"}],
        "to": [
            {"name": null, "email": "jane@example.com"},
            {"name": "John Sm\u{ee}th", "email": "john@example.com"},
        ],
        "cc": null,
        "bcc": null,
        "replyTo": null,
        "subject": "For\u{ea}t today",
        "sentAt": "2014-10-30T14:12:00+08:00",
        "hasAttachment": false,
        "preview": "Hello there",
    });
    let received = quick["receivedAt"].as_str().unwrap();
    assert!(received.ends_with('Z'), "{received}");
    expected["receivedAt"] = json!(received);
    assert_eq!(quick, expected);

    // Reading the message itself says the same.
    let mut with_body = all;
    with_body.as_array_mut().unwrap().push(json!("bodyValues"));
    let mut read = setup.email(&id, with_body, json!({})).await;
    assert_eq!(
        read.as_object_mut().unwrap().remove("bodyValues"),
        Some(json!({}))
    );
    assert_eq!(read, expected);

    // By default there's that and the body.
    let got = setup.call("Email/get", json!({"ids": [id]})).await;
    assert_eq!(got["state"], setup.state().await);
    let email = got["list"][0].as_object().unwrap();
    assert_eq!(email.len(), 24);
    assert_eq!(email["textBody"][0]["partId"], "1");
    assert!(!email.contains_key("headers"));
}

#[tokio::test]
async fn what_is_not_there_is_not_found() {
    let setup = Setup::new().await;
    let id = setup.put(plain()).await;
    let gone = setup.mail("gone").await;
    let remove = hopmail_model::MailChange::RemoveMessage {
        message: gone,
        unchanged_since: None,
    };
    setup.desk.change(remove).await.unwrap();
    let gone = gone.to_string();
    let args = json!({"ids": ["x", id, gone, id, "#nobody"], "properties": []});
    let got = setup.call("Email/get", args).await;
    assert_eq!(got["list"], json!([{"id": id}]));
    assert_eq!(got["notFound"], json!(["x", gone, "#nobody"]));
}

#[tokio::test]
async fn all_emails_are_given_only_if_they_are_few() {
    let setup = Setup::with(|limits| limits.objects_in_get = 2).await;
    setup.mail("one").await;
    setup.mail("two").await;
    let got = setup
        .call("Email/get", json!({"properties": ["subject"]}))
        .await;
    assert_eq!(got["list"].as_array().unwrap().len(), 2);
    setup.mail("three").await;
    assert_eq!(setup.fails("Email/get", json!({})).await, "requestTooLarge");
    let args = json!({"ids": ["a", "b", "c"]});
    assert_eq!(setup.fails("Email/get", args).await, "requestTooLarge");
    let args = json!({"blobIds": ["a", "b"]});
    setup.call("Email/parse", args).await;
    let args = json!({"blobIds": ["a", "b", "c"]});
    assert_eq!(setup.fails("Email/parse", args).await, "requestTooLarge");
}

/// RFC 8621 sections 4.1.2 and 4.1.3.
#[tokio::test]
async fn a_header_field_is_given_in_the_form_asked_for() {
    let setup = Setup::new().await;
    let mut bytes = message(&["X-Raw: for\u{ea}t"], "");
    bytes.truncate(bytes.len() - 4);
    bytes.extend(b"X-Bad: a\xff\0b\r\nResent-To: a@x\r\nresent-to: b@x\r\n");
    bytes.extend(b"List-Post: <mailto:l@x> (here), <https://x/>\r\n");
    bytes.extend(plain());
    let id = setup.put(bytes).await;
    for (property, value) in [
        ("header:x-raw", json!(" for\u{ea}t")),
        ("header:X-Bad", json!(" a\u{fffd}b")),
        ("header:subject", json!(" =?UTF-8?Q?For=C3=AAt?=\r\n today")),
        ("header:Subject:asText", json!("For\u{ea}t today")),
        ("header:Resent-To", json!(" b@x")),
        (
            "header:Resent-To:asAddresses:all",
            json!([[{"name": null, "email": "a@x"}], [{"name": null, "email": "b@x"}]]),
        ),
        (
            "header:To:asGroupedAddresses",
            json!([{"name": "Friends", "addresses": [
                {"name": null, "email": "jane@example.com"},
                {"name": "John Sm\u{ee}th", "email": "john@example.com"},
            ]}]),
        ),
        (
            "header:References:asMessageIds",
            json!(["a@example.net", "0@example.net"]),
        ),
        ("header:Date:asDate", json!("2014-10-30T14:12:00+08:00")),
        ("header:X-Raw:asDate", NONE),
        (
            "header:List-POST:asURLs",
            json!(["mailto:l@x", "https://x/"]),
        ),
        ("header:X-None", NONE),
        ("header:X-None:asText:all", json!([])),
    ] {
        assert_eq!(setup.value(&id, property).await, value, "{property}");
    }
    let headers = setup.value(&id, "headers").await;
    let headers = headers.as_array().unwrap();
    assert_eq!(headers[0], json!({"name": "X-Raw", "value": " for\u{ea}t"}));
    assert_eq!(headers[3]["name"], "resent-to");
    for bad in [
        "header:From:asDate",
        "header:Received:asText",
        "header:",
        "colour",
        "",
    ] {
        let args = json!({"ids": [id], "properties": [bad]});
        assert_eq!(
            setup.fails("Email/get", args).await,
            "invalidArguments",
            "{bad}"
        );
        let args = json!({"ids": [id], "bodyProperties": [bad]});
        assert_eq!(
            setup.fails("Email/get", args).await,
            "invalidArguments",
            "{bad}"
        );
    }
}

/// The message in RFC 8621 section 4.1.4, whose parts are named A to K.
fn listed() -> String {
    let part = |kind: &str, name: &str| {
        format!("Content-Type: {kind}\nContent-Disposition: inline\nX-Name: {name}\n\n{name}\n")
    };
    let text = |name| part("text/plain", name);
    let inner = format!(
        "--3\n{}--3\n{}--3\n{}--3--\n",
        text("B"),
        part("image/jpeg", "C"),
        text("D")
    );
    let related = "--4\nContent-Type: text/html\nX-Name: E\n\nE\n--4\nContent-Type: image/jpeg\nX-Name: F\n\n\
         F\n--4--\n";
    let alternative = format!(
        "--2\nContent-Type: multipart/mixed; boundary=3\n\n{inner}--2\n\
         Content-Type: multipart/related; boundary=4\n\n{related}--2--\n"
    );
    let attached = |kind: &str, name: &str, more: &str| {
        format!("Content-Type: {kind}\nX-Name: {name}\nContent-Disposition: attachment\n{more}")
    };
    let mixed = format!(
        "--1\nContent-Type: multipart/alternative; boundary=2\n\n{alternative}--1\n{}\nG\n--1\n{}\
         \nH\n--1\nContent-Type: message/rfc822\nX-Name: J\n\nSubject: J\n\nInside\n--1--\n",
        attached("image/jpeg", "G", ""),
        attached("application/x-excel", "H", ""),
    );
    lines(&format!(
        "Subject: list\nContent-Type: multipart/mixed; boundary=0\n\n--0\n{}--0\n\
         Content-Type: multipart/mixed; boundary=1\n\n{mixed}--0\n{}--0--\n",
        text("A"),
        text("K")
    ))
}

#[tokio::test]
async fn a_body_is_taken_apart_as_the_standard_suggests() {
    let setup = Setup::new().await;
    let id = setup.put(listed()).await;
    let properties = json!(["textBody", "htmlBody", "attachments", "hasAttachment"]);
    let more = json!({"bodyProperties": ["header:X-Name:asText"]});
    let email = setup.email(&id, properties, more).await;
    let names = |list: &str| {
        let parts = email[list].as_array().unwrap().iter();
        let names = parts.map(|p| p["header:X-Name:asText"].as_str().unwrap());
        names.collect::<Vec<_>>().join(" ")
    };
    assert_eq!(names("textBody"), "A B C D K");
    assert_eq!(names("htmlBody"), "A E K");
    assert_eq!(names("attachments"), "C F G H J");
    assert_eq!(email["hasAttachment"], true);

    let structure = setup.value(&id, "bodyStructure").await;
    assert_eq!(structure["type"], "multipart/mixed");
    assert_eq!((&structure["partId"], &structure["blobId"]), (&NONE, &NONE));
    let parts = structure["subParts"].as_array().unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0]["subParts"], NONE);
    let attached = &parts[1]["subParts"][3];
    assert_eq!(attached["type"], "message/rfc822");
    assert_eq!(
        attached["subParts"], NONE,
        "what's in it is another message"
    );
    assert_eq!(attached["charset"], NONE);

    // A part's blob is what it was before it was sent, and a message in it can be read.
    let args = json!({"ids": [attached["blobId"]], "properties": ["data:asText", "size"]});
    let blob = setup.call("Blob/get", args).await["list"][0].take();
    assert_eq!(blob["data:asText"], "Subject: J\r\n\r\nInside");
    assert_eq!(blob["size"], attached["size"]);
    let args = json!({"blobIds": [attached["blobId"]], "properties": ["subject", "textBody"]});
    let parsed = setup.call("Email/parse", args).await;
    let inside = &parsed["parsed"][attached["blobId"].as_str().unwrap()];
    assert_eq!(inside["subject"], "J");
    let args = json!({"ids": [inside["textBody"][0]["blobId"]]});
    let blob = setup.call("Blob/get", args).await["list"][0].take();
    assert_eq!(blob["data:asText"], "Inside");
}

#[tokio::test]
async fn a_part_has_every_property() {
    let setup = Setup::new().await;
    let bytes = lines(
        "MIME-Version: 1.0\nContent-Type: multipart/related; boundary=x\n\n--x\n\n\
         implied\n--x\nContent-Type: Image/PNG; name=\"a.png\"\n\
         Content-Transfer-Encoding: base64\nContent-Id: <pic@x>\n\
         Content-Disposition: INLINE; filename*=utf-8''%C3%A9.png\nContent-Language: en, fr-CA\n\
         Content-Location: https://x/a.png\n\naGkh\n--x--\n",
    );
    let id = setup.put(bytes).await;
    let structure = setup.value(&id, "bodyStructure").await;
    let blob = setup.value(&id, "blobId").await;
    let blob = blob.as_str().unwrap();
    let parts = structure["subParts"].as_array().unwrap();
    let implied = json!({
        "partId": "1", "blobId": format!("{blob}-1"), "size": 7, "name": null,
        "type": "text/plain", "charset": "us-ascii", "disposition": null, "cid": null,
        "language": null, "location": null, "subParts": null,
    });
    assert_eq!(parts[0], implied);
    let picture = json!({
        "partId": "2", "blobId": format!("{blob}-2"), "size": 3, "name": "\u{e9}.png",
        "type": "image/png", "charset": null, "disposition": "inline", "cid": "pic@x",
        "language": ["en", "fr-CA"], "location": "https://x/a.png", "subParts": null,
    });
    assert_eq!(parts[1], picture);
    let more = json!({"bodyProperties": ["headers", "header:content-id"]});
    let email = setup.email(&id, json!(["attachments"]), more).await;
    let picture = &email["attachments"][0];
    assert_eq!(picture["header:content-id"], " <pic@x>");
    assert_eq!(picture["headers"].as_array().unwrap().len(), 6);
}

fn alternative() -> String {
    lines(
        "Content-Type: multipart/mixed; boundary=m\n\n--m\n\
         Content-Type: multipart/alternative; boundary=a\n\n--a\n\
         Content-Type: text/plain; charset=iso-8859-1\n\
         Content-Transfer-Encoding: quoted-printable\n\nfor=EAt\n\ntoday\n--a\n\
         Content-Type: text/html; charset=utf-8\n\n<p>for\u{ea}t <a href=\"https://x\">x</a></p>\n\
         --a--\n--m\nContent-Type: text/csv; charset=x-unknown\n\
         Content-Disposition: attachment\n\na,b\n--m--\n",
    )
}

/// RFC 8621 section 4.2.
#[tokio::test]
async fn values_are_given_for_the_parts_asked_for() {
    let setup = Setup::new().await;
    let id = setup.put(alternative()).await;
    let values = async |more: Value| {
        let mut email = setup.email(&id, json!(["bodyValues"]), more).await;
        email["bodyValues"].take()
    };
    let parts = |values: &Value| {
        values
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(values(json!({})).await, json!({}));
    let text = values(json!({"fetchTextBodyValues": true})).await;
    let value = json!({
        "value": "for\u{ea}t\n\ntoday", "isEncodingProblem": false, "isTruncated": false,
    });
    assert_eq!(text, json!({"1.1": value}));
    let html = values(json!({"fetchHTMLBodyValues": true})).await;
    assert_eq!(parts(&html), ["1.2"]);
    let all = values(json!({"fetchAllBodyValues": true})).await;
    assert_eq!(parts(&all), ["1.1", "1.2", "2"]);
    assert_eq!(all["2"]["isEncodingProblem"], true);
    let most = |n: u32| json!({"fetchAllBodyValues": true, "maxBodyValueBytes": n});
    let cut = values(most(4)).await;
    assert_eq!(cut["1.1"]["value"], "for", "a character isn't cut in two");
    assert_eq!(cut["1.1"]["isTruncated"], true);
    assert_eq!(cut["2"]["isTruncated"], false);
    assert_eq!(values(most(15)).await["1.2"]["value"], "<p>for\u{ea}t ");
    assert_eq!(values(most(0)).await, all);
}

#[tokio::test]
async fn emails_share_what_an_answer_may_hold() {
    let body = "x".repeat(10_000);
    let setup = Setup::with(|limits| limits.answer_size = 15_000).await;
    let first = setup.put(message(&["Subject: 1"], &body)).await;
    let second = setup.put(message(&["Subject: 2"], &body)).await;
    let args = |ids: Value| {
        json!({
            "accountId": setup.account(), "ids": ids, "properties": ["bodyValues"],
            "fetchTextBodyValues": true,
        })
    };
    setup.call("Email/get", args(json!([first]))).await;
    let both = args(json!([first, second]));
    assert_eq!(setup.fails("Email/get", both).await, "requestTooLarge");
    // And so do the calls of a request.
    let all = json!([
        ["Email/get", args(json!([first])), "0"],
        ["Email/get", args(json!([second])), "1"],
    ]);
    let all = setup.calls(all).await;
    assert_eq!(response(&all, 0).0, "Email/get");
    assert_eq!(response(&all, 1).1["type"], "requestTooLarge");
}

/// A little of a request or a message can be a lot of an answer: a property's name is given with
/// every email, a header field can have many people in it, and a message many parts.
#[tokio::test]
async fn whatever_is_shown_of_an_email_is_counted() {
    const MOST: usize = 100_000;
    let setup = Setup::with(|limits| limits.answer_size = MOST).await;
    let people = format!("To: {}", vec!["a@x"; 1500].join(", "));
    let ids = format!("References: {}", vec!["<1@x>"; 900].join(" "));
    let small = "--b\r\n\r\nx\r\n".repeat(100);
    let parts = message(
        &[&people, &ids, "Content-Type: multipart/mixed; boundary=b"],
        &format!("{small}--b--"),
    );
    let (mut emails, mut blobs) = (Vec::new(), Vec::new());
    for n in 0..20 {
        let mut bytes = format!("X-N: {n}\r\n").into_bytes();
        bytes.extend(&parts);
        blobs.push(setup.desk.upload(bytes.clone()).await.to_string());
        emails.push(setup.put(bytes).await);
    }
    let long = format!("header:{}", "x".repeat(20_000));
    for more in [
        json!({"properties": [long]}),
        json!({"properties": ["to"]}),
        json!({"properties": ["references"]}),
        json!({"properties": ["header:To:asAddresses"]}),
        json!({"properties": ["header:To:asGroupedAddresses:all"]}),
        json!({"properties": ["headers"]}),
        json!({"properties": ["bodyStructure"]}),
        json!({"properties": ["textBody"]}),
        json!({"properties": ["bodyValues"], "fetchAllBodyValues": true}),
        json!({"properties": ["bodyStructure"], "bodyProperties": ["subParts", "headers", long]}),
    ] {
        for (method, name, of) in [
            ("Email/get", "ids", &emails),
            ("Email/parse", "blobIds", &blobs),
        ] {
            let mut args = more.clone();
            args[name] = json!(of);
            let (answered, all) = setup.answer(method, args).await;
            assert_eq!(
                (answered.as_str(), &all["type"]),
                ("error", &json!("requestTooLarge"))
            );
        }
    }
    // What fits is counted once: twice would be too much.
    let most = 2_000_000;
    let setup = Setup::with(|limits| limits.answer_size = most).await;
    let email = setup.put(parts).await;
    let args = json!({"ids": [email], "properties": ["to"]});
    let one = setup.call("Email/get", args).await;
    let Value::Object(one) = one else { panic!() };
    let size = crate::json::weight_of(&one);
    assert!((most / 2..most).contains(&size), "{size}");
}

/// RFC 8621 section 4.9.
#[tokio::test]
async fn a_blob_is_read_as_a_message() {
    let setup = Setup::new().await;
    let eai = message(
        &[
            "From: J\u{f8}rgen <j\u{f8}rgen@ex\u{e4}mple.net>",
            "Subject: gr\u{fc}n",
        ],
        "Hello",
    );
    let blob = setup.desk.upload(eai.clone()).await.to_string();
    let args = json!({"blobIds": [blob, "x", blob], "fetchTextBodyValues": true});
    let got = setup.call("Email/parse", args).await;
    assert_eq!(got["notFound"], json!(["x"]));
    assert_eq!(got["notParsable"], NONE);
    let email = got["parsed"][&blob].as_object().unwrap();
    assert_eq!(email.len(), 17, "all but what only the store knows");
    let from = json!([{"name": "J\u{f8}rgen", "email": "j\u{f8}rgen@ex\u{e4}mple.net"}]);
    assert_eq!(email["from"], from);
    assert_eq!(email["subject"], "gr\u{fc}n");
    assert_eq!(email["bodyValues"]["1"]["value"], "Hello\n");

    let known = [
        "id",
        "blobId",
        "threadId",
        "mailboxIds",
        "keywords",
        "receivedAt",
        "size",
    ];
    let args = json!({"blobIds": [blob], "properties": known});
    let email = setup.call("Email/parse", args).await["parsed"][&blob].take();
    let size = eai.len();
    let expected = json!({
        "id": null, "blobId": blob, "threadId": null, "mailboxIds": null, "keywords": null,
        "receivedAt": null, "size": size,
    });
    assert_eq!(email, expected);

    let args = json!({"blobIds": [blob], "properties": ["header:From:asDate"]});
    assert_eq!(setup.fails("Email/parse", args).await, "invalidArguments");
    assert_eq!(
        setup.fails("Email/parse", json!({})).await,
        "invalidArguments"
    );
}

#[tokio::test]
async fn what_is_no_message_is_not_parsed() {
    let setup = Setup::new().await;
    let mut blobs = Vec::new();
    for bytes in [&b""[..], b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"] {
        blobs.push(setup.desk.upload(bytes.to_vec()).await.to_string());
    }
    let got = setup.call("Email/parse", json!({"blobIds": blobs})).await;
    assert_eq!(got["parsed"], NONE);
    assert_eq!(got["notParsable"], json!(blobs));
}
