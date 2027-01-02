//! `Email/set`, `Email/import` and `Email/copy` (RFC 8621 sections 4.6 to 4.8).

use hopmail_model::contract::message;
use hopmail_model::{MailChange, MessageId, MessageUpdate, Role};
use serde_json::{Value, json};

use super::{MAIL, Setup, response};

const NONE: Value = Value::Null;

impl Setup {
    async fn mailbox_id(&self, role: Role) -> String {
        self.desk.role(role).await.to_string()
    }

    /// Creates an email in the drafts, and gives what's said of it: as made or as not.
    async fn draft(&self, mut email: Value) -> Result<Value, Value> {
        let drafts = self.mailbox_id(Role::Drafts).await;
        let all = email.as_object_mut().unwrap();
        all.entry("mailboxIds").or_insert(json!({drafts: true}));
        let set = self
            .call("Email/set", json!({"create": {"d": email}}))
            .await;
        let made = &set["created"]["d"];
        if made.is_null() {
            assert_eq!(set["oldState"], set["newState"]);
            return Err(set["notCreated"]["d"].clone());
        }
        Ok(made.clone())
    }

    /// The same for one that's made, giving its id and bytes.
    async fn written(&self, email: Value) -> (String, String) {
        let made = self.draft(email).await.unwrap();
        let id = made["id"].as_str().unwrap().to_owned();
        let bytes = self.desk.bytes(id.parse().unwrap()).await;
        (id, String::from_utf8(bytes).unwrap())
    }

    /// Updates an email, and gives why not, if so: the error and the properties it names.
    async fn update(&self, id: &str, patch: Value) -> Option<String> {
        let set = self.call("Email/set", json!({"update": {id: patch}})).await;
        let error = &set["notUpdated"][id];
        if error.is_null() {
            assert_eq!(set["updated"], json!({id: null}));
            return None;
        }
        let names = error["properties"].as_array().into_iter().flatten();
        let names = names
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        Some(
            format!("{} {names}", error["type"].as_str().unwrap())
                .trim()
                .to_owned(),
        )
    }
}

/// The draft in RFC 8621 section 4.10.
fn plan() -> Value {
    json!({
        "keywords": {"$seen": true, "$draft": true},
        "from": [{"name": "Joe Bloggs", "email": "joe@example.com"}],
        "subject": "World domination",
        "receivedAt": "2018-07-10T01:03:11Z",
        "sentAt": "2018-07-10T11:03:11+10:00",
        "bodyStructure": {
            "type": "text/plain", "partId": "bd48", "header:Content-Language": "en",
        },
        "bodyValues": {
            "bd48": {"value": "I have the most brilliant plan.\nWhat we do is, we", "isTruncated": false},
        },
    })
}

#[tokio::test]
async fn a_draft_is_written() {
    let setup = Setup::new().await;
    let drafts = setup.mailbox_id(Role::Drafts).await;
    let mut email = plan();
    email["mailboxIds"] = json!({&drafts: true});
    let set = setup
        .call("Email/set", json!({"create": {"k192": email}}))
        .await;
    assert_ne!(set["oldState"], set["newState"]);
    assert_eq!(set["newState"], setup.state().await);
    let made = &set["created"]["k192"];
    assert_eq!(made.as_object().unwrap().len(), 4);
    let id = made["id"].as_str().unwrap();
    let bytes = setup.desk.bytes(id.parse().unwrap()).await;
    assert_eq!(made["size"], bytes.len());
    let text = String::from_utf8(bytes).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    for line in [
        "Date: Tue, 10 Jul 2018 11:03:11 +1000",
        "From: Joe Bloggs <joe@example.com>",
        "Subject: World domination",
        "MIME-Version: 1.0",
        "Content-Language:en",
        "Content-Type: text/plain; charset=utf-8",
        "Content-Transfer-Encoding: 7bit",
    ] {
        assert!(head.split("\r\n").any(|l| l == line), "{line} in {head}");
    }
    assert!(head.contains("Message-ID: <") && head.contains("@example.org>"));
    assert_eq!(body, "I have the most brilliant plan.\r\nWhat we do is, we");
    let got = setup.email(
        id,
        json!(["keywords", "mailboxIds", "receivedAt", "sentAt"]),
        json!({}),
    );
    let expected = json!({
        "id": id, "keywords": {"$draft": true, "$seen": true}, "mailboxIds": {drafts: true},
        "receivedAt": "2018-07-10T01:03:11Z", "sentAt": "2018-07-10T11:03:11+10:00",
    });
    assert_eq!(got.await, expected);
}

/// All that's given comes back the same.
#[tokio::test]
async fn an_email_is_read_as_it_was_written() {
    let setup = Setup::new().await;
    let png = setup
        .desk
        .upload(b"\x89PNG\r\n\x1a\n\0".to_vec())
        .await
        .to_string();
    let notes = setup.desk.upload("gr\u{fc}n\n".into()).await.to_string();
    let inner = message(&["Subject: inner"], "caught\r\n\r\nup");
    let inside = setup.desk.upload(inner.clone()).await.to_string();
    let name = "\u{4e2d}\u{6587}, \"long\" file name ".repeat(4) + ".txt";
    let people = json!([
        {"name": "B. J\u{f8}rgensen", "email": "b@example.net"},
        {"name": null, "email": "c@example.net"},
    ]);
    let email = json!({
        "from": [{"name": "Ada", "email": "ada@example.org"}],
        "sender": [{"name": "Ada", "email": "ada@example.org"}],
        "to": people, "cc": people, "bcc": people, "replyTo": people,
        "subject": "gr\u{fc}n ".repeat(20).trim(),
        "sentAt": "2018-07-10T11:03:11+10:00",
        "messageId": ["m@x"], "inReplyTo": ["a@x"], "references": ["b@x", "a@x"],
        "header:X-Note:asText": "two  spaces",
        "header:X-Many:all": [" 1", " 2"],
        "header:List-Post:asURLs": ["https://x/"],
        "textBody": [{"partId": "t", "type": "text/plain"}],
        "htmlBody": [{"partId": "h", "type": "text/html"}],
        "bodyValues": {
            "t": {"value": "gr\u{fc}n\n.\nFrom here"},
            "h": {"value": "<img src=\"cid:pic@x\">"},
        },
        "attachments": [
            {"blobId": png, "type": "image/png", "cid": "pic@x", "disposition": "inline"},
            {"blobId": notes, "type": "text/plain", "name": name, "language": ["de", "en"],
                "location": "https://x/notes"},
            {"blobId": inside, "type": "message/rfc822"},
        ],
    });
    let (id, text) = setup.written(email.clone()).await;
    assert!(
        text.split("\r\n")
            .all(|line| line.len() <= 100 && !line.contains(['\r', '\n']))
    );
    for (property, value) in email.as_object().unwrap() {
        if !["textBody", "htmlBody", "attachments", "bodyValues"].contains(&property.as_str()) {
            assert_eq!(setup.value(&id, property).await, *value, "{property}");
        }
    }
    let more = json!({"fetchTextBodyValues": true, "fetchHTMLBodyValues": true});
    let wanted = json!([
        "textBody",
        "htmlBody",
        "attachments",
        "bodyValues",
        "bodyStructure"
    ]);
    let got = setup.email(&id, wanted, more).await;
    let value = |list: &str| {
        let part = got[list][0]["partId"].as_str().unwrap();
        got["bodyValues"][part]["value"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(value("textBody"), "gr\u{fc}n\n.\nFrom here");
    assert_eq!(value("htmlBody"), "<img src=\"cid:pic@x\">");
    let attached = got["attachments"].as_array().unwrap();
    assert_eq!(attached.len(), 3);
    let shown = ["cid", "name", "disposition", "type", "charset"].map(|p| attached[0][p].clone());
    assert_eq!(
        json!(shown),
        json!(["pic@x", null, "inline", "image/png", null])
    );
    assert_eq!(attached[1]["name"], name.trim());
    assert_eq!(attached[1]["language"], json!(["de", "en"]));
    assert_eq!(attached[1]["location"], "https://x/notes");
    assert_eq!(attached[1]["disposition"], "attachment");
    assert_eq!(attached[1]["charset"], "utf-8");
    // ACC.4: each file is the same again.
    let args = json!({"ids": attached.iter().map(|a| &a["blobId"]).collect::<Vec<_>>()});
    let blobs = setup.call("Blob/get", args).await;
    assert_eq!(blobs["list"][0]["data:asBase64"], "iVBORw0KGgoA");
    assert_eq!(blobs["list"][1]["data:asText"], "gr\u{fc}n\n");
    let inner = String::from_utf8(inner).unwrap();
    assert_eq!(blobs["list"][2]["data:asText"], inner);
    let structure = &got["bodyStructure"];
    assert_eq!(structure["type"], "multipart/mixed");
    assert_eq!(structure["subParts"][0]["type"], "multipart/alternative");
    assert_eq!(
        structure["subParts"][0]["subParts"][1]["type"],
        "multipart/related"
    );
}

#[tokio::test]
async fn a_body_may_be_any_structure_or_none() {
    let setup = Setup::new().await;
    let blob = setup.desk.upload(b"a,b".to_vec()).await.to_string();
    let structure = json!({
        "type": "multipart/mixed",
        "header:X-Top": " yes",
        "subParts": [
            {"partId": "1", "header:Content-Type": "text/plain; format=flowed"},
            {"type": "multipart/digest", "subParts": [{"blobId": blob, "type": "text/csv"}]},
        ],
    });
    let email = json!({
        "bodyStructure": structure,
        "bodyValues": {"1": {"value": "Hi\r\nthere\rand\nhere"}, "unused": {"value": ""}},
    });
    let (id, text) = setup.written(email).await;
    assert!(text.contains("X-Top: yes\r\n"));
    assert!(text.contains("text/plain; format=flowed; charset=utf-8\r\n"));
    assert!(text.contains("\r\n\r\nHi\r\nthere\r\nand\r\nhere\r\n--"));
    let got = setup.value(&id, "bodyStructure").await;
    assert_eq!(got["subParts"][1]["subParts"][0]["type"], "text/csv");

    let (id, text) = setup.written(json!({})).await;
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(setup.value(&id, "textBody").await[0]["type"], "text/plain");
    let (id, _) = setup
        .written(json!({"attachments": [{"blobId": blob}]}))
        .await;
    let attached = setup.value(&id, "attachments").await;
    assert_eq!(attached[0]["type"], "application/octet-stream");
}

/// Every rule of RFC 8621 section 4.6, and a few that keep a message in one piece.
#[tokio::test]
async fn a_bad_email_is_refused_and_says_why() {
    let setup = Setup::new().await;
    let blob = setup.desk.upload(b"x".to_vec()).await.to_string();
    let values = json!({"1": {"value": "x"}, "bad": {"value": "x", "isTruncated": true},
        "worse": {"value": "x", "isEncodingProblem": true}});
    let text = |part: Value| json!({"textBody": [part], "bodyValues": values});
    let structure = |part: Value| json!({"bodyStructure": part, "bodyValues": values});
    for (email, wrong) in [
        (json!({"mailboxIds": {}}), "mailboxIds"),
        (json!({"mailboxIds": null}), "mailboxIds"),
        (json!({"mailboxIds": {"x": true}}), "mailboxIds"),
        (
            json!({"mailboxIds": {MessageId::random().to_string(): true}}),
            "mailboxIds",
        ),
        (json!({"keywords": {"a b": true}}), "keywords"),
        (json!({"keywords": {"a": false}}), "keywords"),
        (json!({"keywords": ["a"]}), "keywords"),
        (
            json!({"receivedAt": "2018-07-10T11:03:11+10:00"}),
            "receivedAt",
        ),
        (
            json!({"id": "x", "size": 1, "preview": "x"}),
            "id preview size",
        ),
        (
            json!({"hasAttachment": false, "threadId": "x"}),
            "hasAttachment threadId",
        ),
        (json!({"headers": []}), "headers"),
        (json!({"from": null, "header:from": " a@x"}), "header:from"),
        (
            json!({"header:X": " a", "header:x:asText": "b"}),
            "header:x:asText",
        ),
        (json!({"header:From:asDate": "x"}), "header:From:asDate"),
        (json!({"header:X:all": " a"}), "header:X:all"),
        (
            json!({"header:Content-Type": " text/html"}),
            "header:Content-Type",
        ),
        (json!({"subject": "a\r\nBcc: b@x"}), "subject"),
        (json!({"header:X": " a\r\nBcc: b@x"}), "header:X"),
        (json!({"to": [{"email": "a@x>, <b@x"}]}), "to"),
        (json!({"sentAt": "yesterday"}), "sentAt"),
        (json!({"colour": "red"}), "colour"),
        (json!({"bodyValues": {"1": "x"}}), "bodyValues"),
        (json!({"textBody": []}), "textBody"),
        (text(json!({"subParts": [{"partId": "1"}]})), "textBody"),
        (
            text(json!({"type": "multipart/mixed", "subParts": [{"partId": "1"}]})),
            "textBody",
        ),
        (json!({"textBody": {}}), "textBody"),
        (
            text(json!({"partId": "1", "type": "text/html"})),
            "textBody",
        ),
        (text(json!({"partId": "2"})), "textBody"),
        (text(json!({"partId": "bad"})), "textBody"),
        (text(json!({"partId": "worse"})), "textBody"),
        (text(json!({"partId": "1", "blobId": blob})), "textBody"),
        (text(json!({"partId": "1", "charset": "utf-8"})), "textBody"),
        (text(json!({"partId": "1", "size": 1})), "textBody"),
        (text(json!({"partId": "1", "headers": []})), "textBody"),
        (
            text(json!({"partId": "1", "header:Content-Transfer-Encoding": " 8bit"})),
            "textBody",
        ),
        (
            text(json!({"partId": "1", "cid": "a", "header:Content-ID": " <b>"})),
            "textBody",
        ),
        (
            text(
                json!({"partId": "1", "disposition": "inline", "header:Content-Disposition": " x"}),
            ),
            "textBody",
        ),
        (text(json!({})), "textBody"),
        (
            json!({"htmlBody": [{"partId": "1", "type": "text/plain"}], "bodyValues": values}),
            "htmlBody",
        ),
        (
            json!({"attachments": [{"type": "image/png"}]}),
            "attachments",
        ),
        (
            json!({"attachments": [{"blobId": blob, "type": "image"}]}),
            "attachments",
        ),
        (
            json!({"attachments": [{"blobId": blob, "type": "a/b\r\nX: y"}]}),
            "attachments",
        ),
        (
            json!({"attachments": [{"blobId": blob, "name": "a\nb"}]}),
            "attachments",
        ),
        (
            json!({"attachments": [{"blobId": blob, "cid": "a b"}]}),
            "attachments",
        ),
        (
            structure(json!({"type": "multipart/mixed", "subParts": []})),
            "bodyStructure",
        ),
        (
            structure(json!({"type": "multipart/mixed", "blobId": blob})),
            "bodyStructure",
        ),
        (
            structure(json!({"type": "image/png", "partId": "1"})),
            "bodyStructure",
        ),
        (
            structure(json!({"type": "text/plain", "subParts": [{"partId": "1"}]})),
            "bodyStructure",
        ),
        (
            json!({"subject": "a", "bodyStructure": {"blobId": blob, "header:Subject": " b"}}),
            "bodyStructure",
        ),
        (
            json!({"bodyStructure": {"blobId": blob}, "attachments": [{"blobId": blob}]}),
            "attachments",
        ),
    ] {
        let error = setup
            .draft(email.clone())
            .await
            .expect_err(&email.to_string());
        assert_eq!(error["type"], "invalidProperties", "{email}");
        let names = error["properties"].as_array().unwrap().iter();
        let mut names: Vec<_> = names.filter_map(Value::as_str).collect();
        names.sort_unstable();
        assert_eq!(names.join(" "), wrong, "{email}");
    }
}

/// Looking through those before it for each would take minutes.
#[tokio::test]
async fn any_number_of_unknown_properties_is_named() {
    let email = (0..200_000).map(|n| (n.to_string(), json!(1))).collect();
    let why = Setup::new().await.draft(email).await.unwrap_err();
    assert_eq!(why["properties"].as_array().unwrap().len(), 200_000);
}

#[tokio::test]
async fn blobs_that_are_not_there_are_named() {
    let setup = Setup::new().await;
    let blob = setup.desk.upload(b"x".to_vec()).await;
    let lost = format!("{}", MessageId::random());
    let email = json!({"bodyStructure": {"subParts": [
        {"blobId": "x"}, {"subParts": [{"blobId": lost}, {"blobId": blob.to_string()}]},
    ]}});
    let error = setup.draft(email).await.unwrap_err();
    assert_eq!(error["type"], "blobNotFound");
    let mut missing: Vec<_> = error["notFound"].as_array().unwrap().clone();
    missing.sort_by_key(Value::to_string);
    assert_eq!(missing, [json!(lost), json!("x")]);
}

#[tokio::test]
async fn an_email_may_be_as_large_as_published() {
    let setup = Setup::with(|limits| limits.upload_size = 1000).await;
    let email = |n: usize| {
        json!({
            "sentAt": "2018-07-10T11:03:11+10:00", "messageId": ["a@x"],
            "textBody": [{"partId": "1"}], "bodyValues": {"1": {"value": "x".repeat(n)}},
        })
    };
    let made = setup.draft(email(1)).await.unwrap();
    let rest = 1000 - usize::try_from(made["size"].as_u64().unwrap()).unwrap() + 1;
    assert_eq!(setup.draft(email(rest)).await.unwrap()["size"], 1000);
    let error = setup.draft(email(rest + 1)).await.unwrap_err();
    assert_eq!(error["type"], "tooLarge");
    let big = setup.desk.upload(vec![b'x'; 600]).await.to_string();
    let other = setup.desk.upload(vec![b'y'; 600]).await.to_string();
    let email = json!({"attachments": [{"blobId": big}, {"blobId": other}]});
    assert_eq!(setup.draft(email).await.unwrap_err()["type"], "tooLarge");
}

/// RFC 8621 section 1.3.1: the limit is on the files as they are, so they fit once encoded too.
#[tokio::test]
async fn attachments_may_be_as_large_as_published() {
    let setup = Setup::with(|limits| limits.upload_size = 100_000).await;
    let session: Value = super::http::get(&setup, "/.well-known/jmap").await.json();
    let mail = &session["accounts"][setup.account()]["accountCapabilities"][MAIL];
    let most = mail["maxSizeAttachmentsPerEmail"].as_u64().unwrap();
    let most = usize::try_from(most).unwrap();
    assert!(most > 60_000);
    let files = async |sizes: &[usize]| {
        let mut all = Vec::new();
        for size in sizes {
            let blob = setup.desk.upload(vec![b'\xff'; *size]).await;
            all.push(json!({"blobId": blob.to_string()}));
        }
        setup.draft(json!({"attachments": all})).await
    };
    for good in [vec![most], vec![most / 2, most - most / 2]] {
        files(&good).await.unwrap();
    }
    for bad in [vec![most + 1], vec![most / 2 + 1, most - most / 2]] {
        assert_eq!(files(&bad).await.unwrap_err()["type"], "tooLarge");
    }
    // One file many times over is many files.
    let blob = setup.desk.upload(vec![b'x'; most / 4]).await.to_string();
    let same = |n| json!({"attachments": vec![json!({"blobId": blob}); n]});
    setup.draft(same(4)).await.unwrap();
    assert_eq!(setup.draft(same(5)).await.unwrap_err()["type"], "tooLarge");
}

/// RFC 8620 section 5.3 and its patches.
#[tokio::test]
async fn keywords_and_mailboxes_are_changed_whole_or_one_by_one() {
    let setup = Setup::new().await;
    let id = setup.mail("one").await.to_string();
    let (inbox, trash) = (
        setup.mailbox_id(Role::Inbox).await,
        setup.mailbox_id(Role::Trash).await,
    );
    let now = async || {
        let email = setup
            .email(&id, json!(["keywords", "mailboxIds"]), json!({}))
            .await;
        let names = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
        let mailboxes = names(&email["mailboxIds"]).len();
        (names(&email["keywords"]).join(" "), mailboxes)
    };
    assert_eq!(
        setup
            .update(&id, json!({"keywords": {"$Seen": true, "a": true}}))
            .await,
        None
    );
    assert_eq!(now().await, ("$seen a".into(), 1));
    let patch = json!({"keywords/a": null, "keywords/b~1c~0": true, "keywords/none": null});
    assert_eq!(setup.update(&id, patch).await, None);
    assert_eq!(now().await.0, "$seen b/c~");
    assert_eq!(setup.update(&id, json!({"keywords": null})).await, None);
    assert_eq!(now().await.0, "");
    assert_eq!(
        setup
            .update(&id, json!({format!("mailboxIds/{trash}"): true}))
            .await,
        None
    );
    assert_eq!(now().await.1, 2);
    let patch = json!({format!("mailboxIds/{inbox}"): null, "mailboxIds/x": null});
    assert_eq!(setup.update(&id, patch).await, None);
    assert_eq!(setup.value(&id, "mailboxIds").await, json!({&trash: true}));
    assert_eq!(
        setup
            .update(&id, json!({"mailboxIds": {&inbox: true}}))
            .await,
        None
    );
    assert_eq!(setup.value(&id, "mailboxIds").await, json!({&inbox: true}));

    // Everything else is as it was made, and may be sent along.
    let all = setup.call("Email/get", json!({"ids": [id]})).await["list"][0].take();
    assert_eq!(setup.update(&id, all).await, None);
    let keywords = "invalidProperties keywords";
    for (patch, why) in [
        (json!({"subject": "two"}), "invalidProperties subject"),
        (
            json!({"id": "x", "colour": 1}),
            "invalidProperties colour id",
        ),
        (json!({"keywords": ["a"]}), keywords),
        (json!({"keywords": {"a": false}}), keywords),
        (json!({"keywords/a": false}), "invalidProperties keywords/a"),
        (
            json!({"keywords/a b": true}),
            "invalidProperties keywords/a b",
        ),
        (json!({"mailboxIds": {}}), "invalidProperties mailboxIds"),
        (json!({"mailboxIds": null}), "invalidProperties mailboxIds"),
        (
            json!({"mailboxIds/x": true}),
            "invalidProperties mailboxIds/x",
        ),
        (
            json!({format!("mailboxIds/{inbox}"): null}),
            "invalidProperties mailboxIds",
        ),
        (
            json!({format!("mailboxIds/{}", MessageId::random()): true}),
            "invalidProperties mailboxIds",
        ),
        (json!({"keywords/a/b": true}), "invalidPatch"),
        (json!({"keywords": {}, "keywords/a": true}), "invalidPatch"),
        (json!({"from/0/name": "x"}), "invalidPatch"),
    ] {
        let error = setup.update(&id, patch.clone()).await;
        assert_eq!(error.as_deref(), Some(why), "{patch}");
    }
    assert_eq!(
        setup.update("x", json!({})).await.as_deref(),
        Some("notFound")
    );
}

/// What IMAP marks deleted isn't there for JMAP, which neither trips over it nor takes it away.
#[tokio::test]
async fn marks_that_imap_has_set_are_left_alone() {
    let setup = Setup::new().await;
    let id = setup.mail("one").await;
    let (inbox, trash) = (
        setup.desk.role(Role::Inbox).await,
        setup.desk.role(Role::Trash).await,
    );
    setup.desk.copy(id, trash).await;
    let mut update = MessageUpdate::new(id);
    update.deleted = Some((inbox, true));
    setup
        .desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    let text = id.to_string();
    let last = "invalidProperties mailboxIds";
    let patch = json!({format!("mailboxIds/{trash}"): null});
    assert_eq!(setup.update(&text, patch).await.as_deref(), Some(last));
    let patch = json!({"mailboxIds": {trash.to_string(): true}, "keywords/$seen": true});
    assert_eq!(setup.update(&text, patch).await, None);
    assert!(setup.desk.message(id).await.places[&inbox].deleted);
    // Put back, it's the same one there again, and no longer marked.
    let uid = setup.desk.message(id).await.places[&inbox].uid;
    let patch = json!({format!("mailboxIds/{inbox}"): true});
    assert_eq!(setup.update(&text, patch).await, None);
    let place = setup.desk.message(id).await.places[&inbox];
    assert_eq!((place.uid, place.deleted), (uid, false));
}

#[tokio::test]
async fn one_set_is_one_commit() {
    let setup = Setup::new().await;
    let (kept, gone) = (setup.mail("kept").await, setup.mail("gone").await);
    let drafts = setup.mailbox_id(Role::Drafts).await;
    let set = |state: &str| {
        json!({
            "ifInState": state,
            "create": {"a": {"mailboxIds": {&drafts: true}}, "b": {"mailboxIds": {}}},
            "update": {kept.to_string(): {"keywords/$seen": true}, gone.to_string(): {}},
            "destroy": [gone.to_string(), "x"],
        })
    };
    let old = setup.state().await;
    let done = setup.call("Email/set", set(&old)).await;
    assert_eq!(done["created"].as_object().unwrap().len(), 1);
    assert_eq!(done["notCreated"]["b"]["type"], "invalidProperties");
    assert_eq!(done["updated"], json!({kept.to_string(): null}));
    assert_eq!(done["notUpdated"][gone.to_string()]["type"], "willDestroy");
    assert_eq!(done["destroyed"], json!([gone.to_string()]));
    assert_eq!(done["notDestroyed"]["x"]["type"], "notFound");
    assert!(setup.desk.find(gone).await.is_none());
    // FLO.6: what comes after the old state is this, and nothing else.
    let changes = setup
        .call("Email/changes", json!({"sinceState": done["oldState"]}))
        .await;
    assert_eq!(changes["newState"], done["newState"]);
    for list in ["created", "updated", "destroyed"] {
        assert_eq!(changes[list].as_array().unwrap().len(), 1);
    }
    let commit = |state: &Value| {
        let state = state.as_str().unwrap();
        state.rsplit_once('-').unwrap().1.parse::<u64>().unwrap()
    };
    assert_eq!(commit(&done["newState"]), commit(&done["oldState"]) + 1);
    // FLO.8.
    assert_eq!(setup.fails("Email/set", set(&old)).await, "stateMismatch");
    let args = json!({"ifInState": old, "emails": {}});
    assert_eq!(setup.fails("Email/import", args).await, "stateMismatch");
}

#[tokio::test]
async fn what_was_just_made_can_be_used_at_once() {
    let setup = Setup::new().await;
    let account = setup.account();
    let eml = "Subject: hi\r\n\r\nHello";
    let calls = json!([
        ["Blob/upload", {"accountId": account, "create": {"b": {"data": [{"data:asText": eml}]}}}, "0"],
        ["Mailbox/set", {"accountId": account, "create": {"m": {"name": "New"}}}, "1"],
        ["Email/import", {"accountId": account, "emails": {
            "i": {"blobId": "#b", "mailboxIds": {"#m": true}},
        }}, "2"],
        ["Email/set", {"accountId": account,
            "create": {"c": {"mailboxIds": {"#m": true}, "attachments": [{"blobId": "#b"}]}},
            "update": {"#i": {"keywords/$seen": true}}}, "3"],
        ["Email/get", {"accountId": account, "ids": ["#i", "#c"], "properties": ["keywords"]}, "4"],
        ["Email/set", {"accountId": account, "destroy": ["#i"]}, "5"],
    ]);
    let all = setup.calls(calls).await;
    let set = response(&all, 3).1;
    assert_eq!(set["updated"], json!({"#i": null}));
    assert_eq!(set["notCreated"], NONE);
    let list = &response(&all, 4).1["list"];
    assert_eq!(list[0]["keywords"], json!({"$seen": true}));
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(response(&all, 5).1["destroyed"], json!(["#i"]));
}

#[tokio::test]
async fn a_set_or_import_may_have_as_many_emails_as_published() {
    let setup = Setup::with(|limits| limits.objects_in_set = 2).await;
    setup
        .call("Email/set", json!({"destroy": ["a", "b"]}))
        .await;
    let args = json!({"destroy": ["a", "b", "c"]});
    assert_eq!(setup.fails("Email/set", args).await, "requestTooLarge");
    setup
        .call("Email/import", json!({"emails": {"a": {}, "b": {}}}))
        .await;
    let args = json!({"emails": {"a": {}, "b": {}, "c": {}}});
    assert_eq!(setup.fails("Email/import", args).await, "requestTooLarge");
}

/// RFC 8621 section 4.8.
#[tokio::test]
async fn messages_are_imported_as_they_are() {
    let setup = Setup::new().await;
    let inbox = setup.mailbox_id(Role::Inbox).await;
    let headers = [
        "Received: by b; Thu, 30 Oct 2014 06:12:30 +0000",
        "Received: by a; Thu, 30 Oct 2014 05:00:00 +0000",
        "Subject: old",
    ];
    let bytes = message(&headers, "Hello");
    let blob = setup.desk.upload(bytes.clone()).await.to_string();
    let plain = setup
        .desk
        .upload(b"Subject: x\r\n\r\n".to_vec())
        .await
        .to_string();
    let junk = setup
        .desk
        .upload(b"\x89PNG\r\n\x1a\n\0".to_vec())
        .await
        .to_string();
    let to = json!({&inbox: true});
    let emails = json!({
        "a": {"blobId": blob, "mailboxIds": to, "keywords": {"$seen": true}},
        "again": {"blobId": blob, "mailboxIds": to, "receivedAt": "2020-01-01T00:00:00Z"},
        "plain": {"blobId": plain, "mailboxIds": to},
        "junk": {"blobId": junk, "mailboxIds": to},
        "lost": {"blobId": MessageId::random().to_string(), "mailboxIds": to},
        "none": {"mailboxIds": to},
        "nowhere": {"blobId": blob},
        "keywords": {"blobId": blob, "mailboxIds": to, "keywords": {"": true}},
        "more": {"blobId": blob, "mailboxIds": to, "subject": "x"},
    });
    let done = setup.call("Email/import", json!({"emails": emails})).await;
    let mut names: Vec<_> = done.as_object().unwrap().keys().collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["accountId", "created", "newState", "notCreated", "oldState"]
    );
    let why = |id: &str| {
        let error = &done["notCreated"][id];
        let name = error["properties"][0].as_str().unwrap_or_default();
        format!("{} {name}", error["type"].as_str().unwrap())
    };
    assert_eq!(why("junk"), "invalidEmail ");
    assert_eq!(why("lost"), "invalidProperties blobId");
    assert_eq!(why("none"), "invalidProperties blobId");
    assert_eq!(why("nowhere"), "invalidProperties mailboxIds");
    assert_eq!(why("keywords"), "invalidProperties keywords");
    assert_eq!(why("more"), "invalidProperties subject");
    let made = &done["created"];
    assert_eq!(made.as_object().unwrap().len(), 3);
    assert_eq!(
        (&made["a"]["blobId"], &made["a"]["size"]),
        (&json!(blob), &json!(bytes.len()))
    );
    assert_ne!(
        made["a"]["id"], made["again"]["id"],
        "the same message may be there twice"
    );
    let id = made["a"]["id"].as_str().unwrap();
    assert_eq!(setup.desk.bytes(id.parse().unwrap()).await, bytes);
    assert_eq!(setup.value(id, "receivedAt").await, "2014-10-30T06:12:30Z");
    assert_eq!(setup.value(id, "keywords").await, json!({"$seen": true}));
    let again = made["again"]["id"].as_str().unwrap();
    assert_eq!(
        setup.value(again, "receivedAt").await,
        "2020-01-01T00:00:00Z"
    );
    assert_eq!(
        setup.fails("Email/import", json!({})).await,
        "invalidArguments"
    );
}

#[tokio::test]
async fn an_attached_message_is_imported() {
    let setup = Setup::new().await;
    let inner = message(&["Subject: inner"], "Hello");
    let blob = setup.desk.upload(inner.clone()).await.to_string();
    let email = json!({"attachments": [{"blobId": blob, "type": "message/rfc822"}]});
    let (id, _) = setup.written(email).await;
    let part = setup.value(&id, "attachments").await[0]["blobId"].take();
    let inbox = setup.mailbox_id(Role::Inbox).await;
    let emails = json!({"i": {"blobId": part, "mailboxIds": {inbox: true}}});
    let done = setup.call("Email/import", json!({"emails": emails})).await;
    let id = done["created"]["i"]["id"].as_str().unwrap().to_owned();
    assert_eq!(setup.desk.bytes(id.parse().unwrap()).await, inner);
}

/// RFC 8620 section 5.4.
#[tokio::test]
async fn nothing_is_copied_from_an_account_that_cannot_be_seen() {
    let setup = Setup::new().await;
    let from = |id: &str| json!({"fromAccountId": id, "create": {}});
    let other = MessageId::random().to_string();
    assert_eq!(
        setup.fails("Email/copy", from(&other)).await,
        "fromAccountNotFound"
    );
    let same = from(&setup.account());
    assert_eq!(setup.fails("Email/copy", same).await, "invalidArguments");
    let args = json!({"fromAccountId": other, "accountId": "x"});
    assert_eq!(setup.fails("Email/copy", args).await, "accountNotFound");
}
