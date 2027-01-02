//! Finding emails (RFC 8621 sections 4.4, 4.5 and 5).

use std::collections::BTreeMap;

use hopmail_model::contract::message;
use hopmail_model::{MailChange, MailboxId, MessageId, MessageUpdate, NewMessage, Role, SetChange};
use hopmail_model::{Time, contract::keyword};
use serde_json::{Value, json};

use super::mailboxes::apply;
use super::{Setup, response};

const NONE: Value = Value::Null;

/// A mailbox with some emails, known by their first letter of the subject. Each came a second
/// after the one before.
struct Found {
    setup: Setup,
    letters: BTreeMap<String, String>,
    seconds: i64,
}

impl Found {
    async fn new() -> Self {
        Self::with(|_| {}).await
    }

    async fn with(limit: impl FnOnce(&mut crate::Limits)) -> Self {
        Self {
            setup: Setup::with(limit).await,
            letters: BTreeMap::new(),
            seconds: 1000,
        }
    }

    async fn role(&self, role: Role) -> MailboxId {
        self.setup.desk.role(role).await
    }

    /// Adds an email called `name`, with more header fields and keywords.
    async fn add(&mut self, name: &str, more: &[&str], body: &str, keywords: &[&str]) -> MessageId {
        let (subject, known) = (format!("Subject: {name}"), format!("X-Name: {name}"));
        // Emails of one thread share their subject.
        let talks = more
            .iter()
            .any(|h| h.starts_with("Message-ID") || h.starts_with("References"));
        let subject = if talks { "Subject: talk" } else { &subject };
        let headers: Vec<_> = more.iter().copied().chain([subject, &known]).collect();
        let object = self.setup.desk.upload(message(&headers, body)).await;
        let mut new = NewMessage::new(object, self.role(Role::Inbox).await);
        self.seconds += 1;
        new.received = Some(Time(self.seconds * 1000));
        new.keywords = keywords.iter().map(|k| keyword(k)).collect();
        let change = MailChange::AddMessage(new);
        let id = self.setup.desk.changed_message(change).await.id;
        self.letters.insert(id.to_string(), name.to_owned());
        id
    }

    /// What a query finds, by name.
    async fn names(&self, query: Value) -> String {
        let found = self.setup.call("Email/query", query).await;
        self.named(&found["ids"])
    }

    fn named(&self, ids: &Value) -> String {
        let ids = ids.as_array().unwrap().iter();
        let names = ids.map(|id| self.letters[id.as_str().unwrap()].as_str());
        names.collect::<Vec<_>>().join(" ")
    }

    /// The same for a filter, from the oldest.
    async fn filter(&self, filter: Value) -> String {
        let sort = json!([{"property": "receivedAt"}]);
        self.names(json!({"filter": filter, "sort": sort})).await
    }

    /// All results, page by page.
    async fn list(&self, query: &Value) -> (Value, Value) {
        let (mut ids, mut query) = (Vec::new(), query.clone());
        loop {
            query["position"] = json!(ids.len());
            let page = self.setup.call("Email/query", query.clone()).await;
            let some = page["ids"].as_array().unwrap();
            ids.extend(some.iter().cloned());
            if some.len() < 7 {
                return (json!(ids), page["queryState"].clone());
            }
        }
    }

    async fn update(&self, id: MessageId, change: impl FnOnce(&mut MessageUpdate)) {
        let mut update = MessageUpdate::new(id);
        change(&mut update);
        let change = MailChange::UpdateMessage(update);
        self.setup.desk.changed_message(change).await;
    }
}

#[tokio::test]
async fn emails_are_found_by_what_they_are() {
    let mut all = Found::new().await;
    let a = all
        .add("a", &["Message-ID: <a@x>"], "", &["$seen", "$flagged"])
        .await;
    let b = all
        .add(
            "b",
            &["References: <a@x>", "Message-ID: <b@x>"],
            "",
            &["$seen"],
        )
        .await;
    let c = all.add("c", &[], &"large ".repeat(100), &[]).await;
    all.update(b, |u| u.keywords = SetChange::Keep).await;
    let (inbox, trash) = (all.role(Role::Inbox).await, all.role(Role::Trash).await);
    all.setup.desk.copy(a, trash).await;
    all.update(c, |u| u.mailboxes = SetChange::Replace([trash].into()))
        .await;
    let size = all.setup.desk.message(c).await.size;
    for (filter, found) in [
        (json!({}), "a b c"),
        (NONE, "a b c"),
        (json!({"inMailbox": inbox.to_string()}), "a b"),
        (json!({"inMailbox": trash.to_string()}), "a c"),
        (json!({"inMailbox": "x"}), ""),
        (json!({"inMailboxOtherThan": [trash.to_string()]}), "a b"),
        (
            json!({"inMailboxOtherThan": [trash.to_string(), inbox.to_string()]}),
            "",
        ),
        (json!({"inMailboxOtherThan": []}), "a b c"),
        (json!({"before": "1970-01-01T00:16:42Z"}), "a"),
        (json!({"after": "1970-01-01T00:16:42Z"}), "b c"),
        (json!({"minSize": size}), "c"),
        (json!({"maxSize": size}), "a b"),
        (json!({"minSize": size + 1}), ""),
        (json!({"hasKeyword": "$SEEN"}), "a b"),
        (json!({"notKeyword": "$seen"}), "c"),
        (
            json!({"hasKeyword": "$seen", "notKeyword": "$flagged"}),
            "b",
        ),
        (json!({"allInThreadHaveKeyword": "$seen"}), "a b"),
        (json!({"allInThreadHaveKeyword": "$flagged"}), ""),
        (json!({"someInThreadHaveKeyword": "$flagged"}), "a b"),
        (json!({"noneInThreadHaveKeyword": "$flagged"}), "c"),
        (json!({"hasAttachment": true}), ""),
        (json!({"hasAttachment": false}), "a b c"),
        (
            json!({"operator": "NOT", "conditions": [{"header": ["X-Name", "a"]}, {"header": ["X-Name", "c"]}]}),
            "b",
        ),
        (
            json!({"operator": "OR", "conditions": [{"header": ["X-Name", "a"]}, {"header": ["X-Name", "c"]}]}),
            "a c",
        ),
        (
            json!({"operator": "AND", "conditions": [{"header": ["X-Name", "a"]}, {"header": ["X-Name", "c"]}]}),
            "",
        ),
        (json!({"operator": "AND", "conditions": []}), "a b c"),
        (json!({"operator": "OR", "conditions": []}), ""),
    ] {
        assert_eq!(all.filter(filter.clone()).await, found, "{filter}");
    }
    // What IMAP has marked deleted isn't there.
    all.update(a, |u| u.deleted = Some((trash, true))).await;
    assert_eq!(
        all.filter(json!({"inMailbox": trash.to_string()})).await,
        "c"
    );
    assert_eq!(
        all.filter(json!({"inMailboxOtherThan": [inbox.to_string()]}))
            .await,
        "c"
    );
    assert_eq!(all.filter(json!({})).await, "a b c");
    all.update(a, |u| u.deleted = Some((inbox, true))).await;
    assert_eq!(all.filter(json!({})).await, "b c");
}

#[tokio::test]
async fn emails_are_found_by_what_they_say() {
    let mut all = Found::new().await;
    let from = |who: &str| format!("From: {who} <{who}@example.net>");
    let letter = [
        "To: Carol <c@x>",
        "Cc: Dan <d@x>",
        "Bcc: Erin <e@x>",
        "X-Kind: Gr\u{fc}n Tea",
    ];
    let (bob, eve) = (from("Bob"), from("Eve"));
    let more: Vec<_> = letter.iter().copied().chain([bob.as_str()]).collect();
    all.add("a", &more, "The quick brown fox", &[]).await;
    all.add("b", &[&eve], "A brown quick dog said \"it's me\"", &[])
        .await;
    for (filter, found) in [
        (json!({"text": "quick"}), "a b"),
        (json!({"text": "FOX bob"}), "a"),
        (json!({"text": "carol dan erin"}), "a"),
        (json!({"from": "eve"}), "b"),
        (json!({"to": "carol"}), "a"),
        (json!({"cc": "dan"}), "a"),
        (json!({"bcc": "erin"}), "a"),
        (json!({"to": "dan"}), ""),
        (json!({"subject": "a"}), "a"),
        (json!({"body": "brown quick"}), "a b"),
        (json!({"body": "\"brown quick\""}), "b"),
        (json!({"body": "'quick brown' fox"}), "a"),
        (json!({"body": "'it\\'s me'"}), "b"),
        (json!({"header": ["x-kind"]}), "a"),
        (json!({"header": ["X-Kind", "gr\u{fc}n"]}), "a"),
        (json!({"header": ["X-Kind", "coffee"]}), ""),
    ] {
        assert_eq!(all.filter(filter.clone()).await, found, "{filter}");
    }
}

#[tokio::test]
async fn emails_are_sorted_as_asked() {
    let mut all = Found::new().await;
    let date = |day: u8| format!("Date: {day} Jan 2020 00:00:00 +0000");
    let (first, second) = (date(1), date(2));
    let x = ["From: Zoe <a@x>", "To: b@x", &second, "Message-ID: <x@x>"];
    all.add("x", &x, "1", &[]).await;
    let y = [
        "From: \"\" <m@x>",
        "To: Al <c@x>",
        &first,
        "References: <x@x>",
    ];
    all.add("y", &y, "1234", &["$flagged"]).await;
    all.add("z", &["From: Abe <z@x>", "To: a@x"], "12", &["$flagged"])
        .await;
    for (property, found) in [
        ("receivedAt", "x y z"),
        ("size", "z x y"),
        ("from", "z y x"),
        ("to", "z y x"),
    ] {
        let up = json!({"sort": [{"property": property}]});
        assert_eq!(all.names(up).await, found, "{property}");
        let down = json!({"sort": [{"property": property, "isAscending": false}]});
        let found: Vec<_> = found.split(' ').rev().collect();
        assert_eq!(all.names(down).await, found.join(" "), "{property}");
    }
    let mut others = Found::new().await;
    others.add("b", &[], "", &[]).await;
    others.add("a", &[], "", &[]).await;
    let subject = json!({"sort": [{"property": "subject"}]});
    assert_eq!(others.names(subject).await, "a b");
    let by = |property: &str| {
        json!({"sort": [
            {"property": property, "keyword": "$flagged", "isAscending": false},
            {"property": "receivedAt"},
        ]})
    };
    assert_eq!(all.names(by("hasKeyword")).await, "y z x");
    assert_eq!(all.names(by("someInThreadHaveKeyword")).await, "x y z");
    assert_eq!(all.names(by("allInThreadHaveKeyword")).await, "z x y");
    // One without a date counts as sent when it was received.
    assert_eq!(all.names(by("sentAt")).await, "x y z");
}

#[tokio::test]
async fn a_thread_is_listed_once_if_asked() {
    let mut all = Found::new().await;
    all.add("a", &["Message-ID: <a@x>"], "", &[]).await;
    all.add("b", &["Message-ID: <b@x>"], "", &[]).await;
    all.add("c", &["References: <a@x>"], "", &[]).await;
    let args = json!({
        "sort": [{"property": "receivedAt", "isAscending": false}],
        "collapseThreads": true, "calculateTotal": true,
    });
    let found = all.setup.call("Email/query", args).await;
    assert_eq!(all.named(&found["ids"]), "c b");
    assert_eq!(found["total"], 2);
}

/// RFC 8620 section 5.5.
#[tokio::test]
async fn a_list_is_given_in_pages() {
    let mut all = Found::with(|limits| limits.results = 4).await;
    let mut ids = Vec::new();
    for name in ["a", "b", "c", "d", "e"] {
        ids.push(all.add(name, &[], "", &[]).await.to_string());
    }
    for (window, position, found) in [
        (json!({"limit": 2}), 0, "a b"),
        (json!({"position": 1, "limit": 2}), 1, "b c"),
        (json!({"position": -2}), 3, "d e"),
        (json!({"position": -20, "limit": 1}), 0, "a"),
        (json!({"limit": 0}), 0, ""),
        (json!({"anchor": ids[2]}), 2, "c d e"),
        (
            json!({"anchor": ids[2], "anchorOffset": -1, "limit": 3}),
            1,
            "b c d",
        ),
        (
            json!({"anchor": ids[2], "anchorOffset": 2, "position": 1}),
            4,
            "e",
        ),
        (
            json!({"anchor": ids[1], "anchorOffset": -7, "limit": 1}),
            0,
            "a",
        ),
    ] {
        let mut args = json!({"sort": [{"property": "receivedAt"}]});
        args.as_object_mut()
            .unwrap()
            .extend(window.as_object().unwrap().clone());
        let page = all.setup.call("Email/query", args).await;
        assert_eq!(all.named(&page["ids"]), found, "{window}");
        assert_eq!(page["position"], position, "{window}");
        assert_eq!(page.get("total"), None);
    }
    // As many as published, and the client is told if that's fewer than it asked for.
    let limit = async |args: Value| {
        let page = all.setup.call("Email/query", args).await;
        (
            page["ids"].as_array().unwrap().len(),
            page.get("limit").cloned(),
        )
    };
    assert_eq!(limit(json!({"limit": 4})).await, (4, None));
    assert_eq!(limit(json!({"limit": 5})).await, (4, Some(json!(4))));
    assert_eq!(limit(json!({})).await, (4, Some(json!(4))));
}

#[tokio::test]
async fn a_bad_query_is_refused_and_says_why() {
    let setup = Setup::new().await;
    let gone = MessageId::random().to_string();
    for (args, error) in [
        (json!({"anchor": "x"}), "anchorNotFound"),
        (json!({"anchor": gone}), "anchorNotFound"),
        (json!({"filter": {"colour": "red"}}), "unsupportedFilter"),
        (
            json!({"filter": {"before": "yesterday"}}),
            "invalidArguments",
        ),
        (json!({"filter": {"hasKeyword": "a b"}}), "invalidArguments"),
        (json!({"filter": {"header": []}}), "invalidArguments"),
        (
            json!({"filter": {"header": ["a", "b", "c"]}}),
            "invalidArguments",
        ),
        (json!({"filter": {"minSize": -1}}), "invalidArguments"),
        (json!({"filter": {"inMailbox": null}}), "invalidArguments"),
        (json!({"sort": [{"property": "colour"}]}), "unsupportedSort"),
        (
            json!({"sort": [{"property": "subject", "collation": "i;ascii-casemap"}]}),
            "unsupportedSort",
        ),
        (
            json!({"sort": [{"property": "hasKeyword"}]}),
            "invalidArguments",
        ),
        (json!({"position": "1"}), "invalidArguments"),
        (json!({"colour": 1}), "invalidArguments"),
    ] {
        assert_eq!(
            setup.fails("Email/query", args.clone()).await,
            error,
            "{args}"
        );
    }
    let nested = |n| {
        (1..n).fold(
            json!({}),
            |f, _| json!({"operator": "OR", "conditions": [f]}),
        )
    };
    setup
        .call("Email/query", json!({"filter": nested(31)}))
        .await;
    for deep in [32, 33, 50] {
        let args = json!({"filter": nested(deep)});
        assert_eq!(setup.fails("Email/query", args).await, "unsupportedFilter");
    }
}

/// The four calls of RFC 8621 section 4.10.
#[tokio::test]
async fn one_request_fills_a_screen() {
    let mut all = Found::new().await;
    all.add("a", &["Message-ID: <a@x>"], "", &[]).await;
    all.add("b", &["References: <a@x>"], "", &[]).await;
    all.add("c", &[], "", &[]).await;
    let account = all.setup.account();
    let inbox = all.role(Role::Inbox).await.to_string();
    let of =
        |call: &str, name: &str, path: &str| json!({"resultOf": call, "name": name, "path": path});
    let calls = json!([
        ["Email/query", {
            "accountId": account, "filter": {"inMailbox": inbox},
            "sort": [{"isAscending": false, "property": "receivedAt"}],
            "collapseThreads": true, "position": 0, "limit": 30, "calculateTotal": true,
        }, "0"],
        ["Email/get", {
            "accountId": account, "#ids": of("0", "Email/query", "/ids"),
            "properties": ["threadId"],
        }, "1"],
        ["Thread/get", {
            "accountId": account, "#ids": of("1", "Email/get", "/list/*/threadId"),
        }, "2"],
        ["Email/get", {
            "accountId": account, "#ids": of("2", "Thread/get", "/list/*/emailIds"),
            "properties": ["threadId", "mailboxIds", "keywords", "hasAttachment", "from",
                "subject", "receivedAt", "size", "preview"],
        }, "3"],
    ]);
    let answers = all.setup.calls(calls).await;
    assert_eq!(all.named(&response(&answers, 0).1["ids"]), "c b");
    assert_eq!(response(&answers, 0).1["total"], 2);
    let emails = response(&answers, 3).1["list"].as_array().unwrap();
    let ids = emails.iter().map(|e| e["id"].clone()).collect();
    assert_eq!(all.named(&ids), "c a b");
}

/// Does one thing or another to the mailbox, chosen by `dice`.
async fn meddle(all: &mut Found, dice: u64, there: &mut Vec<MessageId>, seconds: u64) {
    let pick = usize::try_from(dice / 7).unwrap() % there.len().max(1);
    let trash = all.role(Role::Trash).await;
    let inbox = all.role(Role::Inbox).await;
    match (dice % 7, there.get(pick).copied()) {
        (0 | 1, _) | (_, None) => {
            let id = format!("Message-ID: <{seconds}@x>");
            let answers = format!("References: <{}@x>", seconds.saturating_sub(dice % 3 + 1));
            let name = format!("m{seconds}");
            there.push(all.add(&name, &[&id, &answers], "text", &[]).await);
        }
        (2, Some(id)) => {
            all.update(id, |u| u.keywords = SetChange::add([keyword("$seen")]))
                .await;
        }
        (3, Some(id)) => {
            all.update(id, |u| {
                u.keywords = SetChange::Replace([keyword("$flagged")].into());
            })
            .await;
        }
        (4, Some(id)) => {
            all.update(id, |u| u.mailboxes = SetChange::Replace([trash].into()))
                .await;
        }
        (5, Some(id)) => {
            all.update(id, |u| u.mailboxes = SetChange::add([inbox]))
                .await;
            let deleted = dice % 2 == 0;
            all.update(id, |u| u.deleted = Some((inbox, deleted))).await;
        }
        (_, Some(message)) => {
            there.remove(pick);
            let remove = MailChange::RemoveMessage {
                message,
                unchanged_since: None,
            };
            all.setup.desk.change(remove).await.unwrap();
        }
    }
}

/// RFC 8620 section 5.6: whatever happens, a client that applies the changes has the list it would
/// get if it asked anew.
#[tokio::test]
async fn a_list_is_kept_up_to_date() {
    let mut all = Found::with(|limits| {
        limits.results = 7;
        limits.changes = 3;
    })
    .await;
    let inbox = all.role(Role::Inbox).await.to_string();
    let newest = json!([{"property": "receivedAt", "isAscending": false}]);
    let queries = [
        json!({"filter": {"inMailbox": inbox}, "sort": newest}),
        json!({"filter": {"inMailbox": inbox}, "sort": newest, "collapseThreads": true}),
        json!({"filter": {"notKeyword": "$seen"}, "sort": newest}),
        json!({"filter": {"after": "1970-01-01T00:16:50Z"}, "sort": newest}),
        json!({"filter": {"someInThreadHaveKeyword": "$flagged"}}),
        json!({"sort": [{"property": "allInThreadHaveKeyword", "keyword": "$seen"}]}),
        json!({"filter": {"inMailboxOtherThan": [inbox]}, "sort": newest}),
    ];
    let mut there = Vec::new();
    let mut dice: u64 = 42;
    let mut seconds = 0;
    for round in 0..12 {
        let mut before = Vec::new();
        for query in &queries {
            before.push(all.list(query).await);
        }
        for _ in 0..=(round % 5) * 2 {
            dice = dice
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963);
            seconds += 1;
            meddle(&mut all, dice >> 33, &mut there, seconds).await;
        }
        for (query, (ids, state)) in queries.iter().zip(before) {
            let (now, _) = all.list(query).await;
            let mut args = query.clone();
            args["sinceQueryState"] = state.clone();
            args["calculateTotal"] = json!(true);
            let changes = all.setup.call("Email/queryChanges", args.clone()).await;
            assert_eq!(json!(apply(&ids, &changes)), now, "{round} {query}");
            assert_eq!(changes["total"], now.as_array().unwrap().len());
            assert_eq!(changes["oldQueryState"], state);
            // One that only has the beginning, and knows it, doesn't get anything wrong either.
            let ids: Vec<String> = serde_json::from_value(ids).unwrap();
            let first = ids.iter().take(3).cloned().map(Some);
            let mut some: Vec<_> = first.chain(ids.iter().skip(3).map(|_| None)).collect();
            args["upToId"] = json!(ids.get(2));
            let changes = all.setup.call("Email/queryChanges", args).await;
            let removed: Vec<Option<String>> =
                serde_json::from_value(changes["removed"].clone()).unwrap();
            some.retain(|id| id.is_none() || !removed.contains(id));
            for added in changes["added"].as_array().unwrap() {
                let at = usize::try_from(added["index"].as_u64().unwrap()).unwrap();
                some.resize(some.len().max(at), None);
                some.insert(at, added["id"].as_str().map(str::to_owned));
            }
            let now: Vec<String> = serde_json::from_value(now).unwrap();
            for (at, id) in some.iter().enumerate().take(now.len()) {
                assert!(
                    id.as_ref().is_none_or(|id| *id == now[at]),
                    "{round} {query}"
                );
            }
        }
    }
}

#[tokio::test]
async fn what_is_behind_the_last_one_known_is_left_out() {
    let mut all = Found::new().await;
    let mut ids = Vec::new();
    for name in ["a", "b", "c", "d"] {
        ids.push(all.add(name, &[], "", &[]).await);
    }
    let mut args = json!({
        "filter": null,
        "sort": [{"property": "receivedAt", "isAscending": false}],
        "sinceQueryState": all.setup.state().await,
        "upToId": ids[2].to_string(),
    });
    for id in &ids {
        all.setup.desk.mark(*id, &["$seen"]).await;
    }
    args["filter"] = json!({"hasAttachment": false});
    let changes = all.setup.call("Email/queryChanges", args.clone()).await;
    assert_eq!(all.named(&changes["removed"]).split(' ').count(), 2);
    let places = changes["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["index"].clone());
    assert_eq!(places.collect::<Vec<_>>(), [0, 1]);
    // A filter on what may change needs them all.
    args["filter"] = json!({"hasKeyword": "$seen"});
    let changes = all.setup.call("Email/queryChanges", args).await;
    assert_eq!(changes["added"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn changes_to_a_list_may_be_too_many_or_unknown() {
    let mut all = Found::new().await;
    let since = all.setup.state().await;
    all.add("a", &[], "", &[]).await;
    all.add("b", &[], "", &[]).await;
    let args = |max: u32| json!({"sinceQueryState": since, "maxChanges": max});
    all.setup.call("Email/queryChanges", args(2)).await;
    assert_eq!(
        all.setup.fails("Email/queryChanges", args(1)).await,
        "tooManyChanges"
    );
    for (args, error) in [
        (json!({"sinceQueryState": "x"}), "cannotCalculateChanges"),
        (json!({}), "invalidArguments"),
        (
            json!({"sinceQueryState": since, "filter": {"x": 1}}),
            "unsupportedFilter",
        ),
        (
            json!({"sinceQueryState": since, "sort": [{"property": "x"}]}),
            "unsupportedSort",
        ),
    ] {
        assert_eq!(all.setup.fails("Email/queryChanges", args).await, error);
    }
    all.setup.store.forget_changes();
    let error = all.setup.fails("Email/queryChanges", args(2)).await;
    assert_eq!(error, "cannotCalculateChanges");
}

/// RFC 8621 section 5.
#[tokio::test]
async fn a_snippet_shows_where_the_words_are() {
    let mut all = Found::with(|limits| limits.objects_in_get = 4).await;
    let body = format!(
        "{}the foosball <finals> & more {}",
        "x ".repeat(300),
        "y ".repeat(300)
    );
    let a = all
        .add("The Foosball competition", &[], "Nothing", &[])
        .await
        .to_string();
    let b = all.add("Other", &[], &body, &[]).await.to_string();
    let c = all.add("None", &[], "", &[]).await.to_string();
    let args = json!({"filter": {"text": "foosball"}, "emailIds": [a, b, c, "x"]});
    let got = all.setup.call("SearchSnippet/get", args).await;
    assert_eq!(got["notFound"], json!(["x"]));
    let list = got["list"].as_array().unwrap();
    let of = |id: &str| list.iter().find(|s| s["emailId"] == id).unwrap();
    assert_eq!(of(&a)["subject"], "The <mark>Foosball</mark> competition");
    assert_eq!(of(&a)["preview"], NONE);
    assert_eq!(of(&b)["subject"], NONE);
    let preview = of(&b)["preview"].as_str().unwrap();
    assert!(
        preview.contains("the <mark>foosball</mark> &lt;finals&gt; &amp; more"),
        "{preview}"
    );
    assert!(preview.len() <= 255);
    assert_eq!((&of(&c)["subject"], &of(&c)["preview"]), (&NONE, &NONE));
    let args = json!({"filter": {"text": "foosball"}, "emailIds": [a]});
    assert_eq!(
        all.setup.call("SearchSnippet/get", args).await["notFound"],
        NONE
    );
    for (args, error) in [
        (
            json!({"emailIds": ["a", "b", "c", "d", "e"]}),
            "requestTooLarge",
        ),
        (
            json!({"emailIds": [], "filter": {"colour": 1}}),
            "unsupportedFilter",
        ),
        (json!({}), "invalidArguments"),
    ] {
        assert_eq!(all.setup.fails("SearchSnippet/get", args).await, error);
    }
}
