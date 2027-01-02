//! `changes` for every type (RFC 8620 section 5.2), and threads.

use std::collections::BTreeMap;

use hopmail_model::{MailChange, MailboxId, MessageId, MessageUpdate, Role, SetChange};
use serde_json::{Value, json};

use super::Setup;
use crate::DataTypes as _;
use crate::mail::MailTypes;

fn texts(value: &Value) -> Vec<String> {
    serde_json::from_value(value.clone()).unwrap()
}

/// What a client that follows `changes` in pages of `max` ends up with: each id and whether it's
/// new, changed or gone. It checks each page on the way.
async fn follow(setup: &Setup, method: &str, since: &str, max: usize) -> BTreeMap<String, char> {
    let mut all = BTreeMap::new();
    let mut since = since.to_owned();
    for _ in 0..1000 {
        let args = json!({"sinceState": since, "maxChanges": max});
        let page = setup.call(method, args).await;
        assert_eq!(page["oldState"], since);
        let lists = ["created", "updated", "destroyed"].map(|name| texts(&page[name]));
        assert!(lists.iter().map(Vec::len).sum::<usize>() <= max);
        for (list, fate) in lists.iter().zip(['c', 'u', 'd']) {
            for id in list {
                match (all.get(id), fate) {
                    (Some('c'), 'u') => {}
                    (Some('c'), 'd') => {
                        all.remove(id);
                    }
                    _ => {
                        all.insert(id.clone(), fate);
                    }
                }
            }
        }
        since = page["newState"].as_str().unwrap().to_owned();
        if page["hasMoreChanges"] == false {
            assert_eq!(since, setup.state().await);
            return all;
        }
    }
    panic!("it never ends");
}

/// Marks a message deleted as IMAP does, or takes the mark away.
fn marked(id: MessageId, mailbox: MailboxId, deleted: bool) -> MailChange {
    let mut update = MessageUpdate::new(id);
    update.deleted = Some((mailbox, deleted));
    MailChange::UpdateMessage(update)
}

async fn remove(setup: &Setup, id: MessageId) {
    let change = MailChange::RemoveMessage {
        message: id,
        unchanged_since: None,
    };
    setup.desk.change(change).await.unwrap();
}

#[tokio::test]
async fn changes_go_over_as_many_pages_as_it_takes() {
    let setup = Setup::new().await;
    let (kept, gone) = (setup.mail("kept").await, setup.mail("gone").await);
    let moved = setup.mail("moved").await;
    let since = setup.state().await;
    let mut all = BTreeMap::new();
    let work = setup.desk.make_mailbox("Work").await;
    for n in 0..5 {
        all.insert(setup.mail(&format!("new {n}")).await.to_string(), 'c');
    }
    let brief = setup.mail("brief").await;
    setup.desk.mark(kept, &["$seen"]).await;
    let mut update = MessageUpdate::new(moved);
    update.mailboxes = SetChange::Replace([work].into());
    setup
        .desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    remove(&setup, gone).await;
    remove(&setup, brief).await;
    all.extend([
        (kept.to_string(), 'u'),
        (moved.to_string(), 'u'),
        (gone.to_string(), 'd'),
    ]);
    for max in [1, 2, 3, 100] {
        let mut told = follow(&setup, "Email/changes", &since, max).await;
        // One that came and went may be told as gone, or not at all.
        told.remove(&brief.to_string());
        assert_eq!(told, all, "{max}");
    }
    let threads = follow(&setup, "Thread/changes", &since, 2).await;
    assert_eq!(threads.values().filter(|f| **f == 'c').count(), 5);
    assert_eq!(threads.values().filter(|f| **f == 'd').count(), 1);
    let mailboxes = follow(&setup, "Mailbox/changes", &since, 1).await;
    let inbox = setup.desk.role(Role::Inbox).await;
    assert_eq!(
        mailboxes,
        [(work.to_string(), 'c'), (inbox.to_string(), 'u')].into()
    );
}

/// One commit may have more changes than a client takes.
#[tokio::test]
async fn a_page_may_end_within_a_commit() {
    let setup = Setup::new().await;
    let since = setup.state().await;
    let create = (0..7).map(|n| (format!("c{n}"), json!({"name": format!("M{n}")})));
    let create = create.collect::<serde_json::Map<_, _>>();
    setup.call("Mailbox/set", json!({"create": create})).await;
    for max in [1, 3, 6, 7, 8] {
        let told = follow(&setup, "Mailbox/changes", &since, max).await;
        assert_eq!(told.len(), 7, "{max}");
    }
    // The state in between holds for the other types, and for nothing once more has happened
    // that it can't tell apart.
    let page = setup.call(
        "Mailbox/changes",
        json!({"sinceState": since, "maxChanges": 3}),
    );
    let between = page.await["newState"].as_str().unwrap().to_owned();
    assert!(between.starts_with(&since));
    let args = json!({"sinceState": between});
    assert_eq!(
        setup.call("Mailbox/changes", args).await["created"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    for bad in [
        format!("{between}0x"),
        format!("{since}-999999-1"),
        format!("{since}-1"),
    ] {
        let error = setup
            .fails("Mailbox/changes", json!({"sinceState": bad}))
            .await;
        assert_eq!(error, "cannotCalculateChanges", "{bad}");
    }
}

#[tokio::test]
async fn changes_that_are_not_known_are_not_made_up() {
    let setup = Setup::new().await;
    let since = setup.state().await;
    setup.mail("one").await;
    for method in ["Email/changes", "Thread/changes", "Mailbox/changes"] {
        let args = json!({"sinceState": since});
        let page = setup.call(method, args.clone()).await;
        assert_eq!(page["hasMoreChanges"], false);
        assert_eq!(page["accountId"], setup.account());
        let now = json!({"sinceState": page["newState"]});
        let none = setup.call(method, now).await;
        assert_eq!(
            (&none["created"], &none["newState"]),
            (&json!([]), &page["newState"])
        );
        for (args, error) in [
            (json!({"sinceState": "x"}), "cannotCalculateChanges"),
            (
                json!({"sinceState": format!("{since}9")}),
                "cannotCalculateChanges",
            ),
            (json!({}), "invalidArguments"),
            (
                json!({"sinceState": since, "maxChanges": 0}),
                "invalidArguments",
            ),
            (
                json!({"sinceState": since, "maxChanges": "1"}),
                "invalidArguments",
            ),
            (
                json!({"sinceState": since, "accountId": "x"}),
                "accountNotFound",
            ),
        ] {
            assert_eq!(setup.fails(method, args.clone()).await, error, "{args}");
        }
    }
    setup.store.forget_changes();
    let error = setup
        .fails("Email/changes", json!({"sinceState": since}))
        .await;
    assert_eq!(error, "cannotCalculateChanges");
}

#[tokio::test]
async fn a_page_has_no_more_changes_than_the_server_allows() {
    let setup = Setup::with(|limits| limits.changes = 2).await;
    let since = setup.state().await;
    for n in 0..3 {
        setup.mail(&n.to_string()).await;
    }
    let args = json!({"sinceState": since, "maxChanges": 50});
    let page = setup.call("Email/changes", args).await;
    assert_eq!(page["created"].as_array().unwrap().len(), 2);
    assert_eq!(page["hasMoreChanges"], true);
}

/// Delivers a message and an answer to it, and gives both and their thread.
async fn talk(setup: &Setup) -> ([MessageId; 2], String) {
    let from = "From: Bob <bob@example.net>";
    let first = ["Message-ID: <1@x>", from, "Subject: Lunch"];
    let first = setup.desk.deliver(&first, "Now?").await;
    let second = [
        "Message-ID: <2@x>",
        "In-Reply-To: <1@x>",
        from,
        "Subject: Re: Lunch",
    ];
    let second = setup.desk.deliver(&second, "Yes").await;
    let thread = setup.desk.message(first).await.thread;
    assert_eq!(setup.desk.message(second).await.thread, thread);
    ([first, second], thread.to_string())
}

/// RFC 8621 section 3.1.
#[tokio::test]
async fn a_thread_has_its_emails_from_the_oldest() {
    let setup = Setup::new().await;
    let (emails, thread) = talk(&setup).await;
    let received = setup.desk.mail().messages(&emails).await.unwrap();
    let mut emails: Vec<_> = received
        .iter()
        .flatten()
        .map(|m| (m.received, m.id))
        .collect();
    emails.sort_unstable();
    let emails: Vec<_> = emails.iter().map(|(_, id)| id.to_string()).collect();
    let other = setup.mail("other").await;
    let other = setup.desk.message(other).await.thread.to_string();
    let got = setup
        .call("Thread/get", json!({"ids": [thread, "x", thread]}))
        .await;
    assert_eq!(got["list"], json!([{"id": thread, "emailIds": emails}]));
    assert_eq!(got["notFound"], json!(["x"]));
    assert_eq!(got["state"], setup.state().await);
    let got = setup.call("Thread/get", json!({"properties": []})).await;
    let mut all: Vec<_> = got["list"].as_array().unwrap().clone();
    all.sort_by_key(Value::to_string);
    let mut expected = vec![json!({"id": thread}), json!({"id": other})];
    expected.sort_by_key(Value::to_string);
    assert_eq!(all, expected);
    let args = json!({"properties": ["subject"]});
    assert_eq!(setup.fails("Thread/get", args).await, "invalidArguments");
}

#[tokio::test]
async fn all_threads_are_given_only_if_they_are_few() {
    let setup = Setup::with(|limits| limits.objects_in_get = 2).await;
    setup.mail("one").await;
    setup.mail("two").await;
    let got = setup.call("Thread/get", json!({})).await;
    assert_eq!(got["list"].as_array().unwrap().len(), 2);
    setup.mail("three").await;
    assert_eq!(
        setup.fails("Thread/get", json!({})).await,
        "requestTooLarge"
    );
}

/// A message that IMAP marks deleted is gone as far as JMAP can see.
#[tokio::test]
async fn what_imap_marks_deleted_is_gone() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let (emails, thread) = talk(&setup).await;
    let hide = async |id: MessageId| {
        let since = setup.state().await;
        setup.desk.changed_message(marked(id, inbox, true)).await;
        since
    };
    let since = hide(emails[0]).await;
    let args = json!({"sinceState": since});
    let changes = setup.call("Email/changes", args.clone()).await;
    assert_eq!(changes["destroyed"], json!([emails[0].to_string()]));
    let changes = setup.call("Thread/changes", args).await;
    assert_eq!(changes["updated"], json!([thread]));
    let got = setup.call("Thread/get", json!({"ids": [thread]})).await;
    assert_eq!(got["list"][0]["emailIds"], json!([emails[1].to_string()]));
    let since = hide(emails[1]).await;
    let changes = setup
        .call("Thread/changes", json!({"sinceState": since}))
        .await;
    assert_eq!(changes["destroyed"], json!([thread]));
    let got = setup.call("Thread/get", json!({"ids": [thread]})).await;
    assert_eq!(got["notFound"], json!([thread]));
    // And it's back once the mark is taken away.
    for id in emails {
        let since = setup.state().await;
        setup.desk.changed_message(marked(id, inbox, false)).await;
        let args = json!({"sinceState": since});
        let changes = setup.call("Email/changes", args.clone()).await;
        assert_eq!(changes["updated"], json!([id.to_string()]));
        let changes = setup.call("Thread/changes", args).await;
        assert_eq!(changes["updated"], json!([thread]));
        let since = since.parse().unwrap();
        let types = MailTypes.changed(&*setup.desk.session, since).await;
        assert!(types.unwrap().types.contains(&"Thread"));
    }
    let got = setup.call("Thread/get", json!({"ids": [thread]})).await;
    assert_eq!(got["list"][0]["emailIds"].as_array().unwrap().len(), 2);
}

/// Each thread is told once, though what there is to see has changed between two pages.
#[tokio::test]
async fn the_rest_of_a_commit_is_told_whatever_comes_between() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let mut threads = Vec::new();
    for n in 0..4 {
        let id = setup.mail(&n.to_string()).await;
        threads.push((id, setup.desk.message(id).await.thread.to_string()));
    }
    let ids = || threads.iter().map(|(id, _)| *id);
    // Whichever is told first, it's shown again, or gone for good, before the next page.
    for gone in [false, true] {
        let since = setup.state().await;
        let hide = ids().map(|id| marked(id, inbox, true));
        setup.desk.write(hide.collect()).await;
        let args = json!({"sinceState": since, "maxChanges": 1});
        let mut page = setup.call("Thread/changes", args).await;
        let mut told = texts(&page["destroyed"]);
        assert_eq!(told.len(), 1);
        let (id, _) = threads.iter().find(|(_, t)| *t == told[0]).unwrap();
        if gone {
            remove(&setup, *id).await;
        } else {
            setup.desk.changed_message(marked(*id, inbox, false)).await;
        }
        while page["hasMoreChanges"] == true {
            let args = json!({"sinceState": page["newState"]});
            page = setup.call("Thread/changes", args).await;
            told.extend(texts(&page["destroyed"]));
        }
        told.sort();
        told.dedup();
        assert_eq!(told.len(), 4);
        let show = ids().map(|id| marked(id, inbox, false));
        setup.desk.write(show.collect()).await;
    }
}
