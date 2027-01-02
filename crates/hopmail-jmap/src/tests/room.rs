//! A small request for a small store that could still fill the memory: what it multiplies is counted
//! before it's made.

use hopmail_model::{MailChange, NewMessage, Role};
use serde_json::{Map, Value, json};

use super::{CORE, MAIL, Setup, response};

#[tokio::test]
async fn blobs_in_one_object_are_each_counted() {
    let setup = Setup::with(|limits| limits.answer_size = 30_000).await;
    let object = setup.desk.upload("Subject: a\r\n\r\nb".into()).await;
    let inbox = setup.desk.role(Role::Inbox).await;
    for _ in 0..10 {
        let change = MailChange::AddMessage(NewMessage::new(object, inbox));
        setup.desk.changed_message(change).await;
    }
    let lookup = |n: usize| {
        let ids: Vec<_> = (1..=n).map(|part| format!("{object}-{part}")).collect();
        // A type named twice is looked for once.
        json!({"typeNames": ["Email", "Email"], "ids": ids})
    };
    let few = setup.call("Blob/lookup", lookup(2)).await;
    for n in 0..2 {
        let emails = &few["list"][n]["matchedIds"]["Email"];
        assert_eq!(emails.as_array().unwrap().len(), 10);
    }
    let many = setup.fails("Blob/lookup", lookup(40)).await;
    assert_eq!(many, "requestTooLarge");
}

#[tokio::test]
async fn one_thread_under_many_names_is_counted_each_time() {
    let setup = Setup::with(|limits| limits.answer_size = 50_000).await;
    let email = setup.mail("one").await;
    let thread = setup.desk.message(email).await.thread.to_string();
    let request = |n: usize| {
        let names = (0..n).map(|n| (n.to_string(), json!(thread)));
        let names: Map<_, _> = names.collect();
        let ids: Vec<_> = (0..n).map(|n| format!("#{n}")).collect();
        let args = json!({"accountId": setup.account(), "ids": ids});
        json!({
            "using": [CORE, MAIL], "createdIds": names, "methodCalls": [["Thread/get", args, "0"]],
        })
    };
    let (_, few) = setup.post(&request(2)).await;
    let list = json!({"id": thread, "emailIds": [email.to_string()]});
    let (_, answer) = response(&few["methodResponses"], 0);
    assert_eq!(answer["list"], json!([list, list]));
    let (_, many) = setup.post(&request(100)).await;
    let (_, answer) = response(&many["methodResponses"], 0);
    assert_eq!(answer["type"], "requestTooLarge");
}

/// Such a condition is as long as there are mailboxes.
#[tokio::test]
async fn mailboxes_are_counted_for_each_condition_about_the_others() {
    let setup = Setup::with(|limits| limits.answer_size = 100_000).await;
    let email = setup.mail("one").await.to_string();
    let names: Vec<_> = (0..30).map(|n| n.to_string()).collect();
    let tree: Vec<_> = names.iter().map(|name| (name.as_str(), None)).collect();
    setup.tree(&tree).await;
    let filter = |n| {
        let conditions = vec![json!({"inMailboxOtherThan": []}); n];
        json!({"operator": "AND", "conditions": conditions})
    };
    let args = json!({"filter": filter(1)});
    let found = setup.call("Email/query", args).await;
    assert_eq!(found["ids"], json!([email]));
    let args = json!({"filter": filter(100), "sinceQueryState": "x"});
    let methods = [
        ("Email/query", json!({"filter": filter(100)})),
        ("Email/queryChanges", args),
        (
            "SearchSnippet/get",
            json!({"filter": filter(100), "emailIds": []}),
        ),
    ];
    for (method, args) in methods {
        assert_eq!(
            setup.fails(method, args).await,
            "requestTooLarge",
            "{method}"
        );
    }
}

#[tokio::test]
async fn mailboxes_deep_inside_each_other_are_counted() {
    let setup = Setup::with(|limits| limits.answer_size = 6000).await;
    let tree: Vec<_> = (0..40_usize).map(|n| ("deep", n.checked_sub(1))).collect();
    let ids = setup.tree(&tree).await;
    let inside = json!({"name": "deep"});
    let by = |as_tree: bool| json!({"filter": inside, "sortAsTree": as_tree});
    let found = setup.call("Mailbox/query", by(false)).await;
    assert_eq!(found["ids"].as_array().unwrap().len(), ids.len());
    let failed = setup.fails("Mailbox/query", by(true)).await;
    assert_eq!(failed, "requestTooLarge");
    let roomy = Setup::new().await;
    let ids = roomy.tree(&tree).await;
    let found: Value = roomy.call("Mailbox/query", by(true)).await;
    assert_eq!(found["ids"], json!(ids));
}
