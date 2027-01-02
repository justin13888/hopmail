//! Blobs (RFC 9404), with its examples, and `Blob/copy`.

use hopmail_model::Role;
use serde_json::json;

use super::{Setup, response};

const FOX: &str = "The quick brown fox jumped over the lazy dog.";

/// RFC 9404 section 4.1.1.
#[tokio::test]
async fn a_blob_is_uploaded_in_a_request() {
    let setup = Setup::new().await;
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABAQMAAAAl21bKAAAAA1BMVEX/AAAZ4gk3AAAAAXRSTlN/gFy0yw\
        AAAApJREFU\
        eJxjYgAAAAYAAzY3fKgAAAAASUVORK5CYII=";
    let create = json!({"1": {"data": [{"data:asBase64": png}], "type": "image/png"}});
    let answer = setup.call("Blob/upload", json!({"create": create})).await;
    assert_eq!(answer["created"]["1"]["type"], "image/png");
    assert_eq!(answer["created"]["1"]["size"], 95);
    assert_eq!(answer["notCreated"], json!(null));
}

/// RFC 9404 section 4.1.2.
#[tokio::test]
async fn a_blob_is_made_from_pieces_of_others() {
    let setup = Setup::new().await;
    let pieces = json!([
        {"data:asText": "How"},
        {"blobId": "#b4", "length": 7, "offset": 3},
        {"data:asText": "was t"},
        {"blobId": "#b4", "length": 1, "offset": 1},
        {"data:asBase64": "YXQ/"},
    ]);
    let all = setup
        .calls(json!([
            ["Blob/upload", {"create": {"b4": {"data": [{"data:asText": FOX}]}}}, "S4"],
            ["Blob/upload", {"create": {"cat": {"data": pieces}}}, "CAT"],
            ["Blob/get", {"properties": ["data:asText", "size"], "ids": ["#cat"]}, "G4"],
        ]))
        .await;
    let made = &response(&all, 1).1["created"]["cat"];
    assert_eq!(made["type"], "application/octet-stream");
    let id = &made["id"];
    let got = json!({"id": id, "data:asText": "How quick was that?", "size": 19});
    assert_eq!(response(&all, 2).1["list"], json!([got]));
}

#[tokio::test]
async fn a_source_that_is_not_valid_makes_no_blob() {
    let setup = Setup::new().await;
    for (source, error) in [
        (json!({"data:asBase64": "YXQ"}), "invalidProperties"),
        (json!({"data:asBase64": "YX\n"}), "invalidProperties"),
        (json!({"data:asText": 7}), "invalidProperties"),
        (json!({}), "invalidProperties"),
        (
            json!({"data:asText": "a", "data:asBase64": ""}),
            "invalidProperties",
        ),
        (
            json!({"data:asText": "a", "offset": 1}),
            "invalidProperties",
        ),
        (json!({"data:asText": "a", "later": 1}), "invalidProperties"),
        (
            json!({"blobId": "#fox", "offset": 45, "length": 1}),
            "invalidProperties",
        ),
        (json!({"blobId": "#fox", "offset": 46}), "invalidProperties"),
        (json!({"blobId": "#fox", "length": -1}), "invalidProperties"),
        (json!({"blobId": "#nothing"}), "blobNotFound"),
        (json!({"blobId": "nothing"}), "blobNotFound"),
    ] {
        let all = setup
            .calls(json!([
                ["Blob/upload", {"create": {"fox": {"data": [{"data:asText": FOX}]}}}, "0"],
                ["Blob/upload", {"create": {"bad": {"data": [source]}, "good": {"data": []}}}, "1"],
            ]))
            .await;
        let answer = response(&all, 1).1;
        assert_eq!(answer["notCreated"]["bad"]["type"], error, "{source}");
        assert_eq!(answer["created"]["good"]["size"], 0);
    }
}

#[tokio::test]
async fn a_blob_may_be_as_large_as_published() {
    let setup = Setup::with(|limits| limits.upload_size = 4).await;
    let of = |n: usize| json!({"data": vec![json!({"data:asText": "ab"}); n]});
    let create = json!({"fits": of(2), "not": of(3)});
    let answer = setup.call("Blob/upload", json!({"create": create})).await;
    assert_eq!(answer["created"]["fits"]["size"], 4);
    assert_eq!(answer["notCreated"]["not"]["type"], "tooLarge");

    let many = |n| json!({"data": vec![json!({"data:asText": ""}); n]});
    let create = json!({"fits": many(100), "not": many(101)});
    let answer = setup.call("Blob/upload", json!({"create": create})).await;
    assert!(answer["created"]["fits"].is_object());
    assert_eq!(answer["notCreated"]["not"]["type"], "invalidProperties");
}

/// RFC 9404 section 4.2.1. We have no `digest:sha`.
#[tokio::test]
async fn a_part_of_a_blob_is_given_with_its_digest() {
    let setup = Setup::new().await;
    let id = setup.desk.upload(FOX.into()).await.to_string();
    let wanted = json!(["data:asText", "digest:sha-256", "size"]);
    let all = json!({"ids": [id, "not-a-blob"], "properties": wanted});
    let answer = setup.call("Blob/get", all).await;
    assert_eq!(answer["list"][0]["data:asText"], FOX);
    assert_eq!(answer["notFound"], json!(["not-a-blob"]));
    let some = json!({"ids": [id], "properties": wanted, "offset": 4, "length": 9});
    let answer = setup.call("Blob/get", some).await;
    let got = json!({
        "id": id,
        "data:asText": "quick bro",
        "digest:sha-256": "gdg9INW7lwHK6OQ9u0dwDz2ZY/gubi0En0xlFpKt0OA=",
        "size": 45,
    });
    assert_eq!(answer["list"], json!([got]));
}

/// RFC 9404 section 4.2.2.
#[tokio::test]
async fn a_blob_says_what_is_wrong_with_its_text_or_range() {
    let setup = Setup::new().await;
    let b1 = b"The quick brown fox jumped over the \x81\x81 dog.".to_vec();
    let b1 = setup.desk.upload(b1).await.to_string();
    let b2 = setup.desk.upload("hello world".into()).await.to_string();
    let whole = "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wZWQgb3ZlciB0aGUggYEgZG9nLg==";
    for (args, first, second) in [
        (
            json!({}),
            json!({"isEncodingProblem": true, "data:asBase64": whole, "size": 43}),
            json!({"data:asText": "hello world", "size": 11}),
        ),
        (
            json!({"properties": ["data:asText", "size"]}),
            json!({"isEncodingProblem": true, "data:asText": null, "size": 43}),
            json!({"data:asText": "hello world", "size": 11}),
        ),
        (
            json!({"properties": ["data:asBase64", "size"]}),
            json!({"data:asBase64": whole, "size": 43}),
            json!({"data:asBase64": "aGVsbG8gd29ybGQ=", "size": 11}),
        ),
        (
            json!({"offset": 0, "length": 5}),
            json!({"data:asText": "The q", "size": 43}),
            json!({"data:asText": "hello", "size": 11}),
        ),
        (
            json!({"offset": 20, "length": 100}),
            json!({
                "isTruncated": true,
                "isEncodingProblem": true,
                "data:asBase64": "anVtcGVkIG92ZXIgdGhlIIGBIGRvZy4=",
                "size": 43,
            }),
            json!({"isTruncated": true, "data:asText": "", "size": 11}),
        ),
    ] {
        let mut args = args;
        args["ids"] = json!([b1, b2]);
        let (mut first, mut second) = (first, second);
        first["id"] = json!(b1);
        second["id"] = json!(b2);
        let answer = setup.call("Blob/get", args).await;
        assert_eq!(answer["list"], json!([first, second]));
    }
}

#[tokio::test]
async fn what_a_blob_hasnt_got_cannot_be_asked_for() {
    let setup = Setup::new().await;
    for args in [
        json!({}),
        json!({"ids": [], "properties": ["digest:md5"]}),
        json!({"ids": [], "properties": ["name"]}),
        json!({"ids": [], "offset": -1}),
        json!({"ids": [], "what": 1}),
    ] {
        assert_eq!(setup.fails("Blob/get", args).await, "invalidArguments");
    }
}

#[tokio::test]
async fn answers_hold_only_so_much() {
    let setup = Setup::with(|limits| limits.answer_size = 5000).await;
    let id = setup.desk.upload(vec![b'a'; 3000]).await.to_string();
    let get = json!(["Blob/get", {"ids": [id]}, "0"]);
    let all = setup.calls(json!([get, get])).await;
    assert_eq!(response(&all, 0).0, "Blob/get");
    assert_eq!(response(&all, 1).1["type"], "requestTooLarge");
    // Both ways to write it count.
    let properties = ["data:asText", "data:asBase64"];
    let args = json!({"ids": [id], "properties": properties});
    assert_eq!(setup.fails("Blob/get", args).await, "requestTooLarge");
}

/// RFC 9404 section 4.3.
#[tokio::test]
async fn a_blob_is_looked_up_in_what_has_it() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let id = setup.mail("one").await;
    let message = setup.desk.message(id).await;
    let unused = setup.desk.upload("hi".into()).await.to_string();
    let names = ["Mailbox", "Thread", "Email"];
    let ids = json!([message.object.to_string(), unused, "not-a-blob"]);
    let args = json!({"typeNames": names, "ids": ids});
    let answer = setup.call("Blob/lookup", args).await;
    let of = json!({
        "Mailbox": [inbox.to_string()],
        "Thread": [message.thread.to_string()],
        "Email": [id.to_string()],
    });
    let none = json!({"Mailbox": [], "Thread": [], "Email": []});
    let list = json!([{"id": ids[0], "matchedIds": of}, {"id": unused, "matchedIds": none}]);
    assert_eq!(answer["list"], list);
    assert_eq!(answer["notFound"], json!(["not-a-blob"]));
    let args = json!({"typeNames": ["Foo"], "ids": []});
    assert_eq!(setup.fails("Blob/lookup", args).await, "unknownDataType");
}

#[tokio::test]
async fn blobs_are_copied_between_accounts_one_can_use() {
    let setup = Setup::new().await;
    let id = setup.desk.upload("hi".into()).await.to_string();
    let args = json!({"fromAccountId": setup.account(), "blobIds": [id, "nothing"]});
    let answer = setup.call("Blob/copy", args).await;
    assert_eq!(answer["copied"], json!({&id: id}));
    assert_eq!(answer["notCopied"]["nothing"]["type"], "notFound");
    let args = json!({"fromAccountId": "another", "blobIds": [id]});
    assert_eq!(setup.fails("Blob/copy", args).await, "fromAccountNotFound");
    let args = json!({"fromAccountId": setup.account(), "accountId": "another", "blobIds": [id]});
    assert_eq!(setup.fails("Blob/copy", args).await, "accountNotFound");
}

#[tokio::test]
async fn only_so_many_records_are_asked_for_at_once() {
    let limits = |limits: &mut crate::Limits| {
        limits.objects_in_get = 2;
        limits.objects_in_set = 2;
    };
    let setup = Setup::with(limits).await;
    let ids = |n: usize| (0..n).map(|n| n.to_string()).collect::<Vec<_>>();
    setup.call("Blob/get", json!({"ids": ids(2)})).await;
    // The same id three times is one.
    setup
        .call("Blob/get", json!({"ids": ["a", "a", "a"]}))
        .await;
    assert_eq!(
        setup.fails("Blob/get", json!({"ids": ids(3)})).await,
        "requestTooLarge"
    );
    let lookup = |n| json!({"typeNames": [], "ids": ids(n)});
    setup.call("Blob/lookup", lookup(2)).await;
    assert_eq!(
        setup.fails("Blob/lookup", lookup(3)).await,
        "requestTooLarge"
    );
    let copy = |n| json!({"fromAccountId": setup.account(), "blobIds": ids(n)});
    setup.call("Blob/copy", copy(2)).await;
    assert_eq!(setup.fails("Blob/copy", copy(3)).await, "requestTooLarge");
    let create = |n| {
        let all = ids(n).into_iter().map(|id| (id, json!({"data": []})));
        json!({"create": all.collect::<serde_json::Map<_, _>>()})
    };
    setup.call("Blob/upload", create(2)).await;
    assert_eq!(
        setup.fails("Blob/upload", create(3)).await,
        "requestTooLarge"
    );
}
