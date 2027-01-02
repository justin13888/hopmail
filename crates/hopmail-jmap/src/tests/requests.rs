//! Requests, references between calls, and the table (RFC 8620 section 3).

use async_trait::async_trait;
use hopmail_model::{Result, Session, State};
use serde_json::{Value, json};

use super::{BLOB, CORE, MAIL, Setup, response};
use crate::{Capability, Changed, DataTypes};

fn problem(kind: &str) -> String {
    format!("urn:ietf:params:jmap:error:{kind}")
}

/// RFC 8620 section 4.1.1.
#[tokio::test]
async fn an_echo_answers_what_it_was_given() {
    let setup = Setup::new().await;
    let call = json!(["Core/echo", {"hello": true, "high": 5}, "b3ff"]);
    assert_eq!(setup.calls(json!([call])).await, json!([call]));
}

#[tokio::test]
async fn a_request_that_is_none_is_refused_as_a_whole() {
    let setup = Setup::new().await;
    for request in [
        json!([]),
        json!({"using": [CORE]}),
        json!({"methodCalls": []}),
        json!({"using": CORE, "methodCalls": []}),
        json!({"using": [CORE], "methodCalls": {}}),
        json!({"using": [CORE], "methodCalls": [["Core/echo", {}]]}),
        json!({"using": [CORE], "methodCalls": [["Core/echo", [], "0"]]}),
        json!({"using": [CORE], "methodCalls": [], "createdIds": {"a": 1}}),
    ] {
        let (status, answer) = setup.post(&request).await;
        assert_eq!(status, 400);
        assert_eq!(answer["type"], problem("notRequest"), "{request}");
        assert_eq!(answer["status"], 400);
    }
    let request = json!({"using": [CORE, "https://example.com/apis/foobar"], "methodCalls": []});
    let (status, answer) = setup.post(&request).await;
    assert_eq!(
        (status, &answer["type"]),
        (400, &json!(problem("unknownCapability")))
    );
    // What a later standard adds to a request is passed over.
    let request = json!({"using": [CORE], "methodCalls": [], "later": 1});
    assert_eq!(setup.post(&request).await.0, 200);
}

#[tokio::test]
async fn what_is_no_json_for_jmap_is_refused() {
    let setup = Setup::new().await;
    let whole = json!({"using": [CORE], "methodCalls": []}).to_string();
    for (kind, body) in [
        ("text/plain", whole.as_str()),
        ("application/json", "{"),
        (
            "application/json",
            r#"{"using":[],"using":[],"methodCalls":[]}"#,
        ),
        (
            "application/json",
            r#"{"using":[],"methodCalls":[["Core/echo",{"n":9007199254740992},"0"]]}"#,
        ),
    ] {
        let client = setup.connect();
        let sent = client.post("/jmap/api/").body(kind, body.to_owned());
        let answer = sent.header("authorization", &setup.password()).send().await;
        assert_eq!(answer.status().as_u16(), 400, "{body}");
        assert_eq!(answer.json::<Value>()["type"], problem("notJSON"));
    }
}

#[tokio::test]
async fn a_request_may_have_as_many_calls_as_published() {
    let setup = Setup::with(|limits| limits.calls = 3).await;
    let calls = |n| vec![json!(["Core/echo", {}, "0"]); n];
    let request = |n| json!({"using": [CORE], "methodCalls": calls(n)});
    assert_eq!(setup.post(&request(3)).await.0, 200);
    let (status, answer) = setup.post(&request(4)).await;
    assert_eq!(status, 400);
    assert_eq!(answer["type"], problem("limit"));
    assert_eq!(answer["limit"], "maxCallsInRequest");
}

#[tokio::test]
async fn a_request_may_be_as_large_as_published() {
    let request = json!({"using": [CORE], "methodCalls": []});
    let size = request.to_string().len() as u64;
    let exact = Setup::with(|limits| limits.request_size = size).await;
    assert_eq!(exact.post(&request).await.0, 200);
    let small = Setup::with(|limits| limits.request_size = size - 1).await;
    let (status, answer) = small.post(&request).await;
    assert_eq!((status, &answer["limit"]), (400, &json!("maxSizeRequest")));
}

#[tokio::test]
async fn calls_go_on_after_one_that_fails() {
    let setup = Setup::new().await;
    let all = setup
        .calls(json!([
            ["Nothing/get", {}, "1"],
            ["Blob/get", {"ids": 7}, "2"],
            ["Blob/get", {"accountId": "a", "ids": []}, "3"],
            ["Blob/copy", {"blobIds": []}, "4"],
            ["Core/echo", {}, "5"],
        ]))
        .await;
    let errors = [
        "unknownMethod",
        "invalidArguments",
        "accountNotFound",
        "invalidArguments",
    ];
    for (n, error) in errors.into_iter().enumerate() {
        assert_eq!(response(&all, n).0, "error");
        assert_eq!(response(&all, n).1["type"], error, "{n}");
    }
    assert_eq!(all[4], json!(["Core/echo", {}, "5"]));
}

#[tokio::test]
async fn a_method_needs_its_capability_used() {
    let setup = Setup::new().await;
    let calls = json!([["Blob/get", {"ids": []}, "0"]]);
    let request = json!({"using": [CORE, MAIL], "methodCalls": calls});
    let (_, answer) = setup.post(&request).await;
    assert_eq!(answer["methodResponses"][0][1]["type"], "unknownMethod");
    let request = json!({"using": [BLOB], "methodCalls": calls});
    let (_, answer) = setup.post(&request).await;
    assert_eq!(answer["methodResponses"][0][0], "Blob/get");
}

#[tokio::test]
async fn an_argument_can_come_from_an_earlier_answer() {
    let setup = Setup::new().await;
    let reference = |of, name, path| json!({"resultOf": of, "name": name, "path": path});
    let all = setup
        .calls(json!([
            ["Core/echo", {"list": [{"id": "a"}, {"id": "b"}]}, "0"],
            ["Core/echo", {"#ids": reference("0", "Core/echo", "/list/*/id")}, "1"],
            ["Core/echo", {"#ids": reference("9", "Core/echo", "/list")}, "2"],
            ["Core/echo", {"#ids": reference("0", "Blob/get", "/list")}, "3"],
            ["Core/echo", {"#ids": reference("0", "Core/echo", "/nothing")}, "4"],
            ["Core/echo", {"#ids": "0"}, "5"],
            ["Core/echo", {"ids": [], "#ids": reference("0", "Core/echo", "/list")}, "6"],
        ]))
        .await;
    assert_eq!(all[1], json!(["Core/echo", {"ids": ["a", "b"]}, "1"]));
    for n in 2..=5 {
        assert_eq!(response(&all, n).1["type"], "invalidResultReference", "{n}");
    }
    assert_eq!(response(&all, 6).1["type"], "invalidArguments");
}

/// Each call doubles what the one before had, so without a limit a small request would fill the
/// memory.
#[tokio::test]
async fn references_cannot_multiply_without_end() {
    let setup = Setup::with(|limits| limits.answer_size = 100_000).await;
    let mut calls = vec![json!(["Core/echo", {"a": "x".repeat(1000), "b": ""}, "0"])];
    for n in 1..30 {
        let all = json!({"resultOf": (n - 1).to_string(), "name": "Core/echo", "path": ""});
        calls.push(json!(["Core/echo", {"#a": all, "#b": all}, n.to_string()]));
    }
    let all = setup.calls(json!(calls)).await;
    assert!(all.to_string().len() < 300_000);
    let mut errors = (0..30).map(|n| &response(&all, n).1["type"]);
    assert!(errors.any(|kind| kind == "requestTooLarge"));
}

/// The smallest object takes as much memory as hundreds of letters, and is counted so.
#[tokio::test]
async fn small_objects_are_not_small() {
    let objects = vec![json!({"a": 1}); 100];
    let of = json!({"resultOf": "0", "name": "Core/echo", "path": "/list/*"});
    let calls = json!([
        ["Core/echo", {"list": objects}, "0"],
        ["Core/echo", {"#a": of, "#b": of}, "1"],
    ]);
    let setup = Setup::with(|limits| limits.answer_size = 150_000).await;
    let all = setup.calls(calls.clone()).await;
    assert!(all.to_string().len() < 2000);
    assert_eq!(response(&all, 0).0, "Core/echo");
    assert_eq!(response(&all, 1).1["type"], "requestTooLarge");
    let setup = Setup::with(|limits| limits.answer_size = 500_000).await;
    let all = setup.calls(calls).await;
    assert_eq!(response(&all, 1).1["b"], json!(objects));

    let small = Setup::with(|limits| limits.request_size = 10_000).await;
    let request = |n| {
        let objects = vec![json!({"a": 1}); n];
        json!({"using": [CORE], "methodCalls": [["Core/echo", {"l": objects}, "0"]]})
    };
    assert_eq!(small.post(&request(150)).await.0, 200);
    let heavy = request(500);
    assert!(heavy.to_string().len() < 10_000);
    let (status, answer) = small.post(&heavy).await;
    assert_eq!((status, &answer["limit"]), (400, &json!("maxSizeRequest")));
    assert_eq!(answer["type"], problem("limit"));
}

#[tokio::test]
async fn ids_made_are_told_if_asked_for() {
    let setup = Setup::new().await;
    let upload = |creation: &str| {
        let text = json!({"data": [{"data:asText": "hi"}]});
        json!([["Blob/upload", {"create": {creation: text}}, "0"]])
    };
    let request = json!({
        "using": [BLOB],
        "methodCalls": upload("new"),
        "createdIds": {"old": "abc"},
    });
    let (_, answer) = setup.post(&request).await;
    assert_eq!(answer["createdIds"]["old"], "abc");
    let id = &answer["methodResponses"][0][1]["created"]["new"]["id"];
    assert_eq!(&answer["createdIds"]["new"], id);
    let request = json!({"using": [BLOB], "methodCalls": upload("new")});
    assert_eq!(setup.post(&request).await.1.get("createdIds"), None);
}

struct Notes;

#[async_trait]
impl DataTypes for Notes {
    fn pushed(&self) -> &'static [&'static str] {
        &["Note"]
    }

    async fn changed(&self, session: &dyn Session, _: State) -> Result<Changed> {
        Ok(Changed {
            state: session.state().await?,
            types: vec!["Note"],
        })
    }

    fn with_blobs(&self) -> &'static [&'static str] {
        &["Note"]
    }
}

/// What calendars, contacts and submission will do.
#[tokio::test]
async fn another_capability_adds_itself() {
    const NOTES: &str = "https://example.com/notes";
    let notes = Capability::new(NOTES, json!({"maxNotes": 7}), json!({}))
        .method("Note/count", |call, mut args| {
            Box::pin(async move {
                call.account(&mut args)?;
                args.finish()?;
                let mut next = serde_json::Map::new();
                next.insert("counted".into(), json!(true));
                call.then("Note/told", next);
                Ok(serde_json::Map::new())
            })
        })
        .method("Note/told", |_, args| Box::pin(async { Ok(args.all()) }))
        .types(Notes);
    let mut setup = Setup::new().await;
    setup.jmap = setup.jmap.clone().with(notes);

    let client = setup.connect();
    let session = client.get("/.well-known/jmap");
    let session = session
        .header("authorization", &setup.password())
        .send()
        .await;
    let session: Value = session.json();
    assert_eq!(session["capabilities"][NOTES]["maxNotes"], 7);
    assert_eq!(session["primaryAccounts"][NOTES], setup.account());
    let account = &session["accounts"][setup.account()]["accountCapabilities"];
    let types = account[BLOB]["supportedTypeNames"].as_array().unwrap();
    assert!(types.contains(&json!("Note")) && types.contains(&json!("Email")));

    let request = json!({
        "using": [NOTES, BLOB],
        "methodCalls": [
            ["Note/count", {"accountId": setup.account()}, "0"],
            ["Blob/lookup", {"typeNames": ["Note"], "ids": []}, "1"],
            ["Blob/lookup", {"typeNames": ["Email"], "ids": []}, "2"],
        ],
    });
    let (_, answer) = setup.post(&request).await;
    let all = &answer["methodResponses"];
    assert_eq!(all[0], json!(["Note/count", {}, "0"]));
    assert_eq!(all[1], json!(["Note/told", {"counted": true}, "0"]));
    assert_eq!(all[2][0], "Blob/lookup");
    // Mail isn't used by this request.
    assert_eq!(all[3][1]["type"], "unknownDataType");
}
