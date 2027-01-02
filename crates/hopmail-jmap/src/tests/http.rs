//! The session, signing in, files, and what may run at once.

use std::sync::Arc;
use std::time::Duration;

use futures_util::stream;
use hopmail_model::contract::person;
use hopmail_model::{AccountId, Accounts as _, NewAppPassword, Protocol, SignIn};
use kynos::http::StatusCode;
use kynos::test::{TestClient, TestResponse};
use serde_json::{Value, json};

use super::{BLOB, CORE, MAIL, Setup, basic};
use crate::http::Connection;
use crate::{Jmap, Limits};

pub(super) async fn get(setup: &Setup, path: &str) -> TestResponse {
    let client = setup.connect();
    let sent = client.get(path).header("authorization", &setup.password());
    sent.send().await
}

async fn upload(setup: &Setup, account: &str, kind: &str, bytes: &[u8]) -> TestResponse {
    let client = setup.connect();
    let sent = client.post(&format!("/jmap/upload/{account}/"));
    let sent = sent.header("authorization", &setup.password());
    sent.body(kind, bytes.to_vec()).send().await
}

fn says<'r>(response: &'r TestResponse, name: &str) -> &'r str {
    response.header(name).unwrap_or_default()
}

/// RFC 8620 section 2.
#[tokio::test]
async fn the_session_says_what_there_is() {
    let setup = Setup::new().await;
    let response = get(&setup, "/.well-known/jmap").await;
    assert_eq!(response.status(), StatusCode::OK);
    let cached = says(&response, "cache-control");
    assert_eq!(cached, "no-cache, no-store, must-revalidate");
    let session: Value = response.json();
    let id = setup.account();
    assert_eq!(session["username"], "ada@example.org");
    assert_eq!(session["capabilities"][CORE]["maxSizeUpload"], 1 << 20);
    for name in [
        "maxConcurrentUpload",
        "maxSizeRequest",
        "maxConcurrentRequests",
        "maxCallsInRequest",
        "maxObjectsInGet",
        "maxObjectsInSet",
    ] {
        assert!(
            session["capabilities"][CORE][name].as_u64() > Some(0),
            "{name}"
        );
    }
    assert_eq!(session["capabilities"][MAIL], json!({}));
    assert_eq!(session["capabilities"][BLOB], json!({}));
    let account = &session["accounts"][&id];
    assert_eq!(account["isPersonal"], true);
    assert_eq!(account["accountCapabilities"].get(CORE), None);
    assert_eq!(
        account["accountCapabilities"][BLOB]["maxSizeBlobSet"],
        1 << 20
    );
    assert_eq!(session["primaryAccounts"], json!({MAIL: id, BLOB: id}));
    let url = |name: &str| session[name].as_str().unwrap().to_owned();
    assert_eq!(url("apiUrl"), "https://mail.example.org/jmap/api/");
    for part in ["{accountId}", "{blobId}", "{type}", "{name}"] {
        assert!(url("downloadUrl").contains(part));
    }
    assert!(url("uploadUrl").contains("{accountId}"));
    for part in ["{types}", "{closeafter}", "{ping}"] {
        assert!(url("eventSourceUrl").contains(part));
    }
    // A response says the same state, until something of it changes.
    let request = json!({"using": [CORE], "methodCalls": []});
    assert_eq!(
        setup.post(&request).await.1["sessionState"],
        session["state"]
    );
    let new = "ada2@example.org".parse().unwrap();
    let addresses = [new];
    setup
        .store
        .set_addresses(setup.desk.ada.account, &addresses)
        .await
        .unwrap();
    let password = setup.desk.ada.password.expose();
    let client = setup.connect();
    let again = client.get("/.well-known/jmap");
    let again = again
        .header("authorization", &basic("ada", password))
        .send()
        .await;
    assert_ne!(again.json::<Value>()["state"], session["state"]);
}

/// PWD.5, PWD.11, PWD.12.
#[tokio::test]
async fn only_an_app_password_for_mail_signs_in() {
    let setup = Setup::new().await;
    let password = setup.desk.ada.password.expose().to_owned();
    let calendars = NewAppPassword::new("a watch", [Protocol::Calendars]);
    let account = setup.desk.ada.account;
    let made = setup
        .store
        .create_app_password(account, &calendars)
        .await
        .unwrap();
    let client = setup.connect();
    let refused = [
        None,
        Some("Basic".to_owned()),
        Some("Basic !".to_owned()),
        Some(format!("Bearer {password}")),
        Some(basic("ada@example.org", "wrong")),
        Some(basic("bob@example.org", &password)),
        Some(basic("ada@example.org", made.password.expose())),
    ];
    let mut said = Vec::new();
    for given in refused {
        let mut sent = client.get("/.well-known/jmap");
        if let Some(given) = &given {
            sent = sent.header("authorization", given);
        }
        let response = sent.send().await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{given:?}");
        assert!(says(&response, "www-authenticate").starts_with("Basic realm="));
        said.push(response.json::<Value>());
    }
    said.dedup();
    assert_eq!(said.len(), 1, "nothing tells them apart");
    let sent = client.get("/.well-known/jmap");
    let sent = sent.header("authorization", &basic("ada@example.org", &password));
    assert_eq!(sent.send().await.status(), StatusCode::OK);
}

/// PWD.9: the store slows guesses down, and the client is told for how long. Nor does it take any
/// number of sessions.
#[tokio::test]
async fn a_sign_in_that_has_to_wait_is_answered_with_a_time_to_return() {
    use hopmail_model::Error;
    struct Refuses(Error);
    #[async_trait::async_trait]
    impl SignIn for Refuses {
        async fn sign_in(
            &self,
            _: &hopmail_model::Credential,
            _: Protocol,
            _: &hopmail_model::Client,
        ) -> hopmail_model::Result<Arc<dyn hopmail_model::Session>> {
            Err(self.0.clone())
        }
    }
    let mut setup = Setup::new().await;
    let slow = Error::SlowDown {
        retry_after_ms: 2500,
    };
    for (error, seconds) in [(slow, "3"), (Error::TooLarge { max: 32 }, "1")] {
        let parsers = Arc::new(hopmail_parse::MessageReader::new());
        let door = Arc::new(Refuses(error));
        setup.jmap = Jmap::new("https://x", Limits::new(1), door, parsers);
        let response = get(&setup, "/.well-known/jmap").await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(says(&response, "retry-after"), seconds);
    }
}

/// ACC.4.
#[tokio::test]
async fn a_file_comes_back_byte_for_byte() {
    let setup = Setup::new().await;
    let all: Vec<u8> = (0..=255).cycle().take(1 << 20).collect();
    let account = setup.account();
    let response = upload(&setup, &account, "image/png", &all).await;
    assert_eq!(response.status(), StatusCode::CREATED);
    let made: Value = response.json();
    assert_eq!(made["accountId"], account);
    assert_eq!(made["type"], "image/png");
    assert_eq!(made["size"], all.len());
    let id = made["blobId"].as_str().unwrap();
    let path = format!("/jmap/download/{account}/{id}/a%20%C3%A9.png?type=image%2Fpng");
    let response = get(&setup, &path).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.bytes()[..], all[..]);
    assert_eq!(says(&response, "content-length"), all.len().to_string());
    assert_eq!(says(&response, "content-type"), "image/png");
    assert!(says(&response, "content-disposition").contains("filename*=UTF-8''a%20%C3%A9.png"));
    assert_eq!(
        says(&response, "cache-control"),
        "private, immutable, max-age=31536000"
    );
    let nothing = upload(&setup, &account, "text/plain", b"").await;
    let id = nothing.json::<Value>()["blobId"]
        .as_str()
        .unwrap()
        .to_owned();
    let response = get(&setup, &format!("/jmap/download/{account}/{id}/x?type=")).await;
    assert_eq!(
        (response.status(), response.bytes().len()),
        (StatusCode::OK, 0)
    );
}

/// ACC.9.
#[tokio::test]
async fn a_browser_does_not_run_what_it_downloads() {
    let setup = Setup::new().await;
    let id = setup.desk.upload("<script>alert(1)</script>".into()).await;
    let account = setup.account();
    for (asked, given) in [
        ("text/html", "application/octet-stream"),
        ("TEXT/HTML; charset=utf-8", "application/octet-stream"),
        ("image/svg+xml", "application/octet-stream"),
        ("application/xhtml+xml", "application/octet-stream"),
        ("text/javascript", "application/octet-stream"),
        ("text/css", "application/octet-stream"),
        ("text/xml", "application/octet-stream"),
        ("multipart/related", "application/octet-stream"),
        ("image/png%0D%0AX: y", "application/octet-stream"),
        ("image/", "application/octet-stream"),
        ("", "application/octet-stream"),
        ("image/jpeg", "image/jpeg"),
        ("Text/Plain; charset=latin1", "text/plain"),
        ("application/pdf", "application/pdf"),
    ] {
        let asked_for = asked.replace(' ', "%20").replace('+', "%2B");
        let path = format!("/jmap/download/{account}/{id}/x.html?type={asked_for}");
        let response = get(&setup, &path).await;
        assert_eq!(says(&response, "content-type"), given, "{asked}");
        assert!(says(&response, "content-disposition").starts_with("attachment"));
        assert_eq!(says(&response, "x-content-type-options"), "nosniff");
        assert!(says(&response, "content-security-policy").contains("sandbox"));
        assert_eq!(
            says(&response, "cross-origin-resource-policy"),
            "same-origin"
        );
    }
}

#[tokio::test]
async fn files_of_others_are_not_found() {
    let setup = Setup::new().await;
    let bob = person(&*setup.store, "bob").await;
    let session = bob.sign_in(&*setup.store, Protocol::Mail).await;
    let bytes = b"secret".to_vec().into();
    let theirs = session
        .objects()
        .upload(hopmail_model::WriteId::random(), bytes)
        .await;
    let theirs = theirs.unwrap().id.to_string();
    let (mine, other) = (setup.account(), bob.account.to_string());
    for (account, blob) in [
        (&mine, theirs.as_str()),
        (&other, theirs.as_str()),
        (&mine, "x"),
        (&AccountId::random().to_string(), theirs.as_str()),
    ] {
        let response = get(&setup, &format!("/jmap/download/{account}/{blob}/x?type=")).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    let response = upload(&setup, &other, "text/plain", b"hi").await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let args = json!({"ids": [theirs]});
    assert_eq!(
        setup.call("Blob/get", args).await["notFound"],
        json!([theirs])
    );
}

#[tokio::test]
async fn an_upload_may_be_as_large_as_published() {
    let setup = Setup::with(|limits| limits.upload_size = 1000).await;
    let account = setup.account();
    let fits = upload(&setup, &account, "text/plain", &[b'a'; 1000]).await;
    assert_eq!(fits.status(), StatusCode::CREATED);
    let not = upload(&setup, &account, "text/plain", &[b'a'; 1001]).await;
    assert_eq!(not.status(), StatusCode::BAD_REQUEST);
    assert_eq!(not.json::<Value>()["limit"], "maxSizeUpload");
    // One that doesn't say how large it is.
    let client = setup.connect();
    let pieces = stream::iter(vec![bytes::Bytes::from(vec![b'a'; 400]); 3]);
    let sent = client.post(&format!("/jmap/upload/{account}/"));
    let sent = sent.header("authorization", &setup.password());
    let not = sent.body_stream("text/plain", pieces).send().await;
    assert_eq!(not.json::<Value>()["limit"], "maxSizeUpload");
}

/// Takes `places` with uploads or requests that don't end, each by a connection of its own, and then
/// one more.
async fn one_too_many(setup: &Setup, path: &str, kind: &str, places: usize) -> TestResponse {
    let clients: Vec<_> = (0..=places).map(|_| setup.connect()).collect();
    one_more(setup, path, kind, &clients.iter().collect::<Vec<_>>()).await
}

/// The same by these connections, of which the last asks for the one more.
async fn one_more(
    setup: &Setup,
    path: &str,
    kind: &str,
    clients: &[&TestClient<Connection>],
) -> TestResponse {
    let (client, clients) = clients.split_last().unwrap();
    let stuck = clients.iter().map(|client| {
        let sent = client.post(path).header("authorization", &setup.password());
        sent.body_stream(kind, stream::pending()).send()
    });
    let stuck = futures_util::future::join_all(stuck);
    tokio::select! {
        biased;
        response = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            client.post(path).header("authorization", &setup.password()).body(kind, "{}").send().await
        } => response,
        // With nobody waiting this is done at once; otherwise never.
        never = async { stuck.await; std::future::pending().await } => never,
    }
}

#[tokio::test(start_paused = true)]
async fn only_so_much_runs_at_once() {
    let setup = Setup::with(|limits| {
        limits.uploads = 2;
        limits.requests = 3;
    })
    .await;
    let path = format!("/jmap/upload/{}/", setup.account());
    for (path, kind, places, limit) in [
        (path.as_str(), "text/plain", 2, "maxConcurrentUpload"),
        // Two more than one connection may have.
        ("/jmap/api/", "application/json", 5, "maxConcurrentRequests"),
    ] {
        let response = one_too_many(&setup, path, kind, places - 1).await;
        assert_ne!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let response = one_too_many(&setup, path, kind, places).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(says(&response, "retry-after"), "1");
        assert_eq!(response.json::<Value>()["limit"], limit);
    }
    let (one, other) = (setup.connect(), setup.connect());
    let request = async |clients: &[_]| {
        let answer = one_more(&setup, "/jmap/api/", "application/json", clients);
        answer.await.status()
    };
    let busy = StatusCode::TOO_MANY_REQUESTS;
    assert_ne!(request(&[&one, &one, &one]).await, busy);
    assert_eq!(request(&[&one, &one, &one, &one]).await, busy);
    assert_ne!(request(&[&one, &one, &one, &other]).await, busy);
}

/// Files that take all the room there is don't keep mail away.
#[tokio::test(start_paused = true)]
async fn a_request_needs_no_room_among_files() {
    let setup = Setup::new().await;
    let front = &setup.jmap.0;
    let share = front.load.share(setup.desk.ada.account, &front.limits);
    let _all = share.held.room(u64::MAX).await.unwrap();
    setup.call("Core/echo", json!({})).await;
}

#[tokio::test(start_paused = true)]
async fn an_account_holds_only_so_many_bytes() {
    let setup = Setup::with(|limits| limits.held_kib = 1024).await;
    let path = format!("/jmap/upload/{}/", setup.account());
    // It doesn't say how large it is, so it takes the room of the largest.
    let response = one_too_many(&setup, &path, "text/plain", 1).await;
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(response.header("retry-after").is_some());
}

#[tokio::test(start_paused = true)]
async fn an_account_has_only_so_many_connections() {
    let setup = Setup::with(|limits| limits.connections = 2).await;
    let clients = [setup.connect(), setup.connect(), setup.connect()];
    let mut statuses = Vec::new();
    for client in &clients {
        let sent = client.get("/.well-known/jmap");
        let sent = sent.header("authorization", &setup.password());
        statuses.push(sent.send().await.status().as_u16());
    }
    assert_eq!(statuses, [200, 200, 429]);
    drop(clients);
    assert_eq!(
        get(&setup, "/.well-known/jmap").await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn another_site_cannot_use_a_remembered_password() {
    let setup = Setup::new().await;
    let client = setup.connect();
    let sent = client.post(&format!("/jmap/upload/{}/", setup.account()));
    let sent = sent.header("authorization", &setup.password());
    let sent = sent
        .header("sec-fetch-site", "cross-site")
        .body("text/plain", "x");
    assert_eq!(sent.send().await.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_event_source_says_what_it_needs() {
    let setup = Setup::new().await;
    for query in [
        "",
        "?closeafter=no&ping=0",
        "?types=*&ping=0",
        "?types=*&closeafter=maybe&ping=0",
        "?types=*&closeafter=no",
        "?types=*&closeafter=no&ping=x",
    ] {
        let response = get(&setup, &format!("/jmap/eventsource/{query}")).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
    }
}
