//! Sign-in against a fake `OpenID` provider: login, callback, the session it creates, and sign-out.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use hopmail_relay::api::oidc::{LOGIN_COOKIE, Oidc};
use hopmail_relay::api::principal::SESSION_COOKIE;
use kynos::http::StatusCode;
use kynos::prelude::*;
use kynos::test::TestClient;
use serde::Serialize;
use serde_json::Value;

/// What the fake provider's next ID token says.
#[derive(Clone, Default)]
struct Next(Arc<Mutex<Option<Value>>>);

#[derive(Provider)]
struct Idp {
    next: Next,
    base: Base,
}

#[derive(Clone)]
struct Base(String);

#[derive(Schema, Serialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Schema, Serialize)]
struct Tokens {
    id_token: String,
    token_type: String,
}

#[kynos::get("/.well-known/openid-configuration")]
async fn discovery(Inject(base): Inject<Base>) -> Json<Discovery> {
    let b = base.0;
    Json(Discovery {
        issuer: b.clone(),
        authorization_endpoint: format!("{b}/authorize"),
        token_endpoint: format!("{b}/token"),
    })
}

#[kynos::post("/token")]
async fn token(Inject(next): Inject<Next>) -> Json<Tokens> {
    let claims = next.0.lock().unwrap().take().unwrap_or_default();
    let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    let jwt = format!(
        "{}.{}.sig",
        b64(br#"{"alg":"RS256"}"#),
        b64(claims.to_string().as_bytes())
    );
    Json(Tokens {
        id_token: jwt,
        token_type: "Bearer".into(),
    })
}

fn query_param(url: &str, name: &str) -> String {
    let u = reqwest::Url::parse(url).unwrap();
    u.query_pairs()
        .find(|(k, _)| k == name)
        .unwrap()
        .1
        .into_owned()
}

#[tokio::test]
async fn sign_in_and_out() {
    let idp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", idp_listener.local_addr().unwrap());
    let next = Next::default();
    let (_stop_tx, stop) = tokio::sync::watch::channel(false);
    let (n, b) = (next.clone(), issuer.clone());
    let make = move || {
        Router::<Idp>::new()
            .mount(kynos::routes![discovery, token])
            .build(Idp {
                next: n.clone(),
                base: Base(b.clone()),
            })
            .map_err(|e| e.to_string())
    };
    tokio::spawn(hopmail_core::http::serve(
        "idp",
        hopmail_core::http::Listen::Listener(idp_listener),
        make,
        stop,
    ));

    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, "s3cret\n").unwrap();
    let dkey = format!("{}.dkey", dir.path().join("data").display());
    std::fs::write(
        &dkey,
        hopmail_core::hash::HashKey::generate().to_hex().as_str(),
    )
    .unwrap();
    let toml = format!(
        r#"
[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:1"
data_dir = "{data}"
directory_key_file = "{data}.dkey"
seal = {{ none = true }}
link = {{ listen = "127.0.0.1:0", key = "unused", drain_key = "ed25519:s8M0iVVph97jCFtITCw3iC8NefAFb+J256Wun2D3NWU=" }}
[relay.api]
listen = "127.0.0.1:1"
public_url = "https://hop.example.org"
web_ui = true
[relay.api.oidc]
issuer = "{issuer}"
client_id = "hopmail"
client_secret_file = "{secret}"
admin_group = "admins"
user_group = "mail"
"#,
        data = dir.path().join("data").display(),
        secret = secret.display(),
    );
    let q = hopmail_core::config::RelayFile::parse(&toml).unwrap().relay;
    let mut reg = prometheus_client::registry::Registry::default();
    let parts = hopmail_relay::run::open(&q, &mut reg).unwrap();
    let api = q.api.clone().unwrap();
    let oidc = Arc::new(Oidc::new(api.oidc.as_ref().unwrap(), &api.public_url).unwrap());
    let client =
        TestClient::new(hopmail_relay::api::service(parts, Arc::new(api), Some(oidc)).unwrap());

    // web_ui is on: the UI is served, and can't be framed.
    let r = client.get("/").send().await;
    r.assert_status(StatusCode::OK);
    assert!(r.text().contains("Content-Security-Policy"), "{}", r.text());
    assert_eq!(r.header("x-frame-options"), Some("DENY"));

    // Login redirects to the provider with PKCE, and binds the state to this browser.
    let r = client.get("/auth/login").send().await;
    r.assert_status(StatusCode::SEE_OTHER);
    let to = r.header("location").unwrap().to_owned();
    assert!(to.starts_with(&format!("{issuer}/authorize?")), "{to}");
    assert_eq!(query_param(&to, "code_challenge_method"), "S256");
    assert_eq!(
        query_param(&to, "redirect_uri"),
        "https://hop.example.org/auth/callback"
    );
    let (state, nonce) = (query_param(&to, "state"), query_param(&to, "nonce"));
    assert!(
        r.cookies()
            .iter()
            .any(|(n, v)| *n == LOGIN_COOKIE && *v == state)
    );

    let claims = |nonce: &str, groups: &[&str]| serde_json::json!({"iss": issuer, "aud": "hopmail", "exp": 4_000_000_000_i64, "nonce": nonce, "sub": "abc", "name": "Ada", "email": "ada@mail.test", "groups": groups});
    let callback = format!("/auth/callback?code=c&state={state}");

    // Another browser (no login cookie) can't complete it.
    *next.0.lock().unwrap() = Some(claims(&nonce, &["mail", "admins"]));
    client
        .get(&callback)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // The state was spent by that attempt; start again.
    let r = client.get("/auth/login").send().await;
    let to = r.header("location").unwrap().to_owned();
    let (state, nonce) = (query_param(&to, "state"), query_param(&to, "nonce"));
    let callback = format!("/auth/callback?code=c&state={state}");

    // A wrong nonce is refused.
    *next.0.lock().unwrap() = Some(claims("other", &["mail"]));
    client
        .get(&callback)
        .cookie(LOGIN_COOKIE, &state)
        .send()
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let r = client.get("/auth/login").send().await;
    let to = r.header("location").unwrap().to_owned();
    let (state, nonce2) = (query_param(&to, "state"), query_param(&to, "nonce"));
    assert_ne!(nonce, nonce2);
    *next.0.lock().unwrap() = Some(claims(&nonce2, &["mail", "admins"]));
    let r = client
        .get(&format!("/auth/callback?code=c&state={state}"))
        .cookie(LOGIN_COOKIE, &state)
        .send()
        .await;
    r.assert_status(StatusCode::SEE_OTHER);
    r.assert_redirect("/");
    let session = r
        .cookies()
        .iter()
        .find(|(n, _)| *n == SESSION_COOKIE)
        .unwrap()
        .1
        .to_owned();

    let me: Value = client
        .get("/api/ui/me")
        .cookie(SESSION_COOKIE, &session)
        .send()
        .await
        .expect_status(StatusCode::OK)
        .json();
    assert_eq!(me["id"], "oidc:abc");
    assert_eq!(me["name"], "Ada");
    assert_eq!(me["admin"], true);

    // Not in user_group: refused.
    let r = client.get("/auth/login").send().await;
    let to = r.header("location").unwrap().to_owned();
    let (state, nonce) = (query_param(&to, "state"), query_param(&to, "nonce"));
    *next.0.lock().unwrap() = Some(claims(&nonce, &["other"]));
    client
        .get(&format!("/auth/callback?code=c&state={state}"))
        .cookie(LOGIN_COOKIE, &state)
        .send()
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // Sign-out ends the session.
    client
        .post("/auth/logout")
        .cookie(SESSION_COOKIE, &session)
        .send()
        .await
        .assert_status(StatusCode::SEE_OTHER);
    client
        .get("/api/ui/me")
        .cookie(SESSION_COOKIE, &session)
        .send()
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    client.assert_conformance();
}
