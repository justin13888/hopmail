//! Sign-in with `OpenID` Connect, as a backend-for-frontend: the queue runs the authorization code
//! flow with PKCE, and the browser only ever holds an opaque session cookie.
//!
//! The ID token is taken from the token endpoint over TLS verified against the system roots,
//! with client authentication, so its signature isn't checked: `OpenID` Connect Core §3.1.3.7
//! allows TLS server validation in its place for exactly this case. Issuer, audience, expiry
//! and nonce are checked.
//!
//! A sign-in is bound to the browser that started it by a short-lived `SameSite=Lax` cookie
//! holding the `state`, so a callback URL can't be replayed in someone else's browser.

use hopmail_core::secret::{ExposeSecret as _, SecretString, Zeroizing};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hopmail_core::config::{OidcConfig, TemplatePart, parse_target_template};
use hopmail_core::hash::token_digest;
use hopmail_core::telemetry::kind;
use kynos::middleware::cookies::SetCookieHeaders;
use kynos::prelude::*;
use kynos::response::cookie::{Cookie, SameSite};
use kynos::response::headers::WithHeaders;
use kynos::response::status::{Location, Redirect};
use kynos::security::auth::Auth;
use serde::Deserialize;
use sha2::Digest as _;
use tokio::sync::OnceCell;

use super::Ctx;
use super::principal::{SESSION_COOKIE, SessionCookie};
use crate::model::{PendingLogin, Session, User, now_ms};

/// The cookie binding a sign-in to its browser.
pub const LOGIN_COOKIE: &str = "__Host-hopmail-login";
const LOGIN_TTL: Duration = Duration::from_mins(10);

/// The provider endpoints hopmail uses.
#[derive(Clone, Debug, Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    end_session_endpoint: Option<String>,
}

/// A configured provider. Discovery is fetched on first use, so the queue starts (and takes
/// mail) while the provider is down.
pub struct Oidc {
    cfg: OidcConfig,
    secret: SecretString,
    redirect_uri: String,
    http: reqwest::Client,
    discovery: OnceCell<Discovery>,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc")
            .field("issuer", &self.cfg.issuer)
            .finish_non_exhaustive()
    }
}

impl Oidc {
    /// Reads the client secret and builds the HTTP client.
    pub fn new(cfg: &OidcConfig, public_url: &str) -> Result<Self, String> {
        let file = Zeroizing::new(std::fs::read_to_string(&cfg.client_secret_file).map_err(
            |e| {
                format!(
                    "relay.api.oidc.client_secret_file {}: {e}",
                    cfg.client_secret_file.display()
                )
            },
        )?);
        let secret = SecretString::from(file.trim());

        let tls = rustls::ClientConfig::builder_with_provider(hopmail_core::tls::provider())
            .with_safe_default_protocol_versions()
            .and_then(rustls_platform_verifier::BuilderVerifierExt::with_platform_verifier)
            .map_err(|e| format!("OIDC TLS: {e}"))?
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("hopmail/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("OIDC HTTP client: {e}"))?;
        Ok(Self {
            cfg: cfg.clone(),
            secret,
            redirect_uri: format!("{}/auth/callback", public_url.trim_end_matches('/')),
            http,
            discovery: OnceCell::new(),
        })
    }

    async fn discovery(&self) -> Result<&Discovery, String> {
        self.discovery
            .get_or_try_init(|| async {
                let url = format!(
                    "{}/.well-known/openid-configuration",
                    self.cfg.issuer.trim_end_matches('/')
                );
                let d: Discovery = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .and_then(reqwest::Response::error_for_status)
                    .map_err(|e| e.to_string())?
                    .json()
                    .await
                    .map_err(|e| e.to_string())?;
                if d.issuer.trim_end_matches('/') != self.cfg.issuer.trim_end_matches('/') {
                    return Err(format!(
                        "discovery says issuer `{}`, configured `{}`",
                        d.issuer, self.cfg.issuer
                    ));
                }
                Ok(d)
            })
            .await
    }
}

/// Why sign-in failed. The detail is logged; the browser sees only the title.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum SignInError {
    /// Sign-in isn't configured.
    #[error("sign-in isn't configured")]
    #[problem(status = 404, title = "Sign-in isn't configured")]
    Off,
    /// The callback doesn't match a sign-in this browser started, or the provider refused.
    #[error("sign-in failed")]
    #[problem(status = 400, title = "Sign-in failed")]
    Failed,
    /// The user isn't in `user_group`.
    #[error("not allowed")]
    #[problem(status = 403, title = "You aren't allowed to use this hopmail")]
    NotAllowed,
    /// The provider or the store is unreachable.
    #[error("unavailable")]
    #[problem(status = 503, title = "Sign-in is unavailable, try again later")]
    Unavailable,
}

fn failed(why: &str) -> SignInError {
    tracing::warn!(kind = kind::OIDC, reason = why, "sign-in failed");
    SignInError::Failed
}

fn unavailable(why: &dyn std::fmt::Display) -> SignInError {
    tracing::error!(kind = kind::OIDC, error = %why, "sign-in unavailable");
    SignInError::Unavailable
}

/// The callback's query.
#[derive(Debug, Schema, QueryParams, Deserialize)]
pub struct CallbackQuery {
    /// Authorization code.
    pub code: Option<String>,
    /// The `state` sent with the authorization request.
    pub state: Option<String>,
    /// Set by the provider on refusal.
    pub error: Option<String>,
}

/// The cookie binding a sign-in to its browser.
#[derive(Debug, CookieParams)]
pub struct LoginCookie {
    #[cookie(rename = "__Host-hopmail-login")]
    login: Option<String>,
}

type SeeOther = WithHeaders<Redirect<303>, SetCookieHeaders>;

fn see_other(to: &str, cookies: Vec<Cookie>) -> Result<SeeOther, SignInError> {
    let location: Location = to.parse().map_err(|_| SignInError::Failed)?;
    Ok(WithHeaders::new(
        Redirect::to(location),
        SetCookieHeaders { cookies },
    ))
}

fn host_cookie(
    name: &'static str,
    value: String,
    same_site: SameSite,
    max_age: Duration,
) -> Cookie {
    Cookie::new(name, value)
        .path("/")
        .secure()
        .http_only()
        .same_site(same_site)
        .max_age(max_age)
}

fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()))
}

fn oidc(ctx: &Ctx) -> Result<&Arc<Oidc>, SignInError> {
    ctx.oidc.as_ref().ok_or(SignInError::Off)
}

/// Starts a sign-in: redirects to the provider.
#[kynos::get("/auth/login", operation_id = "login")]
pub(super) async fn login(Inject(ctx): Inject<Ctx>) -> Result<SeeOther, SignInError> {
    let o = oidc(&ctx)?;
    let d = o.discovery().await.map_err(|e| unavailable(&e))?;
    let (state, nonce, verifier) = (
        hopmail_core::id::random_token(),
        hopmail_core::id::random_token(),
        hopmail_core::id::random_token(),
    );
    let pending = PendingLogin {
        nonce: nonce.clone(),
        pkce_verifier: verifier.clone(),
        expires_at: now_ms() + i64::try_from(LOGIN_TTL.as_millis()).unwrap_or(0),
    };
    let key = state.clone();
    ctx.parts
        .aliases
        .store()
        .run(move |s| s.put_login(&key, &pending))
        .await
        .map_err(|e| unavailable(&e))?;
    let mut scopes = vec![
        "openid".to_owned(),
        "email".to_owned(),
        "profile".to_owned(),
    ];
    scopes.extend(o.cfg.scopes.iter().cloned());
    let mut url = reqwest::Url::parse(&d.authorization_endpoint).map_err(|e| unavailable(&e))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &o.cfg.client_id)
        .append_pair("redirect_uri", &o.redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &pkce_challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    see_other(
        url.as_str(),
        vec![host_cookie(LOGIN_COOKIE, state, SameSite::Lax, LOGIN_TTL)],
    )
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    exp: i64,
    nonce: Option<String>,
    sub: String,
    #[serde(flatten)]
    rest: serde_json::Map<String, serde_json::Value>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    fn contains(&self, id: &str) -> bool {
        match self {
            Self::One(a) => a == id,
            Self::Many(v) => v.iter().any(|a| a == id),
        }
    }
}

/// Reads an ID token's claims. The signature isn't checked; see the module docs.
fn claims_of(id_token: &str) -> Option<Claims> {
    let payload = id_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload.trim_end_matches('='))
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The groups `claim` names, or none if it's absent. A present claim whose shape yields no
/// groups is logged, since nobody would then match `admin_group` or `user_group`.
fn groups(c: &Claims, claim: &str) -> Vec<String> {
    let Some(v) = c.rest.get(claim) else {
        return Vec::new();
    };
    read_groups(v).unwrap_or_else(|shape| {
        tracing::warn!(
            kind = kind::OIDC,
            claim,
            shape,
            "groups claim has a shape that yields no groups"
        );
        Vec::new()
    })
}

/// Reads group names from a claim: an array's strings, a string split on spaces and commas, or
/// an object's keys (as in Zitadel's `{"admin": {"<org id>": "<org domain>"}}`). An empty value
/// is a member of none. A value that can't name a group (null, a boolean, a number, a non-empty
/// array without strings) is an error naming its shape, never its contents.
fn read_groups(v: &serde_json::Value) -> Result<Vec<String>, &'static str> {
    match v {
        serde_json::Value::Array(a) => {
            let got: Vec<String> = a
                .iter()
                .filter_map(|g| g.as_str().map(str::to_owned))
                .collect();
            if got.is_empty() && !a.is_empty() {
                Err("an array without strings")
            } else {
                Ok(got)
            }
        }
        serde_json::Value::String(s) => Ok(s
            .split([' ', ','])
            .filter(|g| !g.is_empty())
            .map(str::to_owned)
            .collect()),
        serde_json::Value::Object(o) => Ok(o.keys().cloned().collect()),
        serde_json::Value::Null => Err("null"),
        serde_json::Value::Bool(_) => Err("a boolean"),
        serde_json::Value::Number(_) => Err("a number"),
    }
}

fn claim_str(c: &Claims, k: &str) -> Option<String> {
    c.rest
        .get(k)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Why an ID token gave a new user no delivery target.
#[derive(Debug, PartialEq, Eq)]
enum NoTarget<'a> {
    /// The token lacks this claim, or it isn't a non-empty string.
    Missing(&'a str),
    /// The claim is `email`, and `email_verified` is false.
    Unverified,
    /// `target_template` didn't give one plain address.
    NotAnAddress,
}

impl NoTarget<'_> {
    /// Logs why, with the claim name only, never a value.
    fn log(&self) {
        match self {
            Self::Missing(claim) => tracing::warn!(
                kind = kind::OIDC,
                claim = *claim,
                "the ID token lacks a claim the target needs; the new user gets no target"
            ),
            Self::Unverified => tracing::warn!(
                kind = kind::OIDC,
                "the ID token's email is unverified; the new user gets no target"
            ),
            Self::NotAnAddress => tracing::warn!(
                kind = kind::OIDC,
                "target_template didn't give one plain address; the new user gets no target"
            ),
        }
    }
}

/// A string claim, except `email` while `email_verified` is false.
fn trusted_claim<'a>(c: &Claims, k: &'a str) -> Result<String, NoTarget<'a>> {
    let v = claim_str(c, k).ok_or(NoTarget::Missing(k))?;
    let verified = c
        .rest
        .get("email_verified")
        .and_then(serde_json::Value::as_bool)
        != Some(false);
    if verified || k != "email" {
        Ok(v)
    } else {
        Err(NoTarget::Unverified)
    }
}

/// A new user's delivery target: `target_template` filled from string claims when it's set,
/// else `target_claim`'s value. Without one the user falls back to `default_target`.
fn target_of<'a>(c: &Claims, cfg: &'a OidcConfig) -> Result<String, NoTarget<'a>> {
    let Some(t) = cfg.target_template.as_deref() else {
        return trusted_claim(c, &cfg.target_claim);
    };
    // Validated at startup, so this only fails on a config built without `validate`.
    let parts = parse_target_template(t).map_err(|_| NoTarget::NotAnAddress)?;
    let mut out = String::new();
    for p in parts {
        match p {
            TemplatePart::Text(s) => out.push_str(s),
            TemplatePart::Claim(k) => out.push_str(&trusted_claim(c, k)?),
        }
    }
    // A claim value holding its own `@` or spaces would make an address the template's author
    // didn't mean, such as `alice@corp.test@mail.test`.
    if out.matches('@').count() != 1
        || out.contains(|ch: char| ch.is_whitespace() || ch.is_control())
    {
        return Err(NoTarget::NotAnAddress);
    }
    Ok(out)
}

/// Where the provider sends the browser back.
#[kynos::get("/auth/callback", operation_id = "callback")]
pub(super) async fn callback(
    Inject(ctx): Inject<Ctx>,
    Query(q): Query<CallbackQuery>,
    Cookies(c): Cookies<LoginCookie>,
) -> Result<SeeOther, SignInError> {
    let o = oidc(&ctx)?;
    if let Some(e) = &q.error {
        return Err(failed(&format!("provider refused: {e}")));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Err(failed("callback without code or state"));
    };
    if c.login.as_deref() != Some(state.as_str()) {
        return Err(failed("state doesn't match this browser's sign-in"));
    }
    let key = state.clone();
    let pending = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.take_login(&key))
        .await
        .map_err(|e| unavailable(&e))?;
    let pending = pending
        .filter(|p| p.expires_at > now_ms())
        .ok_or_else(|| failed("sign-in expired or unknown"))?;
    let d = o.discovery().await.map_err(|e| unavailable(&e))?;
    let resp = o
        .http
        .post(&d.token_endpoint)
        .basic_auth(&o.cfg.client_id, Some(o.secret.expose_secret()))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &o.redirect_uri),
            ("code_verifier", &pending.pkce_verifier),
        ])
        .send()
        .await
        .map_err(|e| unavailable(&e))?;
    if !resp.status().is_success() {
        return Err(failed(&format!(
            "token endpoint answered {}",
            resp.status()
        )));
    }
    let tokens: TokenResponse = resp
        .json()
        .await
        .map_err(|_| failed("token response without an id_token"))?;
    let claims = claims_of(&tokens.id_token).ok_or_else(|| failed("unreadable id_token"))?;
    if claims.iss.trim_end_matches('/') != d.issuer.trim_end_matches('/')
        || !claims.aud.contains(&o.cfg.client_id)
    {
        return Err(failed("id_token for another issuer or client"));
    }
    if claims.exp * 1000 < now_ms() || claims.nonce.as_deref() != Some(pending.nonce.as_str()) {
        return Err(failed("id_token expired or nonce mismatch"));
    }
    let member_of = groups(&claims, &o.cfg.groups_claim);
    if o.cfg
        .user_group
        .as_ref()
        .is_some_and(|g| !member_of.contains(g))
    {
        tracing::info!(kind = kind::OIDC, "sign-in refused: not in user_group");
        return Err(SignInError::NotAllowed);
    }
    let admin = o
        .cfg
        .admin_group
        .as_ref()
        .is_some_and(|g| member_of.contains(g));
    let name = claim_str(&claims, "name")
        .or_else(|| claim_str(&claims, "preferred_username"))
        .or_else(|| claim_str(&claims, "email"))
        .unwrap_or_else(|| claims.sub.clone());
    let id = format!("oidc:{}", claims.sub);
    let lookup = id.clone();
    let known = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.user(&lookup))
        .await
        .map_err(|e| unavailable(&e))?
        .is_some();
    // Only a new user takes a target from the token; `ensure_user` keeps a stored user's own.
    // Sealed to the drain like every target; one that isn't an address is dropped.
    let sealed_target = if known {
        None
    } else {
        target_of(&claims, &o.cfg)
            .inspect_err(NoTarget::log)
            .ok()
            .and_then(|t| ctx.parts.aliases.seal_target(&t).ok())
    };
    let user = User {
        id,
        name,
        sealed_target,
        account_public: None,
        admin,
        // A known user keeps their own: `ensure_user` changes only the name and admin flag.
        chosen_alias_limit: ctx.parts.aliases.chosen_alias_limit(),
        created_at: now_ms(),
    };
    let user = ctx
        .parts
        .aliases
        .ensure_user(user)
        .await
        .map_err(|e| unavailable(&e))?;

    let cookie = hopmail_core::id::random_token();
    let ttl = o.cfg.session_ttl.get();
    let session = Session {
        user: user.id.clone(),
        expires_at: now_ms() + i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX),
    };
    let digest = token_digest(&cookie);
    ctx.parts
        .aliases
        .store()
        .run(move |s| s.put_session(&digest, &session))
        .await
        .map_err(|e| unavailable(&e))?;
    tracing::info!(user = %user.id, admin = user.admin, "signed in");
    see_other(
        "/",
        vec![
            host_cookie(SESSION_COOKIE, cookie, SameSite::Strict, ttl),
            Cookie::removal(LOGIN_COOKIE).path("/").secure(),
        ],
    )
}

/// Signs out here, then (if the provider supports it) at the provider.
#[kynos::post("/auth/logout", operation_id = "logout")]
pub(super) async fn logout(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Cookies(c): Cookies<SessionValue>,
) -> Result<SeeOther, SignInError> {
    let user = who.into_inner().user;
    if let Some(v) = c.session {
        let digest = token_digest(&v);
        ctx.parts
            .aliases
            .store()
            .run(move |s| s.delete_session(&digest))
            .await
            .map_err(|e| unavailable(&e))?;
    }
    tracing::info!(%user, "signed out");
    let to = match &ctx.oidc {
        Some(o) => match o
            .discovery()
            .await
            .ok()
            .and_then(|d| d.end_session_endpoint.clone())
        {
            Some(end) => {
                let mut url = reqwest::Url::parse(&end).map_err(|e| unavailable(&e))?;
                url.query_pairs_mut()
                    .append_pair("client_id", &o.cfg.client_id)
                    .append_pair("post_logout_redirect_uri", &ctx.api.public_url);
                url.to_string()
            }
            None => "/".into(),
        },
        None => "/".into(),
    };
    see_other(
        &to,
        vec![Cookie::removal(SESSION_COOKIE).path("/").secure()],
    )
}

/// The session cookie's value, to delete its record on sign-out.
#[derive(Debug, CookieParams)]
pub struct SessionValue {
    #[cookie(rename = "__Host-hopmail")]
    session: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_matches_rfc7636_appendix_b() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn id_token_claims() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://id.test","aud":["hop","x"],"exp":1,"nonce":"n","sub":"s","groups":["a","admins"],"email":"me@x.test"}"#,
        );
        let c = claims_of(&format!("h.{payload}.sig")).unwrap();
        assert!(c.aud.contains("hop"));
        assert_eq!(groups(&c, "groups"), ["a", "admins"]);
        assert_eq!(claim_str(&c, "email").as_deref(), Some("me@x.test"));
        assert!(claims_of("garbage").is_none());
    }

    #[test]
    fn group_claim_shapes() {
        let read = |j: &str| read_groups(&serde_json::from_str(j).unwrap());
        assert_eq!(read(r#"["a", 1, "b"]"#).unwrap(), ["a", "b"]);
        assert_eq!(read(r#""a b,c""#).unwrap(), ["a", "b", "c"]);
        let mut keys = read(r#"{"admin": {"1": "x.test"}, "user": {}}"#).unwrap();
        keys.sort();
        assert_eq!(keys, ["admin", "user"]);
        // Empty values are a member of no group, not an unreadable claim.
        for empty in ["[]", r#""""#, r#"" , ""#, "{}"] {
            assert_eq!(read(empty), Ok(Vec::new()), "{empty}");
        }
        for (unreadable, shape) in [
            ("null", "null"),
            ("true", "a boolean"),
            ("3", "a number"),
            ("[1, {}]", "an array without strings"),
        ] {
            assert_eq!(read(unreadable), Err(shape), "{unreadable}");
        }
    }

    /// Collects each warning's `kind` and `shape` fields.
    #[derive(Clone, Default)]
    struct Warnings(std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>);

    impl tracing::Subscriber for Warnings {
        fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
            *m.level() == tracing::Level::WARN
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            #[derive(Default)]
            struct Fields(String, String);
            impl tracing::field::Visit for Fields {
                fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
                    match f.name() {
                        "kind" => self.0 = v.to_owned(),
                        "shape" => self.1 = v.to_owned(),
                        _ => {}
                    }
                }
                fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            }
            let mut f = Fields::default();
            e.record(&mut f);
            self.0.lock().unwrap().push((f.0, f.1));
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[test]
    fn unreadable_groups_claim_warns() {
        let claims = |groups: &str| -> Claims {
            serde_json::from_str(&format!(
                r#"{{"iss":"https://id.test","aud":"hop","exp":1,"sub":"s","groups":{groups}}}"#
            ))
            .unwrap()
        };
        let w = Warnings::default();
        tracing::subscriber::with_default(w.clone(), || {
            for unreadable in ["null", "true", "3", "[1, {}]"] {
                assert_eq!(
                    groups(&claims(unreadable), "groups"),
                    Vec::<String>::new(),
                    "{unreadable}"
                );
            }
            // Neither an absent claim nor an empty one is worth a warning.
            assert_eq!(groups(&claims("[]"), "absent"), Vec::<String>::new());
            assert_eq!(groups(&claims("{}"), "groups"), Vec::<String>::new());
        });
        let oidc = kind::OIDC.to_string();
        assert_eq!(
            *w.0.lock().unwrap(),
            [
                (oidc.clone(), "null".to_owned()),
                (oidc.clone(), "a boolean".to_owned()),
                (oidc.clone(), "a number".to_owned()),
                (oidc, "an array without strings".to_owned()),
            ]
        );
    }

    fn cfg(target_claim: Option<&str>, template: Option<&str>) -> OidcConfig {
        let mut v = serde_json::json!({
            "issuer": "https://id.test",
            "client_id": "hop",
            "client_secret_file": "/s",
            "target_template": template,
        });
        if let Some(c) = target_claim {
            v["target_claim"] = c.into();
        }
        serde_json::from_value(v).unwrap()
    }

    fn token(rest: &str) -> Claims {
        serde_json::from_str(&format!(
            r#"{{"iss":"https://id.test","aud":"hop","exp":1,"sub":"s"{rest}}}"#
        ))
        .unwrap()
    }

    #[test]
    fn target_from_a_claim() {
        let c = token(r#","email":"me@x.test","upn":"me@corp.test""#);
        assert_eq!(target_of(&c, &cfg(None, None)), Ok("me@x.test".into()));
        assert_eq!(
            target_of(&c, &cfg(Some("upn"), None)),
            Ok("me@corp.test".into())
        );
        let unverified = token(r#","email":"me@x.test","email_verified":false"#);
        assert_eq!(
            target_of(&unverified, &cfg(None, None)),
            Err(NoTarget::Unverified)
        );
        assert_eq!(
            target_of(&token(""), &cfg(None, None)),
            Err(NoTarget::Missing("email"))
        );
    }

    #[test]
    fn target_from_a_template() {
        let t = cfg(Some("email"), Some("{preferred_username}.{sub2}@mail.test"));
        let c = token(r#","email":"me@x.test","preferred_username":"me","sub2":"7""#);
        assert_eq!(target_of(&c, &t), Ok("me.7@mail.test".into()));
        // The template replaces `target_claim` entirely: a missing claim means no target.
        assert_eq!(
            target_of(&token(r#","email":"me@x.test""#), &t),
            Err(NoTarget::Missing("preferred_username"))
        );
        // Empty and non-string claims count as missing.
        assert_eq!(
            target_of(&token(r#","preferred_username":"","sub2":"7""#), &t),
            Err(NoTarget::Missing("preferred_username"))
        );
        assert_eq!(
            target_of(&token(r#","preferred_username":"me","sub2":3"#), &t),
            Err(NoTarget::Missing("sub2"))
        );
    }

    #[test]
    fn a_template_refuses_values_that_change_the_address() {
        let t = cfg(None, Some("{preferred_username}@mail.test"));
        for bad in ["me@corp.test", "me you", "me\\n"] {
            let c = token(&format!(r#","preferred_username":"{bad}""#));
            assert_eq!(target_of(&c, &t), Err(NoTarget::NotAnAddress), "{bad}");
        }
        // `{email}` alone is one address, but only while it's verified.
        let e = cfg(None, Some("{email}"));
        assert_eq!(
            target_of(&token(r#","email":"me@x.test""#), &e),
            Ok("me@x.test".into())
        );
        assert_eq!(
            target_of(&token(r#","email":"me@x.test","email_verified":false"#), &e),
            Err(NoTarget::Unverified)
        );
    }

    #[test]
    fn object_claim_matches_admin_group() {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://id.test","aud":"hop","exp":1,"sub":"s","urn:zitadel:iam:org:project:roles":{"admin":{"123":"x.test"}}}"#,
        );
        let c = claims_of(&format!("h.{payload}.sig")).unwrap();
        assert_eq!(groups(&c, "urn:zitadel:iam:org:project:roles"), ["admin"]);
        assert_eq!(groups(&c, "groups"), Vec::<String>::new());
    }
}
