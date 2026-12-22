//! The public HTTP API: JMAP MaskedEmail, the addy.io shim, and what the web UI needs.
//!
//! Plain HTTP: it's meant to sit behind a TLS-terminating reverse proxy at `api.public_url`.

pub mod addy;
pub mod jmap;
pub mod oidc;
pub mod principal;
pub mod ui;

use std::sync::Arc;

use hopmail_core::config::ApiConfig;
use kynos::prelude::*;
use kynos::security::Authenticates;
use kynos::security::auth::Auth;
use kynos::security::requirement::{AnyOf, Either2};
use sha2::Digest as _;
use tokio::sync::watch;

use self::principal::{ApiToken, Principal, SessionCookie, Sessions, Tokens};
use crate::model::{Alias, User};
use crate::run::Parts;
use crate::store::StoreError;

kynos::assets! {
    /// The web UI: `web/`, built by `mise run web:build` into `web-dist/` and compiled in.
    pub struct WebUi;
    dir = "web-dist",
    warn_over = "1MiB",
}

/// Largest request body, in bytes.
pub const MAX_REQUEST: u64 = 1 << 20;

/// What handlers share.
#[derive(Clone)]
pub struct Ctx {
    pub(crate) parts: Parts,
    pub(crate) api: Arc<ApiConfig>,
    pub(crate) oidc: Option<Arc<oidc::Oidc>>,
}

impl Ctx {
    /// The JMAP state of `user`'s aliases.
    async fn state(&self, user: &str) -> Result<u64, ()> {
        let user = user.to_owned();
        self.parts.aliases.store().run(move |s| s.modseq(&user)).await.map_err(|e| {
            tracing::error!(kind = hopmail_core::telemetry::kind::STATE_DB, error = %e, "reading the state counter");
        })
    }

    /// The users whose aliases `who` may manage besides their own: read afresh for every call, so
    /// a delegation ends at once. Only for the web UI's session; an API token never reaches
    /// another user's aliases, whoever its owner is a delegate of.
    async fn delegated_to(&self, who: &Principal) -> Result<Vec<User>, StoreError> {
        if !who.session {
            return Ok(Vec::new());
        }
        let delegate = who.user.clone();
        self.parts
            .aliases
            .store()
            .run(move |s| {
                let mut owners = Vec::new();
                for d in s.delegations()? {
                    if d.delegate == delegate {
                        owners.extend(s.user(&d.owner)?);
                    }
                }
                Ok(owners)
            })
            .await
    }

    /// A user's display name, or their id if it can't be read.
    async fn user_name(&self, id: &str) -> String {
        let key = id.to_owned();
        let user = self.parts.aliases.store().run(move |s| s.user(&key)).await;
        user.ok()
            .flatten()
            .map_or_else(|| id.to_owned(), |u| u.name)
    }

    /// The state and the user's aliases, read together.
    async fn mine(&self, user: &str) -> Result<(u64, Vec<Alias>), jmap::JmapError> {
        let user = user.to_owned();
        self.parts.aliases.store().run(move |s| Ok((s.modseq(&user)?, s.aliases(Some(&user))?))).await.map_err(|e| {
            tracing::error!(kind = hopmail_core::telemetry::kind::STATE_DB, error = %e, "reading aliases");
            jmap::JmapError::Storage
        })
    }
}

/// The public API's context.
#[derive(Provider)]
pub struct PublicApi {
    ctx: Ctx,
    #[provide(skip)]
    tokens: Tokens,
    #[provide(skip)]
    sessions: Sessions,
}

impl Authenticates<ApiToken> for PublicApi {
    type Authenticator = Tokens;
    fn authenticator(&self) -> &Tokens {
        &self.tokens
    }
}

impl Authenticates<SessionCookie> for PublicApi {
    type Authenticator = Sessions;
    fn authenticator(&self) -> &Sessions {
        &self.sessions
    }
}

/// The JMAP account id for a user: opaque, stable, and in JMAP's id alphabet.
pub fn account_id(user: &str) -> String {
    let d = sha2::Sha256::digest(user.as_bytes());
    format!("u{}", hex::encode(&d[..10]))
}

fn either(who: Either2<Principal, Principal>) -> Principal {
    match who {
        Either2::First(p) | Either2::Second(p) => p,
    }
}

/// The JMAP session resource.
#[kynos::get("/.well-known/jmap", operation_id = "jmapSession")]
async fn jmap_session(
    who: Auth<AnyOf<(ApiToken, SessionCookie)>>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<jmap::Session>, jmap::JmapError> {
    let who = either(who.into_inner());
    let id = who.user.clone();
    let (state, user) = ctx
        .parts
        .aliases
        .store()
        .run(move |s| Ok((s.modseq(&id)?, s.user(&id)?)))
        .await
        .map_err(|_| jmap::JmapError::Storage)?;
    let delegated = ctx
        .delegated_to(&who)
        .await
        .map_err(|_| jmap::JmapError::Storage)?;
    let name = user.map_or_else(|| who.user.clone(), |u| u.name);
    Ok(Json(jmap::session(&ctx, &who, name, &delegated, state)))
}

/// A JMAP request.
#[kynos::post("/jmap/api/", operation_id = "jmap")]
async fn jmap_api(
    who: Auth<AnyOf<(ApiToken, SessionCookie)>>,
    Inject(ctx): Inject<Ctx>,
    Json(req): Json<jmap::Request>,
) -> Result<Json<jmap::Response>, jmap::JmapError> {
    let who = either(who.into_inner());
    jmap::run(&ctx, &who, req).await.map(Json)
}

/// `text/plain`, for the MTA-STS policy.
pub struct PlainText;

impl kynos::http::media::MediaType for PlainText {
    const MEDIA_TYPE: &'static str = "text/plain; charset=utf-8";
}

/// Not configured.
#[derive(Debug, thiserror::Error, kynos::ApiError)]
pub enum NotServed {
    /// This relay doesn't serve it.
    #[error("not served here")]
    #[problem(status = 404, title = "Not found")]
    NotHere,
}

/// The MTA-STS policy (RFC 8461), when `api.mta_sts` is set.
#[kynos::get("/.well-known/mta-sts.txt", operation_id = "mtaStsPolicy")]
async fn mta_sts(
    Inject(ctx): Inject<Ctx>,
) -> Result<kynos::extract::body::binary::Binary<PlainText>, NotServed> {
    let sts = ctx.api.mta_sts.as_ref().ok_or(NotServed::NotHere)?;
    Ok(kynos::extract::body::binary::Binary::new(
        sts.policy(&ctx.parts.cfg.hostname).into_bytes(),
    ))
}

macro_rules! router {
    () => {
        Router::<PublicApi>::new()
            .info(kynos::openapi::Info::new("hopmail", hopmail_core::API_VERSION))
            .mount(kynos::routes![
                mta_sts,
                jmap_session,
                jmap_api,
                addy::create,
                ui::me,
                ui::get_account_key,
                ui::put_account_key,
                ui::history,
                ui::keep_alias_address,
                ui::list_tokens,
                ui::create_token,
                ui::revoke_token,
                ui::queue_status,
                ui::list_users,
                ui::set_chosen_alias_limit,
                ui::add_delegate,
                ui::remove_delegate,
                oidc::login,
                oidc::callback,
                oidc::logout,
            ])
            .intercept(kynos::middleware::limits::body_size::BodySize::new(MAX_REQUEST))
            // Bearer tokens aren't ambient, so any origin may call with one (Bitwarden's web vault
            // does). No credentials: the session cookie never crosses origins.
            .intercept(kynos::middleware::security_headers::SecurityHeaders::new().deny_framing())
            .intercept(
                kynos::middleware::cors::Cors::new()
                    .allow_any_origin()
                    .allow_headers(["authorization", "content-type"])
                    .max_age(std::time::Duration::from_secs(3600)),
            )
    };
}

/// Builds the service. `oidc` is `None` when sign-in isn't configured.
pub fn service(
    parts: Parts,
    api: Arc<ApiConfig>,
    oidc: Option<Arc<oidc::Oidc>>,
) -> Result<kynos::router::service::Service<PublicApi>, String> {
    let store = parts.aliases.store().clone();
    let sessions = Sessions {
        store: store.clone(),
        origin: principal::origin_of(&api.public_url),
    };
    let web_ui = api.web_ui;
    let context = PublicApi {
        ctx: Ctx { parts, api, oidc },
        tokens: Tokens { store },
        sessions,
    };
    // The UI's files aren't in the OpenAPI document: they change with every UI build.
    let built = if web_ui {
        router!().mount(WebUi::assets()).build(context)
    } else {
        router!().build(context)
    };
    built.map_err(|e| e.to_string())
}

/// The OpenAPI 3.1 document, as JSON.
pub fn openapi() -> Result<String, String> {
    router!()
        .openapi()
        .map_err(|e| e.to_string())?
        .to_json()
        .map_err(|e| e.to_string())
}

/// Serves the public API until `shutdown`.
pub async fn serve(
    parts: Parts,
    api: ApiConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let oidc = match &api.oidc {
        Some(o) => Some(Arc::new(oidc::Oidc::new(o, &api.public_url)?)),
        None => None,
    };
    if let Some(sts) = &api.mta_sts {
        tracing::info!(
            txt = %format!("v=STSv1; id={}", sts.id(&parts.cfg.hostname)),
            "serving MTA-STS; publish this as the TXT record _mta-sts.<domain> for each domain, and update it when the policy changes"
        );
    }
    let api = Arc::new(api);
    let listen = api.listen;
    hopmail_core::http::serve(
        "api",
        hopmail_core::http::Listen::Addr(listen),
        || service(parts.clone(), Arc::clone(&api), oidc.clone()),
        shutdown,
    )
    .await
}
