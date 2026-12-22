//! What the web UI needs besides JMAP: who's signed in, their tokens, and (for admins) the queue
//! and the users. Session cookie only.

use kynos::prelude::*;
use kynos::response::status::NoContent;
use kynos::security::auth::Auth;
use serde::{Deserialize, Serialize};

use super::Ctx;
use super::principal::SessionCookie;
use crate::model::{Scope, rfc3339};

/// Something the UI asked for went wrong.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum UiError {
    /// Admins only.
    #[error("admins only")]
    #[problem(status = 403, title = "Forbidden")]
    NotAdmin,
    /// No such thing for this user.
    #[error("not found")]
    #[problem(status = 404, title = "Not found")]
    NotFound,
    /// The account key exists and can only be rewrapped, not replaced.
    #[error("an account key with a different public key exists; it can be rewrapped, not replaced")]
    #[problem(status = 409, title = "Conflict")]
    KeyExists,
    /// Malformed.
    #[error("{0}")]
    #[problem(status = 422, title = "Invalid request")]
    Invalid(String),
    /// Storage trouble.
    #[error("storage unavailable")]
    #[problem(status = 503, title = "Storage unavailable")]
    Storage,
}

fn storage(e: &dyn std::fmt::Display) -> UiError {
    tracing::error!(kind = hopmail_core::telemetry::kind::STATE_DB, error = %e, "UI request");
    UiError::Storage
}

/// The signed-in user and what the server offers them.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Me {
    /// User id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Admin.
    pub admin: bool,
    /// The JMAP account id for MaskedEmail calls.
    pub account_id: String,
    /// Domains aliases can be created in; the first is the default.
    pub domains: Vec<String>,
    /// Handoff class names, besides `direct`.
    pub classes: Vec<String>,
    /// The addy.io endpoint is on, so Bitwarden can be pointed here.
    pub bitwarden_addy: bool,
    /// `api.public_url`, for the Bitwarden server URL.
    pub public_url: String,
    /// The user has an account key (see `/api/ui/account-key`).
    pub has_account_key: bool,
    /// How many addresses the user may choose rather than have generated, deleted ones
    /// included. MaskedEmail objects say which are `chosen`.
    pub chosen_alias_limit: u32,
    /// Who else may manage the user's aliases, by display name. An admin decides.
    pub delegates: Vec<String>,
    /// The users whose aliases this one may manage.
    pub delegated: Vec<DelegatedAccount>,
}

/// Another user's aliases, which the signed-in user may manage.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegatedAccount {
    /// The JMAP account id for MaskedEmail calls.
    pub account_id: String,
    /// The owner's display name.
    pub name: String,
    /// The owner has an account key, without which the web UI creates no aliases.
    pub has_account_key: bool,
    /// How many addresses may be chosen for the owner rather than generated.
    pub chosen_alias_limit: u32,
}

/// The account key: an age hybrid keypair made in the browser. The relay keeps the public half
/// and two wrappings of the private half it can't open.
#[derive(Debug, Schema, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountKeyBody {
    /// `age1pq1…`: addresses and history are sealed to it.
    pub public: String,
    /// The private key wrapped under the passphrase (the browser's format, opaque here).
    pub passphrase: String,
    /// The private key wrapped under the recovery key.
    pub recovery: String,
}

/// Which history to fetch.
#[derive(Debug, Schema, QueryParams, Deserialize)]
pub struct HistoryQuery {
    /// Only records before this sequence number (for paging back).
    pub before: Option<u64>,
    /// At most this many, up to 500 (default 200).
    pub limit: Option<u32>,
}

/// A page of the user's history, sealed: the browser opens `keys` with the account key, then
/// each entry with its key. See `crate::history` for the format.
#[derive(Debug, Schema, Serialize)]
pub struct HistoryPage {
    /// Key id → the history key, an age file sealed to the account key (base64).
    pub keys: std::collections::BTreeMap<String, String>,
    /// Oldest first.
    pub entries: Vec<HistoryEntry>,
}

/// One sealed history record.
#[derive(Debug, Schema, Serialize)]
pub struct HistoryEntry {
    /// Sequence number; pass as `before` for older ones.
    pub seq: u64,
    /// Which key in `keys`.
    pub key: String,
    /// XChaCha20-Poly1305: a 24-byte nonce, then the ciphertext (base64).
    pub data: String,
}

/// The largest wrapping accepted: a hybrid identity is under 100 characters, so this leaves room
/// for the format's growth without letting the row become storage.
const MAX_WRAPPED: usize = 4096;

/// An API token, without its secret.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenInfo {
    /// Token id.
    pub id: String,
    /// Label.
    pub name: String,
    /// `create` or `manage`.
    pub scope: String,
    /// RFC 3339.
    pub created_at: String,
    /// RFC 3339, to the minute.
    pub last_used_at: Option<String>,
}

/// A new token.
#[derive(Debug, Schema, Deserialize)]
pub struct NewToken {
    /// Label.
    pub name: String,
    /// `create` (for password managers) or `manage`.
    pub scope: String,
}

/// A new token and its secret, shown once.
#[derive(Debug, Schema, Serialize)]
pub struct IssuedToken {
    /// The record.
    pub token: TokenInfo,
    /// The secret: the `Bearer` value.
    pub secret: String,
}

/// A token path.
#[derive(Debug, Schema, PathParams, Deserialize)]
pub struct TokenPath {
    /// Token id.
    pub id: String,
}

/// An alias path.
#[derive(Debug, Schema, PathParams, Deserialize)]
pub struct AliasPath {
    /// Alias id.
    pub id: String,
}

/// An alias's own address, typed by its owner so it can be kept.
#[derive(Debug, Schema, Deserialize)]
pub struct KeepAddress {
    /// The full address, e.g. `quiet-otter-lamp-42@example.org`.
    pub address: String,
}

/// Queue usage.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueStatus {
    /// Messages queued.
    pub messages: u64,
    /// Sealed bytes queued.
    pub bytes: u64,
    /// `limits.max_messages`.
    pub max_messages: u64,
    /// `limits.max_bytes`.
    pub max_bytes: u64,
    /// Refusing new mail until below low water.
    pub refusing: bool,
    /// Arrival of the oldest message, RFC 3339.
    pub oldest: Option<String>,
}

/// A user, for admins.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserInfo {
    /// User id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Admin.
    pub admin: bool,
    /// The user has their own delivery target (sealed to the drain, so not shown).
    pub has_target: bool,
    /// How many addresses they may choose, deleted ones included.
    pub chosen_alias_limit: u32,
    /// How many they've chosen, deleted ones included.
    pub chosen_aliases: u64,
    /// User ids of those who may manage this user's aliases.
    pub delegates: Vec<String>,
    /// RFC 3339.
    pub created_at: String,
}

/// A new chosen-address limit.
#[derive(Debug, Schema, Deserialize)]
pub struct ChosenAliasLimit {
    /// How many addresses the user may choose, deleted ones included. Below what they hold, it
    /// only stops new choices.
    pub limit: u32,
}

/// A user path.
#[derive(Debug, Schema, PathParams, Deserialize)]
pub struct UserPath {
    /// User id, e.g. `oidc:<subject>`.
    pub id: String,
}

/// A user and one of their delegates.
#[derive(Debug, Schema, PathParams, Deserialize)]
pub struct DelegatePath {
    /// Whose aliases: a user id.
    pub id: String,
    /// Who may manage them: a user id.
    pub delegate: String,
}

/// `delegations` may hold other owners' too.
fn user_info(
    u: crate::model::User,
    chosen: u64,
    delegations: &[crate::model::Delegation],
) -> UserInfo {
    UserInfo {
        delegates: delegations
            .iter()
            .filter(|d| d.owner == u.id)
            .map(|d| d.delegate.clone())
            .collect(),
        id: u.id,
        name: u.name,
        admin: u.admin,
        has_target: u.sealed_target.is_some(),
        chosen_alias_limit: u.chosen_alias_limit,
        chosen_aliases: chosen,
        created_at: rfc3339(u.created_at),
    }
}

fn info(t: &crate::model::Token) -> TokenInfo {
    TokenInfo {
        id: t.id.clone(),
        name: t.name.clone(),
        scope: t.scope.as_str().into(),
        created_at: rfc3339(t.created_at),
        last_used_at: t.last_used_at.map(rfc3339),
    }
}

/// The signed-in user.
#[kynos::get("/api/ui/me", operation_id = "me")]
pub(super) async fn me(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<Me>, UiError> {
    let who = who.into_inner();
    let id = who.user.clone();
    let (user, delegates) = ctx
        .parts
        .aliases
        .store()
        .run(move |s| {
            let mut delegates = Vec::new();
            for d in s.delegations()? {
                if d.owner == id {
                    delegates.extend(s.user(&d.delegate)?.map(|u| u.name));
                }
            }
            Ok((s.user(&id)?, delegates))
        })
        .await
        .map_err(|e| storage(&e))?;
    let user = user.ok_or(UiError::NotFound)?;
    let delegated = ctx.delegated_to(&who).await.map_err(|e| storage(&e))?;
    Ok(Json(Me {
        account_id: super::account_id(&user.id),
        id: user.id,
        name: user.name,
        admin: user.admin,
        domains: ctx.parts.aliases.alias_domains().to_vec(),
        classes: ctx
            .parts
            .cfg
            .classes
            .iter()
            .map(|c| c.name.clone())
            .collect(),
        bitwarden_addy: ctx.api.bitwarden_addy,
        public_url: ctx.api.public_url.clone(),
        has_account_key: user.account_public.is_some(),
        chosen_alias_limit: user.chosen_alias_limit,
        delegates,
        delegated: delegated
            .into_iter()
            .map(|u| DelegatedAccount {
                account_id: super::account_id(&u.id),
                name: u.name,
                has_account_key: u.account_public.is_some(),
                chosen_alias_limit: u.chosen_alias_limit,
            })
            .collect(),
    }))
}

/// The signed-in user's account key, still wrapped: the browser unwraps it with the passphrase
/// or the recovery key.
#[kynos::get("/api/ui/account-key", operation_id = "getAccountKey")]
pub(super) async fn get_account_key(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<AccountKeyBody>, UiError> {
    let user = who.into_inner().user;
    let k = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.account_key(&user))
        .await
        .map_err(|e| storage(&e))?
        .ok_or(UiError::NotFound)?;
    Ok(Json(AccountKeyBody {
        public: k.public,
        passphrase: k.passphrase,
        recovery: k.recovery,
    }))
}

/// The signed-in user's history, sealed to their account key.
#[kynos::get("/api/ui/history", operation_id = "history")]
pub(super) async fn history(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<HistoryPage>, UiError> {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD;
    let user = who.into_inner().user;
    let limit = q.limit.unwrap_or(200).clamp(1, 500) as usize;
    let (rows, keys) = ctx
        .parts
        .aliases
        .store()
        .run(move |s| {
            let rows = s.history(&user, q.before, limit)?;
            let mut keys = std::collections::BTreeMap::new();
            for r in &rows {
                if let std::collections::btree_map::Entry::Vacant(e) = keys.entry(r.key)
                    && let Some(k) = s.history_key(&user, r.key)?
                {
                    e.insert(k);
                }
            }
            Ok((rows, keys))
        })
        .await
        .map_err(|e| storage(&e))?;
    Ok(Json(HistoryPage {
        keys: keys
            .into_iter()
            .map(|(id, k)| (id.to_string(), b64.encode(k)))
            .collect(),
        entries: rows
            .into_iter()
            .map(|r| HistoryEntry {
                seq: r.seq,
                key: r.key.to_string(),
                data: b64.encode(r.data),
            })
            .collect(),
    }))
}

/// Sets the account key, or rewraps it (a new passphrase or recovery key). The public half can't
/// change once set: what was sealed to it would become unreadable.
#[kynos::put("/api/ui/account-key", operation_id = "putAccountKey")]
pub(super) async fn put_account_key(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Json(req): Json<AccountKeyBody>,
) -> Result<NoContent, UiError> {
    let user = who.into_inner().user;
    if !req.public.starts_with("age1pq1")
        || hopmail_core::seal::Recipients::load(std::slice::from_ref(&req.public)).is_err()
    {
        return Err(UiError::Invalid(
            "public must be an age1pq1… recipient".into(),
        ));
    }
    for (name, v) in [("passphrase", &req.passphrase), ("recovery", &req.recovery)] {
        if v.is_empty() || v.len() > MAX_WRAPPED {
            return Err(UiError::Invalid(format!(
                "{name} must be 1 to {MAX_WRAPPED} characters"
            )));
        }
    }
    let now = crate::model::now_ms();
    let key = crate::model::AccountKey {
        public: req.public,
        passphrase: req.passphrase,
        recovery: req.recovery,
        created_at: now,
        updated_at: now,
    };
    let u = user.clone();
    let r = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.put_account_key(&u, &key))
        .await
        .map_err(|e| storage(&e))?;
    match r {
        crate::store::PutKey::Stored => {
            tracing::info!("account key stored");
            Ok(NoContent)
        }
        crate::store::PutKey::NoUser => Err(UiError::NotFound),
        crate::store::PutKey::Different => Err(UiError::KeyExists),
    }
}

/// The user's API tokens.
#[kynos::get("/api/ui/tokens", operation_id = "listTokens")]
pub(super) async fn list_tokens(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<Vec<TokenInfo>>, UiError> {
    let user = who.into_inner().user;
    let tokens = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.tokens(Some(&user)))
        .await
        .map_err(|e| storage(&e))?;
    Ok(Json(tokens.iter().map(info).collect()))
}

/// Issues a token for the signed-in user.
#[kynos::post("/api/ui/tokens", operation_id = "createToken")]
pub(super) async fn create_token(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Json(req): Json<NewToken>,
) -> Result<Json<IssuedToken>, UiError> {
    let user = who.into_inner().user;
    let scope: Scope = req.scope.parse().map_err(UiError::Invalid)?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 64 {
        return Err(UiError::Invalid("a name of 1 to 64 characters".into()));
    }
    let (token, secret) = crate::control::issue_token(&ctx.parts.aliases, &user, scope, name)
        .await
        .map_err(|e| storage(&e))?;
    tracing::info!(token = %token.id, scope = scope.as_str(), "token issued from the web UI");
    Ok(Json(IssuedToken {
        token: info(&token),
        secret,
    }))
}

/// Revokes one of the user's tokens.
#[kynos::delete("/api/ui/tokens/{id}", operation_id = "revokeToken")]
pub(super) async fn revoke_token(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<TokenPath>,
) -> Result<NoContent, UiError> {
    let user = who.into_inner().user;
    let gone = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.revoke_token(&p.id, Some(&user)))
        .await
        .map_err(|e| storage(&e))?;
    if gone {
        Ok(NoContent)
    } else {
        Err(UiError::NotFound)
    }
}

/// Keeps the address of one of the user's aliases that was made before their account key, and so
/// was shown once only: the address typed must be the alias's own, and is sealed to the account
/// key. The relay learns nothing it doesn't see when mail arrives for that address.
#[kynos::put("/api/ui/aliases/{id}/address", operation_id = "keepAliasAddress")]
pub(super) async fn keep_alias_address(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<AliasPath>,
    Json(req): Json<KeepAddress>,
) -> Result<NoContent, UiError> {
    use crate::aliases::{AliasError, AliasPatch};
    let user = who.into_inner().user;
    let patch = AliasPatch {
        address: Some(req.address),
        by: "web session".into(),
        ..AliasPatch::default()
    };
    match ctx.parts.aliases.update(Some(&user), &p.id, patch).await {
        Ok(_) => Ok(NoContent),
        Err(AliasError::NotFound) => Err(UiError::NotFound),
        Err(e @ (AliasError::Store(_) | AliasError::Seal(_))) => Err(storage(&e)),
        Err(e) => Err(UiError::Invalid(e.to_string())),
    }
}

/// Queue usage. Admins only.
#[kynos::get("/api/ui/admin/queue", operation_id = "queueStatus")]
pub(super) async fn queue_status(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<QueueStatus>, UiError> {
    if !who.into_inner().admin {
        return Err(UiError::NotAdmin);
    }
    let u = ctx
        .parts
        .spool
        .usage_with_oldest()
        .await
        .map_err(|e| storage(&e))?;
    Ok(Json(QueueStatus {
        messages: u.messages,
        bytes: u.bytes,
        max_messages: u.max_messages,
        max_bytes: u.max_bytes,
        refusing: u.refusing,
        oldest: u.oldest_arrival.map(rfc3339),
    }))
}

/// Every user. Admins only.
#[kynos::get("/api/ui/admin/users", operation_id = "listUsers")]
pub(super) async fn list_users(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
) -> Result<Json<Vec<UserInfo>>, UiError> {
    if !who.into_inner().admin {
        return Err(UiError::NotAdmin);
    }
    let (users, chosen, delegations) = ctx
        .parts
        .aliases
        .store()
        .run(|s| Ok((s.users()?, s.chosen_counts()?, s.delegations()?)))
        .await
        .map_err(|e| storage(&e))?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| {
                let n = chosen.get(&u.id).copied().unwrap_or(0);
                user_info(u, n, &delegations)
            })
            .collect(),
    ))
}

/// Sets how many addresses a user may choose. Admins only.
#[kynos::put(
    "/api/ui/admin/users/{id}/chosen-alias-limit",
    operation_id = "setChosenAliasLimit"
)]
pub(super) async fn set_chosen_alias_limit(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<UserPath>,
    Json(req): Json<ChosenAliasLimit>,
) -> Result<Json<UserInfo>, UiError> {
    if !who.into_inner().admin {
        return Err(UiError::NotAdmin);
    }
    let limit = req.limit;
    let (user, chosen, delegations) = ctx
        .parts
        .aliases
        .store()
        .run(move |s| {
            let u = s.set_chosen_alias_limit(&p.id, limit)?;
            let n = match &u {
                Some(u) => s.chosen_count(&u.id)?,
                None => 0,
            };
            Ok((u, n, s.delegations()?))
        })
        .await
        .map_err(|e| storage(&e))?;
    let user = user.ok_or(UiError::NotFound)?;
    tracing::info!(user = %user.id, limit, "chosen-address limit set from the web UI");
    Ok(Json(user_info(user, chosen, &delegations)))
}

/// Lets a user manage another's aliases. Admins only.
#[kynos::put(
    "/api/ui/admin/users/{id}/delegates/{delegate}",
    operation_id = "addDelegate"
)]
pub(super) async fn add_delegate(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<DelegatePath>,
) -> Result<NoContent, UiError> {
    let who = who.into_inner();
    if !who.admin {
        return Err(UiError::NotAdmin);
    }
    if p.id == p.delegate {
        return Err(UiError::Invalid(
            "a user can't be their own delegate".into(),
        ));
    }
    let added = ctx
        .parts
        .aliases
        .add_delegate(&p.id, &p.delegate, &who.user)
        .await
        .map_err(|e| storage(&e))?;
    if added {
        Ok(NoContent)
    } else {
        Err(UiError::NotFound)
    }
}

/// Ends a delegate's access, at once. Admins only.
#[kynos::delete(
    "/api/ui/admin/users/{id}/delegates/{delegate}",
    operation_id = "removeDelegate"
)]
pub(super) async fn remove_delegate(
    who: Auth<SessionCookie>,
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<DelegatePath>,
) -> Result<NoContent, UiError> {
    let who = who.into_inner();
    if !who.admin {
        return Err(UiError::NotAdmin);
    }
    let removed = ctx
        .parts
        .aliases
        .remove_delegate(&p.id, &p.delegate, &who.user)
        .await
        .map_err(|e| storage(&e))?;
    if removed {
        Ok(NoContent)
    } else {
        Err(UiError::NotFound)
    }
}
