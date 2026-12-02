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
}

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
    /// Delivery target override.
    pub target: Option<String>,
    /// RFC 3339.
    pub created_at: String,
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
    let user = ctx
        .parts
        .aliases
        .store()
        .run(move |s| s.user(&id))
        .await
        .map_err(|e| storage(&e))?
        .ok_or(UiError::NotFound)?;
    Ok(Json(Me {
        account_id: super::account_id(&user.id),
        id: user.id,
        name: user.name,
        admin: user.admin,
        domains: ctx.parts.aliases.domains().to_vec(),
        classes: ctx
            .parts
            .cfg
            .classes
            .iter()
            .map(|c| c.name.clone())
            .collect(),
        bitwarden_addy: ctx.api.bitwarden_addy,
        public_url: ctx.api.public_url.clone(),
    }))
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
    let users = ctx
        .parts
        .aliases
        .store()
        .run(super::super::store::Store::users)
        .await
        .map_err(|e| storage(&e))?;
    Ok(Json(
        users
            .into_iter()
            .map(|u| UserInfo {
                id: u.id,
                name: u.name,
                admin: u.admin,
                target: u.target,
                created_at: rfc3339(u.created_at),
            })
            .collect(),
    ))
}
