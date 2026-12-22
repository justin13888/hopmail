//! JMAP ([RFC 8620](https://www.rfc-editor.org/rfc/rfc8620)) with Fastmail's
//! [MaskedEmail](https://www.fastmail.com/dev/maskedemail) capability: `get`, `set`, `changes`
//! and `query`.
//!
//! Departures from Fastmail's, all forced by sealing or by hopmail's extra features:
//!
//! - `forDomain`, `description`, `url` and hopmail's `tag` are write-only. They're sealed to the
//!   drain's keys as they're written, so `get` returns them empty. Setting any of them replaces
//!   all four.
//! - State `paused` (refused with 450) exists besides the four standard ones.
//! - Extra properties: `class`, `messageCount`, `expiresAt`, `maxMessages`, `rate`, and `email`
//!   on create (a chosen address instead of a generated one). `pendingCount` (read-only) is how
//!   many accepted messages the drain hasn't acked yet; it's kept in memory only, so it counts
//!   from `pendingSince`, when the relay started. `target` (one inbox, or a list
//!   that each get every message) is admin-only and write-only (it's sealed to the drain); `get`
//!   says only `hasTarget` and `targetCount`. `chosen` (read-only)
//!   says the address was chosen, so it counts toward the owner's limit.
//! - Each user may choose only so many addresses, deleted ones included; past that, `create`
//!   with `email` fails with `overQuota`. A taken address (deleted ones included) fails with
//!   `alreadyExists`, and a domain that isn't served, or isn't one of
//!   `relay.alias_domains`, with `invalidProperties`.
//! - `/set` `destroy` moves an alias to `deleted`; it's never removed, so the address is never
//!   handed out again.
//! - Result references (`#ids`) aren't supported.
//!
//! A web session of a delegate also has the accounts of the users they may manage aliases for,
//! `isPersonal: false`: everything above but `target`, with `sealedEmail` the delegate's own copy
//! of the address. An API token has only its owner's account.
//!
//! `create`-scoped tokens may only call `MaskedEmail/set` with `create`.

use std::collections::BTreeMap;

use kynos::prelude::*;
use kynos::schema::unchecked::Unchecked;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::principal::Principal;
use super::{Ctx, account_id};
use crate::aliases::{AliasError, AliasPatch, NewAlias, Note};
use crate::model::{Alias, AliasState, Scope, User, parse_rfc3339, rfc3339};
use crate::spool::Spool;

/// `urn:ietf:params:jmap:core`.
pub const CORE: &str = "urn:ietf:params:jmap:core";
/// Fastmail's MaskedEmail capability.
pub const MASKED_EMAIL: &str = "https://www.fastmail.com/dev/maskedemail";

const MAX_CALLS: usize = 16;
const MAX_OBJECTS: usize = 256;

/// A JMAP request.
#[derive(Debug, Schema, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    /// Capabilities the request uses.
    pub using: Vec<String>,
    /// `[name, arguments, callId]` triples.
    pub method_calls: Vec<(String, Unchecked<Value>, String)>,
}

/// A JMAP response.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    /// `[name, result, callId]` triples, in call order.
    pub method_responses: Vec<(String, Unchecked<Value>, String)>,
    /// Changes when the session object would.
    pub session_state: String,
}

/// The JMAP session resource.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    /// Server capabilities.
    pub capabilities: BTreeMap<String, Unchecked<Value>>,
    /// The caller's own account and, for a web session, those delegated to them.
    pub accounts: BTreeMap<String, Account>,
    /// Capability to account id.
    pub primary_accounts: BTreeMap<String, String>,
    /// The user's display name.
    pub username: String,
    /// Where to POST requests.
    pub api_url: String,
    /// Not supported; present because the spec requires it.
    pub download_url: String,
    /// Not supported; present because the spec requires it.
    pub upload_url: String,
    /// Not supported; present because the spec requires it.
    pub event_source_url: String,
    /// Session state.
    pub state: String,
}

/// A JMAP account.
#[derive(Debug, Schema, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    /// Display name.
    pub name: String,
    /// False for an account delegated to the caller.
    pub is_personal: bool,
    /// Always false.
    pub is_read_only: bool,
    /// Per-account capabilities.
    pub account_capabilities: BTreeMap<String, Unchecked<Value>>,
}

/// A request JMAP can't process at all.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum JmapError {
    /// Malformed, or asks for a capability this server lacks.
    #[error("{0}")]
    #[problem(status = 400, title = "Not a valid JMAP request")]
    NotRequest(String),
    /// Too many method calls.
    #[error("at most {MAX_CALLS} method calls per request")]
    #[problem(status = 400, title = "Request too large")]
    Limit,
    /// Storage trouble.
    #[error("storage unavailable")]
    #[problem(status = 503, title = "Storage unavailable")]
    Storage,
}

pub(super) fn session(
    ctx: &Ctx,
    who: &Principal,
    username: String,
    delegated: &[User],
    state: u64,
) -> Session {
    let entry = |name: &str, is_personal| Account {
        name: name.to_owned(),
        is_personal,
        is_read_only: false,
        account_capabilities: BTreeMap::from([(MASKED_EMAIL.into(), Unchecked(json!({})))]),
    };
    let mut accounts: BTreeMap<String, Account> = delegated
        .iter()
        .map(|u| (account_id(&u.id), entry(&u.name, false)))
        .collect();
    accounts.insert(account_id(&who.user), entry(&username, true));
    let account = account_id(&who.user);
    let base = ctx.api.public_url.trim_end_matches('/');
    let core = json!({
        "maxSizeUpload": 0,
        "maxConcurrentUpload": 1,
        "maxSizeRequest": super::MAX_REQUEST,
        "maxConcurrentRequests": 4,
        "maxCallsInRequest": MAX_CALLS,
        "maxObjectsInGet": MAX_OBJECTS,
        "maxObjectsInSet": MAX_OBJECTS,
        "collationAlgorithms": [],
    });
    Session {
        capabilities: BTreeMap::from([
            (CORE.into(), Unchecked(core)),
            (MASKED_EMAIL.into(), Unchecked(json!({}))),
        ]),
        accounts,
        primary_accounts: BTreeMap::from([(MASKED_EMAIL.into(), account)]),
        username,
        api_url: format!("{base}/jmap/api/"),
        download_url: format!(
            "{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}"
        ),
        upload_url: format!("{base}/jmap/upload/{{accountId}}/"),
        event_source_url: format!(
            "{base}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"
        ),
        state: state.to_string(),
    }
}

/// A method-level error, as JMAP sends it in place of a result.
fn method_error(kind: &str, description: impl Into<String>) -> (String, Value) {
    (
        "error".into(),
        json!({"type": kind, "description": description.into()}),
    )
}

/// Whose aliases a method call is about, and as whom.
struct Acting {
    /// The account id the call named, or the caller's own.
    account: String,
    /// The aliases' owner.
    owner: String,
    /// The caller, with only the rights they have in this account.
    who: Principal,
    /// The caller is the owner's delegate, not the owner.
    delegated: bool,
}

impl Acting {
    /// The delegate acting, for the store to check with each change.
    fn delegate(&self) -> Option<String> {
        self.delegated.then(|| self.who.user.clone())
    }
}

/// Finds the account a call names. `None` when it isn't the caller's to use: the same whether it
/// exists or not.
async fn acting(
    ctx: &Ctx,
    who: &Principal,
    named: Option<&str>,
) -> Result<Option<Acting>, JmapError> {
    let own = account_id(&who.user);
    let Some(named) = named.filter(|n| *n != own) else {
        return Ok(Some(Acting {
            account: own,
            owner: who.user.clone(),
            who: who.clone(),
            delegated: false,
        }));
    };
    let owners = ctx
        .delegated_to(who)
        .await
        .map_err(|_| JmapError::Storage)?;
    let Some(owner) = owners.into_iter().find(|u| account_id(&u.id) == named) else {
        return Ok(None);
    };
    let name = ctx.user_name(&who.user).await;
    Ok(Some(Acting {
        account: named.to_owned(),
        owner: owner.id,
        who: Principal {
            // An admin's rights (targets) are over their own account; the owner's aren't theirs.
            admin: false,
            credential: format!("delegate {name:?} ({})", who.user),
            ..who.clone()
        },
        delegated: true,
    }))
}

/// The MaskedEmail object. `pendingCount` is kept in memory only, so it counts from
/// `pendingSince`, when the relay started.
fn masked(a: &Alias, by: &Acting, spool: &Spool) -> Value {
    let sealed_email = if by.delegated {
        a.delegate_emails.get(&by.who.user)
    } else {
        a.sealed_email.as_ref()
    };
    let mut v = json!({
        "id": a.id,
        // The directory doesn't hold addresses: known on creation, sealed to the owner after.
        "email": (!a.email.is_empty()).then_some(&a.email),
        "sealedEmail": sealed_email,
        "state": a.state.as_str(),
        "forDomain": "",
        "description": "",
        "url": null,
        "createdAt": rfc3339(a.created_at),
        "createdBy": a.created_by,
        "chosen": a.chosen,
        "lastMessageAt": a.last_message_at.map(rfc3339),
        "class": a.class,
        "messageCount": a.message_count,
        "pendingCount": spool.pending(&a.id),
        "pendingSince": rfc3339(spool.pending_since()),
        "expiresAt": a.expires_at.map(rfc3339),
        "maxMessages": a.max_messages,
        "rate": a.rate,
    });
    if by.who.admin {
        // Sealed to the drain, so only whether there is one.
        v["hasTarget"] = json!(a.sealed_target.is_some());
        v["targetCount"] = json!(a.sealed_targets().count());
    }
    v
}

fn set_error(kind: &str, description: impl std::fmt::Display) -> Value {
    json!({"type": kind, "description": description.to_string()})
}

fn alias_set_error(e: &AliasError) -> Value {
    match e {
        AliasError::Store(_) | AliasError::Seal(_) => {
            set_error("serverFail", "storage unavailable")
        }
        AliasError::NotFound => set_error("notFound", e),
        AliasError::Exists(_) => set_error("alreadyExists", e),
        AliasError::Limit(_) => set_error("overQuota", e),
        AliasError::Deleted | AliasError::Refused(_) => set_error("forbidden", e),
        AliasError::Domain(_)
        | AliasError::NotForAliases(_)
        | AliasError::Invalid(_)
        | AliasError::Class(_)
        | AliasError::TooManyTargets
        | AliasError::Note(_)
        | AliasError::Rate(_) => set_error("invalidProperties", e),
    }
}

/// Reads the optional note fields; `Some` if any is present.
fn note_of(args: &Map<String, Value>) -> Result<Option<Note>, String> {
    let field = |k: &str| -> Result<Option<String>, String> {
        match args.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if s.is_empty() => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("`{k}` must be a string")),
        }
    };
    if !["forDomain", "description", "url", "tag"]
        .iter()
        .any(|k| args.contains_key(*k))
    {
        return Ok(None);
    }
    Ok(Some(Note {
        for_domain: field("forDomain")?,
        description: field("description")?,
        url: field("url")?,
        tag: field("tag")?,
    }))
}

fn state_of(v: &Value) -> Result<AliasState, String> {
    v.as_str().ok_or("`state` must be a string")?.parse()
}

fn date_of(v: &Value, k: &str) -> Result<Option<i64>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => parse_rfc3339(s)
            .map(Some)
            .ok_or_else(|| format!("`{k}` must be an RFC 3339 date")),
        _ => Err(format!("`{k}` must be a date or null")),
    }
}

fn opt_string(v: &Value, k: &str) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(s.clone())),
        _ => Err(format!("`{k}` must be a string or null")),
    }
}

/// `target`: one inbox, a list of them, or null for none.
fn targets_of(v: &Value) -> Result<Vec<String>, String> {
    let bad = || "`target` must be an address, a list of addresses, or null".to_owned();
    match v {
        Value::Null => Ok(Vec::new()),
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Array(a) => a
            .iter()
            .map(|t| t.as_str().map(str::to_owned).ok_or_else(bad))
            .collect(),
        _ => Err(bad()),
    }
}

/// Builds a create request from JMAP arguments.
fn new_alias(args: &Map<String, Value>, who: &Principal) -> Result<NewAlias, String> {
    let mut req = NewAlias {
        created_by: "jmap".into(),
        by: who.credential.clone(),
        require_account_key: who.session,
        ..NewAlias::default()
    };
    for (k, v) in args {
        match k.as_str() {
            "state" => {
                let s = state_of(v)?;
                if !matches!(s, AliasState::Pending | AliasState::Enabled) {
                    return Err("new aliases are `pending` or `enabled`".into());
                }
                req.state = Some(s);
            }
            "forDomain" | "description" | "url" | "tag" | "emailPrefix" => {}
            "email" if who.scope == Scope::Manage => req.email = opt_string(v, k)?,
            "domain" => req.domain = opt_string(v, k)?,
            "class" if who.scope == Scope::Manage => req.class = opt_string(v, k)?,
            "expiresAt" => req.expires_at = date_of(v, k)?,
            "maxMessages" => {
                req.max_messages = v
                    .as_u64()
                    .map(Some)
                    .or(v.is_null().then_some(None))
                    .ok_or("`maxMessages` must be a number")?;
            }
            "rate" => req.rate = opt_string(v, k)?,
            "target" if who.admin => req.targets = targets_of(v)?,
            "createdBy" => {
                // Tolerated for clients that send it; the server sets it.
            }
            other => return Err(format!("`{other}` can't be set here")),
        }
    }
    req.note = note_of(args)?.unwrap_or_default();
    Ok(req)
}

/// Builds a patch from JMAP update arguments.
fn patch_of(args: &Map<String, Value>, who: &Principal) -> Result<AliasPatch, String> {
    let mut p = AliasPatch {
        note: note_of(args)?,
        by: who.credential.clone(),
        ..AliasPatch::default()
    };
    for (k, v) in args {
        match k.as_str() {
            "state" => p.state = Some(state_of(v)?),
            "forDomain" | "description" | "url" | "tag" => {}
            "expiresAt" => p.expires_at = Some(date_of(v, k)?),
            "maxMessages" => {
                p.max_messages = Some(
                    v.as_u64()
                        .map(Some)
                        .or(v.is_null().then_some(None))
                        .ok_or("`maxMessages` must be a number")?,
                );
            }
            "rate" => p.rate = Some(opt_string(v, k)?),
            "target" if who.admin => p.targets = Some(targets_of(v)?),
            other => return Err(format!("`{other}` can't be changed")),
        }
    }
    Ok(p)
}

/// Runs a whole request.
pub(super) async fn run(ctx: &Ctx, who: &Principal, req: Request) -> Result<Response, JmapError> {
    if req.method_calls.len() > MAX_CALLS {
        return Err(JmapError::Limit);
    }
    for u in &req.using {
        if u != CORE && u != MASKED_EMAIL {
            return Err(JmapError::NotRequest(format!("unknown capability `{u}`")));
        }
    }
    let uses_masked = req.using.iter().any(|u| u == MASKED_EMAIL);
    let mut out = Vec::with_capacity(req.method_calls.len());
    for (name, Unchecked(args), call) in req.method_calls {
        let (rname, result) = if !uses_masked && name.starts_with("MaskedEmail/") {
            method_error("unknownMethod", "add the MaskedEmail capability to `using`")
        } else {
            call_one(ctx, who, &name, args).await?
        };
        out.push((rname, Unchecked(result), call));
    }
    let state = ctx
        .state(&who.user)
        .await
        .map_err(|()| JmapError::Storage)?;
    Ok(Response {
        method_responses: out,
        session_state: state.to_string(),
    })
}

async fn call_one(
    ctx: &Ctx,
    who: &Principal,
    name: &str,
    args: Value,
) -> Result<(String, Value), JmapError> {
    let Value::Object(args) = args else {
        return Ok(method_error(
            "invalidArguments",
            "arguments must be an object",
        ));
    };
    if args.keys().any(|k| k.starts_with('#')) {
        return Ok(method_error(
            "invalidResultReference",
            "result references aren't supported",
        ));
    }
    let named = args.get("accountId").and_then(Value::as_str);
    let Some(by) = acting(ctx, who, named).await? else {
        return Ok(method_error("accountNotFound", "not your account"));
    };
    let create_only = who.scope == Scope::Create;
    let result = match name {
        "Core/echo" => Ok(Value::Object(args)),
        "MaskedEmail/set" => set(ctx, &by, &args).await?,
        _ if create_only => {
            return Ok(method_error(
                "forbidden",
                "this token may only create aliases",
            ));
        }
        "MaskedEmail/get" => get(ctx, &by, &args).await?,
        "MaskedEmail/changes" => changes(ctx, &by, &args).await?,
        "MaskedEmail/query" => query(ctx, &by, &args).await?,
        _ => {
            return Ok(method_error(
                "unknownMethod",
                format!("`{name}` isn't supported"),
            ));
        }
    };
    Ok(match result {
        Ok(v) => (name.to_owned(), v),
        Err((kind, why)) => method_error(kind, why),
    })
}

type MethodResult = Result<Value, (&'static str, String)>;

async fn get(ctx: &Ctx, by: &Acting, args: &Map<String, Value>) -> Result<MethodResult, JmapError> {
    let ids: Option<Vec<String>> = match args.get("ids") {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        ),
        Some(_) => {
            return Ok(Err((
                "invalidArguments",
                "`ids` must be an array or null".into(),
            )));
        }
    };
    if ids.as_ref().is_some_and(|i| i.len() > MAX_OBJECTS) {
        return Ok(Err((
            "requestTooLarge",
            format!("at most {MAX_OBJECTS} ids"),
        )));
    }
    let (state, mine) = ctx.mine(&by.owner).await?;
    let (list, not_found): (Vec<Value>, Vec<String>) = match ids {
        None => (
            mine.iter()
                .map(|a| masked(a, by, &ctx.parts.spool))
                .collect(),
            Vec::new(),
        ),
        Some(ids) => {
            let mut list = Vec::new();
            let mut missing = Vec::new();
            for id in ids {
                match mine.iter().find(|a| a.id == id) {
                    Some(a) => list.push(masked(a, by, &ctx.parts.spool)),
                    None => missing.push(id),
                }
            }
            (list, missing)
        }
    };
    Ok(Ok(
        json!({"accountId": by.account, "state": state.to_string(), "list": list, "notFound": not_found}),
    ))
}

async fn set(ctx: &Ctx, by: &Acting, args: &Map<String, Value>) -> Result<MethodResult, JmapError> {
    let old_state = ctx
        .state(&by.owner)
        .await
        .map_err(|()| JmapError::Storage)?;
    if let Some(s) = args.get("ifInState").and_then(Value::as_str)
        && s != old_state.to_string()
    {
        return Ok(Err(("stateMismatch", "the state has moved on".into())));
    }
    let create = args
        .get("create")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let update = args
        .get("update")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let destroy: Vec<String> = args
        .get("destroy")
        .and_then(Value::as_array)
        .map_or_default(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        });
    if create.len() + update.len() + destroy.len() > MAX_OBJECTS {
        return Ok(Err((
            "requestTooLarge",
            format!("at most {MAX_OBJECTS} objects"),
        )));
    }
    let who = &by.who;
    if who.scope == Scope::Create && (!update.is_empty() || !destroy.is_empty()) {
        return Ok(Err((
            "forbidden",
            "this token may only create aliases".into(),
        )));
    }

    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (cid, obj) in create {
        let Value::Object(obj) = obj else {
            not_created.insert(cid, set_error("invalidProperties", "not an object"));
            continue;
        };
        let req = match new_alias(&obj, who) {
            Ok(r) => NewAlias {
                delegate: by.delegate(),
                ..r
            },
            Err(e) => {
                not_created.insert(cid, set_error("invalidProperties", e));
                continue;
            }
        };
        match ctx.parts.aliases.create(&by.owner, req).await {
            Ok(a) => {
                crate::metrics::inc(&ctx.parts.metrics.aliases_created, &[("via", "jmap")]);
                created.insert(cid, masked(&a, by, &ctx.parts.spool));
            }
            Err(e) => {
                not_created.insert(cid, alias_set_error(&e));
            }
        }
    }

    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (id, obj) in update {
        let patch = match obj
            .as_object()
            .ok_or_else(|| "not an object".to_owned())
            .and_then(|o| patch_of(o, who))
        {
            Ok(p) => AliasPatch {
                delegate: by.delegate(),
                ..p
            },
            Err(e) => {
                not_updated.insert(id, set_error("invalidProperties", e));
                continue;
            }
        };
        match ctx.parts.aliases.update(Some(&by.owner), &id, patch).await {
            Ok(_) => {
                updated.insert(id, Value::Null);
            }
            Err(e) => {
                not_updated.insert(id, alias_set_error(&e));
            }
        }
    }

    let (mut destroyed, mut not_destroyed) = (Vec::new(), Map::new());
    for id in destroy {
        let patch = AliasPatch {
            state: Some(AliasState::Deleted),
            by: who.credential.clone(),
            delegate: by.delegate(),
            ..AliasPatch::default()
        };
        match ctx.parts.aliases.update(Some(&by.owner), &id, patch).await {
            Ok(_) => destroyed.push(id),
            Err(e) => {
                not_destroyed.insert(id, alias_set_error(&e));
            }
        }
    }
    let new_state = ctx
        .state(&by.owner)
        .await
        .map_err(|()| JmapError::Storage)?;
    let nullable = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(Ok(json!({
        "accountId": by.account,
        "oldState": old_state.to_string(),
        "newState": new_state.to_string(),
        "created": nullable(created),
        "updated": nullable(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": nullable(not_created),
        "notUpdated": nullable(not_updated),
        "notDestroyed": nullable(not_destroyed),
    })))
}

async fn changes(
    ctx: &Ctx,
    by: &Acting,
    args: &Map<String, Value>,
) -> Result<MethodResult, JmapError> {
    let Some(since) = args
        .get("sinceState")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return Ok(Err((
            "cannotCalculateChanges",
            "unknown `sinceState`".into(),
        )));
    };
    let max = args
        .get("maxChanges")
        .and_then(Value::as_u64)
        .map_or(usize::MAX, |m| {
            usize::try_from(m).unwrap_or(usize::MAX).max(1)
        });
    let (state, mine) = ctx.mine(&by.owner).await?;
    if since > state {
        return Ok(Err((
            "cannotCalculateChanges",
            "`sinceState` is from the future".into(),
        )));
    }
    let mut moved: Vec<&Alias> = mine.iter().filter(|a| a.modseq > since).collect();
    moved.sort_by_key(|a| a.modseq);
    let more = moved.len() > max;
    moved.truncate(max);
    let new_state = if more {
        moved.last().map_or(state, |a| a.modseq)
    } else {
        state
    };
    let (created, updated): (Vec<&Alias>, Vec<&Alias>) =
        moved.into_iter().partition(|a| a.created_seq > since);
    let ids = |v: Vec<&Alias>| v.into_iter().map(|a| a.id.clone()).collect::<Vec<_>>();
    Ok(Ok(json!({
        "accountId": by.account,
        "oldState": since.to_string(),
        "newState": new_state.to_string(),
        "hasMoreChanges": more,
        "created": ids(created),
        "updated": ids(updated),
        "destroyed": [],
    })))
}

async fn query(
    ctx: &Ctx,
    by: &Acting,
    args: &Map<String, Value>,
) -> Result<MethodResult, JmapError> {
    let state_filter = match args.get("filter").and_then(|f| f.get("state")) {
        None | Some(Value::Null) => None,
        Some(v) => match state_of(v) {
            Ok(s) => Some(s),
            Err(e) => return Ok(Err(("unsupportedFilter", e))),
        },
    };
    let position = args
        .get("position")
        .and_then(Value::as_u64)
        .map_or(0, |p| usize::try_from(p).unwrap_or(usize::MAX));
    let limit = args
        .get("limit")
        .and_then(Value::as_u64)
        .map_or(MAX_OBJECTS, |l| {
            usize::try_from(l).unwrap_or(MAX_OBJECTS).min(MAX_OBJECTS)
        });
    let (state, mut mine) = ctx.mine(&by.owner).await?;
    mine.retain(|a| state_filter.is_none_or(|s| a.state == s));
    mine.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| b.id.cmp(&a.id))
    });
    let total = mine.len();
    let ids: Vec<String> = mine
        .into_iter()
        .skip(position)
        .take(limit)
        .map(|a| a.id)
        .collect();
    Ok(Ok(json!({
        "accountId": by.account,
        "queryState": state.to_string(),
        "canCalculateChanges": false,
        "position": position.min(total),
        "ids": ids,
        "total": total,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(scope: Scope) -> Principal {
        Principal {
            user: "local:me".into(),
            scope,
            admin: false,
            credential: "web session".into(),
            session: true,
        }
    }

    #[test]
    fn create_arguments() {
        let args = json!({"state": "enabled", "forDomain": "shop.test", "email": "x@example.org"});
        let req = new_alias(args.as_object().unwrap(), &who(Scope::Manage)).unwrap();
        assert_eq!(req.state, Some(AliasState::Enabled));
        assert_eq!(req.note.for_domain.as_deref(), Some("shop.test"));
        assert_eq!(req.email.as_deref(), Some("x@example.org"));
        // The web UI needs an account key to create; a token client keeps the address itself.
        assert!(req.require_account_key);
        let token = Principal {
            session: false,
            credential: "token \"pm\"".into(),
            ..who(Scope::Manage)
        };
        assert!(
            !new_alias(args.as_object().unwrap(), &token)
                .unwrap()
                .require_account_key
        );
        // A create token can't choose the address, and nobody but an admin the target.
        assert!(new_alias(args.as_object().unwrap(), &who(Scope::Create)).is_err());
        assert!(
            new_alias(
                json!({"target": "x@y"}).as_object().unwrap(),
                &who(Scope::Manage)
            )
            .is_err()
        );
        assert!(
            new_alias(
                json!({"state": "deleted"}).as_object().unwrap(),
                &who(Scope::Manage)
            )
            .is_err()
        );
    }

    #[test]
    fn patches() {
        let p = patch_of(
            json!({"state": "paused", "rate": null})
                .as_object()
                .unwrap(),
            &who(Scope::Manage),
        )
        .unwrap();
        assert_eq!(p.state, Some(AliasState::Paused));
        assert_eq!(p.rate, Some(None));
        assert!(p.note.is_none());
        assert!(
            patch_of(
                json!({"email": "a@b"}).as_object().unwrap(),
                &who(Scope::Manage)
            )
            .is_err()
        );
    }
}
