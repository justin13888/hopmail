//! The control socket: `data_dir/control.sock`, mode 0600. The `hopmail-relay user|token|alias|status`
//! commands talk to the running queue through it, since the queue holds the state database open.
//!
//! One JSON request per line, one JSON response per line. Access is whoever can open the socket
//! file, i.e. the queue's own user (and root); there is no other authentication.

use std::path::Path;

use hopmail_core::hash::token_digest;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::watch;

use crate::aliases::{AliasPatch, Aliases, NewAlias};
use crate::model::{Alias, AliasState, Delegation, Scope, Token, User, now_ms};
use crate::spool::Spool;
use crate::store::Store;

/// A request on the control socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
pub enum Request {
    /// Creates a local user, or updates one.
    UserAdd {
        /// Name; the id becomes `local:<name>`.
        name: String,
        /// Default delivery target.
        target: Option<String>,
        /// Admin in the web UI. `None` keeps an existing user's flag, and makes a new user a
        /// non-admin.
        #[serde(default)]
        admin: Option<bool>,
    },
    /// Sets or clears any user's own delivery target, `oidc:` users included.
    UserSetTarget {
        /// The user id (`local:…` or `oidc:…`).
        id: String,
        /// The new target, sealed to the drain. `None` clears it, so their mail goes to
        /// `default_target` unless an alias has its own.
        target: Option<String>,
    },
    /// Sets how many addresses a user may choose, deleted ones included.
    UserSetLimit {
        /// The user id (`local:…` or `oidc:…`).
        id: String,
        /// The new limit. Below what they hold, it only stops new choices.
        limit: u32,
    },
    /// Lets one user manage another's aliases in the web UI.
    DelegateAdd {
        /// Whose aliases (user id).
        user: String,
        /// Who may manage them (user id).
        delegate: String,
    },
    /// Ends a delegate's access.
    DelegateRemove {
        /// Whose aliases (user id).
        user: String,
        /// Who managed them (user id).
        delegate: String,
    },
    /// Every delegation, optionally only one owner's.
    DelegateList {
        /// Whose aliases (user id).
        user: Option<String>,
    },
    /// Every user.
    UserList,
    /// Removes a user, revokes their tokens and deletes their aliases.
    UserRemove {
        /// The user id (`local:…` or `oidc:…`).
        id: String,
    },
    /// Issues a token. The secret is shown once.
    TokenCreate {
        /// Owner id.
        user: String,
        /// `create` or `manage`.
        scope: Scope,
        /// A label.
        name: String,
    },
    /// Tokens, optionally one user's.
    TokenList {
        /// Owner id.
        user: Option<String>,
    },
    /// Revokes a token by its id.
    TokenRevoke {
        /// Token id.
        id: String,
    },
    /// Creates an alias.
    AliasAdd {
        /// Owner id.
        user: String,
        /// A specific address, or generate one.
        email: Option<String>,
        /// Class: `direct` or a handoff class name.
        class: Option<String>,
        /// Initial state (default `enabled` from the CLI).
        state: Option<AliasState>,
        /// Its own inboxes, instead of the owner's target.
        #[serde(default)]
        targets: Vec<String>,
    },
    /// Replaces an alias's own inboxes.
    AliasSetTargets {
        /// Alias id or address.
        alias: String,
        /// The inboxes; none returns it to the owner's target.
        targets: Vec<String>,
    },
    /// Aliases, optionally one user's.
    AliasList {
        /// Owner id.
        user: Option<String>,
    },
    /// Changes an alias's state.
    AliasSet {
        /// Alias id or address.
        alias: String,
        /// New state.
        state: AliasState,
    },
    /// Queue usage.
    Status,
}

/// A response on the control socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Response {
    /// Done, nothing to show.
    Ok,
    /// Users.
    Users(Vec<User>),
    /// Delegations.
    Delegations(Vec<Delegation>),
    /// Tokens.
    Tokens(Vec<Token>),
    /// A new token: its record and the secret, shown once.
    NewToken {
        /// The record.
        token: Token,
        /// The secret.
        secret: String,
    },
    /// Aliases.
    Aliases(Vec<Alias>),
    /// Queue usage.
    Status {
        /// Messages queued.
        messages: u64,
        /// Sealed bytes queued.
        bytes: u64,
        /// Refusing new mail (above high water).
        refusing: bool,
        /// Age of the oldest message in seconds.
        oldest_seconds: Option<i64>,
    },
    /// Refused.
    Error(String),
}

/// Issues a token for `owner`: a random secret, of which only the SHA-256 is stored.
pub async fn issue_token(
    aliases: &Aliases,
    owner: &str,
    scope: Scope,
    name: &str,
) -> Result<(Token, String), String> {
    let secret = format!(
        "hm{}_{}",
        &scope.as_str()[..1],
        hopmail_core::id::random_token()
    );
    let token = Token {
        id: ulid::Ulid::generate().to_string()[18..].to_ascii_lowercase(),
        owner: owner.to_owned(),
        scope,
        name: name.to_owned(),
        created_at: now_ms(),
        last_used_at: None,
    };
    let (t, digest) = (token.clone(), token_digest(&secret));
    aliases
        .store()
        .run(move |s| s.put_token(&digest, &t))
        .await
        .map_err(|e| e.to_string())?;
    Ok((token, secret))
}

/// The user `user add` stores: `existing` with only what the request gives changed, or a new
/// non-admin user with `chosen_alias_limit` where there is none.
fn upsert_local_user(
    existing: Option<User>,
    id: String,
    name: String,
    sealed_target: Option<String>,
    admin: Option<bool>,
    chosen_alias_limit: u32,
) -> User {
    let mut u = existing.unwrap_or_else(|| User {
        id,
        name,
        sealed_target: None,
        account_public: None,
        admin: false,
        chosen_alias_limit,
        created_at: now_ms(),
    });
    u.sealed_target = sealed_target.or(u.sealed_target);
    u.admin = admin.unwrap_or(u.admin);
    u
}

/// Applies `patch` to an alias named by id or address.
async fn patch_alias(aliases: &Aliases, alias: &str, patch: AliasPatch) -> Response {
    let key = alias.to_owned();
    let found = aliases
        .store()
        .run(move |s| {
            Ok(if key.contains('@') {
                s.alias(&key)?
            } else {
                s.alias_by_id(&key)?
            })
        })
        .await;
    let id = match found {
        Ok(Some(a)) => a.id,
        Ok(None) => return Response::Error(format!("no alias `{alias}`")),
        Err(e) => return Response::Error(e.to_string()),
    };
    let patch = AliasPatch {
        by: "control socket".into(),
        ..patch
    };
    aliases.update(None, &id, patch).await.map_or_else(
        |e| Response::Error(e.to_string()),
        |a| Response::Aliases(vec![a]),
    )
}

async fn handle(req: Request, aliases: &Aliases, spool: &Spool) -> Response {
    let store = aliases.store().clone();
    let err = |e: &dyn std::fmt::Display| Response::Error(e.to_string());
    match req {
        Request::UserAdd {
            name,
            target,
            admin,
        } => {
            let sealed = match target
                .as_deref()
                .map(|t| aliases.seal_target(t))
                .transpose()
            {
                Ok(s) => s,
                Err(e) => return err(&e),
            };
            let id = format!("local:{name}");
            let limit = aliases.chosen_alias_limit();
            match store
                .run(move |s| {
                    let u = upsert_local_user(s.user(&id)?, id, name, sealed, admin, limit);
                    s.put_user(&u)?;
                    Ok(u)
                })
                .await
            {
                Ok(u) => Response::Users(vec![u]),
                Err(e) => err(&e),
            }
        }
        Request::UserSetTarget { id, target } => {
            let sealed = match target
                .as_deref()
                .map(|t| aliases.seal_target(t))
                .transpose()
            {
                Ok(s) => s,
                Err(e) => return err(&e),
            };
            let key = id.clone();
            match store
                .run(move |s| {
                    let Some(mut u) = s.user(&key)? else {
                        return Ok(None);
                    };
                    u.sealed_target = sealed;
                    s.put_user(&u)?;
                    Ok(Some(u))
                })
                .await
            {
                Ok(Some(u)) => Response::Users(vec![u]),
                Ok(None) => Response::Error(format!("no user `{id}`")),
                Err(e) => err(&e),
            }
        }
        Request::UserSetLimit { id, limit } => {
            let key = id.clone();
            match store
                .run(move |s| s.set_chosen_alias_limit(&key, limit))
                .await
            {
                Ok(Some(u)) => Response::Users(vec![u]),
                Ok(None) => Response::Error(format!("no user `{id}`")),
                Err(e) => err(&e),
            }
        }
        Request::DelegateAdd { user, delegate } => {
            match aliases
                .add_delegate(&user, &delegate, "control socket")
                .await
            {
                Ok(true) => Response::Ok,
                Ok(false) => Response::Error("no such pair of different users".into()),
                Err(e) => err(&e),
            }
        }
        Request::DelegateRemove { user, delegate } => {
            match aliases
                .remove_delegate(&user, &delegate, "control socket")
                .await
            {
                Ok(true) => Response::Ok,
                Ok(false) => Response::Error("no such delegate".into()),
                Err(e) => err(&e),
            }
        }
        Request::DelegateList { user } => store.run(Store::delegations).await.map_or_else(
            |e| err(&e),
            |v| {
                let mine = |d: &Delegation| user.as_ref().is_none_or(|u| *u == d.owner);
                Response::Delegations(v.into_iter().filter(mine).collect())
            },
        ),
        Request::UserList => store
            .run(Store::users)
            .await
            .map_or_else(|e| err(&e), Response::Users),
        Request::UserRemove { id } => match store.run(move |s| s.delete_user(&id)).await {
            Ok(true) => Response::Ok,
            Ok(false) => Response::Error("no such user".into()),
            Err(e) => err(&e),
        },
        Request::TokenCreate { user, scope, name } => {
            let u = user.clone();
            match store.run(move |s| s.user(&u)).await {
                Ok(Some(_)) => {}
                Ok(None) => return Response::Error(format!("no user `{user}`")),
                Err(e) => return err(&e),
            }
            match issue_token(aliases, &user, scope, &name).await {
                Ok((token, secret)) => Response::NewToken { token, secret },
                Err(e) => Response::Error(e),
            }
        }
        Request::TokenList { user } => store
            .run(move |s| s.tokens(user.as_deref()))
            .await
            .map_or_else(|e| err(&e), Response::Tokens),
        Request::TokenRevoke { id } => match store.run(move |s| s.revoke_token(&id, None)).await {
            Ok(true) => Response::Ok,
            Ok(false) => Response::Error("no such token".into()),
            Err(e) => err(&e),
        },
        Request::AliasAdd {
            user,
            email,
            class,
            state,
            targets,
        } => {
            let u = user.clone();
            match store.run(move |s| s.user(&u)).await {
                Ok(Some(_)) => {}
                Ok(None) => return Response::Error(format!("no user `{user}`")),
                Err(e) => return err(&e),
            }
            let req = NewAlias {
                email,
                class,
                state: Some(state.unwrap_or(AliasState::Enabled)),
                targets,
                created_by: "cli".into(),
                by: "control socket".into(),
                unrestricted: true,
                ..NewAlias::default()
            };
            aliases
                .create(&user, req)
                .await
                .map_or_else(|e| err(&e), |a| Response::Aliases(vec![a]))
        }
        Request::AliasList { user } => store
            .run(move |s| s.aliases(user.as_deref()))
            .await
            .map_or_else(|e| err(&e), Response::Aliases),
        Request::AliasSet { alias, state } => {
            let patch = AliasPatch {
                state: Some(state),
                ..AliasPatch::default()
            };
            patch_alias(aliases, &alias, patch).await
        }
        Request::AliasSetTargets { alias, targets } => {
            let patch = AliasPatch {
                targets: Some(targets),
                ..AliasPatch::default()
            };
            patch_alias(aliases, &alias, patch).await
        }
        Request::Status => match spool.usage_with_oldest().await {
            Ok(u) => Response::Status {
                messages: u.messages,
                bytes: u.bytes,
                refusing: u.refusing,
                oldest_seconds: u.oldest_arrival.map(|a| (now_ms() - a) / 1000),
            },
            Err(e) => err(&e),
        },
    }
}

/// Serves the control socket until `shutdown`.
#[cfg(unix)]
pub async fn serve(
    path: &Path,
    aliases: Aliases,
    spool: Spool,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(path);
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!(socket = %path.display(), "control socket up");
    loop {
        let (stream, _) = tokio::select! {
            r = listener.accept() => r?,
            _ = shutdown.changed() => break,
        };
        let (aliases, spool) = (aliases.clone(), spool.clone());
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut lines = BufReader::new(r).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let resp = match serde_json::from_str::<Request>(&line) {
                    Ok(req) => {
                        let op = serde_json::to_value(&req)
                            .ok()
                            .and_then(|v| v.get("op").and_then(|o| o.as_str()).map(str::to_owned));
                        tracing::info!(op = op.as_deref().unwrap_or("?"), "control request");
                        handle(req, &aliases, &spool).await
                    }
                    Err(e) => Response::Error(format!("bad request: {e}")),
                };
                let mut out = serde_json::to_vec(&resp).unwrap_or_default();
                out.push(b'\n');
                if w.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
    }
    let _ = std::fs::remove_file(path);
    Ok(())
}

/// Sends one request to a running queue.
#[cfg(unix)]
pub fn call(path: &Path, req: &Request) -> Result<Response, String> {
    use std::io::{BufRead as _, Write as _};
    let mut s = std::os::unix::net::UnixStream::connect(path).map_err(|e| {
        format!(
            "connecting to {}: {e} (is the relay running, and are you its user?)",
            path.display()
        )
    })?;
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    s.write_all(&line).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    std::io::BufReader::new(s)
        .read_line(&mut resp)
        .map_err(|e| e.to_string())?;
    serde_json::from_str(&resp).map_err(|e| format!("bad response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add(existing: Option<User>, target: Option<&str>, admin: Option<bool>) -> User {
        upsert_local_user(
            existing,
            "local:alice".into(),
            "alice".into(),
            target.map(str::to_owned),
            admin,
            10,
        )
    }

    #[test]
    fn a_new_user_is_not_an_admin_unless_asked() {
        assert!(!add(None, None, None).admin);
        assert!(add(None, None, Some(true)).admin);
    }

    #[test]
    fn updating_the_target_keeps_the_admin_flag() {
        let admin = add(None, Some("old"), Some(true));
        let u = add(Some(admin.clone()), Some("new"), None);
        assert!(u.admin);
        assert_eq!(u.sealed_target.as_deref(), Some("new"));
        assert_eq!(u.created_at, admin.created_at);
    }

    #[test]
    fn the_admin_flag_changes_only_when_given() {
        let u = add(None, Some("t"), Some(true));
        let u = add(Some(u), None, Some(false));
        assert!(!u.admin);
        assert_eq!(u.sealed_target.as_deref(), Some("t"));
        assert!(add(Some(u), None, Some(true)).admin);
    }

    fn relay() -> (tempfile::TempDir, Aliases, Spool) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::Store::open(
            &dir.path().join("state.redb"),
            hopmail_core::hash::HashKey::generate(),
        )
        .unwrap();
        let seal =
            hopmail_core::seal::Recipients::load(&[hopmail_core::seal::generate().recipient])
                .unwrap();
        let spool = Spool::open(
            dir.path(),
            store.clone(),
            std::sync::Arc::new(hopmail_core::config::Limits::default()),
        )
        .unwrap();
        let aliases = Aliases::new(store, vec!["example.org".into()], vec![], seal);
        (dir, aliases, spool)
    }

    #[tokio::test]
    async fn set_target_changes_an_oidc_users_target_and_nothing_else() {
        let (_d, al, sp) = relay();
        let u = User {
            id: "oidc:abc".into(),
            name: "Alice".into(),
            sealed_target: None,
            account_public: None,
            admin: true,
            chosen_alias_limit: 10,
            created_at: 7,
        };
        al.ensure_user(u.clone()).await.unwrap();
        let set = |target: Option<&str>| Request::UserSetTarget {
            id: "oidc:abc".into(),
            target: target.map(str::to_owned),
        };

        let Response::Users(got) = handle(set(Some("alice@mail.test")), &al, &sp).await else {
            panic!("not users")
        };
        let sealed = got[0].sealed_target.clone().expect("sealed");
        assert_ne!(sealed, "alice@mail.test", "stored sealed, not plain");
        assert_eq!(
            (got[0].admin, got[0].created_at, &*got[0].name),
            (true, 7, "Alice")
        );
        // A later sign-in keeps what the admin set.
        let again = al.ensure_user(u).await.unwrap();
        assert_eq!(again.sealed_target.as_deref(), Some(sealed.as_str()));

        let Response::Users(got) = handle(set(None), &al, &sp).await else {
            panic!("not users")
        };
        assert_eq!(got[0].sealed_target, None);

        assert!(matches!(
            handle(set(Some("not an address")), &al, &sp).await,
            Response::Error(_)
        ));
        let missing = Request::UserSetTarget {
            id: "oidc:nobody".into(),
            target: Some("x@mail.test".into()),
        };
        assert!(
            matches!(handle(missing, &al, &sp).await, Response::Error(e) if e.contains("no user"))
        );
    }

    #[tokio::test]
    async fn set_limit_changes_only_the_limit() {
        let (_d, al, sp) = relay();
        let add = Request::UserAdd {
            name: "alice".into(),
            target: None,
            admin: Some(true),
        };
        let Response::Users(made) = handle(add, &al, &sp).await else {
            panic!("not users")
        };
        assert_eq!(made[0].chosen_alias_limit, al.chosen_alias_limit());
        let set = |id: &str| Request::UserSetLimit {
            id: id.into(),
            limit: 3,
        };
        let Response::Users(got) = handle(set("local:alice"), &al, &sp).await else {
            panic!("not users")
        };
        assert_eq!(
            (got[0].chosen_alias_limit, got[0].admin, got[0].created_at),
            (3, true, made[0].created_at)
        );
        assert!(
            matches!(handle(set("local:nobody"), &al, &sp).await, Response::Error(e) if e.contains("no user"))
        );
    }

    #[test]
    fn a_request_without_admin_leaves_it_unset() {
        let req: Request = serde_json::from_str(r#"{"op":"user-add","name":"alice"}"#).unwrap();
        assert!(matches!(req, Request::UserAdd { admin: None, .. }));
    }
}
