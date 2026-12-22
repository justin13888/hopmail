//! Who is calling the public API: an API token (`Authorization: Bearer`) or a browser session
//! (the `__Host-hopmail` cookie the sign-in sets).
//!
//! Sessions are also guarded against cross-site requests: a request a browser marks as coming
//! from another site (`Sec-Fetch-Site`), or whose `Origin` isn't `api.public_url`, is refused
//! whatever its cookie. Together with `SameSite=Strict` this replaces a CSRF token.
//!
//! One `Origin` besides `api.public_url` passes: `null` on a request the browser marks
//! `Sec-Fetch-Site: same-origin`. Under this API's `Referrer-Policy: no-referrer`, that's what
//! browsers send with a form POST from the UI's own page, such as signing out. A page can't set
//! `Sec-Fetch-Site`, and one with an opaque origin (a sandboxed frame) is marked `cross-site`.

use hopmail_core::hash::token_digest;
use hopmail_core::telemetry::kind;
use kynos::error::rejection::AuthRejection;
use kynos::prelude::*;
use kynos::security::Authenticator;
use kynos::security::carrier::{ApiKey, BearerToken};

use crate::model::{Scope, now_ms};
use crate::store::Store;

/// The session cookie's name. `__Host-` makes browsers insist on `Secure`, `Path=/` and no
/// `Domain`, so a sibling subdomain can't set or read it.
pub const SESSION_COOKIE: &str = "__Host-hopmail";

/// An authenticated caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// The user id.
    pub user: String,
    /// What the credential may do. Sessions may do everything.
    pub scope: Scope,
    /// The user is an admin (sessions only; tokens never carry admin rights).
    pub admin: bool,
    /// Which credential, for the owner's history: `token "<name>"` or `web session`.
    pub credential: String,
    /// The caller is the web UI, signed in with the session cookie, rather than an API token.
    /// A session can't create an alias until its user has an account key: the web UI has nowhere
    /// to keep an address it was shown once, while a token client stores the address it gets.
    pub session: bool,
}

/// An API token, as issued by `hopmail-relay token create` or the web UI.
#[derive(SecurityScheme)]
#[security(bearer, unavailable)]
#[security(name = "ApiToken", credential = Principal, description = "An API token; `create` tokens may only create aliases")]
pub struct ApiToken;

/// A signed-in browser session.
#[derive(SecurityScheme)]
#[security(api_key(in = "cookie", name = "__Host-hopmail"), unavailable, reads = FetchMeta)]
#[security(name = "Session", credential = Principal, description = "The web UI's session cookie, set by /auth/callback")]
pub struct SessionCookie;

/// What a browser says about where a request came from.
#[derive(Debug, HeaderParams)]
pub struct FetchMeta {
    /// `same-origin`, `same-site`, `cross-site` or `none`.
    #[header(rename = "Sec-Fetch-Site")]
    site: Option<String>,
    /// The page's origin, on cross-origin and unsafe requests.
    #[header(rename = "Origin")]
    origin: Option<String>,
}

fn unavailable<S: kynos::security::SecurityScheme>(e: &dyn std::fmt::Display) -> AuthRejection {
    tracing::error!(kind = kind::STATE_DB, error = %e, "can't check a credential");
    AuthRejection::unavailable::<S>().with_retry_after(std::time::Duration::from_secs(5))
}

/// Checks API tokens against the store.
#[derive(Clone, Debug)]
pub struct Tokens {
    pub(crate) store: Store,
}

impl<C: Sync> Authenticator<ApiToken, C> for Tokens {
    async fn authenticate(
        &self,
        presented: BearerToken,
        _: &C,
    ) -> Result<Principal, AuthRejection> {
        let digest = token_digest(presented.as_str());
        let now = now_ms();
        let found = self
            .store
            .run(move |s| {
                let Some(mut t) = s.token(&digest)? else {
                    return Ok(None);
                };
                let Some(user) = s.user(&t.owner)? else {
                    return Ok(None);
                };
                if t.last_used_at.is_none_or(|l| now - l > 60_000) {
                    t.last_used_at = Some(now);
                    s.put_token(&digest, &t)?;
                }
                Ok(Some((t, user)))
            })
            .await
            .map_err(|e| unavailable::<ApiToken>(&e))?;
        let (token, user) = found.ok_or_else(AuthRejection::unauthenticated)?;
        Ok(Principal {
            user: user.id,
            scope: token.scope,
            admin: false,
            credential: format!("token {:?}", token.name),
            session: false,
        })
    }
}

/// Checks session cookies against the store.
#[derive(Clone, Debug)]
pub struct Sessions {
    pub(crate) store: Store,
    /// `scheme://host[:port]` of `api.public_url`.
    pub(crate) origin: String,
}

impl Sessions {
    fn same_origin(&self, meta: &FetchMeta) -> bool {
        let site_ok = meta
            .site
            .as_deref()
            .is_none_or(|s| s == "same-origin" || s == "none");
        let origin_ok = match meta.origin.as_deref() {
            None => true,
            Some("null") => meta.site.as_deref() == Some("same-origin"),
            Some(o) => o == self.origin,
        };
        site_ok && origin_ok
    }
}

impl<C: Sync> Authenticator<SessionCookie, C> for Sessions {
    async fn authenticate(
        &self,
        (cookie, meta): (ApiKey, FetchMeta),
        _: &C,
    ) -> Result<Principal, AuthRejection> {
        if !self.same_origin(&meta) {
            return Err(AuthRejection::forbidden());
        }
        let digest = token_digest(cookie.as_str());
        let now = now_ms();
        let found = self
            .store
            .run(move |s| {
                let Some(session) = s.session(&digest)?.filter(|x| x.expires_at > now) else {
                    return Ok(None);
                };
                s.user(&session.user)
            })
            .await
            .map_err(|e| unavailable::<SessionCookie>(&e))?;
        let user = found.ok_or_else(AuthRejection::unauthenticated)?;
        Ok(Principal {
            user: user.id,
            scope: Scope::Manage,
            admin: user.admin,
            credential: "web session".into(),
            session: true,
        })
    }
}

/// `scheme://host[:port]` of a URL, as browsers send it in `Origin`.
pub fn origin_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(
            origin_of("https://Hop.Example.org/x?y"),
            "https://hop.example.org"
        );
        assert_eq!(origin_of("http://localhost:8080"), "http://localhost:8080");
    }
}
