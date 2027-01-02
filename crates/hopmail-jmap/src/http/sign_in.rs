//! Signing in by HTTP Basic (RFC 7617), once for each connection.

use std::sync::Arc;

use data_encoding::BASE64;
use futures_util::FutureExt as _;
use hopmail_model::{AccountId, Client, Credential, Parser, Protocol, Session};
use kynos::extract::FromRequestParts;
use kynos::http::{HeaderMap, Parts, header};
use sha2::{Digest as _, Sha256};

use super::Connection;
use super::load::{Share, Turn};
use super::reply::Reply;

/// How many people one connection may sign in. Behind a proxy it may be more than one.
const PEOPLE: usize = 8;

/// Someone who has signed in by this connection.
pub(crate) struct SignedIn {
    /// Of what was presented: a later request with the same needs no sign-in.
    key: [u8; 32],
    pub(crate) account: AccountId,
    pub(crate) session: Arc<dyn Session>,
    /// Their own (ARC.12).
    pub(crate) parser: Arc<dyn Parser>,
    pub(crate) share: Arc<Share>,
    _connection: Turn,
}

/// Who a request is from.
pub(crate) struct Who(pub(crate) Arc<SignedIn>);

/// The user and password in `Authorization`, if it's that.
fn credential(headers: &HeaderMap) -> Option<Credential> {
    let (scheme, token) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let token = BASE64.decode(token.trim().as_bytes()).ok()?;
    let token = String::from_utf8(token).ok()?;
    let (user, password) = token.split_once(':')?;
    Some(Credential::AppPassword {
        user: user.to_owned(),
        password: password.into(),
    })
}

impl FromRequestParts<Connection> for Who {
    type Rejection = Reply;

    async fn from_request_parts(parts: &mut Parts, here: &Connection) -> Result<Self, Reply> {
        let credential = credential(&parts.headers).ok_or_else(Reply::sign_in)?;
        let given = parts.headers.get(header::AUTHORIZATION);
        let key = Sha256::digest(given.ok_or_else(Reply::sign_in)?).into();
        let mut all = here.signed_in.lock().await;
        // One that has ended must not be used again, whatever it was for (PWD.8).
        all.retain(|one| one.session.ended().now_or_never().is_none());
        if let Some(one) = all.iter().find(|one| one.key == key) {
            return Ok(Self(one.clone()));
        }
        let front = &here.front;
        // Who connects isn't known here, so only the id is slowed after wrong guesses (PWD.15).
        let session = front
            .sign_in
            .sign_in(&credential, Protocol::Mail, &Client::default())
            .await?;
        let account = session.profile().await?.account;
        let share = front.load.share(account, &front.limits);
        let connection = share.connections.take(1).await;
        let one = Arc::new(SignedIn {
            key,
            account,
            session,
            parser: front.parsers.parser(),
            _connection: connection.ok_or_else(|| Reply::too_many("too many connections"))?,
            share,
        });
        if all.len() >= PEOPLE {
            all.remove(0);
        }
        all.push(one.clone());
        Ok(Self(one))
    }
}
