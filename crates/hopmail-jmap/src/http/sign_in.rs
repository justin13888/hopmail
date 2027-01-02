//! Signing in by HTTP Basic (RFC 7617), once for each connection.

use std::sync::{Arc, Mutex, PoisonError};

use data_encoding::BASE64;
use futures_util::FutureExt as _;
use futures_util::future::BoxFuture;
use hopmail_model::{AccountId, Client, Credential, Ended, Error, Protocol, Session};
use kynos::extract::FromRequestParts;
use kynos::http::{HeaderMap, Parts, header};
use sha2::{Digest as _, Sha256};

use super::Connection;
use super::load::{Kept, Presence};
use super::reply::Reply;
use super::sent::Whose;

/// How many people one connection may sign in. Behind a proxy it may be more than one.
const PEOPLE: usize = 8;

/// Someone who has signed in by this connection.
pub(crate) struct SignedIn {
    /// Of what was presented: a later request with the same needs no sign-in.
    key: [u8; 32],
    pub(crate) account: AccountId,
    pub(crate) session: Arc<dyn Session>,
    /// Comes once the session is over. It's asked for only once, because the answer may be another
    /// process's and take a moment: whoever asked anew each time would never hear it.
    ended: Mutex<BoxFuture<'static, Ended>>,
    /// The same for every sign-in to the account by this connection.
    pub(crate) presence: Arc<Presence>,
}

/// The people on one connection.
#[derive(Default)]
pub(crate) struct People {
    signed_in: Vec<Arc<SignedIn>>,
    /// Also of those whose sign-in was pushed out or is over, while anything of theirs is left.
    present: Kept<Presence>,
}

impl SignedIn {
    /// Whether the session is known to be over. Not to be asked again after that.
    fn is_over(&self) -> bool {
        // Nothing here panics while holding it.
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.as_mut().now_or_never().is_some()
    }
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
        let one = signed_in(&parts.headers, here).await?;
        // From here on, whatever this request is answered is theirs.
        if let Some(whose) = parts.extensions.get::<Whose>() {
            whose.is(&one.presence);
        }
        Ok(Self(one))
    }
}

async fn signed_in(headers: &HeaderMap, here: &Connection) -> Result<Arc<SignedIn>, Reply> {
    let credential = credential(headers).ok_or_else(Reply::sign_in)?;
    let given = headers.get(header::AUTHORIZATION);
    let key = Sha256::digest(given.ok_or_else(Reply::sign_in)?).into();
    let mut people = here.people.lock().await;
    let People { signed_in, present } = &mut *people;
    // One that has ended must not be used again, whatever it was for (PWD.8).
    signed_in.retain(|one| !one.is_over());
    if let Some(one) = signed_in.iter().find(|one| one.key == key) {
        return Ok(one.clone());
    }
    let front = &here.front;
    // Who connects isn't known here, so only the id is slowed after wrong guesses (PWD.15).
    let session = front
        .sign_in
        .sign_in(&credential, Protocol::Mail, &Client::default())
        .await
        .map_err(|error| match error {
            // Nothing that was sent is too large.
            Error::TooLarge { .. } => Reply::too_many("too many connections"),
            error => error.into(),
        })?;
    let account = session.profile().await?.account;
    let presence = if let Some(presence) = present.get(account) {
        presence
    } else {
        let share = front.load.share(account, &front.limits);
        let new = Presence::new(&share, &front.limits, front.parsers.parser()).await;
        let new = new.ok_or_else(|| Reply::too_many("too many connections"))?;
        present.keep(account, new)
    };
    let over = session.clone();
    let one = Arc::new(SignedIn {
        key,
        account,
        session,
        ended: Mutex::new(async move { over.ended().await }.boxed()),
        presence,
    });
    if signed_in.len() >= PEOPLE {
        signed_in.remove(0);
    }
    // From now on, the end is waited for.
    if !one.is_over() {
        signed_in.push(one.clone());
    }
    Ok(one)
}
