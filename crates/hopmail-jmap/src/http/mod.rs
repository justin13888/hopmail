//! The endpoints: the session, requests, files and the event source.

mod events;
mod files;
mod load;
mod reply;
mod sent;
mod sign_in;
mod stream;

use std::future::{pending, ready};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use hopmail_core::telemetry::kind;
use hopmail_model::{Parsers, Profile, SignIn};
use kynos::extract::connection::Connection as Peer;
use kynos::extract::describe::Describe;
use kynos::extract::{FromRequest, FromRequestParts};
use kynos::http::body::Body;
use kynos::http::{HeaderMap, HeaderValue, Parts, StatusCode, header};
use kynos::router::operation::OperationCx;
use kynos::router::service::Service;
use kynos::server::Server;
use kynos::{Error, Router};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Mutex, watch};

pub(crate) use self::load::Load;
use self::reply::Reply;
use self::sign_in::{SignedIn, Who};
use self::stream::{Activity, Busy, Watched};
use crate::call::{BadRequest, Request};
use crate::table::Table;
use crate::{Call, Jmap, Limits, json};

/// What all connections share.
#[derive(Clone)]
pub(crate) struct Front {
    pub(crate) origin: String,
    pub(crate) limits: Limits,
    pub(crate) sign_in: Arc<dyn SignIn>,
    pub(crate) parsers: Arc<dyn Parsers>,
    pub(crate) table: Table,
    pub(crate) load: Load,
}

/// One connection, and everything kept for it.
pub(crate) struct Connection {
    front: Arc<Front>,
    signed_in: Mutex<Vec<Arc<SignedIn>>>,
    stop: watch::Receiver<bool>,
    activity: Arc<Activity>,
}

/// Waits until the server stops. One that's gone without saying so can't.
async fn stopped(mut stop: watch::Receiver<bool>) {
    if stop.wait_for(|stop| *stop).await.is_err() {
        pending::<()>().await;
    }
}

impl Jmap {
    /// Serves one connection that's already inside TLS, by HTTP/1.1 or HTTP/2, until the client is
    /// done. Once `stop` turns true it finishes what's under way, ends event sources, and closes.
    pub async fn serve<S>(&self, stream: S, stop: watch::Receiver<bool>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let activity = Arc::new(Activity::default());
        let service = match self.service(stop.clone(), activity.clone()) {
            Ok(service) => service,
            Err(error) => {
                tracing::error!(kind = kind::PANIC, %error, "the JMAP service can't be built");
                return;
            }
        };
        let server = Server::new(service);
        let stream = Watched {
            stream,
            activity: activity.clone(),
        };
        // Nobody here may know the client's address, and nothing asks (PWD.15).
        let nowhere = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
        let served = match server.serve_io(stream, Peer::from_peer(nowhere, nowhere)) {
            Ok(served) => served,
            Err(error) => {
                tracing::error!(kind = kind::PANIC, %error, "the JMAP service can't be served");
                return;
            }
        };
        let finished = async {
            stopped(stop).await;
            activity.done().await;
        };
        let stalled = activity.outbox.stalled(self.0.limits.stalled);
        tokio::select! {
            // How a client leaves is its own business.
            _ = served => {}
            () = finished => {}
            () = stalled => tracing::debug!("a client left its answers, so its connection is closed"),
        }
    }

    /// The service of one connection.
    pub(crate) fn service(
        &self,
        stop: watch::Receiver<bool>,
        activity: Arc<Activity>,
    ) -> Result<Service<Connection>, Error> {
        Router::<Connection>::new()
            .mount(kynos::routes![
                session,
                api,
                files::upload,
                files::download,
                events::event_source,
            ])
            .intercept(sent::InPieces)
            // A browser that was once given the password sends it along with any site's forms.
            .intercept(kynos::middleware::csrf::Csrf::new())
            .build(Connection {
                front: self.0.clone(),
                signed_in: Mutex::default(),
                stop,
                activity,
            })
    }
}

/// The connection a request came by, and that it's under way.
pub(crate) struct Here {
    front: Arc<Front>,
    stop: watch::Receiver<bool>,
    _busy: Busy,
}

impl FromRequestParts<Connection> for Here {
    type Rejection = Reply;
    fn from_request_parts(
        _: &mut Parts,
        here: &Connection,
    ) -> impl Future<Output = Result<Self, Reply>> {
        ready(Ok(Self {
            front: here.front.clone(),
            stop: here.stop.clone(),
            _busy: here.activity.busy(),
        }))
    }
}

/// A request's header and body, as they come.
pub(crate) struct Raw {
    headers: HeaderMap,
    body: Body,
}

impl FromRequest<Connection> for Raw {
    type Rejection = Reply;
    fn from_request(
        parts: &mut Parts,
        body: Body,
        _: &Connection,
    ) -> impl Future<Output = Result<Self, Reply>> {
        ready(Ok(Self {
            headers: parts.headers.clone(),
            body,
        }))
    }
}

/// None of them is described: JMAP's own documents do that.
macro_rules! undescribed {
    ($($type:ty),*) => {$(
        impl Describe for $type {
            fn describe(_: &mut OperationCx<'_>) {}
        }
    )*};
}
undescribed!(Here, Raw, Who, events::LastEvent);

/// The session object (RFC 8620 section 2).
fn session_object(front: &Front, profile: &Profile) -> Value {
    let (mut capabilities, mut account, mut primary) = (Map::new(), Map::new(), Map::new());
    let id = profile.account.to_string();
    for capability in front.table.all() {
        capabilities.insert(capability.uri.to_owned(), capability.server.clone());
        if let Some(of_account) = &capability.account {
            account.insert(capability.uri.to_owned(), of_account.clone());
            primary.insert(capability.uri.to_owned(), json!(id));
        }
    }
    let first = profile.addresses.first();
    let username = first.map_or(profile.name.as_str(), |a| a.as_str());
    let origin = &front.origin;
    let mut session = json!({
        "capabilities": capabilities,
        "accounts": {
            &id: {
                "name": profile.name,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": account,
            },
        },
        "primaryAccounts": primary,
        "username": username,
        "apiUrl": format!("{origin}/jmap/api/"),
        "downloadUrl": format!("{origin}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl": format!("{origin}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!(
            "{origin}/jmap/eventsource/?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"
        ),
    });
    let state = Sha256::digest(session.to_string());
    session["state"] = json!(data_encoding::HEXLOWER.encode(&state[..8]));
    session
}

/// The session resource.
#[kynos::get("/.well-known/jmap", operation_id = "jmapSession")]
async fn session(who: Who, here: Here) -> Reply {
    match who.0.session.profile().await {
        Ok(profile) => {
            let session = session_object(&here.front, &profile);
            let never = HeaderValue::from_static("no-cache, no-store, must-revalidate");
            Reply::json(StatusCode::OK, &session).header(header::CACHE_CONTROL, never)
        }
        Err(error) => error.into(),
    }
}

/// Whether `headers` say the body is JSON.
fn is_json(headers: &HeaderMap) -> bool {
    let kind = headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok()).unwrap_or_default();
    let kind = kind.split(';').next().unwrap_or_default();
    kind.trim().eq_ignore_ascii_case("application/json")
}

/// Method calls.
#[kynos::post("/jmap/api/", operation_id = "jmapApi")]
async fn api(who: Who, here: Here, raw: Raw) -> Reply {
    run(&who.0, &here, raw)
        .await
        .unwrap_or_else(|refused| refused)
}

async fn run(who: &SignedIn, here: &Here, raw: Raw) -> Result<Reply, Reply> {
    let front = &*here.front;
    let limits = &front.limits;
    if !is_json(&raw.headers) {
        return Err(Reply::refused("notJSON", "send it as application/json"));
    }
    let busy = || Reply::busy("maxConcurrentRequests");
    let own = who.requests.take(1).await.ok_or_else(busy)?;
    let turn = who.share.requests.take(1).await.ok_or_else(busy)?;
    // The turn is what bounds it. Files that take all the room there is mustn't keep mail away.
    let (bytes, _) = files::collect(None, raw, limits.request_size, "maxSizeRequest").await?;
    let request = json::read(&bytes, limits.request_weight()).map_err(|why| match why {
        json::Unread::Json => Reply::refused("notJSON", "this isn't the JSON that JMAP takes"),
        json::Unread::TooHeavy => Reply::over("maxSizeRequest"),
    })?;
    drop(bytes);
    let request = Request::read(request, &front.table, limits).map_err(|bad| match bad {
        BadRequest::Shape(why) => Reply::refused("notRequest", why),
        BadRequest::Capability => Reply::refused(
            "unknownCapability",
            "using names a capability this server doesn't have",
        ),
        BadRequest::Calls => Reply::over("maxCallsInRequest"),
    })?;
    let profile = who.session.profile().await?;
    let call = Call::new(
        profile.account,
        &*who.session,
        &*who.parser,
        limits,
        &front.table,
    );
    let mut answer = call.run(request).await;
    answer["sessionState"] = session_object(front, &profile)["state"].take();
    let (size, body) = sent::answer(&answer, &who.share, (own, turn)).map_err(|error| {
        tracing::error!(kind = kind::PANIC, %error, "an answer can't be written");
        Reply::error(StatusCode::INTERNAL_SERVER_ERROR, "this didn't work")
    })?;
    Ok(Reply::new(StatusCode::OK, "application/json", body)
        .header(header::CONTENT_LENGTH, size.into()))
}
