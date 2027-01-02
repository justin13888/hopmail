//! Push to clients that keep a connection open (RFC 8620 section 7.3).

use std::collections::BTreeSet;
use std::future::ready;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use hopmail_model::{Error, State};
use kynos::extract::FromRequestParts;
use kynos::http::media::OctetStream;
use kynos::http::{HeaderName, HeaderValue, Parts, StatusCode, header};
use kynos::prelude::*;
use kynos::response::IntoResponse as _;
use kynos::response::stream::binary::BinaryStream;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::time::{Instant, sleep_until};

use super::load::Turn;
use super::reply::Reply;
use super::sign_in::SignedIn;
use super::{Connection, Here, Who, stopped};

/// The shortest and longest time between pings, in seconds.
const PING: (u64, u64) = (30, 900);

/// What a client wants to hear of.
#[derive(Schema, QueryParams, Deserialize)]
pub(super) struct EventsQuery {
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<String>,
}

/// The state a client that comes back was last told, in `Last-Event-ID`.
pub(crate) struct LastEvent(Option<State>);

impl FromRequestParts<Connection> for LastEvent {
    type Rejection = Reply;
    fn from_request_parts(
        parts: &mut Parts,
        _: &Connection,
    ) -> impl Future<Output = Result<Self, Reply>> {
        let last = parts.headers.get("last-event-id");
        let last = last.and_then(|id| id.to_str().ok()?.trim().parse().ok());
        ready(Ok(Self(last)))
    }
}

/// The event source.
#[kynos::get("/jmap/eventsource/", operation_id = "jmapEventSource")]
pub(super) async fn event_source(
    who: Who,
    here: Here,
    LastEvent(last): LastEvent,
    Query(query): Query<EventsQuery>,
) -> Reply {
    open(who.0, here, last, &query)
        .await
        .unwrap_or_else(|refused| refused)
}

/// What one client is told, and how far it has been.
struct Events {
    who: Arc<SignedIn>,
    here: Here,
    /// Every type, if it's `None`.
    types: Option<BTreeSet<String>>,
    close_after_state: bool,
    ping: Option<Duration>,
    told: State,
    spoke: Instant,
    over: bool,
    _turn: Turn,
}

async fn open(
    who: Arc<SignedIn>,
    here: Here,
    last: Option<State>,
    query: &EventsQuery,
) -> Result<Reply, Reply> {
    let bad = |why| Reply::error(StatusCode::BAD_REQUEST, why);
    let types = match query.types.as_deref() {
        None | Some("") => return Err(bad("types is missing")),
        Some("*") => None,
        Some(list) => Some(list.split(',').map(|t| t.trim().to_owned()).collect()),
    };
    let close_after_state = match query.closeafter.as_deref() {
        Some("state") => true,
        Some("no") => false,
        _ => return Err(bad("closeafter must be state or no")),
    };
    let ping = query.ping.as_deref().map(str::parse::<u64>);
    let ping = match ping {
        Some(Ok(0)) => None,
        Some(Ok(n)) => Some(Duration::from_secs(n.clamp(PING.0, PING.1))),
        _ => return Err(bad("ping must be a number of seconds")),
    };
    let turn = who.presence.share().event_source().await;
    let turn = turn.ok_or_else(|| Reply::too_many("too many event sources"))?;
    let now = who.session.state().await?;
    let events = Events {
        who,
        here,
        types,
        close_after_state,
        ping,
        // Whatever a client missed since the last one is told at once.
        told: last.unwrap_or(now),
        spoke: Instant::now(),
        over: false,
        _turn: turn,
    };
    let events = stream::unfold(events, |mut events| async move {
        let event = events.next().await?;
        Some((
            Ok::<_, std::convert::Infallible>(Bytes::from(event)),
            events,
        ))
    });
    let mut response = BinaryStream::<_, OctetStream>::new(events).into_response();
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/event-stream"),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        // Proxies that gather answers up would hold events back.
        (HeaderName::from_static("x-accel-buffering"), "no"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    Ok(Reply(response))
}

impl Events {
    /// The next thing to tell. `None` once the session has ended (PWD.8), the server stops, or the
    /// client has what it asked for.
    async fn next(&mut self) -> Option<String> {
        while !self.over {
            let who = self.who.clone();
            let ping = self.ping.map(|after| self.spoke + after);
            let changed = tokio::select! {
                biased;
                _ = who.session.ended() => return None,
                () = stopped(self.here.stop.clone()) => return None,
                changes = self.changes() => changes,
                () = until(ping) => {
                    self.spoke = Instant::now();
                    let data = json!({"interval": self.ping?.as_secs()});
                    return Some(format!("event: ping\ndata: {data}\n\n"));
                }
            };
            // Without the store there's nothing to tell. The client comes back by itself, and says
            // what it was told last.
            let (state, types) = changed.ok()?;
            self.told = state;
            if types.is_empty() {
                continue;
            }
            self.over = self.close_after_state;
            self.spoke = Instant::now();
            let data = json!({
                "@type": "StateChange",
                "changed": { self.who.account.to_string(): types },
            });
            return Some(format!("id: {state}\nevent: state\ndata: {data}\n\n"));
        }
        None
    }

    /// Waits for something newer than what was told, and gives the types wanted that it changed.
    async fn changes(&self) -> Result<(State, Map<String, Value>), Error> {
        let session = &*self.who.session;
        let now = session.state().await?;
        if self.told.incarnation == now.incarnation && self.told.commit <= now.commit {
            session.changed(self.told.commit).await?;
        }
        let mut state = session.state().await?;
        let mut changed = Map::new();
        for types in self.here.front.table.types() {
            let some = match types.changed(session, self.told).await {
                Ok(some) => some,
                // Too long ago to say what, so it may be anything.
                Err(Error::CannotCalculate) => crate::Changed {
                    state,
                    types: types.pushed().to_vec(),
                },
                Err(error) => return Err(error),
            };
            // Anything after the oldest of them is told next time.
            if some.state.commit < state.commit {
                state = some.state;
            }
            let wanted = |t: &&str| self.types.as_ref().is_none_or(|all| all.contains(*t));
            for name in some.types.into_iter().filter(wanted) {
                changed.insert(name.to_owned(), json!(some.state.to_string()));
            }
        }
        Ok((state, changed))
    }
}

async fn until(when: Option<Instant>) {
    match when {
        Some(when) => sleep_until(when).await,
        None => std::future::pending().await,
    }
}
