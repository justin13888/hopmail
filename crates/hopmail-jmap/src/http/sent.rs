//! Answers on their way out. They take memory until the client has them, and over HTTP/2 a client
//! can leave any of them waiting for as long as it likes.
//!
//! Every answer, whoever made it, goes to the connection in small pieces. A connection whose
//! client takes none of them for too long is closed, which gives back all they hold.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{TryStreamExt as _, stream};
use http_body_util::BodyExt;
use kynos::http::Request;
use kynos::http::body::Body;
use kynos::http::media::OctetStream;
use kynos::middleware::{Continued, Interceptor, Next};
use kynos::response::IntoResponse as _;
use kynos::response::stream::binary::BinaryStream;
use serde_json::Value;
use tokio::time::{Instant, sleep, sleep_until};

use super::Connection;
use super::load::{Presence, Running, Turn};

/// What's handed to the connection at a time: small, so that a slow client is seen to move.
const PIECE: usize = 16 << 10;
/// How much of a JSON answer gives its room back at a time.
const CHUNK: usize = 64 << 10;
/// How much longer one piece may wait while others of its connection move. They share what the
/// client has room for, so that much is no sign of anything.
const TOGETHER: u32 = 3;

/// The pieces a connection was handed and hasn't sent.
#[derive(Default)]
pub(crate) struct Outbox(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    /// When each was handed over, by number, so the first is the oldest.
    pieces: BTreeMap<u64, Instant>,
    next: u64,
    /// When the last one was sent.
    moved: Option<Instant>,
    /// Since when the connection itself has taken nothing. HTTP/1.1 copies pieces, so there only
    /// this tells.
    blocked: Option<Instant>,
}

/// One piece. It was sent, or given up, when this is dropped.
struct Piece {
    bytes: Bytes,
    number: u64,
    outbox: Arc<Outbox>,
    _whose: Option<Arc<Presence>>,
}

/// Whose answer a request gets, once they have signed in. It goes along with the request, and every
/// piece of the answer holds it. So no kind of answer can be left behind by an account that's
/// forgotten.
#[derive(Clone, Default)]
pub(super) struct Whose(Arc<OnceLock<Arc<Presence>>>);

impl Whose {
    pub(super) fn is(&self, presence: &Arc<Presence>) {
        // A request has one header to sign in by, so it's never another's.
        self.0.get_or_init(|| presence.clone());
    }
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        let mut waiting = self.outbox.waiting();
        waiting.pieces.remove(&self.number);
        waiting.moved = Some(Instant::now());
    }
}

impl Outbox {
    fn waiting(&self) -> MutexGuard<'_, Waiting> {
        // Nothing here panics while holding it.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn hand_over(self: &Arc<Self>, bytes: Bytes, whose: Option<Arc<Presence>>) -> Bytes {
        let mut waiting = self.waiting();
        let number = waiting.next;
        waiting.next += 1;
        waiting.pieces.insert(number, Instant::now());
        drop(waiting);
        Bytes::from_owner(Piece {
            bytes,
            number,
            outbox: self.clone(),
            _whose: whose,
        })
    }

    /// Notes whether the connection takes anything.
    pub(super) fn block(&self, blocked: bool) {
        let mut waiting = self.waiting();
        if blocked {
            waiting.blocked.get_or_insert_with(Instant::now);
        } else {
            waiting.blocked = None;
        }
    }

    pub(super) fn is_blocked(&self) -> bool {
        self.waiting().blocked.is_some()
    }

    /// When the client will have left its answers for too long, unless something moves.
    fn too_late(&self, patience: Duration) -> Option<Instant> {
        let waiting = self.waiting();
        let pieces = waiting.pieces.values().next().map(|&oldest| {
            let moved = waiting.moved.map_or(oldest, |moved| moved.max(oldest));
            (moved + patience).min(oldest + patience * TOGETHER)
        });
        let blocked = waiting.blocked.map(|since| since + patience);
        pieces.into_iter().chain(blocked).min()
    }

    /// Waits until the client has taken nothing of what's there for `patience`.
    pub(super) async fn stalled(&self, patience: Duration) {
        loop {
            match self.too_late(patience) {
                Some(at) if at <= Instant::now() => return,
                Some(at) => sleep_until(at).await,
                // Whatever is handed over from now on has at least as long.
                None => sleep(patience).await,
            }
        }
    }
}

/// Hands every answer over in pieces, whether a handler, the router or another interceptor made it.
pub(super) struct InPieces;

impl Interceptor<Connection> for InPieces {
    type Reads = ();
    type Adds = ();
    type Short = Infallible;

    async fn intercept(
        &self,
        mut request: Request,
        (): (),
        here: &Connection,
        next: Next<'_, Connection>,
    ) -> Result<Continued, Infallible> {
        let whose = Whose::default();
        request.extensions_mut().insert(whose.clone());
        let mut answer = next.run(request).await;
        let body = answer.take_body();
        answer.set_body(if is_over(&body) {
            body
        } else {
            in_pieces(body, here.activity.outbox.clone(), whose.0.get().cloned())
        });
        Ok(answer)
    }
}

fn is_over(body: &impl BodyExt) -> bool {
    body.is_end_stream()
}

fn in_pieces(body: Body, outbox: Arc<Outbox>, whose: Option<Arc<Presence>>) -> Body {
    let start = (body.into_data_stream(), Bytes::new(), (outbox, whose));
    let pieces = stream::try_unfold(start, |(mut body, mut rest, to)| async move {
        while rest.is_empty() {
            match body.try_next().await? {
                Some(more) => rest = more,
                None => return Ok::<_, kynos::http::body::BoxError>(None),
            }
        }
        // What's empty must not keep the last piece's memory.
        let piece = if rest.len() > PIECE {
            rest.split_to(PIECE)
        } else {
            std::mem::take(&mut rest)
        };
        let (outbox, whose) = &to;
        let piece = outbox.hand_over(piece, whose.clone());
        Ok(Some((piece, (body, rest, to))))
    });
    streamed(pieces)
}

fn streamed<E>(pieces: impl stream::Stream<Item = Result<Bytes, E>> + Send + 'static) -> Body
where
    E: Into<kynos::http::body::BoxError> + 'static,
{
    BinaryStream::<_, OctetStream>::new(pieces)
        .into_response()
        .into_body()
}

/// JSON, written in chunks.
#[derive(Default)]
struct Chunks {
    all: Vec<Vec<u8>>,
    size: usize,
}

impl io::Write for Chunks {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.all.last().is_none_or(|last| last.len() == CHUNK) {
            self.all.push(Vec::with_capacity(CHUNK));
        }
        let Some(last) = self.all.last_mut() else {
            return Ok(0);
        };
        let n = bytes.len().min(CHUNK - last.len());
        last.extend_from_slice(&bytes[..n]);
        self.size += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Part of an answer, and what it holds until it's sent.
struct Chunk(
    Vec<u8>,
    #[allow(dead_code, reason = "held until it's sent")] Option<Turn>,
    #[allow(dead_code, reason = "held until all is sent")] Option<Arc<Running>>,
);

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Writes `value`, the answer to a request that has `turn`, and gives its size too.
///
/// The turn is over if the account has room for what it hasn't read yet, and then each chunk gives
/// its room back. Otherwise the answer keeps the turn until it's sent: what the request did is
/// done, so it can't be refused any more.
pub(super) fn answer(value: Value, turn: Running) -> io::Result<(usize, Body)> {
    let mut chunks = Chunks::default();
    serde_json::to_writer(&mut chunks, &value)?;
    // It's as large as what was written, so it must be gone before the turn is.
    drop(value);
    let Chunks { mut all, size } = chunks;
    if let Some(last) = all.last_mut() {
        last.shrink_to_fit();
    }
    let mut room = turn.unread(size as u64);
    let turn = room.is_none().then(|| Arc::new(turn));
    let chunks = all.into_iter().map(move |chunk| {
        // All but the last are whole kibibytes, so this adds up.
        let own = room.as_mut();
        let own = own.and_then(|room| room.split(chunk.len() as u64));
        Ok::<_, Infallible>(Bytes::from_owner(Chunk(chunk, own, turn.clone())))
    });
    Ok((size, streamed(stream::iter(chunks))))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    /// How many seconds it takes until `outbox` is stalled, if it's less than an hour.
    async fn stalls(outbox: &Outbox) -> Option<u64> {
        let start = Instant::now();
        let hour = Duration::from_secs(3600);
        let stalled = tokio::time::timeout(hour, outbox.stalled(LONG)).await;
        stalled.ok().map(|()| start.elapsed().as_secs())
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_to_take_is_no_stall() {
        let outbox = Arc::new(Outbox::default());
        assert_eq!(stalls(&outbox).await, None);
        drop(outbox.hand_over(Bytes::from_static(b"x"), None));
        assert_eq!(stalls(&outbox).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_takes_nothing_has_stalled() {
        let outbox = Arc::new(Outbox::default());
        let _piece = outbox.hand_over(Bytes::from_static(b"x"), None);
        assert_eq!(stalls(&outbox).await, Some(60));
        let outbox = Outbox::default();
        outbox.block(true);
        sleep(Duration::from_secs(20)).await;
        outbox.block(true);
        assert_eq!(stalls(&outbox).await, Some(40));
        outbox.block(false);
        assert_eq!(stalls(&outbox).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_client_has_not_but_it_may_not_leave_one_answer_for_ever() {
        let outbox = Arc::new(Outbox::default());
        let _left = outbox.hand_over(Bytes::from_static(b"x"), None);
        let moving = async {
            loop {
                let piece = outbox.hand_over(Bytes::from_static(b"y"), None);
                sleep(Duration::from_secs(50)).await;
                drop(piece);
            }
        };
        tokio::select! {
            () = moving => {}
            after = stalls(&outbox) => assert_eq!(after, Some(180)),
        }
    }
}
