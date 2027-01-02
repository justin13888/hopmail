//! Knowing when a connection has nothing under way, so that it can be closed without cutting an
//! answer short.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::sent::Outbox;

/// How long nothing may have been written before a connection counts as done. HTTP/2 can hold an
/// answer back until the client has room for it.
const QUIET: Duration = Duration::from_millis(500);

/// What a connection is doing. Whatever takes time holds a [`Busy`].
#[derive(Default)]
pub(crate) struct Activity {
    busy: Arc<()>,
    written: AtomicU64,
    pub(super) outbox: Arc<Outbox>,
}

/// Something is under way.
#[derive(Clone)]
pub(crate) struct Busy(#[allow(dead_code, reason = "it's only counted")] Arc<()>);

impl Activity {
    pub(crate) fn busy(&self) -> Busy {
        Busy(self.busy.clone())
    }

    /// Waits until nothing is under way and everything was written.
    pub(crate) async fn done(&self) {
        let mut before = None;
        loop {
            let written = self.written.load(Ordering::Relaxed);
            let idle = Arc::strong_count(&self.busy) == 1 && !self.outbox.is_blocked();
            if idle && before == Some(written) {
                return;
            }
            before = idle.then_some(written);
            tokio::time::sleep(QUIET).await;
        }
    }
}

/// A stream that tells an [`Activity`] what's written to it.
pub(crate) struct Watched<S> {
    pub(crate) stream: S,
    pub(crate) activity: Arc<Activity>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S> Watched<S> {
    fn note(&self, result: &Poll<io::Result<usize>>) {
        self.activity.outbox.block(result.is_pending());
        if let Poll::Ready(Ok(n)) = result {
            self.activity
                .written
                .fetch_add(*n as u64, Ordering::Relaxed);
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.note(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.note(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // TLS takes what it can't send yet, and says so only here.
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.activity.outbox.block(result.is_pending());
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
