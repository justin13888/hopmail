//! The operations listener: `/healthz`, `/readyz` and `/metrics`, for both roles.
//!
//! It's unauthenticated by design: keep `telemetry.listen` on a private interface or behind a
//! network policy. Every metric hopmail exports is listed in the README under "What to watch".

use std::net::SocketAddr;
use std::sync::Arc;

use kynos::prelude::*;
use kynos::response::status::NoContent;
use kynos::server::Server;
use prometheus_client::registry::Registry;

/// Answers whether the process can do its job right now; `Err` carries the reason.
pub type ReadyCheck = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

#[derive(Clone)]
struct Metrics(Arc<Registry>);

#[derive(Clone)]
struct Ready(ReadyCheck);

#[derive(Provider)]
struct Ops {
    metrics: Metrics,
    ready: Ready,
}

/// `text/plain` in the Prometheus exposition format.
struct OpenMetrics;

impl kynos::http::media::MediaType for OpenMetrics {
    const MEDIA_TYPE: &'static str = "application/openmetrics-text; version=1.0.0; charset=utf-8";
}

#[derive(Debug, thiserror::Error, ApiError)]
enum NotReady {
    #[error("not ready: {0}")]
    #[problem(status = 503, title = "Not ready")]
    Reason(String),
}

/// The process is up.
#[kynos::get("/healthz", operation_id = "healthz")]
async fn healthz() -> NoContent {
    NoContent
}

/// The process can do its job. For the relay: its spool is writable. A full spool still counts as
/// ready: senders get 452 in session, and an unready relay would lose the link that empties it.
#[kynos::get("/readyz", operation_id = "readyz")]
async fn readyz(Inject(ready): Inject<Ready>) -> Result<NoContent, NotReady> {
    (ready.0)().map(|()| NoContent).map_err(NotReady::Reason)
}

/// Prometheus metrics, in `OpenMetrics` text.
#[kynos::get("/metrics", operation_id = "metrics")]
async fn metrics(Inject(m): Inject<Metrics>) -> kynos::extract::body::binary::Binary<OpenMetrics> {
    let mut out = String::new();
    // Encoding into a String can't fail.
    let _ = prometheus_client::encoding::text::encode(&mut out, &m.0);
    kynos::extract::body::binary::Binary::new(out.into_bytes())
}

/// Serves the ops endpoints on `addr` until `shutdown` resolves.
pub async fn serve(
    addr: SocketAddr,
    registry: Arc<Registry>,
    ready: ReadyCheck,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let service = Router::<Ops>::new()
        .mount(kynos::routes![healthz, readyz, metrics])
        .build(Ops {
            metrics: Metrics(registry),
            ready: Ready(ready),
        })
        .map_err(|e| e.to_string())?;
    let bound = Server::new(service)
        .bind(addr)
        .graceful_shutdown(kynos::server::shutdown::Shutdown::on(shutdown))
        .prepare()
        .await
        .map_err(|e| format!("ops listener {addr}: {e}"))?;
    tracing::info!(%addr, "ops listener up");
    match bound.serve().await {
        Err(kynos::Error::Server(e)) if e.is_requested_shutdown() => Ok(()),
        r => r.map_err(|e| e.to_string()),
    }
}

/// Registers `hopmail_build_info{version}` = 1.
pub fn register_build_info(registry: &mut Registry) {
    use prometheus_client::metrics::family::Family;
    use prometheus_client::metrics::gauge::Gauge;
    let info: Family<Vec<(String, String)>, Gauge> = Family::default();
    info.get_or_create(&vec![(
        "version".to_owned(),
        env!("CARGO_PKG_VERSION").to_owned(),
    )])
    .set(1);
    registry.register("hopmail_build_info", "hopmail version", info);
}
