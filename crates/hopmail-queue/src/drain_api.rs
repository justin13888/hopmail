//! The API drains pull from: lease, fetch, ack, release. Mutual TLS only; the client
//! certificate is the drain's identity.
//!
//! A lease hands out sealed bytes, never plaintext, and deleting needs the lease id, which only
//! the holder knows. A lease that's neither acked nor released expires and the message is offered
//! again, so a drain that crashes mid-delivery loses nothing.

use hopmail_core::id::MessageId;
use hopmail_core::telemetry::kind;
use kynos::prelude::*;
use kynos::response::status::NoContent;
use serde::{Deserialize, Serialize};

use crate::metrics::{QueueMetrics, inc};
use crate::model::now_ms;
use crate::spool::Spool;

#[derive(Clone)]
struct Ctx {
    spool: Spool,
    metrics: QueueMetrics,
    lease_ttl_ms: i64,
}

/// The drain API's context.
#[derive(Provider)]
pub struct DrainApi {
    ctx: Ctx,
}

/// How many messages to lease.
#[derive(Debug, Schema, QueryParams, Deserialize)]
pub struct LeaseQuery {
    /// At most this many (1–100).
    pub max: Option<u32>,
}

/// One leased message.
#[derive(Clone, Debug, Schema, Serialize, Deserialize, PartialEq, Eq)]
pub struct Leased {
    /// Pass this to fetch, ack or release.
    pub lease: String,
    /// The message id.
    pub id: String,
    /// Sealed size in bytes.
    pub size: u64,
    /// How many times it has been leased, this time included.
    pub attempts: u32,
    /// Lease expiry, milliseconds since the epoch.
    pub expires_at: i64,
}

/// Leased messages, oldest first.
#[derive(Clone, Debug, Schema, Serialize, Deserialize)]
pub struct Leases {
    /// May be empty.
    pub leases: Vec<Leased>,
}

/// A lease path.
#[derive(Debug, Schema, PathParams, Deserialize)]
pub struct LeasePath {
    /// The lease id.
    pub lease: String,
}

/// What can go wrong.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum LeaseError {
    /// The lease expired or never existed.
    #[error("no such lease")]
    #[problem(status = 404, title = "No such lease")]
    Gone,
    /// Storage trouble on the queue.
    #[error("queue storage: {0}")]
    #[problem(status = 503, title = "Queue storage unavailable")]
    Storage(String),
}

/// Leases up to `max` messages.
#[kynos::post("/v1/leases", operation_id = "lease")]
async fn lease(
    Inject(ctx): Inject<Ctx>,
    Query(q): Query<LeaseQuery>,
) -> Result<Json<Leases>, LeaseError> {
    let n = q.max.unwrap_or(8).clamp(1, 100) as usize;
    let ttl = ctx.lease_ttl_ms;
    let got = ctx
        .spool
        .store()
        .run(move |s| s.lease(n, now_ms(), ttl, hopmail_core::id::random_token))
        .await
        .map_err(|e| storage(&ctx.metrics, &e))?;
    let leases = got
        .into_iter()
        .filter_map(|(id, q)| {
            let l = q.lease?;
            Some(Leased {
                lease: l.id,
                id: id.to_string(),
                size: q.size,
                attempts: q.attempts,
                expires_at: l.expires_at,
            })
        })
        .collect::<Vec<_>>();
    for l in &leases {
        inc(&ctx.metrics.handoff, &[("op", "lease")]);
        tracing::debug!(msg = %l.id, attempts = l.attempts, "leased");
    }
    Ok(Json(Leases { leases }))
}

fn storage(m: &QueueMetrics, e: &dyn std::fmt::Display) -> LeaseError {
    m.error(kind::SPOOL_IO);
    tracing::error!(kind = kind::SPOOL_IO, error = %e, "drain API storage failure");
    LeaseError::Storage(e.to_string())
}

async fn holder(ctx: &Ctx, lease: String) -> Result<MessageId, LeaseError> {
    ctx.spool
        .store()
        .run(move |s| s.by_lease(&lease, now_ms()))
        .await
        .map_err(|e| storage(&ctx.metrics, &e))?
        .map(|(id, _)| id)
        .ok_or(LeaseError::Gone)
}

/// The sealed message: an age file (or a plaintext frame when sealing is off).
#[kynos::get("/v1/leases/{lease}/message", operation_id = "fetchLeased")]
async fn fetch(
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<LeasePath>,
) -> Result<
    kynos::response::stream::binary::BinaryStream<
        tokio_util::io::ReaderStream<tokio::fs::File>,
        kynos::http::media::OctetStream,
    >,
    LeaseError,
> {
    let id = holder(&ctx, p.lease).await?;
    let file = ctx
        .spool
        .open_message(id)
        .await
        .map_err(|e| storage(&ctx.metrics, &e))?;
    Ok(kynos::response::stream::binary::BinaryStream::new(
        tokio_util::io::ReaderStream::new(file),
    ))
}

/// Downstream has the message: delete it.
#[kynos::post("/v1/leases/{lease}/ack", operation_id = "ack")]
async fn ack(Inject(ctx): Inject<Ctx>, Path(p): Path<LeasePath>) -> Result<NoContent, LeaseError> {
    let id = holder(&ctx, p.lease).await?;
    ctx.spool
        .remove(id)
        .await
        .map_err(|e| storage(&ctx.metrics, &e))?;
    inc(&ctx.metrics.handoff, &[("op", "ack")]);
    tracing::info!(msg = %id, "acked and deleted");
    Ok(NoContent)
}

/// Give the message back now (e.g. downstream refused it temporarily).
#[kynos::post("/v1/leases/{lease}/release", operation_id = "release")]
async fn release(
    Inject(ctx): Inject<Ctx>,
    Path(p): Path<LeasePath>,
) -> Result<NoContent, LeaseError> {
    let id = holder(&ctx, p.lease).await?;
    ctx.spool
        .store()
        .run(move |s| s.release(id))
        .await
        .map_err(|e| storage(&ctx.metrics, &e))?;
    inc(&ctx.metrics.handoff, &[("op", "release")]);
    tracing::info!(msg = %id, "released");
    Ok(NoContent)
}

/// The router, for serving and for the OpenAPI document.
fn router() -> Router<DrainApi> {
    Router::<DrainApi>::new()
        .info(kynos::openapi::Info::new(
            "hopmail drain API",
            env!("CARGO_PKG_VERSION"),
        ))
        .mount(kynos::routes![lease, fetch, ack, release])
}

/// Builds the service.
pub fn service(
    spool: Spool,
    metrics: QueueMetrics,
    lease_ttl: std::time::Duration,
) -> Result<kynos::router::service::Service<DrainApi>, String> {
    let lease_ttl_ms = i64::try_from(lease_ttl.as_millis()).unwrap_or(i64::MAX);
    router()
        .build(DrainApi {
            ctx: Ctx {
                spool,
                metrics,
                lease_ttl_ms,
            },
        })
        .map_err(|e| e.to_string())
}

/// The OpenAPI 3.1 document, as JSON.
pub fn openapi() -> Result<String, String> {
    router()
        .openapi()
        .map_err(|e| e.to_string())?
        .to_json()
        .map_err(|e| e.to_string())
}
