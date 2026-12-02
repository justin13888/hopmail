//! Push transport: the drain listens (mutual TLS) and the queue posts sealed messages to it. Also
//! what the queue's `proxy` modes use, in which case the reply goes back to the sender live.

use std::sync::Arc;

use kynos::prelude::*;
use serde::{Deserialize, Serialize};

use crate::process::{Handled, Processor};

/// The largest sealed message accepted. Well above any sane `max_message_size` plus sealing
/// overhead.
pub const MAX_BODY: u64 = 128 << 20;

#[derive(Clone)]
struct Proc(Arc<Processor>);

/// The push listener's context.
#[derive(Provider)]
pub struct PushApi {
    proc: Proc,
}

/// Downstream's verdict on a pushed message.
#[derive(Clone, Debug, Schema, Serialize, Deserialize, PartialEq, Eq)]
pub struct PushReply {
    /// True when every recipient has it; the queue may then delete its copy.
    pub delivered: bool,
    /// Downstream's reply code (a 4xx or 5xx when not delivered).
    pub code: u16,
    /// Enhanced status code.
    pub enhanced: String,
    /// Reply text.
    pub text: String,
}

/// The message couldn't be opened.
#[derive(Debug, thiserror::Error, ApiError)]
pub enum PushError {
    /// Wrong key, corruption, or a pinning failure.
    #[error("unopenable: {0}")]
    #[problem(status = 422, title = "Sealed message can't be opened")]
    Unopenable(String),
}

/// Delivers one sealed message and answers with downstream's reply.
#[kynos::post("/v1/messages", operation_id = "push")]
async fn push(
    Inject(proc): Inject<Proc>,
    body: kynos::extract::body::binary::Binary<kynos::http::media::OctetStream>,
) -> Result<Json<PushReply>, PushError> {
    let sealed = body.into_inner();
    let r = match proc.0.handle(&sealed).await {
        Handled::Delivered(r) => PushReply {
            delivered: true,
            code: r.code,
            enhanced: r.enhanced,
            text: r.text,
        },
        Handled::Retry(r) => PushReply {
            delivered: false,
            code: if r.code == 0 { 451 } else { r.code },
            enhanced: r.enhanced,
            text: r.text,
        },
        Handled::Refused(r) => PushReply {
            delivered: false,
            code: r.code,
            enhanced: r.enhanced,
            text: r.text,
        },
        Handled::Unopenable(e) => return Err(PushError::Unopenable(e)),
    };
    Ok(Json(r))
}

macro_rules! router {
    () => {
        Router::<PushApi>::new()
            .info(kynos::openapi::Info::new(
                "hopmail drain push API",
                env!("CARGO_PKG_VERSION"),
            ))
            .mount(kynos::routes![push.intercept(
                kynos::middleware::limits::body_size::BodySize::new(MAX_BODY)
            )])
    };
}

/// Builds the service.
pub fn service(proc: Arc<Processor>) -> Result<kynos::router::service::Service<PushApi>, String> {
    router!()
        .build(PushApi { proc: Proc(proc) })
        .map_err(|e| e.to_string())
}

/// The OpenAPI 3.1 document, as JSON.
pub fn openapi() -> Result<String, String> {
    router!()
        .openapi()
        .map_err(|e| e.to_string())?
        .to_json()
        .map_err(|e| e.to_string())
}
