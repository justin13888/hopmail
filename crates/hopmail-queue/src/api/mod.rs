//! The public HTTP API: JMAP MaskedEmail, the addy.io shim, and the web UI with its OIDC sign-in.

use tokio::sync::watch;

use crate::run::Parts;

/// Serves the public API until `shutdown`.
#[allow(
    clippy::unused_async,
    reason = "placeholder until the public API lands"
)]
pub async fn serve(
    parts: Parts,
    api: hopmail_core::config::ApiConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), String> {
    let _ = (parts, api, shutdown);
    Ok(())
}

/// The OpenAPI 3.1 document, as JSON.
pub fn openapi() -> Result<String, String> {
    Err("the public API isn't built yet".into())
}
