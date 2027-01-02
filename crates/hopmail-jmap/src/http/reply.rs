//! HTTP answers.

use std::time::Duration;

use hopmail_model::{Ended, Error};
use kynos::http::body::Body;
use kynos::http::{HeaderName, HeaderValue, Response, StatusCode, header};
use kynos::response::{IntoResponse, Responses};
use kynos::schema::registry::Registry;
use serde_json::{Value, json};

/// Any answer, made by hand: JMAP says what each looks like.
pub(crate) struct Reply(pub(crate) Response);

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        self.0
    }
}

impl Responses for Reply {
    fn responses(_: &mut Registry) -> kynos::openapi::Responses {
        kynos::openapi::Responses::default()
    }
}

/// What a client does after an answer that may be another next time.
const SOON: Duration = Duration::from_secs(1);

impl Reply {
    pub(crate) fn new(status: StatusCode, kind: &'static str, body: impl Into<Body>) -> Self {
        let mut response = Response::new(body.into());
        *response.status_mut() = status;
        Self(response)
            .header(header::CONTENT_TYPE, HeaderValue::from_static(kind))
            .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .header(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            )
    }

    pub(crate) fn json(status: StatusCode, value: &Value) -> Self {
        Self::text(status, "application/json", value.to_string())
    }

    /// One that's short, and says how long it is.
    fn text(status: StatusCode, kind: &'static str, text: String) -> Self {
        let size = text.len().into();
        Self::new(status, kind, text).header(header::CONTENT_LENGTH, size)
    }

    pub(crate) fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.0.headers_mut().insert(name, value);
        self
    }

    /// Problem details (RFC 9457).
    fn problem(status: StatusCode, mut problem: Value, detail: &str) -> Self {
        problem["status"] = json!(status.as_u16());
        problem["detail"] = json!(detail);
        Self::text(status, "application/problem+json", problem.to_string())
    }

    /// One of no special type.
    pub(crate) fn error(status: StatusCode, detail: &str) -> Self {
        Self::problem(status, json!({"type": "about:blank"}), detail)
    }

    /// One of the types of RFC 8620 section 3.6.1.
    pub(crate) fn refused(kind: &str, detail: &str) -> Self {
        let kind = json!({"type": format!("urn:ietf:params:jmap:error:{kind}")});
        Self::problem(StatusCode::BAD_REQUEST, kind, detail)
    }

    /// One of the published limits was passed by what the client sent.
    pub(crate) fn over(limit: &str) -> Self {
        Self::limit(StatusCode::BAD_REQUEST, limit)
    }

    /// One of the published limits was passed for now.
    pub(crate) fn busy(limit: &str) -> Self {
        Self::limit(StatusCode::TOO_MANY_REQUESTS, limit).retry_after(SOON)
    }

    fn limit(status: StatusCode, limit: &str) -> Self {
        let kind = json!({"type": "urn:ietf:params:jmap:error:limit", "limit": limit});
        Self::problem(status, kind, "this is over the limit named")
    }

    /// A limit JMAP has no name for was passed for now.
    pub(crate) fn too_many(what: &str) -> Self {
        Self::error(StatusCode::TOO_MANY_REQUESTS, what).retry_after(SOON)
    }

    fn retry_after(self, wait: Duration) -> Self {
        let seconds = wait.as_millis().div_ceil(1000).max(1);
        let seconds = u64::try_from(seconds).unwrap_or(u64::MAX);
        self.header(header::RETRY_AFTER, seconds.into())
    }

    /// The client has to sign in, or again. Never says what was wrong (PWD.12).
    pub(crate) fn sign_in() -> Self {
        let challenge = HeaderValue::from_static("Basic realm=\"hopmail\", charset=\"UTF-8\"");
        Self::error(
            StatusCode::UNAUTHORIZED,
            "sign in with an app password for mail",
        )
        .header(header::WWW_AUTHENTICATE, challenge)
    }
}

/// What a client is told when the store refuses what isn't a method call.
impl From<Error> for Reply {
    fn from(error: Error) -> Self {
        tracing::debug!(%error, "the store refused a call");
        match error {
            Error::Denied | Error::SessionEnded(Ended::Revoked | Ended::Suspended) => {
                Self::sign_in()
            }
            Error::SlowDown { retry_after_ms } => Self::error(
                StatusCode::TOO_MANY_REQUESTS,
                "too many wrong passwords: try again later",
            )
            .retry_after(Duration::from_millis(retry_after_ms)),
            Error::NotFound => Self::error(StatusCode::NOT_FOUND, "not found"),
            Error::TooLarge { .. } => Self::over("maxSizeUpload"),
            Error::Full => Self::error(StatusCode::INSUFFICIENT_STORAGE, "no space left"),
            // The store closed it, as when it starts again. Nothing is wrong with the password.
            Error::SessionEnded(Ended::Closed) | Error::NotReady | Error::Unavailable => {
                Self::error(StatusCode::SERVICE_UNAVAILABLE, "try again later").retry_after(SOON)
            }
            _ => Self::error(StatusCode::INTERNAL_SERVER_ERROR, "this didn't work"),
        }
    }
}
