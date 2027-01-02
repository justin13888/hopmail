//! Uploading and downloading (RFC 8620 section 6).

use std::sync::Arc;

use bytes::Bytes;
use futures_util::stream;
use hopmail_model::{ByteRange, Error, ObjectId, Plaintext};
use kynos::extract::body::limit::{Capped, collect_capped, declared_length};
use kynos::http::media::OctetStream;
use kynos::http::{HeaderName, HeaderValue, StatusCode, header};
use kynos::prelude::*;
use kynos::response::IntoResponse as _;
use kynos::response::disposition::ContentDisposition;
use kynos::response::headers::WithHeaders;
use kynos::response::stream::binary::BinaryStream;
use serde::Deserialize;
use serde_json::json;

use super::load::{Turn, Turns};
use super::reply::Reply;
use super::sign_in::SignedIn;
use super::{Here, Raw, Who};
use crate::blob::{self, BlobId};

/// How much of an object is read at a time.
const PIECE: u64 = 1 << 20;

/// Reads a body of at most `max` bytes, once there's as much in `room`, if that's what bounds it.
pub(super) async fn collect(
    room: Option<&Turns>,
    raw: Raw,
    max: u64,
    limit: &str,
) -> Result<(Bytes, Option<Turn>), Reply> {
    let length = declared_length(&raw.headers).unwrap_or(max);
    if length > max {
        return Err(Reply::over(limit));
    }
    let held = match room {
        Some(room) => {
            let held = room.room(length).await;
            Some(held.ok_or_else(|| Reply::too_many("too much at once"))?)
        }
        None => None,
    };
    match collect_capped(raw.body, max).await {
        Capped::Whole(bytes) => Ok((bytes, held)),
        Capped::Exceeded { .. } => Err(Reply::over(limit)),
        Capped::FailedPartWay { .. } => Err(Reply::error(
            StatusCode::BAD_REQUEST,
            "the body wasn't sent to its end",
        )),
    }
}

fn is_mine(who: &SignedIn, account: &str) -> Result<(), Reply> {
    if account.parse() == Ok(who.account) {
        Ok(())
    } else {
        Err(Reply::error(StatusCode::NOT_FOUND, "no such account"))
    }
}

/// Where to upload to.
#[derive(Schema, PathParams, Deserialize)]
pub(super) struct UploadPath {
    #[param(rename = "accountId")]
    account_id: String,
}

/// Uploads a file.
#[kynos::post("/jmap/upload/{accountId}/", operation_id = "jmapUpload")]
pub(super) async fn upload(who: Who, here: Here, Path(path): Path<UploadPath>, raw: Raw) -> Reply {
    let keep = keep(&who.0, &here, &path.account_id, raw);
    keep.await.unwrap_or_else(|refused| refused)
}

async fn keep(who: &SignedIn, here: &Here, account: &str, raw: Raw) -> Result<Reply, Reply> {
    is_mine(who, account)?;
    let turn = who.share.uploads.take(1).await;
    let _turn = turn.ok_or_else(|| Reply::busy("maxConcurrentUpload"))?;
    let kind = raw.headers.get(header::CONTENT_TYPE);
    let kind = kind.and_then(|kind| kind.to_str().ok());
    let kind = kind.unwrap_or("application/octet-stream").to_owned();
    let max = here.front.limits.upload_size;
    let (bytes, _held) = collect(Some(&who.share.held), raw, max, "maxSizeUpload").await?;
    let info = blob::upload(who.session.objects(), Vec::from(bytes)).await?;
    Ok(Reply::json(
        StatusCode::CREATED,
        &json!({
            "accountId": account,
            "blobId": info.id.to_string(),
            "type": kind,
            "size": info.size,
        }),
    ))
}

/// What to download, and what to call it.
#[derive(Schema, PathParams, Deserialize)]
pub(super) struct DownloadPath {
    #[param(rename = "accountId")]
    account_id: String,
    #[param(rename = "blobId")]
    blob_id: String,
    name: String,
}

/// What to say it is.
#[derive(Schema, QueryParams, Deserialize)]
pub(super) struct DownloadQuery {
    #[param(rename = "type")]
    kind: Option<String>,
}

/// Downloads a blob.
#[kynos::get(
    "/jmap/download/{accountId}/{blobId}/{name}",
    operation_id = "jmapDownload"
)]
pub(super) async fn download(
    who: Who,
    here: Here,
    Path(path): Path<DownloadPath>,
    Query(query): Query<DownloadQuery>,
) -> Reply {
    let kind = safe_type(query.kind.as_deref().unwrap_or_default());
    give(who.0, here, &path, kind)
        .await
        .unwrap_or_else(|refused| refused)
}

/// The type a file is sent with. A browser can run what's in a page, a picture drawn by a script or
/// a style sheet, so only what it can at most show keeps its type (ACC.9).
fn safe_type(asked: &str) -> HeaderValue {
    const SHOWN: [&str; 6] = [
        "text/plain",
        "text/csv",
        "text/calendar",
        "text/vcard",
        "application/pdf",
        "message/rfc822",
    ];
    let kind = asked.split(';').next().unwrap_or_default();
    let kind = kind.trim().to_ascii_lowercase();
    let token = |s: &str| {
        let fits = |b: u8| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b);
        !s.is_empty() && s.bytes().all(fits)
    };
    let media = |(top, sub): (&str, &str)| {
        matches!(top, "image" | "audio" | "video") && token(sub) && !sub.contains("xml")
    };
    if SHOWN.contains(&kind.as_str()) || kind.split_once('/').is_some_and(media) {
        let kind = HeaderValue::from_str(&kind);
        return kind.unwrap_or(HeaderValue::from_static("application/octet-stream"));
    }
    HeaderValue::from_static("application/octet-stream")
}

/// A file on its way out.
struct Outgoing {
    who: Arc<SignedIn>,
    _here: Here,
    /// Next: what was read already, and where to go on.
    ready: Option<(Plaintext, Option<Turn>)>,
    object: Option<ObjectId>,
    at: u64,
    size: u64,
}

impl Outgoing {
    /// Reads the next piece of the object, if there's more and the account may hold it. One that
    /// waits for too long fails, and so does the download.
    async fn read(&mut self) -> Result<(), Error> {
        let Some(object) = self.object.filter(|_| self.at < self.size) else {
            return Ok(());
        };
        let len = PIECE.min(self.size - self.at);
        let turn = self.who.share.held.room(len).await;
        let turn = turn.ok_or(Error::SlowDown {
            retry_after_ms: 1000,
        })?;
        let start = self.at;
        let objects = self.who.session.objects();
        let piece = objects.read(object, ByteRange { start, len }).await?;
        if piece.len() as u64 != len {
            return Err(Error::Damaged);
        }
        self.at += len;
        self.ready = Some((piece, Some(turn)));
        Ok(())
    }
}

async fn give(
    who: Arc<SignedIn>,
    here: Here,
    path: &DownloadPath,
    kind: HeaderValue,
) -> Result<Reply, Reply> {
    is_mine(&who, &path.account_id)?;
    let lost = || Reply::error(StatusCode::NOT_FOUND, "no such blob");
    let blob: BlobId = path.blob_id.parse().map_err(|()| lost())?;
    let objects = who.session.objects();
    let mut out = Outgoing {
        who: who.clone(),
        _here: here,
        ready: None,
        object: blob.as_object(),
        at: 0,
        size: 0,
    };
    if blob.as_object().is_some() {
        let size = blob.size(objects, &*who.parser).await?;
        out.size = size.ok_or_else(lost)?;
        // What can't be read at all is better said than begun.
        out.read().await.map_err(|error| match error {
            Error::SlowDown { .. } => Reply::too_many("too much at once"),
            error => error.into(),
        })?;
    } else {
        // The whole message is held while the part is found in it.
        let message = objects.info(blob.object).await?.size;
        let held = who.share.held.room(message).await;
        let mut held = held.ok_or_else(|| Reply::too_many("too much at once"))?;
        let part = blob.read(objects, &*who.parser).await?.ok_or_else(lost)?;
        out.size = part.len() as u64;
        // From here on only the part is.
        let kib = usize::try_from(out.size.div_ceil(1024)).unwrap_or(usize::MAX);
        let held = held.split(kib.min(held.num_permits()));
        out.ready = Some((part, held));
    }
    let size = out.size;
    let pieces = stream::try_unfold(out, |mut out| async move {
        if out.ready.is_none() {
            out.read().await?;
        }
        let Some((piece, turn)) = out.ready.take() else {
            return Ok::<_, Error>(None);
        };
        // The room is given back when this was sent.
        let bytes = Bytes::from_owner(Piece(piece, turn));
        Ok(Some((bytes, out)))
    });
    let named = ContentDisposition::attachment().filename(&path.name);
    let response = BinaryStream::<_, OctetStream>::new(pieces);
    let mut response = WithHeaders::new(response, named).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, size.into());
    headers.insert(header::CONTENT_TYPE, kind);
    for (name, value) in [
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; frame-ancestors 'none'; sandbox",
        ),
        (
            HeaderName::from_static("cross-origin-resource-policy"),
            "same-origin",
        ),
        (header::REFERRER_POLICY, "no-referrer"),
        // What a blob's id stands for never changes.
        (
            header::CACHE_CONTROL,
            "private, immutable, max-age=31536000",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    Ok(Reply(response))
}

/// Bytes on their way out, and the room they take.
struct Piece(
    Plaintext,
    #[allow(dead_code, reason = "held until it's sent")] Option<Turn>,
);

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}
