//! `urn:ietf:params:jmap:blob` (RFC 9404), and what a blob is here.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use data_encoding::BASE64;
use hopmail_model::{
    ByteRange, Encoding, Error, ObjectId, ObjectInfo, Objects, Parser, Part, PartId, Plaintext,
    WriteId,
};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256, Sha512};

use crate::args::required;
use crate::core::{Get, answer, at_most, no_property, or_null};
use crate::json::weight;
use crate::table::{Answer, DataTypes, Table};
use crate::{Args, Call, Capability, Failure, Limits};

const BLOB: &str = "urn:ietf:params:jmap:blob";

/// The most sources one blob is made from.
const MAX_SOURCES: usize = 100;

/// How deep messages inside messages are followed. An id must fit 255 bytes.
const MAX_INSIDE: usize = 4;

const DIGESTS: [&str; 2] = ["sha-256", "sha-512"];

/// Names a blob: an object, or a part of the message that an object is. Nothing has to be
/// remembered about a part, because its blob's id says where it is (ARC.17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BlobId {
    /// The object.
    pub object: ObjectId,
    /// The part in it, then the part in the message that one is, and so on.
    parts: Vec<PartId>,
}

impl BlobId {
    /// All of `object`.
    pub(crate) fn whole(object: ObjectId) -> Self {
        Self {
            object,
            parts: Vec::new(),
        }
    }

    /// A part of the message this is. `None` if it's too far inside to have a name.
    pub(crate) fn part(&self, part: &PartId) -> Option<Self> {
        let mut inside = self.clone();
        inside.parts.push(part.clone());
        (inside.parts.len() <= MAX_INSIDE && inside.to_string().len() <= 255).then_some(inside)
    }

    /// The object, if the blob is all of it.
    pub(crate) fn as_object(&self) -> Option<ObjectId> {
        self.parts.is_empty().then_some(self.object)
    }

    /// The bytes. `None` if there's no such blob.
    pub(crate) async fn read(
        &self,
        objects: &dyn Objects,
        parser: &dyn Parser,
    ) -> Result<Option<Plaintext>, Error> {
        let Some(mut bytes) = found(objects.read(self.object, ByteRange::WHOLE).await)? else {
            return Ok(None);
        };
        for part in &self.parts {
            let root = parser.parse(bytes.clone()).await.root;
            let Some(part) = root.as_ref().and_then(|root| root.find(part)) else {
                return Ok(None);
            };
            bytes = contents(part, &bytes, parser).await;
        }
        Ok(Some(bytes))
    }

    /// The bytes of a part. The message it's in stays `open` for the next one. Opening it is taken
    /// from what the answers may hold, but never so much that a large one can't be.
    pub(crate) async fn read_part(
        &self,
        call: &mut Call<'_>,
        open: &mut Option<(Self, Plaintext, Option<Part>)>,
    ) -> Result<Option<Plaintext>, Failure> {
        let (mut message, objects) = (self.clone(), call.session.objects());
        let Some(part) = message.parts.pop() else {
            return Ok(None);
        };
        if open.as_ref().is_none_or(|(id, ..)| *id != message) {
            let size = Self::whole(self.object).size(objects, call.parser).await?;
            let size = usize::try_from(size.unwrap_or(0)).unwrap_or(usize::MAX);
            call.spend(size.min(call.limits.answer_size / 8) * self.parts.len())?;
            let Some(bytes) = message.read(objects, call.parser).await? else {
                return Ok(None);
            };
            let root = call.parser.parse(bytes.clone()).await.root;
            *open = Some((message, bytes, root));
        }
        let Some((_, bytes, Some(root))) = open else {
            return Ok(None);
        };
        Ok(match root.find(&part) {
            Some(part) => Some(contents(part, bytes, call.parser).await),
            None => None,
        })
    }

    /// How many bytes there are. `None` if there's no such blob.
    pub(crate) async fn size(
        &self,
        objects: &dyn Objects,
        parser: &dyn Parser,
    ) -> Result<Option<u64>, Error> {
        if self.parts.is_empty() {
            return Ok(found(objects.info(self.object).await)?.map(|info| info.size));
        }
        let bytes = self.read(objects, parser).await?;
        Ok(bytes.map(|bytes| bytes.len() as u64))
    }
}

/// A part's own bytes, as the file they were before they were put in a message. Text keeps its
/// character set, unlike in `bodyValues`.
pub(crate) async fn contents(part: &Part, message: &Plaintext, parser: &dyn Parser) -> Plaintext {
    let body = message.slice(part.body);
    if matches!(
        part.encoding,
        Encoding::SevenBit | Encoding::EightBit | Encoding::Binary
    ) {
        return body;
    }
    let file = Part {
        media_type: "application".into(),
        subtype: "octet-stream".into(),
        encoding: part.encoding.clone(),
        ..Part::default()
    };
    parser.decode(&file, body).await.content
}

/// What isn't there as `None`.
pub(crate) fn found<T>(answer: Result<T, Error>) -> Result<Option<T>, Error> {
    match answer {
        Ok(it) => Ok(Some(it)),
        Err(Error::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

impl fmt::Display for BlobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.object.fmt(f)?;
        for part in &self.parts {
            write!(f, "-{}", part.0.replace('.', "_"))?;
        }
        Ok(())
    }
}

impl FromStr for BlobId {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let mut pieces = s.split('-');
        let object = pieces.next().ok_or(())?.parse().map_err(|_| ())?;
        let parts: Vec<_> = pieces.map(|p| PartId(p.replace('_', "."))).collect();
        let number =
            |n: &str| !n.starts_with('0') && n.parse::<u32>().is_ok_and(|_| !n.contains('+'));
        let good =
            parts.len() <= MAX_INSIDE && parts.iter().all(|part| part.0.split('.').all(number));
        let id = Self { object, parts };
        // One spelling only, so that a cached download is the right one.
        if good && id.to_string() == s {
            Ok(id)
        } else {
            Err(())
        }
    }
}

/// Keeps bytes as an object. The store knows a retry by its id (FLO.9).
pub(crate) async fn upload(
    objects: &dyn Objects,
    bytes: impl Into<Plaintext>,
) -> Result<ObjectInfo, Error> {
    let (id, bytes) = (WriteId::random(), bytes.into());
    match objects.upload(id, bytes.clone()).await {
        Err(Error::Unavailable) => objects.upload(id, bytes).await,
        answer => answer,
    }
}

/// What a client is told when something couldn't be kept.
pub(crate) fn not_kept(error: Error) -> Failure {
    match error {
        Error::TooLarge { .. } => Failure::new("tooLarge"),
        Error::Full => Failure::new("overQuota"),
        other => other.into(),
    }
}

/// The capability, once every other that has data types is in `table`.
pub(crate) fn capability(limits: &Limits, table: &Table) -> Capability {
    let types: Vec<_> = table.types().flat_map(DataTypes::with_blobs).collect();
    let account = json!({
        "maxSizeBlobSet": limits.upload_size,
        "maxDataSources": MAX_SOURCES,
        "supportedTypeNames": types,
        "supportedDigestAlgorithms": DIGESTS,
    });
    Capability::new(BLOB, json!({}), account)
        .method("Blob/upload", |call, args| Box::pin(upload_all(call, args)))
        .method("Blob/get", |call, args| Box::pin(get(call, args)))
        .method("Blob/lookup", |call, args| Box::pin(lookup(call, args)))
}

/// The examples of RFC 9404 leave `accountId` out, so here it may be.
fn account(call: &Call<'_>, args: &mut Args) -> Result<Value, Failure> {
    let given = args.text("accountId")?;
    if given.is_some_and(|id| id.parse() != Ok(call.account)) {
        return Err(Failure::new("accountNotFound"));
    }
    Ok(json!(call.account.to_string()))
}

async fn upload_all(call: &mut Call<'_>, mut args: Args) -> Answer {
    let account = account(call, &mut args)?;
    let create = args.object("create")?.unwrap_or_default();
    args.finish()?;
    at_most(create.len(), call.limits.objects_in_set)?;
    let (mut created, mut not_created) = (Map::new(), Map::new());
    for (creation, blob) in create {
        match upload_one(call, blob).await {
            Ok((info, kind)) => {
                call.made(&creation, &info.id);
                let made = json!({"id": info.id.to_string(), "type": kind, "size": info.size});
                created.insert(creation, made);
            }
            Err(failure) => {
                not_created.insert(creation, failure.to_json().into());
            }
        }
    }
    answer(json!({
        "accountId": account,
        "oldState": null,
        "created": or_null(created),
        "notCreated": or_null(not_created),
    }))
}

async fn upload_one(call: &Call<'_>, blob: Value) -> Result<(ObjectInfo, String), Failure> {
    let bad = |why: &str| Failure::properties(["data"]).because(why);
    let Value::Object(mut blob) = blob else {
        return Err(bad("an UploadObject is an object"));
    };
    let kind = match blob.remove("type") {
        None | Some(Value::Null) => "application/octet-stream".to_owned(),
        Some(Value::String(kind)) => kind,
        Some(_) => return Err(Failure::properties(["type"])),
    };
    let Some(Value::Array(sources)) = blob.remove("data") else {
        return Err(bad("data must be a DataSourceObject[]"));
    };
    if let Some(other) = blob.keys().next() {
        return Err(Failure::properties([other.as_str()]));
    }
    if sources.len() > MAX_SOURCES {
        return Err(bad("there are too many sources"));
    }
    let (mut all, mut room) = (Vec::new(), call.limits.upload_size);
    for source in sources {
        let piece = source_bytes(call, source, room).await?;
        let left = room.checked_sub(piece.len() as u64);
        room = left.ok_or_else(|| Failure::new("tooLarge"))?;
        all.extend_from_slice(&piece);
    }
    let info = upload(call.session.objects(), all).await;
    Ok((info.map_err(not_kept)?, kind))
}

/// What a source stands for. More than `most` bytes of a blob aren't read.
async fn source_bytes(call: &Call<'_>, source: Value, most: u64) -> Result<Plaintext, Failure> {
    let bad = || Failure::properties(["data"]).because("a source isn't valid");
    let Value::Object(mut source) = source else {
        return Err(bad());
    };
    source.retain(|_, v| !v.is_null());
    let mut text = |name| match source.remove(name) {
        Some(Value::String(text)) => Ok(Some(text)),
        None => Ok(None),
        Some(_) => Err(bad()),
    };
    let given = (
        text("data:asText")?,
        text("data:asBase64")?,
        text("blobId")?,
    );
    let mut number = |name| match source.remove(name) {
        Some(n) => n.as_u64().map(Some).ok_or_else(bad),
        None => Ok(None),
    };
    let (offset, length) = (number("offset")?, number("length")?);
    if !source.is_empty() {
        return Err(bad());
    }
    match given {
        (Some(text), None, None) if offset.or(length).is_none() => Ok(text.into_bytes().into()),
        (None, Some(text), None) if offset.or(length).is_none() => {
            Ok(BASE64.decode(text.as_bytes()).map_err(|_| bad())?.into())
        }
        (None, None, Some(id)) => {
            let missing = || Failure::new("blobNotFound").with("notFound", json!([id]));
            let id = call.id::<BlobId>(&id).ok_or_else(missing)?;
            let objects = call.session.objects();
            let size = id.size(objects, call.parser).await?.ok_or_else(missing)?;
            let start = offset.unwrap_or(0);
            let len = length.unwrap_or(size.saturating_sub(start));
            if start.checked_add(len).is_none_or(|end| end > size) {
                return Err(bad());
            }
            if len > most {
                return Err(Failure::new("tooLarge"));
            }
            range(call, &id, ByteRange { start, len })
                .await?
                .ok_or_else(missing)
        }
        _ => Err(bad()),
    }
}

/// Some of a blob, without reading the rest if it's an object.
async fn range(call: &Call<'_>, id: &BlobId, range: ByteRange) -> Result<Option<Plaintext>, Error> {
    let objects = call.session.objects();
    match id.as_object() {
        Some(object) => found(objects.read(object, range).await),
        None => Ok(id
            .read(objects, call.parser)
            .await?
            .map(|all| all.slice(range))),
    }
}

/// What `Blob/get` is asked for.
struct Wanted {
    text: bool,
    base64: bool,
    either: bool,
    size: bool,
    digests: Vec<&'static str>,
    start: u64,
    len: Option<u64>,
}

impl Wanted {
    fn read(properties: Option<&Vec<String>>, args: &mut Args) -> Result<Self, Failure> {
        let mut wanted = Self {
            text: false,
            base64: false,
            either: properties.is_none(),
            size: properties.is_none(),
            digests: Vec::new(),
            start: args.count("offset")?.unwrap_or(0),
            len: args.count("length")?,
        };
        for property in properties.into_iter().flatten() {
            match property.as_str() {
                "id" => {}
                "data" => wanted.either = true,
                "data:asText" => wanted.text = true,
                "data:asBase64" => wanted.base64 = true,
                "size" => wanted.size = true,
                other => {
                    let name = other.strip_prefix("digest:");
                    let known = DIGESTS.into_iter().find(|d| Some(*d) == name);
                    let known = known.ok_or_else(|| no_property(other))?;
                    // Each takes reading all of the blob, so none is made twice.
                    if !wanted.digests.contains(&known) {
                        wanted.digests.push(known);
                    }
                }
            }
        }
        Ok(wanted)
    }

    fn reads(&self) -> bool {
        self.text || self.base64 || self.either || !self.digests.is_empty()
    }

    /// Puts what's wanted of `bytes` in `shown`. What was read is counted already, and so covers
    /// one copy of it. Any more is counted before it's made.
    fn show(
        &self,
        call: &mut Call<'_>,
        bytes: &[u8],
        size: u64,
        shown: &mut Map<String, Value>,
    ) -> Result<(), Failure> {
        let end = self.start.saturating_add(self.len.unwrap_or(0));
        if self.start > size || end > size {
            shown.insert("isTruncated".into(), json!(true));
        }
        let text = std::str::from_utf8(bytes).ok();
        if text.is_none() && (self.text || self.either) {
            shown.insert("isEncodingProblem".into(), json!(true));
        }
        let as_text = self.text || (self.either && text.is_some());
        let as_base64 = self.base64 || (self.either && text.is_none());
        let texts = text.filter(|_| as_text).map_or(0, str::len);
        let encoded = if as_base64 {
            BASE64.encode_len(bytes.len())
        } else {
            0
        };
        call.spend((texts + encoded).saturating_sub(bytes.len()))?;
        if as_text {
            shown.insert("data:asText".into(), json!(text));
        }
        if as_base64 {
            shown.insert("data:asBase64".into(), json!(BASE64.encode(bytes)));
        }
        for name in &self.digests {
            let digest = match *name {
                "sha-512" => BASE64.encode(&Sha512::digest(bytes)),
                _ => BASE64.encode(&Sha256::digest(bytes)),
            };
            shown.insert(format!("digest:{name}"), json!(digest));
        }
        Ok(())
    }
}

async fn get(call: &mut Call<'_>, mut args: Args) -> Answer {
    let account = account(call, &mut args)?;
    let get = Get::without_account(call, &mut args)?;
    let wanted = Wanted::read(get.properties.as_ref(), &mut args)?;
    args.finish()?;
    let (mut list, mut not_found) = (Vec::new(), Vec::new());
    for id in required("ids", get.ids)? {
        let blob = call.id::<BlobId>(&id);
        let size = match &blob {
            Some(blob) => blob.size(call.session.objects(), call.parser).await?,
            None => None,
        };
        let (Some(blob), Some(size)) = (blob, size) else {
            not_found.push(id);
            continue;
        };
        let mut shown = Map::new();
        shown.insert("id".into(), json!(blob.to_string()));
        if wanted.size {
            shown.insert("size".into(), json!(size));
        }
        if wanted.reads() {
            let len = wanted.len.unwrap_or(u64::MAX);
            let some = ByteRange {
                start: wanted.start,
                len,
            };
            // A digest is short, but making one reads as much.
            let most = len.min(size.saturating_sub(wanted.start));
            call.spend(usize::try_from(most).unwrap_or(usize::MAX))?;
            let Some(bytes) = range(call, &blob, some).await? else {
                not_found.push(id);
                continue;
            };
            wanted.show(call, &bytes, size, &mut shown)?;
        }
        list.push(Value::Object(shown));
    }
    answer(json!({"accountId": account, "list": list, "notFound": not_found}))
}

async fn lookup(call: &mut Call<'_>, mut args: Args) -> Answer {
    let account = account(call, &mut args)?;
    let names = required("typeNames", args.texts("typeNames")?)?;
    let names: BTreeSet<String> = names.into_iter().collect();
    let ids = required("ids", args.texts("ids")?)?;
    args.finish()?;
    at_most(ids.len(), call.limits.objects_in_get)?;
    // What can't be a blob's id is said so. One that could, but isn't, is in nothing: whether it
    // exists isn't for this to tell.
    let (mut blobs, mut not_found) = (Vec::new(), Vec::new());
    for id in ids {
        match call.id::<BlobId>(&id) {
            Some(blob) => blobs.push((blob.object, id, Map::new())),
            None => not_found.push(id),
        }
    }
    // Any number of blobs can be parts of one object, and any number of records can have that.
    let objects: BTreeSet<ObjectId> = blobs.iter().map(|(object, ..)| *object).collect();
    let objects: Vec<_> = objects.into_iter().collect();
    for name in names {
        let types = call
            .types()
            .find(|t| t.with_blobs().contains(&name.as_str()));
        let types = types.ok_or_else(|| Failure::new("unknownDataType"))?;
        let holding = types.holding(call.session, &name, &objects).await?;
        let holding = holding.into_iter().map(Value::from);
        let holding: BTreeMap<_, _> = objects.iter().zip(holding).collect();
        for (object, _, matched) in &mut blobs {
            let ids = holding.get(object).unwrap_or(&Value::Null);
            call.spend(weight(ids))?;
            call.show_counted(matched, name.as_str(), ids.clone())?;
        }
    }
    let list = blobs.into_iter();
    let list: Vec<_> = list
        .map(|(_, id, matched)| json!({"id": id, "matchedIds": matched}))
        .collect();
    answer(json!({"accountId": account, "list": list, "notFound": not_found}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blob_id_has_one_spelling() {
        let whole = BlobId::whole(ObjectId::random());
        let part = whole.part(&PartId("2.1".into())).unwrap();
        let inside = part.part(&PartId("1".into())).unwrap();
        for id in [&whole, &part, &inside] {
            assert_eq!(id.to_string().parse().as_ref(), Ok(id));
        }
        assert_eq!(inside.to_string(), format!("{}-2_1-1", whole.object));
        assert_eq!(whole.as_object(), Some(whole.object));
        assert_eq!(part.as_object(), None);
        for bad in [
            "-",
            "-0",
            "-01",
            "-+1",
            "-1_",
            "-1.1",
            "-x",
            "-1-1-1-1-1",
            "-99999999999",
        ] {
            assert!(format!("{whole}{bad}").parse::<BlobId>().is_err(), "{bad}");
        }
        assert!("".parse::<BlobId>().is_err());
    }

    #[test]
    fn what_is_too_far_inside_has_no_id() {
        let mut id = BlobId::whole(ObjectId::random());
        for _ in 0..MAX_INSIDE {
            id = id.part(&PartId("1".into())).unwrap();
        }
        assert_eq!(id.part(&PartId("1".into())), None);
        let long = PartId(["1"; 120].join("."));
        assert_eq!(BlobId::whole(ObjectId::random()).part(&long), None);
    }
}
