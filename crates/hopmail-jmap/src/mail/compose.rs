//! Writing the message that an `Email` to create stands for (RFC 8621 section 4.6).

use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{MessageId, Plaintext};
use serde_json::{Map, Value};

use super::header::{Form, HeaderProperty};
use super::write::{MAX_LINE, bracketed, field, fold, is_token, now, parameter};
use crate::Failure;
use crate::record::{Record, text};

/// The properties that stand for a header field of the message.
const FIELDS: [(&str, &str, Form); 11] = [
    ("sentAt", "Date", Form::Date),
    ("from", "From", Form::Addresses),
    ("sender", "Sender", Form::Addresses),
    ("replyTo", "Reply-To", Form::Addresses),
    ("to", "To", Form::Addresses),
    ("cc", "Cc", Form::Addresses),
    ("bcc", "Bcc", Form::Addresses),
    ("subject", "Subject", Form::Text),
    ("messageId", "Message-ID", Form::MessageIds),
    ("inReplyTo", "In-Reply-To", Form::MessageIds),
    ("references", "References", Form::MessageIds),
];

/// The blobs an email is made from, by the id the client gave. What isn't there is `None`.
pub(crate) type Blobs = BTreeMap<String, Option<Plaintext>>;

/// The ids of all blobs that an email to create names, and how often it names each.
pub(crate) fn blobs_of(email: &Map<String, Value>) -> BTreeMap<String, u64> {
    fn add(part: &Value, found: &mut BTreeMap<String, u64>) {
        if let Some(id) = part.get("blobId").and_then(Value::as_str) {
            *found.entry(id.to_owned()).or_default() += 1;
        }
        let parts = part.get("subParts").and_then(Value::as_array);
        for part in parts.into_iter().flatten() {
            add(part, found);
        }
    }
    let mut found = BTreeMap::new();
    for name in ["bodyStructure", "textBody", "htmlBody", "attachments"] {
        match email.get(name) {
            Some(Value::Array(parts)) => parts.iter().for_each(|part| add(part, &mut found)),
            Some(part) => add(part, &mut found),
            None => {}
        }
    }
    found
}

/// What's left of the largest message. Whatever is copied into one is counted first: a client can
/// name one text many times over.
struct Room {
    texts: u64,
    fields: u64,
    /// Something didn't fit. What was made until then is of no use.
    over: bool,
}

impl Room {
    fn new(most: u64) -> Self {
        Self {
            texts: most,
            fields: most,
            over: false,
        }
    }

    /// Whether a text of `bytes` still fits.
    fn text(&mut self, bytes: usize) -> bool {
        match self.texts.checked_sub(bytes as u64) {
            Some(left) if !self.over => self.texts = left,
            _ => self.over = true,
        }
        !self.over
    }

    /// Whether the value of a header field still fits, in the pieces it's folded from.
    fn field(&mut self, value: &Value) -> bool {
        /// What a piece takes, besides what's in it.
        const PIECE: u64 = 64;
        fn size(value: &Value) -> u64 {
            match value {
                Value::String(text) => text.len() as u64 + text.matches(' ').count() as u64 * PIECE,
                Value::Array(all) => all.iter().map(size).sum(),
                Value::Object(all) => all.values().map(size).sum(),
                _ => 0,
            }
        }
        match self.fields.checked_sub(size(value)) {
            Some(left) if !self.over => self.fields = left,
            _ => self.over = true,
        }
        !self.over
    }
}

/// Header fields: each name and everything after the colon.
#[derive(Default)]
struct Fields(Vec<(String, String)>);

impl Fields {
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(n, _)| n.eq_ignore_ascii_case(name))
    }

    fn add(&mut self, name: &str, value: String) {
        self.0.push((name.to_owned(), value));
    }

    /// Takes every `header:` property of `record`. `names` are the fields it has already, which
    /// can't be given again. Stops at one there's no room for.
    fn take(
        &mut self,
        record: &mut Record,
        names: &mut BTreeSet<String>,
        room: &mut Room,
        mime: bool,
    ) {
        for property in record.names() {
            let Some(header) = HeaderProperty::read(&property) else {
                continue;
            };
            let name = header.field.to_ascii_lowercase();
            let content = name.starts_with("content-");
            let allowed = !content || (mime && name != "content-transfer-encoding");
            let value = record.value(&property).unwrap_or_default();
            if !room.field(&value) {
                return;
            }
            let fresh = names.insert(name);
            let fields = match (header.all, value) {
                (true, Value::Array(all)) => all.into_iter(),
                (true, value) if !value.is_null() => {
                    record.wrong(&property);
                    continue;
                }
                (_, value) => vec![value].into_iter(),
            };
            let fields = fields.map(|value| field(&header.field, header.form, value));
            match fields.collect::<Result<Vec<_>, ()>>() {
                Ok(fields) if allowed && fresh => {
                    for value in fields.into_iter().flatten() {
                        self.add(&header.field, value);
                    }
                }
                _ => record.wrong(&property),
            }
        }
    }

    fn write(&self, message: &mut Vec<u8>) {
        for (name, value) in &self.0 {
            message.extend(name.as_bytes());
            message.push(b':');
            message.extend(value.as_bytes());
        }
    }
}

enum Content {
    Bytes(Plaintext),
    Parts(Vec<Part>),
}

struct Part {
    fields: Fields,
    content: Content,
    /// Another part shows it, by its `Content-ID`.
    shown_by_id: bool,
}

/// How a leaf is sent. The bytes stay the same once decoded (ACC.4).
fn encoding(kind: &str, bytes: &[u8]) -> &'static str {
    let lines = || bytes.split(|b| *b == b'\n');
    let short = || lines().all(|line| line.len() <= MAX_LINE);
    let ends = || {
        let alone = bytes.iter().filter(|b| matches!(b, b'\r' | b'\n')).count();
        alone == 2 * bytes.windows(2).filter(|w| w == b"\r\n").count()
    };
    let safe = || !bytes.contains(&0) && short() && ends();
    if kind.starts_with("message/") {
        // These mustn't be encoded (RFC 2046 section 5.2.1).
        match (safe(), bytes.is_ascii()) {
            (true, true) => "7bit",
            (true, false) => "8bit",
            (false, _) => "binary",
        }
    } else if kind.starts_with("text/") && bytes.is_ascii() && safe() {
        "7bit"
    } else {
        "base64"
    }
}

/// How long [`with_crlf`] makes a text.
fn len_with_crlf(text: &str) -> usize {
    let ends = text.bytes().filter(|b| matches!(b, b'\r' | b'\n')).count();
    text.len() + ends - 2 * text.matches("\r\n").count()
}

/// Text with the line ends that mail has.
fn with_crlf(text: &str) -> Vec<u8> {
    let mut all = Vec::with_capacity(len_with_crlf(text));
    let mut rest = text;
    while let Some(at) = rest.find(['\r', '\n']) {
        let (line, end) = rest.split_at(at);
        all.extend(line.as_bytes());
        all.extend(b"\r\n");
        rest = end.strip_prefix("\r\n").unwrap_or(&end[1..]);
    }
    all.extend(rest.as_bytes());
    all
}

/// The text of `bodyValues` with this id, if it's all there.
fn value_of<'v>(values: &'v Map<String, Value>, id: &str) -> Option<&'v str> {
    let value = values.get(id)?;
    let flawed = |name| !matches!(value.get(name), None | Some(Value::Bool(false)));
    let bad = flawed("isEncodingProblem") || flawed("isTruncated");
    value.get("value")?.as_str().filter(|_| !bad)
}

/// The items of a list.
fn items(value: Value) -> Option<Vec<Value>> {
    match value {
        Value::Array(all) => Some(all),
        _ => None,
    }
}

impl Part {
    /// A part that has others in it.
    fn of(kind: &str, parts: Vec<Self>) -> Self {
        let mut part = Self {
            fields: Fields::default(),
            content: Content::Parts(parts),
            shown_by_id: false,
        };
        part.set_type(kind, &[]);
        part
    }

    /// Writes `Content-Type`, and with it how the content is sent.
    fn set_type(&mut self, kind: &str, parameters: &[String]) {
        let mut all = parameters.to_vec();
        match &self.content {
            Content::Parts(_) => {
                all.push(format!("boundary=\"=_{}\"", MessageId::random()));
            }
            Content::Bytes(bytes) => {
                let how = format!(" {}\r\n", encoding(kind, bytes));
                self.fields.add("Content-Transfer-Encoding", how);
            }
        }
        let mut pieces = vec![kind.to_owned()];
        for parameter in all {
            if let Some(last) = pieces.last_mut() {
                last.push(';');
            }
            pieces.push(parameter);
        }
        self.fields
            .add("Content-Type", fold("Content-Type", &pieces));
    }

    fn header(&self, name: &str) -> Option<&str> {
        let mut all = self.fields.0.iter();
        all.find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim())
    }

    fn write(&self, message: &mut Vec<u8>) {
        self.fields.write(message);
        message.extend(b"\r\n");
        match &self.content {
            Content::Bytes(bytes) if self.header("Content-Transfer-Encoding") == Some("base64") => {
                let text = data_encoding::BASE64_MIME.encode(bytes);
                message.extend(text.as_bytes());
            }
            Content::Bytes(bytes) => message.extend(&bytes[..]),
            Content::Parts(parts) => {
                let kind = self.header("Content-Type").unwrap_or_default();
                let boundary = kind.rsplit('"').nth(1).unwrap_or_default();
                for part in parts {
                    message.extend(format!("--{boundary}\r\n").as_bytes());
                    part.write(message);
                    message.extend(b"\r\n");
                }
                message.extend(format!("--{boundary}--\r\n").as_bytes());
            }
        }
    }
}

/// Where a part was given, and so what it must be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Structure,
    Text,
    Html,
    Attachment,
}

/// What all parts of an email are made from.
struct Maker<'a> {
    values: Map<String, Value>,
    blobs: &'a Blobs,
    room: Room,
}

impl Maker<'_> {
    /// An `EmailBodyPart` to make, taken apart and not copied, because all that's in it comes
    /// along. `names` are the fields the message has above it. `None` if there's something wrong
    /// with it, or no room for it.
    fn part(&mut self, part: Value, place: Place, mut names: BTreeSet<String>) -> Option<Part> {
        let mut part = Record::new(part).ok()?;
        let mut fields = Fields::default();
        fields.take(&mut part, &mut names, &mut self.room, true);
        if self.room.over {
            return None;
        }
        let (part_id, blob_id) = (part.take("partId", text), part.take("blobId", text));
        let parts = part.take("subParts", items);
        let size = part.take("size", |v| v.as_u64());
        let charset = part.take("charset", |v| text(v).filter(|c| is_token(c)));
        let name = part.take("name", |v| {
            let good = |n: &String| n.len() <= 1000 && !n.chars().any(char::is_control);
            text(v).filter(good)
        });
        let disposition = part.take("disposition", |v| text(v).filter(|d| is_token(d)));
        let cid = part.take("cid", |v| bracketed(&text(v)?));
        let language = part.take("language", |v| {
            let all: Vec<String> = serde_json::from_value(v).ok()?;
            all.iter().all(|l| is_token(l)).then_some(all)
        });
        let location = part.take("location", |v| {
            let good = |l: &String| l.is_ascii() && bracketed(l).is_some();
            text(v).filter(good)
        });
        let given = part.take("type", |v| {
            let kind = text(v)?.to_ascii_lowercase();
            let (main, sub) = kind.split_once('/')?;
            (is_token(main) && is_token(sub)).then_some(kind)
        });
        part.finish().ok()?;

        let written = fields
            .0
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case("content-type"));
        let written = written.map(|at| fields.0.remove(at).1);
        if written.is_some() && (given.is_some() || charset.is_some()) {
            return None;
        }
        let kind = written.as_ref().map(|value| {
            let kind = value.split(';').next().unwrap_or_default();
            kind.trim().to_ascii_lowercase()
        });
        let usual = match (place, &parts, &part_id) {
            (Place::Html, ..) => "text/html",
            (Place::Text, ..) => "text/plain",
            (_, Some(_), _) => "multipart/mixed",
            (_, None, Some(_)) => "text/plain",
            _ => "application/octet-stream",
        };
        let kind = kind.or(given).unwrap_or_else(|| usual.to_owned());
        let fits = match place {
            Place::Structure => true,
            Place::Text | Place::Html => kind == usual,
            Place::Attachment => !kind.starts_with("multipart/"),
        };
        if !fits || kind.starts_with("multipart/") != parts.is_some() {
            return None;
        }

        let mut parameters = Vec::new();
        let content = match (part_id, blob_id, parts) {
            (Some(id), None, None) => {
                if size.is_some() || charset.is_some() || !kind.starts_with("text/") {
                    return None;
                }
                let text = value_of(&self.values, &id)?;
                if !self.room.text(len_with_crlf(text)) {
                    return None;
                }
                let bytes = with_crlf(text);
                parameters.push("charset=utf-8".to_owned());
                Content::Bytes(bytes.into())
            }
            (None, Some(id), None) => {
                // One that isn't there is told apart from what's wrong: see `compose`.
                let bytes = self.blobs.get(&id).cloned().flatten().unwrap_or_default();
                let text = kind.starts_with("text/") && !bytes.is_ascii();
                if let Some(charset) = charset {
                    parameters.extend(parameter("charset", &charset));
                } else if text && std::str::from_utf8(&bytes).is_ok() {
                    parameters.push("charset=utf-8".to_owned());
                }
                Content::Bytes(bytes)
            }
            (None, None, Some(parts)) if !parts.is_empty() && written.is_none() => {
                let parts = parts.into_iter();
                let parts = parts.map(|part| self.part(part, place, BTreeSet::new()));
                Content::Parts(parts.collect::<Option<_>>()?)
            }
            _ => return None,
        };
        let mut made = Part {
            fields,
            content,
            shown_by_id: cid.is_some() && disposition.as_deref() != Some("attachment"),
        };
        if let Some(value) = written {
            let lower = value.to_ascii_lowercase();
            let other = lower.contains("charset") && !lower.contains("utf-8");
            if other && !parameters.is_empty() {
                return None;
            }
            // As the client wrote it, with the character set if it left that out.
            let value = value.trim().trim_end_matches(';');
            let missing = parameters.iter().filter(|_| !lower.contains("charset"));
            let value = missing.fold(value.to_owned(), |all, more| format!("{all}; {more}"));
            made.set_type(&kind, &[]);
            made.fields.0.retain(|(name, _)| name != "Content-Type");
            made.fields.add("Content-Type", format!(" {value}\r\n"));
        } else {
            made.set_type(&kind, &parameters);
        }
        let usual = match place {
            Place::Attachment if !made.shown_by_id => Some("attachment"),
            _ => name.as_ref().map(|_| "inline"),
        };
        let asked = disposition.is_some() || name.is_some();
        let disposition = disposition.as_deref().or(usual);
        let given = |name: &str| made.fields.has(name);
        let more = [
            disposition
                .filter(|_| asked || !given("Content-Disposition"))
                .map(|kind| {
                    let name = name.iter().flat_map(|name| parameter("filename", name));
                    let mut pieces = vec![kind.to_owned()];
                    for piece in name {
                        if let Some(last) = pieces.last_mut() {
                            last.push(';');
                        }
                        pieces.push(piece);
                    }
                    ("Content-Disposition", pieces)
                }),
            cid.map(|cid| ("Content-ID", vec![cid])),
            language.filter(|all| !all.is_empty()).map(|all| {
                let all = all.join(", ");
                let all = all.split(' ').map(str::to_owned);
                ("Content-Language", all.collect())
            }),
            location.map(|location| ("Content-Location", vec![location])),
        ];
        for (name, pieces) in more.into_iter().flatten() {
            if made.fields.has(name) {
                return None;
            }
            let value = fold(name, &pieces);
            made.fields.add(name, value);
        }
        Some(made)
    }

    /// The one part of `textBody` or `htmlBody`.
    fn only(&mut self, record: &mut Record, name: &str, place: Place) -> Option<Part> {
        record.take(name, |parts| {
            let [part] = <[Value; 1]>::try_from(items(parts)?).ok()?;
            self.part(part, place, BTreeSet::new())
        })
    }

    /// The body, from the three lists or the structure.
    fn body(&mut self, record: &mut Record, names: &BTreeSet<String>) -> Part {
        let structure = record.value("bodyStructure").filter(|v| !v.is_null());
        if let Some(structure) = structure {
            for other in ["textBody", "htmlBody", "attachments"] {
                if record.value(other).is_some_and(|v| !v.is_null()) {
                    record.wrong(other);
                }
            }
            if let Some(part) = self.part(structure, Place::Structure, names.clone()) {
                return part;
            }
            record.wrong("bodyStructure");
        }
        let text = self.only(record, "textBody", Place::Text);
        let html = self.only(record, "htmlBody", Place::Html);
        let attached = record.take("attachments", |parts| {
            let all = items(parts)?.into_iter();
            let all = all.map(|part| self.part(part, Place::Attachment, BTreeSet::new()));
            all.collect::<Option<Vec<_>>>()
        });
        let attached = attached.unwrap_or_default();
        let (shown, attached): (Vec<_>, Vec<_>) = attached
            .into_iter()
            .partition(|part| part.shown_by_id && html.is_some());
        let html = html.map(|html| {
            if shown.is_empty() {
                return html;
            }
            let all = std::iter::once(html).chain(shown).collect();
            Part::of("multipart/related", all)
        });
        let body = match (text, html) {
            (Some(text), Some(html)) => Some(Part::of("multipart/alternative", vec![text, html])),
            (text, html) => text.or(html),
        };
        if attached.is_empty() {
            return body.unwrap_or_else(|| {
                let mut nothing = Part {
                    fields: Fields::default(),
                    content: Content::Bytes(Plaintext::default()),
                    shown_by_id: false,
                };
                nothing.set_type("text/plain", &[]);
                nothing
            });
        }
        Part::of(
            "multipart/mixed",
            body.into_iter().chain(attached).collect(),
        )
    }
}

/// Writes the message that `email` stands for, without what only the store knows of it. `host` is
/// for its `Message-ID`, if it has none. Stops before there's much more of it than `most` bytes.
pub(crate) fn compose(
    mut email: Record,
    blobs: &Blobs,
    host: &str,
    most: u64,
) -> Result<Vec<u8>, Failure> {
    let too_large = || Failure::new("tooLarge");
    let values = email.take("bodyValues", |values| match values {
        Value::Object(map) if map.values().all(Value::is_object) => Some(map),
        _ => None,
    });
    let mut maker = Maker {
        values: values.unwrap_or_default(),
        blobs,
        room: Room::new(most),
    };
    let (mut fields, mut names) = (Fields::default(), BTreeSet::new());
    for (property, name, form) in FIELDS {
        let Some(value) = email.value(property) else {
            continue;
        };
        if !maker.room.field(&value) {
            return Err(too_large());
        }
        names.insert(name.to_ascii_lowercase());
        match field(name, form, value) {
            Ok(Some(value)) => fields.add(name, value),
            Ok(None) => {}
            Err(()) => email.wrong(property),
        }
    }
    fields.take(&mut email, &mut names, &mut maker.room, false);
    if maker.room.over {
        return Err(too_large());
    }
    let body = maker.body(&mut email, &names);
    if maker.room.over {
        return Err(too_large());
    }
    email.finish()?;
    let missing: Vec<_> = blobs.iter().filter(|(_, blob)| blob.is_none()).collect();
    if !missing.is_empty() {
        let missing: Vec<_> = missing.iter().map(|(id, _)| (*id).clone()).collect();
        return Err(Failure::new("blobNotFound").with("notFound", missing));
    }

    if !fields.has("Date") && !body.fields.has("Date") {
        fields.add("Date", format!(" {}\r\n", now()));
    }
    if !fields.has("Message-ID") && !body.fields.has("Message-ID") {
        let id = format!(" <{}@{host}>\r\n", MessageId::random());
        fields.add("Message-ID", id);
    }
    if !fields.has("MIME-Version") && !body.fields.has("MIME-Version") {
        fields.add("MIME-Version", " 1.0\r\n".to_owned());
    }
    let mut message = Vec::new();
    fields.write(&mut message);
    body.write(&mut message);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn composed(email: Value, most: u64) -> Result<Vec<u8>, &'static str> {
        let email = Record::new(email).unwrap();
        compose(email, &Blobs::new(), "x", most).map_err(|why| why.kind())
    }

    #[test]
    fn lines_end_as_mail_has_them() {
        for (text, written) in [
            ("", ""),
            ("a", "a"),
            ("a\nb\rc\r\nd", "a\r\nb\r\nc\r\nd"),
            ("\n\r\r\n\n", "\r\n\r\n\r\n\r\n"),
            ("\u{e9}\n", "\u{e9}\r\n"),
        ] {
            assert_eq!(with_crlf(text), written.as_bytes(), "{text:?}");
            assert_eq!(len_with_crlf(text), written.len(), "{text:?}");
        }
    }

    /// A text is counted each time it's used, before it's copied: what comes after the first that
    /// doesn't fit isn't looked at, though it's wrong.
    #[test]
    fn a_text_used_again_is_counted_again() {
        let email = |times: usize, last: Value| {
            let mut parts = vec![json!({"partId": "1"}); times];
            parts.push(last);
            json!({
                "bodyStructure": {"type": "multipart/mixed", "subParts": parts},
                "bodyValues": {"1": {"value": "x\n".repeat(1000)}, "2": {"value": ""}},
            })
        };
        let (good, bad) = (json!({"partId": "2"}), json!({"partId": "none"}));
        // The line ends count as they're written.
        let message = composed(email(3, good.clone()), 9000).unwrap();
        assert!(message.len() > 9000);
        assert_eq!(
            composed(email(3, bad.clone()), 9000),
            Err("invalidProperties")
        );
        assert_eq!(composed(email(3, good), 8999), Err("tooLarge"));
        assert_eq!(composed(email(4, bad), 9000), Err("tooLarge"));
    }

    /// Every word is a piece of its own until the lines are folded.
    #[test]
    fn the_words_of_a_header_field_are_counted() {
        let words = "a ".repeat(1000);
        let address = json!([{"name": words, "email": "a@x"}]);
        let part = json!({"partId": "1", "header:X:asText": words});
        for email in [
            json!({"subject": words}),
            json!({"to": address}),
            json!({"header:X:asText:all": [words]}),
            json!({"bodyStructure": part, "bodyValues": {"1": {"value": ""}}}),
        ] {
            assert!(composed(email.clone(), 100_000).is_ok(), "{email:.40}");
            assert_eq!(composed(email, 50_000), Err("tooLarge"));
        }
    }

    /// The most memory this process has had, in kibibytes.
    fn peak() -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find_map(|l| l.strip_prefix("VmHWM:"))?;
        line.trim().strip_suffix(" kB")?.parse().ok()
    }

    /// Nextest gives each test its own process, so nothing else is in the peak.
    #[test]
    fn parts_in_parts_are_not_copied_at_every_level() {
        const DEPTH: usize = 55;
        let mut part = json!({"subParts": vec![Value::Null; 50_000]});
        for _ in 1..DEPTH {
            let mut outer = Map::new();
            outer.insert("subParts".to_owned(), Value::Array(vec![part]));
            outer.insert("type".to_owned(), "multipart/mixed".into());
            part = outer.into();
        }
        let mut email = Map::new();
        email.insert("bodyStructure".to_owned(), part);
        let before = peak();
        assert_eq!(composed(email.into(), 1 << 20), Err("invalidProperties"));
        if let (Some(before), Some(after)) = (before, peak()) {
            // The list takes 1.6 MB, so a copy for each level would be 88 MB.
            assert!(after - before < 20_000, "{before} to {after}");
        }
    }
}
