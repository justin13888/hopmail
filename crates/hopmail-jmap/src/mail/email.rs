//! Emails as a client gets them (RFC 8621 sections 4.1, 4.2 and 4.9).

use std::collections::{BTreeMap, BTreeSet};

use futures_util::future::{BoxFuture, FutureExt as _};
use hopmail_model::{
    AddressGroup, ByteRange, Error, Filter, Header, HeaderForm, HeaderValue, Message, MessageId,
    Outcome, Parsed, Part, PartBody, Plaintext, Query, SentDate, Summary, Time,
};
use serde_json::{Map, Value, json};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use super::header::{Form, HeaderProperty};
use super::{mailboxes_of, visible};
use crate::args::required;
use crate::blob::{BlobId, contents};
use crate::core::{Get, answer, at_most, no_property};
use crate::json::weight;
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// What a list shows of an email, which the store has at hand.
const QUICK: [&str; 20] = [
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
];

/// What has to be read from the message.
const BODY: [&str; 6] = [
    "headers",
    "bodyStructure",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

const PART: [&str; 12] = [
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
    "headers",
    "subParts",
];

enum Property {
    Known(&'static str),
    /// A header field, and the property's name as the client wrote it.
    Header(String, HeaderProperty),
}

fn property(name: &str, known: &[&'static str]) -> Result<Property, Failure> {
    if let Some(known) = known.iter().find(|k| **k == name) {
        return Ok(Property::Known(known));
    }
    match HeaderProperty::read(name) {
        Some(header) => Ok(Property::Header(name.to_owned(), header)),
        None => Err(no_property(name)),
    }
}

/// What a client wants to see of emails.
pub(crate) struct View {
    email: Vec<Property>,
    part: Vec<Property>,
    text_values: bool,
    html_values: bool,
    all_values: bool,
    /// At most how many bytes of each value.
    most: usize,
}

impl View {
    /// Takes the arguments that `Email/get` and `Email/parse` share. Without `properties` it's
    /// everything by default, except `omitted`.
    pub(crate) fn take(
        args: &mut Args,
        properties: Option<Vec<String>>,
        omitted: &[&str],
    ) -> Result<Self, Failure> {
        let all: Vec<_> = QUICK.into_iter().chain(BODY).collect();
        let usual = all
            .iter()
            .filter(|p| !["headers", "bodyStructure"].contains(p));
        let usual = usual.filter(|p| !omitted.contains(p));
        let names = properties.unwrap_or_else(|| usual.map(ToString::to_string).collect());
        let email: Result<_, _> = names.iter().map(|n| property(n, &all)).collect();
        // The standard's default leaves `subParts` out. A structure is nothing without them.
        let usual = PART.iter().filter(|p| **p != "headers");
        let names = args.texts("bodyProperties")?;
        let names = names.unwrap_or_else(|| usual.map(ToString::to_string).collect());
        let part: Result<_, _> = names.iter().map(|n| property(n, &PART)).collect();
        let most = args.count("maxBodyValueBytes")?.filter(|n| *n > 0);
        Ok(Self {
            email: email?,
            part: part?,
            text_values: args.flag("fetchTextBodyValues")?,
            html_values: args.flag("fetchHTMLBodyValues")?,
            all_values: args.flag("fetchAllBodyValues")?,
            most: most.map_or(usize::MAX, |n| usize::try_from(n).unwrap_or(usize::MAX)),
        })
    }

    /// These properties of emails, as they are without more arguments.
    pub(crate) fn of(properties: Vec<String>) -> Result<Self, Failure> {
        Self::take(&mut Args::new(Map::new()), Some(properties), &[])
    }

    /// Whether the message itself has to be read.
    fn reads(&self) -> bool {
        let quick = |p: &Property| matches!(p, Property::Known(name) if QUICK.contains(name));
        !self.email.iter().all(quick)
    }

    /// Whether it's enough to know the message without what's in it.
    fn needs_summary(&self) -> bool {
        let meta = &QUICK[..7];
        let meta = |p: &Property| matches!(p, Property::Known(name) if meta.contains(name));
        !self.email.iter().all(meta)
    }
}

/// An email to show.
struct Email<'a> {
    /// Not for a blob that's only parsed.
    message: Option<&'a Message>,
    blob: BlobId,
    size: u64,
    summary: &'a Summary,
    /// What's in it, if that was needed.
    read: Option<(&'a Parsed, &'a Plaintext)>,
}

/// A time as a JMAP `UTCDate`.
pub(crate) fn utc_date(time: Time) -> Value {
    date(SentDate {
        at: time,
        offset_minutes: 0,
    })
}

/// As a JMAP `Date`. One that can't be written, in a year that far away, is `null`.
fn date(date: SentDate) -> Value {
    let nanos = i128::from(date.at.0) * 1_000_000;
    let offset = UtcOffset::from_whole_seconds(i32::from(date.offset_minutes) * 60);
    let time = OffsetDateTime::from_unix_timestamp_nanos(nanos).ok();
    let time = time.and_then(|time| time.checked_to_offset(offset.unwrap_or(UtcOffset::UTC)));
    json!(time.and_then(|time| time.format(&Rfc3339).ok()))
}

fn address(address: &hopmail_model::EmailAddress) -> Value {
    json!({"name": address.name, "email": address.address})
}

/// Two letters of a header field can be someone, so each is counted before the next is made.
fn addresses(call: &mut Call<'_>, groups: &[AddressGroup]) -> Result<Value, Failure> {
    let mut all = Vec::new();
    for one in groups.iter().flat_map(|group| &group.addresses) {
        let one = address(one);
        call.spend(weight(&one))?;
        all.push(one);
    }
    Ok(all.into())
}

/// The same with the groups they're in.
fn grouped(call: &mut Call<'_>, groups: &[AddressGroup]) -> Result<Value, Failure> {
    let mut all: Vec<Value> = Vec::new();
    for group in groups {
        let mut shown = Map::new();
        call.show(&mut shown, "name", json!(group.name))?;
        let people = addresses(call, std::slice::from_ref(group))?;
        call.show_counted(&mut shown, "addresses", people)?;
        all.push(shown.into());
    }
    Ok(all.into())
}

/// `null` for a field that isn't there.
fn unless_empty<T>(all: &[T], show: impl FnOnce(&[T]) -> Value) -> Value {
    if all.is_empty() {
        Value::Null
    } else {
        show(all)
    }
}

/// A field's value as it's written, in Unicode.
fn raw(message: &Plaintext, value: ByteRange) -> String {
    let value = message.slice(value);
    let value = value.strip_suffix(b"\n").unwrap_or(&value);
    let value = value.strip_suffix(b"\r").unwrap_or(value);
    String::from_utf8_lossy(value).replace('\0', "")
}

fn is_text(part: &Part) -> bool {
    part.media_type == "text"
}

/// The parts of a message, without those of messages in it.
fn leaves(part: &Part) -> Vec<&Part> {
    match &part.inside {
        PartBody::Multipart(parts) => parts.iter().flat_map(leaves).collect(),
        _ => vec![part],
    }
}

/// Cuts a value to at most `most` bytes, and not within a character or an HTML tag.
fn cut(value: &mut String, most: usize, html: bool) -> bool {
    if value.len() <= most {
        return false;
    }
    value.truncate(value.floor_char_boundary(most));
    if html && let Some(tag) = value.rfind('<').filter(|at| !value[*at..].contains('>')) {
        value.truncate(tag);
    }
    true
}

impl Email<'_> {
    /// Everything that's shown is counted as it's made: one email can have any number of header
    /// fields, people and parts, and a client can ask for each under a long name.
    async fn show(&self, call: &mut Call<'_>, view: &View) -> Result<Value, Failure> {
        let mut shown = Map::new();
        for property in &view.email {
            match property {
                Property::Header(name, header) => {
                    let root = self.read.and_then(|(parsed, _)| parsed.root.as_ref());
                    let value = self.header(call, root, header).await?;
                    call.show_counted(&mut shown, name, value)?;
                }
                Property::Known(name) => {
                    if let Some(people) = self.people(name) {
                        let value = if people.is_empty() {
                            Value::Null
                        } else {
                            addresses(call, people)?
                        };
                        call.show_counted(&mut shown, *name, value)?;
                    } else if let Some(value) = self.quick(name) {
                        call.show(&mut shown, *name, value)?;
                    } else {
                        let value = self.body(call, view, name).await?;
                        call.show_counted(&mut shown, *name, value)?;
                    }
                }
            }
        }
        Ok(shown.into())
    }

    /// Who's in a property that has people.
    fn people(&self, name: &str) -> Option<&[AddressGroup]> {
        let summary = self.summary;
        Some(match name {
            "sender" => &summary.sender,
            "from" => &summary.from,
            "to" => &summary.to,
            "cc" => &summary.cc,
            "bcc" => &summary.bcc,
            "replyTo" => &summary.reply_to,
            _ => return None,
        })
    }

    fn quick(&self, name: &str) -> Option<Value> {
        let (message, summary) = (self.message, self.summary);
        let ids = |ids: &[String]| unless_empty(ids, |ids| json!(ids));
        Some(match name {
            "id" => json!(message.map(|m| m.id.to_string())),
            "blobId" => json!(self.blob.to_string()),
            "threadId" => json!(message.map(|m| m.thread.to_string())),
            "mailboxIds" => json!(message.map(|m| {
                let all = mailboxes_of(m).map(|id| (id.to_string(), true));
                all.collect::<BTreeMap<_, _>>()
            })),
            "keywords" => json!(message.map(|m| {
                let all = m.keywords.iter().map(|k| (k.as_str(), true));
                all.collect::<BTreeMap<_, _>>()
            })),
            "size" => json!(self.size),
            "receivedAt" => message.map_or(Value::Null, |m| utc_date(m.received)),
            "messageId" => ids(&summary.message_id),
            "inReplyTo" => ids(&summary.in_reply_to),
            "references" => ids(&summary.references),
            "subject" => json!(summary.subject),
            "sentAt" => summary.sent.map_or(Value::Null, date),
            "hasAttachment" => json!(summary.has_attachment),
            "preview" => json!(summary.preview),
            _ => return None,
        })
    }

    async fn body(&self, call: &mut Call<'_>, view: &View, name: &str) -> Result<Value, Failure> {
        let Some((parsed, message)) = self.read else {
            return Ok(Value::Null);
        };
        let Some(root) = &parsed.root else {
            // Nobody could read it: all there is of it is a file.
            let file = Part {
                media_type: "application".into(),
                subtype: "octet-stream".into(),
                decoded_size: Some(self.size),
                ..Part::default()
            };
            return Ok(match name {
                "bodyStructure" => self.part(call, view, &file).await?,
                "bodyValues" => json!({}),
                _ => json!([]),
            });
        };
        let ids = match name {
            "headers" => return headers(call, message, &root.headers),
            "bodyStructure" => return self.part(call, view, root).await,
            "bodyValues" => return self.values(call, view, parsed, root, message).await,
            "textBody" => &parsed.text_body,
            "htmlBody" => &parsed.html_body,
            _ => &parsed.attachments,
        };
        let mut parts = Vec::new();
        for part in ids.iter().filter_map(|id| root.find(id)) {
            parts.push(self.part(call, view, part).await?);
        }
        Ok(parts.into())
    }

    /// An `EmailBodyPart`.
    fn part<'f>(
        &'f self,
        call: &'f mut Call<'_>,
        view: &'f View,
        part: &'f Part,
    ) -> BoxFuture<'f, Result<Value, Failure>> {
        async move {
            let multipart = part.media_type == "multipart";
            let mut shown = Map::new();
            for property in &view.part {
                let name = match property {
                    Property::Known(name) => *name,
                    Property::Header(name, header) => {
                        let value = self.header(call, Some(part), header).await?;
                        call.show_counted(&mut shown, name, value)?;
                        continue;
                    }
                };
                let value = match name {
                    "partId" => json!((!multipart).then(|| part.id.to_string())),
                    "blobId" if multipart => Value::Null,
                    "blobId" if part.id.0.is_empty() => json!(self.blob.to_string()),
                    "blobId" => json!(self.blob.part(&part.id).map(|id| id.to_string())),
                    "size" => json!(self.size_of(call, part).await),
                    "name" => json!(part.file_name),
                    "type" => json!(format!("{}/{}", part.media_type, part.subtype)),
                    "charset" => {
                        let mut all = part.parameters.iter();
                        let given = all.find(|(name, _)| name.eq_ignore_ascii_case("charset"));
                        let given = given.map_or("us-ascii", |(_, charset)| charset);
                        json!(is_text(part).then_some(given))
                    }
                    "disposition" => json!(part.disposition.as_ref().map(|d| &d.kind)),
                    "cid" => json!(part.content_id),
                    "language" => unless_empty(&part.language, |all| json!(all)),
                    "location" => json!(part.location),
                    "headers" => {
                        let value = match self.read {
                            Some((_, message)) => headers(call, message, &part.headers)?,
                            None => Value::Null,
                        };
                        call.show_counted(&mut shown, name, value)?;
                        continue;
                    }
                    _ => {
                        let mut inside = Value::Null;
                        if let PartBody::Multipart(parts) = &part.inside {
                            let mut shown = Vec::new();
                            for part in parts {
                                shown.push(self.part(call, view, part).await?);
                            }
                            inside = shown.into();
                        }
                        call.show_counted(&mut shown, name, inside)?;
                        continue;
                    }
                };
                call.show(&mut shown, name, value)?;
            }
            Ok(shown.into())
        }
        .boxed()
    }

    async fn size_of(&self, call: &Call<'_>, part: &Part) -> u64 {
        match (part.decoded_size, self.read) {
            (Some(size), _) => size,
            (None, Some((_, message))) => contents(part, message, call.parser).await.len() as u64,
            _ => part.body.len,
        }
    }

    /// The value of a property that stands for a header field.
    async fn header(
        &self,
        call: &mut Call<'_>,
        part: Option<&Part>,
        wanted: &HeaderProperty,
    ) -> Result<Value, Failure> {
        let mut values = Vec::new();
        if let (Some((_, message)), Some(part)) = (self.read, part) {
            let fields = part.headers.iter();
            let fields = fields.filter(|h| h.name.eq_ignore_ascii_case(&wanted.field));
            let mut fields: Vec<_> = fields.collect();
            if !wanted.all {
                fields.drain(..fields.len().saturating_sub(1));
            }
            for field in fields {
                let raw = usize::try_from(field.value.len).unwrap_or(usize::MAX);
                // It has to be read, however little is in it.
                call.spend(raw)?;
                let value = field_value(call, message, field, wanted.form).await?;
                values.push(value);
            }
        }
        Ok(if wanted.all {
            values.into()
        } else {
            values.pop().unwrap_or_default()
        })
    }

    async fn values(
        &self,
        call: &mut Call<'_>,
        view: &View,
        parsed: &Parsed,
        root: &Part,
        message: &Plaintext,
    ) -> Result<Value, Failure> {
        let mut shown = Map::new();
        for part in leaves(root).into_iter().filter(|part| is_text(part)) {
            let wanted = view.all_values
                || (view.text_values && parsed.text_body.contains(&part.id))
                || (view.html_values && parsed.html_body.contains(&part.id));
            if !wanted {
                continue;
            }
            let decoded = call.parser.decode(part, message.slice(part.body)).await;
            let text = String::from_utf8_lossy(&decoded.content);
            let mut value = text.replace("\r\n", "\n");
            let truncated = cut(&mut value, view.most, part.subtype == "html");
            let problem = decoded.encoding_problem || decoded.charset_problem;
            let value = json!({
                "value": value,
                "isEncodingProblem": problem,
                "isTruncated": truncated,
            });
            call.show(&mut shown, part.id.to_string(), value)?;
        }
        Ok(shown.into())
    }
}

/// What `field` says. Its length is counted already, and what's shown of it beyond that is here.
async fn field_value(
    call: &mut Call<'_>,
    message: &Plaintext,
    field: &Header,
    form: Form,
) -> Result<Value, Failure> {
    let value = match form.parsed() {
        None => json!(raw(message, field.value)),
        Some(parsed) => match call.parser.header(parsed, message.slice(field.value)).await {
            HeaderValue::Text(text) => json!(text),
            HeaderValue::Addresses(groups) if form == Form::GroupedAddresses => {
                return grouped(call, &groups);
            }
            HeaderValue::Addresses(groups) => return addresses(call, &groups),
            HeaderValue::MessageIds(all) | HeaderValue::Urls(all) => json!(all),
            HeaderValue::Date(sent) => sent.map_or(Value::Null, date),
            HeaderValue::Failed(_) => unread(parsed),
        },
    };
    let raw = usize::try_from(field.value.len).unwrap_or(usize::MAX);
    call.spend(weight(&value).saturating_sub(raw))?;
    Ok(value)
}

/// What a field is shown as if the parser failed: as one that says nothing, since JMAP has no way to
/// say more.
fn unread(form: HeaderForm) -> Value {
    match form {
        HeaderForm::Text => json!(""),
        HeaderForm::Addresses => json!([]),
        HeaderForm::MessageIds | HeaderForm::Date | HeaderForm::Urls => Value::Null,
    }
}

fn headers(call: &mut Call<'_>, message: &Plaintext, all: &[Header]) -> Result<Value, Failure> {
    let mut shown = Vec::with_capacity(all.len());
    for header in all {
        let value = json!({"name": header.name, "value": raw(message, header.value)});
        call.spend(weight(&value))?;
        shown.push(value);
    }
    Ok(shown.into())
}

/// What the store has of each message. An answer that's too large is asked for in halves.
fn summaries<'f>(
    call: &'f Call<'_>,
    ids: &'f [MessageId],
) -> BoxFuture<'f, Result<Vec<Option<Summary>>, Error>> {
    async move {
        match call.session.mail()?.summaries(ids).await {
            Err(Error::TooLarge { .. }) if ids.len() > 1 => {
                let (some, others) = ids.split_at(ids.len() / 2);
                let mut all = summaries(call, some).await?;
                all.extend(summaries(call, others).await?);
                Ok(all)
            }
            answer => answer,
        }
    }
    .boxed()
}

/// Shows these messages, in the same order.
pub(crate) async fn show(
    call: &mut Call<'_>,
    view: &View,
    messages: &[Message],
) -> Result<Vec<Value>, Failure> {
    let mut list = Vec::with_capacity(messages.len());
    for some in messages.chunks(super::AT_A_TIME) {
        let all = if view.reads() || !view.needs_summary() {
            vec![None; some.len()]
        } else {
            let ids: Vec<_> = some.iter().map(|m| m.id).collect();
            summaries(call, &ids).await?
        };
        for (message, summary) in some.iter().zip(all) {
            let blob = BlobId::whole(message.object);
            let mut email = Email {
                message: Some(message),
                size: message.size,
                summary: &summary.unwrap_or_default(),
                blob,
                read: None,
            };
            if !view.reads() {
                list.push(email.show(call, view).await?);
                continue;
            }
            let bytes = email.blob.read(call.session.objects(), call.parser).await?;
            let Some(bytes) = bytes else {
                // It was removed just now. `get` says so next time.
                list.push(Value::Null);
                continue;
            };
            let parsed = call.parser.parse(bytes.clone()).await;
            email.summary = &parsed.summary;
            email.read = Some((&parsed, &bytes));
            list.push(email.show(call, view).await?);
        }
    }
    Ok(list)
}

/// Every email, unless there are more than one call gives.
async fn every(call: &Call<'_>) -> Result<Vec<String>, Failure> {
    let max = call.limits.objects_in_get;
    let mut query = Query::new(Filter::Visible);
    query.limit = Some(max + 1);
    let all = call.mail()?.query(&query).await?.messages;
    at_most(all.len(), max)?;
    Ok(all.iter().map(ToString::to_string).collect())
}

/// `Email/get`.
pub(crate) async fn get(call: &mut Call<'_>, mut args: Args) -> Answer {
    let mut get = Get::take(call, &mut args)?;
    if let Some(properties) = &mut get.properties {
        // It's always given.
        properties.push("id".into());
    }
    let view = View::take(&mut args, get.properties, &[])?;
    args.finish()?;
    let state = call.state().await?;
    let asked = match get.ids {
        Some(ids) => ids,
        None => every(call).await?,
    };
    let ids: Vec<Option<MessageId>> = asked.iter().map(|id| call.id(id)).collect();
    let known: BTreeSet<_> = ids.iter().flatten().copied().collect();
    let known: Vec<_> = known.into_iter().collect();
    let messages = visible(call.session, &known).await?;
    let mut shown = BTreeMap::new();
    for (message, email) in messages.iter().zip(show(call, &view, &messages).await?) {
        shown.insert(message.id, email);
    }
    let (mut list, mut not_found) = (Vec::new(), Vec::new());
    for (asked, id) in asked.iter().zip(ids) {
        match id.and_then(|id| shown.remove(&id)) {
            Some(email) if !email.is_null() => list.push(email),
            _ => not_found.push(asked),
        }
    }
    answer(json!({
        "accountId": call.account.to_string(),
        "state": state.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}

/// `Email/parse`.
pub(crate) async fn parse(call: &mut Call<'_>, mut args: Args) -> Answer {
    let account = call.account(&mut args)?;
    let ids = required("blobIds", args.texts("blobIds")?)?;
    let properties = args.texts("properties")?;
    let view = View::take(&mut args, properties, &QUICK[..7])?;
    args.finish()?;
    at_most(ids.len(), call.limits.objects_in_get)?;
    let (mut done, mut not_parsable, mut not_found) = (Map::new(), Vec::new(), Vec::new());
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let Some(blob) = call.id::<BlobId>(&id) else {
            not_found.push(id);
            continue;
        };
        let Some(bytes) = blob.read(call.session.objects(), call.parser).await? else {
            not_found.push(id);
            continue;
        };
        let parsed = call.parser.parse(bytes.clone()).await;
        if matches!(parsed.outcome, Outcome::Failed(_)) {
            not_parsable.push(id);
            continue;
        }
        let email = Email {
            message: None,
            blob,
            size: bytes.len() as u64,
            summary: &parsed.summary,
            read: Some((&parsed, &bytes)),
        };
        let email = email.show(call, &view).await?;
        done.insert(id, email);
    }
    let or_null = |all: Vec<String>| unless_empty(&all, |all| json!(all));
    answer(json!({
        "accountId": account.to_string(),
        "parsed": crate::core::or_null(done),
        "notParsable": or_null(not_parsable),
        "notFound": or_null(not_found),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_is_written_as_jmap_wants_it() {
        let sent = |at, offset_minutes| {
            date(SentDate {
                at: Time(at),
                offset_minutes,
            })
        };
        // The one in RFC 8620 section 1.4.
        assert_eq!(sent(1_414_649_520_000, 480), "2014-10-30T14:12:00+08:00");
        assert_eq!(utc_date(Time(1_414_649_520_000)), "2014-10-30T06:12:00Z");
        assert_eq!(utc_date(Time(1_414_649_520_120)), "2014-10-30T06:12:00.12Z");
        assert_eq!(sent(0, -90), "1969-12-31T22:30:00-01:30");
        for far in [i64::MIN, -99_999_999_999_999, 999_999_999_999_999, i64::MAX] {
            assert_eq!(sent(far, 0), Value::Null);
        }
        assert_eq!(sent(0, i16::MAX), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn a_field_that_was_not_read_is_shown_as_one_that_says_nothing() {
        assert_eq!(unread(HeaderForm::Text), json!(""));
        assert_eq!(unread(HeaderForm::Addresses), json!([]));
        for form in [HeaderForm::MessageIds, HeaderForm::Date, HeaderForm::Urls] {
            assert_eq!(unread(form), Value::Null, "{form:?}");
        }
    }

    #[test]
    fn a_value_is_cut_between_characters_and_tags() {
        let cut = |value: &str, most, html| {
            let mut value = value.to_owned();
            let truncated = cut(&mut value, most, html);
            (value, truncated)
        };
        assert_eq!(cut("h\u{e9}llo", 6, false), ("h\u{e9}llo".into(), false));
        assert_eq!(cut("h\u{e9}llo", 5, false), ("h\u{e9}ll".into(), true));
        assert_eq!(cut("h\u{e9}llo", 2, false), ("h".into(), true));
        let html = "<p>Hi <a href=\"x\">you</a>";
        assert_eq!(cut(html, 12, true), ("<p>Hi ".into(), true));
        assert_eq!(cut(html, 19, true), ("<p>Hi <a href=\"x\">y".into(), true));
        assert_eq!(cut(html, 12, false).0.len(), 12);
    }
}
