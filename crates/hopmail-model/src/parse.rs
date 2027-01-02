//! Reading what's inside a message.
//!
//! The store is given a [`Parser`] and never parses (ARC.12). In production each parser is another
//! process without keys or network; here it's only a trait.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::debug::debug_shows_only;
use crate::{ByteRange, Plaintext, TextField, Time};

debug_shows_only! {
    Summary {}
    AddressGroup {}
    EmailAddress {}
    Part { id, header, body, inside }
    Header { field, value }
    Disposition {}
    HeaderValue {}
    ThreadKeys {}
    SearchText { field }
    AuthResults {}
}

/// Reads messages. One belongs to one account.
///
/// There's no error: failing is an answer (FLO.4), and so is a parser process that died, which its
/// client reports as [`Problem::Crashed`].
#[async_trait]
pub trait Parser: Send + Sync {
    /// Reads a whole message.
    async fn parse(&self, message: Plaintext) -> Parsed;

    /// Decodes the body of `part`: the bytes its [`Part::body`] range names.
    async fn decode(&self, part: &Part, body: Plaintext) -> Decoded;

    /// Reads a header field's raw value, everything after the colon, as JMAP's `header:` forms do.
    async fn header(&self, form: HeaderForm, raw: Plaintext) -> HeaderValue;

    /// Splits and folds text into words just as [`SearchText::words`] are (SEA.5), for a query.
    async fn words(&self, text: &str) -> Vec<String>;
}

/// Where parsers come from.
pub trait Parsers: Send + Sync {
    /// A parser that has seen nothing yet. Take a new one for each account (ARC.12).
    fn parser(&self) -> Arc<dyn Parser>;
}

/// How reading went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// All of it was read.
    #[default]
    Whole,
    /// Some of it was, and what's given is right as far as it goes.
    Partly(Problem),
    /// It couldn't be read. What's given, if anything, is only what was safe.
    Failed(Problem),
}

/// What stopped a parser.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Problem {
    /// It isn't a message.
    Malformed,
    /// A limit on size, parts, depth or work was reached.
    Limit,
    /// The parser died, or couldn't be reached.
    Crashed,
}

/// What a message says. Nothing in it is to be trusted.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Parsed {
    /// How it went.
    pub outcome: Outcome,
    /// What a list shows.
    pub summary: Summary,
    /// The message as a part, with all others below it. `None` if it couldn't be read.
    pub root: Option<Part>,
    /// The parts JMAP calls `textBody`, in order.
    pub text_body: Vec<PartId>,
    /// The parts JMAP calls `htmlBody`, in order.
    pub html_body: Vec<PartId>,
    /// The parts JMAP calls `attachments`, in order.
    pub attachments: Vec<PartId>,
    /// What decides which thread it joins.
    pub thread: ThreadKeys,
    /// Its text, for searching.
    pub text: Vec<SearchText>,
    /// What a delivery asks about.
    pub facts: Facts,
}

/// What a list of messages shows of one.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// `From`.
    pub from: Vec<AddressGroup>,
    /// `Sender`.
    pub sender: Vec<AddressGroup>,
    /// `Reply-To`.
    pub reply_to: Vec<AddressGroup>,
    /// `To`.
    pub to: Vec<AddressGroup>,
    /// `Cc`.
    pub cc: Vec<AddressGroup>,
    /// `Bcc`.
    pub bcc: Vec<AddressGroup>,
    /// `Subject`, decoded.
    pub subject: Option<String>,
    /// `Date`.
    pub sent: Option<SentDate>,
    /// `Message-ID`, without the angle brackets. More than one only if it's malformed.
    pub message_id: Vec<String>,
    /// `In-Reply-To`, likewise.
    pub in_reply_to: Vec<String>,
    /// `References`, likewise.
    pub references: Vec<String>,
    /// Whether there are attachments a person would call that.
    pub has_attachment: bool,
    /// The beginning of its text, at most 256 characters.
    pub preview: String,
}

/// Addresses that stand together in a header: a named group, or those outside any.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressGroup {
    /// The group's name. `None` for addresses outside one.
    pub name: Option<String>,
    /// The addresses, maybe none.
    pub addresses: Vec<EmailAddress>,
}

/// An address as a header has it. It may be no valid one.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailAddress {
    /// The name beside it, decoded.
    pub name: Option<String>,
    /// The address.
    pub address: String,
}

/// A date, and the zone it was written in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentDate {
    /// The moment.
    pub at: Time,
    /// Minutes east of UTC.
    pub offset_minutes: i16,
}

/// Names a part the way IMAP's section numbers do (RFC 9051 section 6.4.5): `1`, `2.1`. A multipart
/// message is itself `""`; one that isn't multipart is a single part, `1`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct PartId(pub String);

impl fmt::Display for PartId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A part of a message: what IMAP's `BODYSTRUCTURE` and JMAP's `bodyStructure` say of it. Ranges
/// count from the start of the whole message and lie inside it.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Part {
    /// Its number.
    pub id: PartId,
    /// Its media type, in lower case: `text`.
    pub media_type: String,
    /// Its subtype, in lower case: `plain`.
    pub subtype: String,
    /// The type's parameters, decoded, with names in lower case.
    pub parameters: Vec<(String, String)>,
    /// `Content-Disposition`.
    pub disposition: Option<Disposition>,
    /// The name of the file, from wherever it was given.
    pub file_name: Option<String>,
    /// `Content-ID`, without the angle brackets.
    pub content_id: Option<String>,
    /// `Content-Description`, decoded.
    pub description: Option<String>,
    /// `Content-Language`.
    pub language: Vec<String>,
    /// `Content-Location`.
    pub location: Option<String>,
    /// `Content-MD5`, as given.
    pub md5: Option<String>,
    /// `Content-Transfer-Encoding`.
    pub encoding: Encoding,
    /// Its header fields, in order.
    pub headers: Vec<Header>,
    /// Its header section, with the empty line that ends it.
    pub header: ByteRange,
    /// Its body, still encoded.
    pub body: ByteRange,
    /// How many lines the body has, still encoded.
    pub lines: u64,
    /// How many bytes the body has once decoded, if that was worked out.
    pub decoded_size: Option<u64>,
    /// What's inside.
    pub inside: PartBody,
}

impl Part {
    /// This part, or the one below it, with this number.
    pub fn find(&self, id: &PartId) -> Option<&Self> {
        if self.id == *id {
            return Some(self);
        }
        match &self.inside {
            PartBody::Leaf => None,
            PartBody::Multipart(parts) => parts.iter().find_map(|p| p.find(id)),
            PartBody::Message(nested) => nested.root.find(id),
        }
    }
}

/// What a part consists of.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub enum PartBody {
    /// Content.
    #[default]
    Leaf,
    /// Other parts.
    Multipart(Vec<Part>),
    /// Another message, `message/rfc822`.
    Message(Box<Nested>),
}

/// A message inside a message.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Nested {
    /// Its header fields, for IMAP's `ENVELOPE`.
    pub summary: Summary,
    /// The message as a part, numbered as IMAP does below the part `n` it's in: `n` itself if it's
    /// multipart, with `n.1` and on inside, and otherwise `n.1`.
    pub root: Part,
}

/// Where a header field is. Its value is read from there: [`Parser::header`] understands it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// Its name, as written.
    pub name: String,
    /// The whole field, with the line end.
    pub field: ByteRange,
    /// Everything after the colon, with the line end.
    pub value: ByteRange,
}

/// `Content-Disposition`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disposition {
    /// `attachment`, `inline` or anything else, in lower case.
    pub kind: String,
    /// Its parameters, decoded, with names in lower case.
    pub parameters: Vec<(String, String)>,
}

/// How a part's body is encoded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Encoding {
    /// Seven-bit lines. What's meant when nothing is said.
    #[default]
    SevenBit,
    /// Eight-bit lines.
    EightBit,
    /// Any bytes.
    Binary,
    /// Base64.
    Base64,
    /// Quoted-printable.
    QuotedPrintable,
    /// One we don't know, in lower case. The body is given as it is.
    Other(String),
}

/// A part's body, decoded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decoded {
    /// The content: in UTF-8 if it's text, and otherwise the bytes.
    pub content: Plaintext,
    /// Whether the encoding was broken or unknown, so that some of it is a guess.
    pub encoding_problem: bool,
    /// Whether the character set was missing, wrong or unknown, so that some of it is a guess.
    pub charset_problem: bool,
}

/// What to read a header field as: JMAP's forms, RFC 8621 section 4.1.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderForm {
    /// Unfolded and decoded.
    Text,
    /// Addresses, in their groups.
    Addresses,
    /// Message ids, without the angle brackets.
    MessageIds,
    /// A date.
    Date,
    /// URLs, without the angle brackets.
    Urls,
}

/// A header field, read. `None` if it isn't what it was to be read as.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HeaderValue {
    /// As [`HeaderForm::Text`].
    Text(String),
    /// As [`HeaderForm::Addresses`].
    Addresses(Vec<AddressGroup>),
    /// As [`HeaderForm::MessageIds`].
    MessageIds(Option<Vec<String>>),
    /// As [`HeaderForm::Date`].
    Date(Option<SentDate>),
    /// As [`HeaderForm::Urls`].
    Urls(Option<Vec<String>>),
    /// It wasn't read, in whatever form. A field that was and says nothing is never this.
    Failed(Problem),
}

/// What decides which thread a message joins: one that shares an id and has the same subject (RFC
/// 8621 section 3).
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadKeys {
    /// The ids in `Message-ID`, `In-Reply-To` and `References`, without repeats.
    pub ids: Vec<String>,
    /// The subject without `Re:`, list names and spaces.
    pub subject: String,
}

/// Some of a message's text.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchText {
    /// Where it's from. Never [`TextField::Anywhere`].
    pub field: TextField,
    /// The text, decoded, for showing and for finding substrings.
    pub text: String,
    /// Its words, split and folded (SEA.5), in order.
    pub words: Vec<String>,
}

/// What a delivery asks about a message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Facts {
    /// The topmost `Authentication-Results`, whoever wrote it (INB.22).
    pub results: Option<AuthResults>,
    /// `X-Hopmail-Id` (INB.23).
    pub hopmail_id: Option<String>,
    /// The queue id in the topmost `Received` (INB.23).
    pub queue_id: Option<String>,
    /// Whether it's a delivery report (INB.32).
    pub delivery_report: bool,
}

/// An `Authentication-Results` field.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResults {
    /// The name of whoever wrote it, if it can be believed.
    pub server: String,
    /// Everything after that name, unfolded.
    pub results: String,
}
