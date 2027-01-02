//! Header fields as they're written in a message (RFC 5322), from the forms JMAP gives them in
//! (RFC 8621 section 4.1.2).

use data_encoding::BASE64;
use hopmail_model::Time;
use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};

use super::header::Form;

/// Where lines are folded, if they can be.
const WIDTH: usize = 76;

/// The longest line there may be, without its end.
pub(crate) const MAX_LINE: usize = 998;

/// How much text an encoded word has, so that one fits next to the name of a field.
const WORD: usize = 30;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Address {
    name: Option<String>,
    email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    name: Option<String>,
    addresses: Vec<Address>,
}

/// What comes after the colon for `value`, with the line end. `None` if it's nothing, so that
/// there's no such field. Refused if the value isn't what the form takes, or can't be written.
pub(crate) fn field(name: &str, form: Form, value: Value) -> Result<Option<String>, ()> {
    if value.is_null() {
        return Ok(None);
    }
    if form == Form::Raw {
        let value = value.as_str().and_then(raw);
        return value.map(Some).ok_or(());
    }
    let pieces = pieces(form, value).ok_or(())?;
    Ok((!pieces.is_empty()).then(|| fold(name, &pieces)))
}

/// A value in pieces that a line can be broken between.
fn pieces(form: Form, value: Value) -> Option<Vec<String>> {
    Some(match form {
        Form::Raw => return None,
        Form::Text => text(value.as_str()?)?,
        Form::Addresses => {
            let all: Vec<Address> = serde_json::from_value(value).ok()?;
            list(all.iter().map(address).collect::<Option<_>>()?)
        }
        Form::GroupedAddresses => {
            let all: Vec<Group> = serde_json::from_value(value).ok()?;
            // Those in no group are only a list.
            let all = all
                .iter()
                .filter(|g| g.name.is_some() || !g.addresses.is_empty());
            list(all.map(group).collect::<Option<_>>()?)
        }
        Form::MessageIds => {
            let all: Vec<String> = serde_json::from_value(value).ok()?;
            all.iter().map(|id| bracketed(id)).collect::<Option<_>>()?
        }
        Form::Date => vec![date(value.as_str()?)?],
        Form::Urls => {
            let all: Vec<String> = serde_json::from_value(value).ok()?;
            let all = all.iter().map(|url| Some(vec![bracketed(url)?]));
            list(all.collect::<Option<_>>()?)
        }
    })
}

/// A value written by the client. It can be folded, but not end.
fn raw(value: &str) -> Option<String> {
    let mut lines = value.split("\r\n");
    let first = lines.next()?;
    let folded = |line: &str| line.starts_with([' ', '\t']) && !line.trim().is_empty();
    let fits = |line: &str| line.len() <= MAX_LINE - 100 && !line.contains(['\r', '\n', '\0']);
    (fits(first) && lines.all(|line| folded(line) && fits(line))).then(|| format!("{value}\r\n"))
}

/// Joins pieces by spaces, with a line break before one where the line gets long.
pub(crate) fn fold(name: &str, pieces: &[String]) -> String {
    let mut folded = String::new();
    let mut column = name.len() + 1;
    // A line can't be broken where there'd be nothing on it but spaces.
    let mut something = false;
    for piece in pieces {
        if something && !piece.is_empty() && column + 1 + piece.len() > WIDTH {
            folded.push_str("\r\n");
            column = 0;
            something = false;
        }
        folded.push(' ');
        folded.push_str(piece);
        column += 1 + piece.len();
        something |= !piece.is_empty();
    }
    folded.push_str("\r\n");
    folded
}

fn plain(text: &str) -> bool {
    // What looks like an encoded word would be read as one.
    let words = text.split(' ').all(|word| word.len() <= MAX_LINE / 2);
    text.is_ascii() && !text.contains("=?") && words
}

/// Words of RFC 2047.
fn encoded(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (word, others) = rest.split_at(rest.floor_char_boundary(WORD));
        words.push(format!("=?UTF-8?B?{}?=", BASE64.encode(word.as_bytes())));
        rest = others;
    }
    words
}

fn text(text: &str) -> Option<Vec<String>> {
    if text.chars().any(char::is_control) {
        return None;
    }
    // Space at the beginning or end is nothing to whoever reads it.
    let text = text.trim_matches(' ');
    Some(if plain(text) {
        let pieces = text.split(' ').map(str::to_owned);
        pieces.filter(|_| !text.is_empty()).collect()
    } else {
        encoded(text)
    })
}

/// A list, each item made of pieces that a line can be broken between.
fn list(items: Vec<Vec<String>>) -> Vec<String> {
    let last = items.len().saturating_sub(1);
    let mut all = Vec::new();
    for (n, mut item) in items.into_iter().enumerate() {
        if n < last
            && let Some(end) = item.last_mut()
        {
            end.push(',');
        }
        all.append(&mut item);
    }
    all
}

fn is_atext(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
}

/// Quotes a text, which must be ASCII.
pub(crate) fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

fn phrase(name: &str) -> Option<Vec<String>> {
    if name.chars().any(char::is_control) {
        return None;
    }
    let atom = |word: &str| !word.is_empty() && word.bytes().all(is_atext);
    Some(if !plain(name) {
        encoded(name)
    } else if name.split(' ').all(atom) {
        name.split(' ').map(str::to_owned).collect()
    } else {
        quote(name).split(' ').map(str::to_owned).collect()
    })
}

/// Whether an address can be written without meaning something else. It needn't be a good one: a
/// draft may have half of one.
fn is_address(email: &str) -> bool {
    let free = |text: &str| {
        let special = |c: char| c.is_whitespace() || c.is_control() || "()<>[]:;,\\\"".contains(c);
        !text.contains(special)
    };
    let (local, domain) = email.rsplit_once('@').unwrap_or((email, ""));
    let quoted = || {
        let inside = local.strip_prefix('"').and_then(|l| l.strip_suffix('"'));
        let fine = |c: char| !c.is_control() && !"\"\\".contains(c);
        inside.is_some_and(|inside| inside.chars().all(fine))
    };
    let literal = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']'));
    let literal = literal.map(|d| d.replace(':', ""));
    let fits = !email.is_empty() && email.len() <= MAX_LINE / 2;
    fits && (free(local) || quoted()) && free(literal.as_deref().unwrap_or(domain))
}

fn address(address: &Address) -> Option<Vec<String>> {
    let email = &address.email;
    if !is_address(email) {
        return None;
    }
    let name = address.name.as_deref().filter(|name| !name.is_empty());
    let Some(name) = name else {
        return Some(vec![email.clone()]);
    };
    let mut all = phrase(name)?;
    all.push(format!("<{email}>"));
    Some(all)
}

fn group(group: &Group) -> Option<Vec<String>> {
    let mut all = list(group.addresses.iter().map(address).collect::<Option<_>>()?);
    let Some(name) = &group.name else {
        return Some(all);
    };
    if name.is_empty() {
        return None;
    }
    let mut named = phrase(name)?;
    if let Some(end) = named.last_mut() {
        end.push(':');
    }
    named.append(&mut all);
    if let Some(end) = named.last_mut() {
        end.push(';');
    }
    Some(named)
}

/// Something in angle brackets.
pub(crate) fn bracketed(text: &str) -> Option<String> {
    let bad = |c: char| c.is_whitespace() || c.is_control() || "<>".contains(c);
    let fits = (1..=MAX_LINE - 100).contains(&text.len());
    (fits && !text.contains(bad)).then(|| format!("<{text}>"))
}

/// A JMAP `Date` as RFC 5322 writes it.
fn date(text: &str) -> Option<String> {
    let date = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    date.format(&Rfc2822).ok()
}

/// The time now, for a message that says nothing else.
pub(crate) fn now() -> String {
    let time = OffsetDateTime::from_unix_timestamp(Time::now().0.div_euclid(1000));
    let time = time.unwrap_or(OffsetDateTime::UNIX_EPOCH);
    time.format(&Rfc2822).unwrap_or_default()
}

/// Whether `text` is a token of RFC 2045.
pub(crate) fn is_token(text: &str) -> bool {
    let fine = |b: u8| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b);
    !text.is_empty() && text.len() <= 127 && text.bytes().all(fine)
}

/// A parameter of a MIME field, such as a file's name: in pieces if it's long, and encoded if it
/// has to be (RFC 2231).
pub(crate) fn parameter(name: &str, value: &str) -> Vec<String> {
    use std::fmt::Write as _;
    if value.is_ascii() && value.len() <= 50 && !value.contains(|c: char| c.is_control()) {
        let value = if is_token(value) {
            value.to_owned()
        } else {
            quote(value)
        };
        return vec![format!("{name}={value}")];
    }
    let mut pieces = vec![String::new()];
    for c in value.chars() {
        let mut shown = String::new();
        let mut utf8 = [0; 4];
        for b in c.encode_utf8(&mut utf8).bytes() {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                shown.push(char::from(b));
            } else {
                let _ = write!(shown, "%{b:02X}");
            }
        }
        match pieces.last_mut() {
            Some(last) if last.len() + shown.len() <= 50 => last.push_str(&shown),
            _ => pieces.push(shown),
        }
    }
    if let [only] = &pieces[..] {
        return vec![format!("{name}*=utf-8''{only}")];
    }
    let charset = |n: usize| if n == 0 { "utf-8''" } else { "" };
    let all = pieces.iter().enumerate();
    let all = all.map(|(n, piece)| format!("{name}*{n}*={}{piece}", charset(n)));
    all.collect()
}

#[cfg(test)]
mod tests {
    use hopmail_model::{HeaderValue, Parser as _};
    use hopmail_parse::MessageReader;
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn written(form: Form, value: Value) -> Option<String> {
        let field = field("X", form, value).ok()?;
        Some(field.map_or_default(|f| f.trim_end().to_owned()))
    }

    #[test]
    fn each_form_is_written_as_the_standards_have_it() {
        let one = |name: &str, email: &str| json!([{"name": name, "email": email}]);
        for (form, value, text) in [
            (Form::Text, json!("Lunch today?"), " Lunch today?"),
            (Form::Text, json!("gr\u{fc}n"), " =?UTF-8?B?Z3LDvG4=?="),
            (Form::Text, json!("=?x"), " =?UTF-8?B?PT94?="),
            (Form::Raw, json!(" a\r\n b"), " a\r\n b"),
            (
                Form::Addresses,
                one("Joe Bloggs", "j@x"),
                " Joe Bloggs <j@x>",
            ),
            (
                Form::Addresses,
                one("B. \"J\"", "j@x"),
                " \"B. \\\"J\\\"\" <j@x>",
            ),
            (
                Form::Addresses,
                one("J\u{f8}", "j@x"),
                " =?UTF-8?B?SsO4?= <j@x>",
            ),
            (Form::Addresses, one("", "j\u{f8}@x"), " j\u{f8}@x"),
            (Form::Addresses, one("", "half"), " half"),
            (
                Form::Addresses,
                one("", "\"a b\"@[IPv6:::1]"),
                " \"a b\"@[IPv6:::1]",
            ),
            (
                Form::GroupedAddresses,
                json!([
                    {"name": "A B", "addresses": [
                        {"name": null, "email": "a@x"}, {"name": "B", "email": "b@x"},
                    ]},
                    {"name": "None", "addresses": []},
                    {"name": null, "addresses": [{"name": null, "email": "c@x"}]},
                ]),
                " A B: a@x, B <b@x>;, None:;, c@x",
            ),
            (Form::MessageIds, json!(["a@x", "b@x"]), " <a@x> <b@x>"),
            (
                Form::Urls,
                json!(["https://x/", "mailto:a@x"]),
                " <https://x/>, <mailto:a@x>",
            ),
            (
                Form::Date,
                json!("2018-07-10T11:03:11+10:00"),
                " Tue, 10 Jul 2018 11:03:11 +1000",
            ),
            (Form::Addresses, json!([]), ""),
            (Form::Text, NULL, ""),
        ] {
            assert_eq!(written(form, value).as_deref(), Some(text));
        }
    }

    const NULL: Value = Value::Null;

    /// Nobody gets to write a header field, or anything else, by way of a value.
    #[test]
    fn a_value_cannot_be_more_than_one() {
        let email = |email: &str| json!([{"name": null, "email": email}]);
        for (form, value) in [
            (Form::Raw, json!(" a\r\nBcc: b@x")),
            (Form::Raw, json!(" a\r\n \r\n b")),
            (Form::Raw, json!(" a\nb")),
            (Form::Raw, json!(" a\0")),
            (Form::Raw, json!("x".repeat(999))),
            (Form::Raw, json!(7)),
            (Form::Text, json!("a\r\nBcc: b@x")),
            (Form::Text, json!("a\nb")),
            (Form::Addresses, email("a@x, b@x")),
            (Form::Addresses, email("a@x>\r\nBcc: <b@x")),
            (Form::Addresses, email("\"a\" <b@x>, \"@x")),
            (Form::Addresses, email("")),
            (Form::Addresses, json!([{"name": "a\nb", "email": "a@x"}])),
            (Form::Addresses, json!([{"name": "a"}])),
            (Form::Addresses, json!("a@x")),
            (
                Form::GroupedAddresses,
                json!([{"name": "", "addresses": []}]),
            ),
            (Form::MessageIds, json!(["a> <b"])),
            (Form::MessageIds, json!([""])),
            (Form::Urls, json!(["https://x/ y"])),
            (Form::Date, json!("today")),
            (Form::Date, json!("1800-01-01T00:00:00Z")),
        ] {
            assert_eq!(written(form, value.clone()), None, "{value}");
        }
    }

    #[test]
    fn a_long_value_is_folded() {
        let words = vec!["word"; 60].join(" ");
        let folded = field("Subject", Form::Text, json!(words)).unwrap().unwrap();
        let first = folded.split("\r\n").next().unwrap();
        assert!(first.len() > 50);
        assert!(folded.split("\r\n").all(|line| line.len() <= WIDTH));
    }

    #[test]
    fn a_file_name_is_written_in_any_script() {
        assert_eq!(parameter("filename", "a.png"), ["filename=a.png"]);
        assert_eq!(
            parameter("filename", "a \"b\".png"),
            ["filename=\"a \\\"b\\\".png\""]
        );
        assert_eq!(
            parameter("filename", "\u{e9}.png"),
            ["filename*=utf-8''%C3%A9.png"]
        );
        let long = parameter("filename", &"\u{e9}".repeat(20));
        assert_eq!(long.len(), 3);
        assert!(long[0].starts_with("filename*0*=utf-8''%C3"));
        assert!(long[2].starts_with("filename*2*=%C3"));
    }

    fn read(form: Form, text: &str) -> HeaderValue {
        let raw = text.as_bytes().to_vec().into();
        let all = MessageReader::new();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(all.header(form.parsed().unwrap(), raw))
    }

    proptest! {
        /// What's written is what's read.
        #[test]
        fn a_text_is_read_as_it_was_written(text in "[a-z \u{e9}\u{4e2d}=?\"]{0,200}") {
            let written = field("Subject", Form::Text, json!(text)).unwrap();
            let Some(written) = written else {
                prop_assert!(text.trim().is_empty());
                return Ok(());
            };
            prop_assert!(written.split("\r\n").all(|line| line.len() <= MAX_LINE));
            let text = text.trim().to_owned();
            prop_assert_eq!(read(Form::Text, &written), HeaderValue::Text(text));
        }

        #[test]
        fn a_name_is_read_as_it_was_written(name in "[a-z\u{e9}=?\".,<(\\\\]([a-zA-Z ]{0,80}[a-z@;])?") {
            let value = json!([{"name": name, "email": "a@x"}, {"name": null, "email": "b@x"}]);
            let written = field("To", Form::Addresses, value).unwrap().unwrap();
            let HeaderValue::Addresses(groups) = read(Form::Addresses, &written) else {
                panic!("these are addresses");
            };
            let all: Vec<_> = groups.iter().flat_map(|g| &g.addresses).collect();
            prop_assert_eq!(all.len(), 2, "{}", written);
            prop_assert_eq!(all[0].name.as_deref(), Some(name.as_str()), "{}", written);
            prop_assert_eq!(&all[0].address, "a@x");
        }
    }
}
