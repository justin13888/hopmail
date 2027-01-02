//! `header:{name}:as{form}:all`, the properties that stand for a header field (RFC 8621
//! section 4.1.3).

use hopmail_model::HeaderForm;

/// How the value of a field is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    Raw,
    Text,
    Addresses,
    GroupedAddresses,
    MessageIds,
    Date,
    Urls,
}

impl Form {
    /// What the parser calls it.
    pub(crate) fn parsed(self) -> Option<HeaderForm> {
        Some(match self {
            Self::Raw => return None,
            Self::Text => HeaderForm::Text,
            Self::Addresses | Self::GroupedAddresses => HeaderForm::Addresses,
            Self::MessageIds => HeaderForm::MessageIds,
            Self::Date => HeaderForm::Date,
            Self::Urls => HeaderForm::Urls,
        })
    }
}

/// What the fields of RFC 5322 and RFC 2369 have in them. Only those with an obvious form can be
/// read in one; all others can be read in any.
const FIELDS: [(&str, Form); 30] = [
    ("date", Form::Date),
    ("resent-date", Form::Date),
    ("from", Form::Addresses),
    ("sender", Form::Addresses),
    ("reply-to", Form::Addresses),
    ("to", Form::Addresses),
    ("cc", Form::Addresses),
    ("bcc", Form::Addresses),
    ("resent-from", Form::Addresses),
    ("resent-sender", Form::Addresses),
    ("resent-reply-to", Form::Addresses),
    ("resent-to", Form::Addresses),
    ("resent-cc", Form::Addresses),
    ("resent-bcc", Form::Addresses),
    ("message-id", Form::MessageIds),
    ("in-reply-to", Form::MessageIds),
    ("references", Form::MessageIds),
    ("resent-message-id", Form::MessageIds),
    ("subject", Form::Text),
    ("comments", Form::Text),
    ("keywords", Form::Text),
    ("list-id", Form::Text),
    ("list-help", Form::Urls),
    ("list-unsubscribe", Form::Urls),
    ("list-subscribe", Form::Urls),
    ("list-post", Form::Urls),
    ("list-owner", Form::Urls),
    ("list-archive", Form::Urls),
    ("return-path", Form::Raw),
    ("received", Form::Raw),
];

/// Such a property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeaderProperty {
    /// The field's name, as the client wrote it.
    pub(crate) field: String,
    pub(crate) form: Form,
    /// Every field of the name, not only the last.
    pub(crate) all: bool,
}

impl HeaderProperty {
    /// Reads a property's name. `None` if it isn't one of these, or asks for a form its field
    /// can't be given in.
    pub(crate) fn read(name: &str) -> Option<Self> {
        let mut pieces = name.strip_prefix("header:")?.split(':');
        let field = pieces.next()?;
        if field.is_empty() || !field.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let mut next = pieces.next();
        let mut form = Form::Raw;
        if let Some(name) = next.and_then(|piece| piece.strip_prefix("as")) {
            form = match name {
                "Raw" => Form::Raw,
                "Text" => Form::Text,
                "Addresses" => Form::Addresses,
                "GroupedAddresses" => Form::GroupedAddresses,
                "MessageIds" => Form::MessageIds,
                "Date" => Form::Date,
                "URLs" => Form::Urls,
                _ => return None,
            };
            next = pieces.next();
        }
        let all = match next {
            None => false,
            Some("all") => true,
            Some(_) => return None,
        };
        let known = FIELDS
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(field));
        let alike = match form {
            Form::GroupedAddresses => Form::Addresses,
            form => form,
        };
        let allowed = form == Form::Raw || known.is_none_or(|(_, its)| *its == alike);
        (pieces.next().is_none() && allowed).then(|| Self {
            field: field.to_owned(),
            form,
            all,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_property_names_a_field_a_form_and_whether_all_are_wanted() {
        let read = |name| HeaderProperty::read(name).map(|p| (p.field, p.form, p.all));
        for (name, field, form, all) in [
            ("header:subject", "subject", Form::Raw, false),
            ("header:Subject:asText", "Subject", Form::Text, false),
            (
                "header:Resent-To:asAddresses:all",
                "Resent-To",
                Form::Addresses,
                true,
            ),
            ("header:X-All:all", "X-All", Form::Raw, true),
            ("header:X:asDate", "X", Form::Date, false),
            (
                "header:From:asGroupedAddresses",
                "From",
                Form::GroupedAddresses,
                false,
            ),
            ("header:List-POST:asURLs", "List-POST", Form::Urls, false),
        ] {
            assert_eq!(read(name), Some((field.to_owned(), form, all)));
        }
        for bad in [
            "subject",
            "header:",
            "header::asText",
            "header:X Y",
            "header:\u{e9}",
            "header:X:astext",
            "header:X:all:asText",
            "header:X:asText:all:all",
            "header:X:",
            "header:From:asDate",
            "header:from:asText",
            "header:Received:asText",
            "header:Date:asMessageIds",
            "header:Subject:asURLs",
            "header:List-Post:asText",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
