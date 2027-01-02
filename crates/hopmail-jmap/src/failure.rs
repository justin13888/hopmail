//! Why a method call, or one record of it, wasn't done.

use hopmail_model::Error;
use serde_json::{Map, Value, json};

/// An error of a method call, or a `SetError` of one record: RFC 8620 sections 3.6.2 and 5.3. Its
/// description names arguments and properties, never what a client or a message said.
#[derive(Clone, Debug, PartialEq)]
pub struct Failure {
    kind: &'static str,
    more: Map<String, Value>,
}

impl Failure {
    /// One of this type, such as `serverFail`.
    pub fn new(kind: &'static str) -> Self {
        Self {
            kind,
            more: Map::new(),
        }
    }

    /// `invalidArguments`, and which or why.
    pub fn arguments(why: impl Into<String>) -> Self {
        Self::new("invalidArguments").because(why)
    }

    /// `invalidProperties`, naming them.
    pub fn properties<S: Into<String>>(names: impl IntoIterator<Item = S>) -> Self {
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        Self::new("invalidProperties").with("properties", names)
    }

    /// The same with a description.
    #[must_use]
    pub fn because(self, why: impl Into<String>) -> Self {
        self.with("description", why.into())
    }

    /// The same with one more property.
    #[must_use]
    pub fn with(mut self, name: &str, value: impl Into<Value>) -> Self {
        self.more.insert(name.to_owned(), value.into());
        self
    }

    /// Its type.
    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// As a client gets it.
    pub fn to_json(&self) -> Map<String, Value> {
        let mut all = self.more.clone();
        all.insert("type".into(), json!(self.kind));
        all
    }
}

/// What a method answers when the store refuses a whole call.
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        tracing::debug!(%error, "the store refused a call");
        match error {
            Error::CannotCalculate => Self::new("cannotCalculateChanges"),
            Error::Stale => Self::new("stateMismatch"),
            Error::TooLarge { .. } => Self::new("requestTooLarge"),
            Error::Invalid(why) => Self::arguments(why),
            Error::SlowDown { .. }
            | Error::SessionEnded(_)
            | Error::NotReady
            | Error::Full
            | Error::Unavailable => Self::new("serverUnavailable"),
            _ => Self::new("serverFail").because(error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_may_pass_is_told_apart() {
        let kind = |error| Failure::from(error).kind();
        assert_eq!(kind(Error::Unavailable), "serverUnavailable");
        assert_eq!(kind(Error::Damaged), "serverFail");
        assert_eq!(kind(Error::CannotCalculate), "cannotCalculateChanges");
        assert_eq!(kind(Error::Stale), "stateMismatch");
        assert_eq!(kind(Error::TooLarge { max: 1 }), "requestTooLarge");
    }
}
