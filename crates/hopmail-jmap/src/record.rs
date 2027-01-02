//! Reading a record a client wants made or changed, property by property.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::Failure;

/// The properties of a record, or of a patch to one. Take those the type has, and
/// [`finish`](Self::finish) names every one that was wrong, or that it hasn't got.
pub(crate) struct Record {
    all: Map<String, Value>,
    wrong: BTreeSet<String>,
}

impl Record {
    pub(crate) fn new(record: Value) -> Result<Self, Failure> {
        let Value::Object(all) = record else {
            let none: [&str; 0] = [];
            return Err(Failure::properties(none).because("a record is an object"));
        };
        Ok(Self {
            all,
            wrong: BTreeSet::new(),
        })
    }

    /// Takes a property that's there, `null` or not.
    pub(crate) fn value(&mut self, name: &str) -> Option<Value> {
        self.all.remove(name)
    }

    /// Takes a property and understands it. `null` is as good as missing.
    pub(crate) fn take<T>(
        &mut self,
        name: &str,
        read: impl FnOnce(Value) -> Option<T>,
    ) -> Option<T> {
        let value = self.value(name).filter(|v| !v.is_null())?;
        let read = read(value);
        if read.is_none() {
            self.wrong(name);
        }
        read
    }

    /// Remembers that a property is wrong.
    pub(crate) fn wrong(&mut self, name: &str) {
        self.wrong.insert(name.to_owned());
    }

    /// The names of what wasn't taken yet.
    pub(crate) fn names(&self) -> Vec<String> {
        self.all.keys().cloned().collect()
    }

    /// Whether everything was right, and taken.
    pub(crate) fn finish(mut self) -> Result<(), Failure> {
        for name in self.names() {
            self.wrong(&name);
        }
        if self.wrong.is_empty() {
            Ok(())
        } else {
            Err(Failure::properties(self.wrong))
        }
    }
}

pub(crate) fn text(value: Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text),
        _ => None,
    }
}
