//! A method's arguments, taken one by one.

use serde_json::{Map, Value};

use crate::Failure;

/// The arguments of a call. A method takes the ones it knows and then calls
/// [`finish`](Self::finish), which refuses any that are left.
///
/// An argument that's `null` is as good as missing.
pub struct Args(Map<String, Value>);

fn read<T>(name: &str, value: Option<T>, what: &str) -> Result<Option<T>, Failure> {
    match value {
        Some(value) => Ok(Some(value)),
        None => Err(Failure::arguments(format!("{name} must be {what}"))),
    }
}

impl Args {
    /// These.
    pub fn new(args: Map<String, Value>) -> Self {
        Self(args)
    }

    /// All of them, as they are.
    pub fn all(self) -> Map<String, Value> {
        self.0
    }

    /// Any value.
    pub fn value(&mut self, name: &str) -> Option<Value> {
        self.0.remove(name).filter(|v| !v.is_null())
    }

    /// A boolean, false if it's missing.
    pub fn flag(&mut self, name: &str) -> Result<bool, Failure> {
        let Some(value) = self.value(name) else {
            return Ok(false);
        };
        Ok(read(name, value.as_bool(), "a Boolean")?.unwrap_or_default())
    }

    /// An `UnsignedInt`.
    pub fn count(&mut self, name: &str) -> Result<Option<u64>, Failure> {
        let Some(value) = self.value(name) else {
            return Ok(None);
        };
        read(name, value.as_u64(), "an UnsignedInt")
    }

    /// An `Int`.
    pub fn int(&mut self, name: &str) -> Result<Option<i64>, Failure> {
        let Some(value) = self.value(name) else {
            return Ok(None);
        };
        read(name, value.as_i64(), "an Int")
    }

    /// A string.
    pub fn text(&mut self, name: &str) -> Result<Option<String>, Failure> {
        match self.value(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text)),
            Some(_) => read(name, None, "a String"),
        }
    }

    /// A list of strings.
    pub fn texts(&mut self, name: &str) -> Result<Option<Vec<String>>, Failure> {
        let Some(value) = self.value(name) else {
            return Ok(None);
        };
        read(name, serde_json::from_value(value).ok(), "a String[]")
    }

    /// An object.
    pub fn object(&mut self, name: &str) -> Result<Option<Map<String, Value>>, Failure> {
        match self.value(name) {
            None => Ok(None),
            Some(Value::Object(map)) => Ok(Some(map)),
            Some(_) => read(name, None, "an object"),
        }
    }

    /// Refuses what no one took.
    pub fn finish(self) -> Result<(), Failure> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(name) => Err(Failure::arguments(format!(
                "this method has no argument {name:.64}"
            ))),
        }
    }
}

/// What a method must be given.
pub(crate) fn required<T>(name: &str, value: Option<T>) -> Result<T, Failure> {
    value.ok_or_else(|| Failure::arguments(format!("{name} is missing")))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn args(value: Value) -> Args {
        match value {
            Value::Object(map) => Args::new(map),
            _ => Args::new(Map::new()),
        }
    }

    #[test]
    fn each_type_is_checked() {
        let all = json!({"b": true, "u": 7, "i": -7, "s": "x", "l": ["x"], "o": {}, "n": null});
        let mut good = args(all.clone());
        assert!(good.flag("b").unwrap());
        assert_eq!(good.count("u").unwrap(), Some(7));
        assert_eq!(good.int("i").unwrap(), Some(-7));
        assert_eq!(good.text("s").unwrap().as_deref(), Some("x"));
        assert_eq!(good.texts("l").unwrap(), Some(vec!["x".to_owned()]));
        assert_eq!(good.object("o").unwrap(), Some(Map::new()));
        assert_eq!(good.text("n").unwrap(), None);
        assert!(good.finish().is_ok());

        assert!(args(all.clone()).flag("u").is_err());
        assert!(args(all.clone()).count("i").is_err());
        assert!(args(json!({"i": 1.5})).int("i").is_err());
        assert!(args(all.clone()).text("u").is_err());
        assert!(args(json!({"l": ["x", 1]})).texts("l").is_err());
        assert!(args(all).object("l").is_err());
    }

    #[test]
    fn an_argument_nobody_knows_is_refused() {
        let left = args(json!({"idz": []})).finish().unwrap_err();
        assert_eq!(left.kind(), "invalidArguments");
        assert!(required::<()>("ids", None).is_err());
    }
}
