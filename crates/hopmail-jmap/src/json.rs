//! Reading JSON as JMAP wants it: I-JSON (RFC 7493), where no object has two members of one name,
//! and every integer is one that a double holds exactly.

use std::cell::Cell;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// The largest integer JMAP has, 2⁵³ − 1 (RFC 8620 section 1.3).
pub(crate) const MAX_INT: u64 = (1 << 53) - 1;

/// Why bytes weren't read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unread {
    /// They aren't what JMAP takes.
    Json,
    /// What they hold would weigh too much.
    TooHeavy,
}

/// Reads the one value `bytes` hold, if it weighs no more than `most`. That's counted while it's
/// read, because three bytes of JSON can take hundreds in memory.
pub(crate) fn read(bytes: &[u8], most: usize) -> Result<Value, Unread> {
    let room = Cell::new(Some(most));
    let mut json = serde_json::Deserializer::from_slice(bytes);
    let value = Strict(&room).deserialize(&mut json);
    let value = value.and_then(|value| json.end().map(|()| value));
    value.map_err(|_| match room.get() {
        Some(_) => Unread::Json,
        None => Unread::TooHeavy,
    })
}

/// What any value weighs, besides what's in it: its place in a list.
const VALUE: usize = size_of::<Value>();

/// An object keeps its members in nodes, each with room for eleven, that are often half empty. The
/// smallest has one.
const NODE: usize = 11 * (size_of::<String>() + VALUE) + 24;
const IN_NODE: usize = 6;

/// What it weighs to add a member called `name` to an object that has `before`, without its value.
pub(crate) fn weight_of_member(name: &str, before: usize) -> usize {
    let node = before.is_multiple_of(IN_NODE);
    name.len() + if node { NODE } else { 0 }
}

/// About how many bytes `value` takes in memory. Written as JSON it's hardly ever more.
pub(crate) fn weight(value: &Value) -> usize {
    match value {
        Value::String(s) => VALUE + s.len(),
        Value::Array(all) => all.iter().map(weight).sum::<usize>() + VALUE,
        Value::Object(map) => weight_of(map),
        _ => VALUE,
    }
}

/// [`weight`] of an object.
pub(crate) fn weight_of(map: &Map<String, Value>) -> usize {
    let members = map.iter().enumerate();
    let members = members.map(|(n, (name, value))| weight_of_member(name, n) + weight(value));
    members.sum::<usize>() + VALUE
}

/// What's left to read into. `None` once that wasn't enough.
#[derive(Clone, Copy)]
struct Strict<'r>(&'r Cell<Option<usize>>);

impl Strict<'_> {
    fn take<E: de::Error>(self, weight: usize) -> Result<(), E> {
        let left = self.0.get().and_then(|left| left.checked_sub(weight));
        self.0.set(left);
        match left {
            Some(_) => Ok(()),
            None => Err(E::custom("this is too much")),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        self.take(VALUE)?;
        d.deserialize_any(self)
    }
}

fn too_large<E: de::Error>() -> E {
    E::custom("an integer that a double can't hold")
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_INT {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        if v.unsigned_abs() > MAX_INT {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        // An integer too long for `u64` comes as this. Above 2⁵³ every double is an integer.
        #[allow(clippy::cast_precision_loss, reason = "2⁵³ − 1 is exact")]
        if v.abs() > MAX_INT as f64 {
            return Err(too_large());
        }
        Ok(v.into())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        self.take(v.len())?;
        Ok(v.into())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        self.take(v.len())?;
        Ok(v.into())
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut all = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            all.push(value);
        }
        Ok(all.into())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut all = Map::new();
        while let Some(name) = map.next_key::<String>()? {
            self.take(weight_of_member(&name, all.len()))?;
            let value = map.next_value_seed(self)?;
            if all.insert(name, value).is_some() {
                // The name may be someone's text, so it isn't told.
                return Err(de::Error::custom("two members of an object share a name"));
            }
        }
        Ok(all.into())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;

    use super::*;

    fn read(bytes: &[u8]) -> Result<Value, Unread> {
        super::read(bytes, 1 << 20)
    }

    #[test]
    fn reads_what_json_has() {
        let text = br#" {"a":[1,-2,0.5,"\u00e9",true,null],"b":{"a":{}}} "#;
        let value = json!({"a": [1, -2, 0.5, "\u{e9}", true, null], "b": {"a": {}}});
        assert_eq!(read(text).unwrap(), value);
    }

    /// What's read is counted as what's answered is, and no more is read than fits.
    #[test]
    fn what_is_too_heavy_is_not_read_to_its_end() {
        let members: Map<_, _> = (0..20).map(|n| (format!("\n{n}"), json!(n))).collect();
        for value in [
            json!(null),
            json!("h\u{e9}"),
            json!([[], [1], ["a\n"]]),
            json!({"a": 1, "b": {}}),
            members.into(),
        ] {
            let text = value.to_string();
            let most = weight(&value);
            assert_eq!(super::read(text.as_bytes(), most), Ok(value));
            let heavy = super::read(text.as_bytes(), most - 1);
            assert_eq!(heavy, Err(Unread::TooHeavy), "{text}");
        }
        // It stops at the third object, before it gets to what's wrong.
        let object = weight(&json!({"a": 1}));
        let broken = br#"[{"a":1},{"a":1},{"a":1},nonsense"#;
        assert_eq!(super::read(broken, 3 * object), Err(Unread::TooHeavy));
        assert_eq!(super::read(broken, 5 * object), Err(Unread::Json));
        assert!(object > 50 * r#"{"a":1},"#.len());
    }

    #[test]
    fn a_name_used_twice_is_refused() {
        assert!(read(br#"{"a":1,"a":1}"#).is_err());
        assert!(read(br#"[{"b":{"a":1,"c":2,"\u0061":1}}]"#).is_err());
        assert!(read(br#"[{"a":1},{"a":1}]"#).is_ok());
    }

    #[test]
    fn an_integer_must_fit_a_double() {
        for fits in ["9007199254740991", "-9007199254740991", "1e3", "1.5"] {
            assert!(read(fits.as_bytes()).is_ok(), "{fits}");
        }
        for not in [
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551616",
            "-9223372036854775809",
            "1e300",
            "1e999",
        ] {
            assert!(read(not.as_bytes()).is_err(), "{not}");
        }
    }

    #[test]
    fn only_one_value_and_only_json_is_taken() {
        let deep = "[".repeat(100_000);
        let broken = ["", "{}{}", "{'a':1}", "nul", "\"\\ud800\"", "NaN", &deep];
        for text in broken {
            assert!(read(text.as_bytes()).is_err(), "{text:.20}");
        }
        assert!(read(b"\"\xff\"").is_err());
    }

    proptest! {
        #[test]
        fn any_bytes_are_survived(bytes: Vec<u8>) {
            if let Ok(value) = read(&bytes) {
                prop_assert_eq!(read(value.to_string().as_bytes()).unwrap(), value);
            }
        }
    }
}
