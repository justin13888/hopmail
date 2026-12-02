//! Message ids: time-ordered, unique, and safe as file names and header values.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A message's id: a ULID, so the spool lists in arrival order. It's the spool file name, the
/// lease key, and (as `X-Hopmail-Id`) the stable header that lets downstream spot a duplicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageId(ulid::Ulid);

impl MessageId {
    /// A new id for a message arriving now. Strictly increasing within the process, so the
    /// spool's order is arrival order even within one millisecond.
    pub fn new() -> Self {
        static GEN: std::sync::Mutex<ulid::Generator> =
            std::sync::Mutex::new(ulid::Generator::new());
        let mut g = GEN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The generator only fails when 80 random bits overflow within one millisecond.
        Self(g.generate().unwrap_or_else(|_| ulid::Ulid::new()))
    }

    /// Milliseconds since the Unix epoch when the id was made.
    pub fn timestamp_ms(self) -> u64 {
        self.0.timestamp_ms()
    }

    /// The 16 raw bytes, the key in the spool index.
    pub fn to_bytes(self) -> [u8; 16] {
        self.0.to_bytes()
    }

    /// Rebuilds an id from [`MessageId::to_bytes`].
    pub fn from_bytes(b: [u8; 16]) -> Self {
        Self(ulid::Ulid::from_bytes(b))
    }
}

impl Default for MessageId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for MessageId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ulid::Ulid::from_string(s)
            .map(Self)
            .map_err(|e| format!("`{s}` is not a message id: {e}"))
    }
}

/// A random token with 256 bits of entropy, URL-safe base64 without padding, prefixed so a leaked
/// token is recognisable (`hm_` plus its scope initial is added by the caller).
pub fn random_token() -> String {
    use base64::Engine;
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_order() {
        let a = MessageId::new();
        let b = MessageId::new();
        assert!(a < b, "monotonic within a millisecond");
        assert_eq!(a.to_string().parse::<MessageId>().unwrap(), a);
        assert_eq!(MessageId::from_bytes(a.to_bytes()), a);
    }

    #[test]
    fn tokens_are_long_and_distinct() {
        let t = random_token();
        assert_eq!(t.len(), 43);
        assert_ne!(t, random_token());
    }
}
