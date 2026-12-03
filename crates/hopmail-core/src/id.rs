//! Message ids: random, unique, and safe as file names and header values.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// A message's id: 128 random bits, so it says nothing about when the message arrived. Written
/// like a ULID (26 characters of Crockford base32). It's the spool file name and (as
/// `X-Hopmail-Id`) the stable header that lets downstream spot a duplicate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageId(ulid::Ulid);

impl MessageId {
    /// A new random id.
    pub fn new() -> Self {
        Self(ulid::Ulid(rand::random()))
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
    fn ids_round_trip() {
        let a = MessageId::new();
        let b = MessageId::new();
        assert_ne!(a, b);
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
