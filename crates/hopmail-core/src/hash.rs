//! Keyed hashes: how the queue refers to addresses on disk and in logs without storing them.
//!
//! An HMAC-SHA-256 under a per-instance secret, truncated to 128 bits and hex-encoded. Without the
//! secret, a copy of the disk can't test a guessed address against the stored hashes.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The secret that keys every address hash of one instance. Zeroed on drop.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HashKey([u8; 32]);

impl std::fmt::Debug for HashKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HashKey(..)")
    }
}

impl HashKey {
    /// Wraps 32 secret bytes.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A fresh random key.
    pub fn generate() -> Self {
        Self(rand::random())
    }

    /// Parses the hex form written by [`HashKey::to_hex`].
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let mut key = Self([0; 32]);
        hex::decode_to_slice(s.trim(), &mut key.0)
            .map_err(|_| "hash key must be 64 hex digits (32 bytes)".to_owned())?;
        Ok(key)
    }

    /// The hex form, for writing the key file.
    pub fn to_hex(&self) -> crate::secret::Zeroizing<String> {
        crate::secret::Zeroizing::new(hex::encode(self.0))
    }

    /// The keyed hash of `value` under `purpose` (so equal inputs used for different things don't
    /// correlate). Addresses are lowercased first, matching the directory's case-insensitivity.
    pub fn hash(&self, purpose: &str, value: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC takes any key length");
        mac.update(purpose.as_bytes());
        mac.update(&[0]);
        mac.update(value.to_ascii_lowercase().as_bytes());
        hex::encode(&mac.finalize().into_bytes()[..16])
    }

    /// The keyed hash of an email address, as it appears on disk and in logs.
    pub fn address(&self, address: &str) -> String {
        self.hash("address", address)
    }

    /// The keyed hash of a domain.
    pub fn domain(&self, domain: &str) -> String {
        self.hash("domain", domain)
    }
}

/// SHA-256 of a high-entropy token, hex-encoded: how API tokens and session ids are stored. A
/// token carries 256 random bits, so a slow password hash would add nothing.
pub fn token_digest(token: &str) -> String {
    use sha2::Digest;
    hex::encode(Sha256::digest(token.as_bytes()))
}

/// Compares two strings in constant time with respect to their contents.
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_are_keyed_case_insensitive_and_purposeful() {
        let k = HashKey::new([7; 32]);
        assert_eq!(k.address("A@Example.org"), k.address("a@example.org"));
        assert_ne!(k.address("a@example.org"), k.domain("a@example.org"));
        assert_ne!(
            k.address("a@example.org"),
            HashKey::new([8; 32]).address("a@example.org")
        );
        assert_eq!(k.address("a@example.org").len(), 32);
    }

    #[test]
    fn hex_round_trip() {
        let k = HashKey::generate();
        assert_eq!(HashKey::from_hex(&k.to_hex()).unwrap().0, k.0);
        assert!(HashKey::from_hex("abcd").is_err());
    }

    #[test]
    fn constant_time() {
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abx"));
        assert!(!constant_time_eq("abc", "ab"));
    }
}
