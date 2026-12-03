//! Holding secrets and plaintext in memory.
//!
//! Keys and passwords are [`SecretString`] or [`SecretBox`]: zeroed on drop, and their `Debug`
//! prints nothing. Plaintext mail is a [`SecretVec`], which also zeroes on drop and, unlike a
//! [`Zeroizing`] `Vec`, never leaves an unzeroed copy behind when it grows: a `Vec` reallocates
//! by copying and freeing the old block as it is.
//!
//! What this can't reach: buffers inside dependencies (mail-auth's header parser, age's stream
//! chunk, the kernel's socket buffers). Those are why core dumps are off ([`crate::harden`]) and
//! why hosts should run without swap.

pub use secrecy::{ExposeSecret, SecretBox, SecretString};
pub use zeroize::{Zeroize, Zeroizing};

/// A growable byte buffer for plaintext that is zeroed on drop and whenever it moves.
#[derive(Default)]
pub struct SecretVec(Vec<u8>);

impl SecretVec {
    /// An empty buffer with room for `n` bytes.
    #[must_use]
    pub fn with_capacity(n: usize) -> Self {
        Self(Vec::with_capacity(n))
    }

    /// Takes ownership of `v` as is. Any copy the caller made before this isn't covered.
    #[must_use]
    pub fn from_vec(v: Vec<u8>) -> Self {
        Self(v)
    }

    /// Appends `bytes`. When the buffer must grow, the new block is allocated first, the
    /// contents copied, and the old block zeroed before it's freed.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    /// Makes room for `more` bytes, moving to a larger block (zeroing the old one) if needed.
    pub fn reserve(&mut self, more: usize) {
        let need = self.0.len().saturating_add(more);
        if need <= self.0.capacity() {
            return;
        }
        let cap = need.max(self.0.capacity().saturating_mul(2)).max(64);
        let mut next = Vec::with_capacity(cap);
        next.extend_from_slice(&self.0);
        let mut old = std::mem::replace(&mut self.0, next);
        old.zeroize();
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it's empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Zeroes and empties the buffer, keeping its block.
    pub fn clear(&mut self) {
        self.0.zeroize();
    }

    /// Shortens the buffer to `len`, zeroing what's cut off.
    pub fn truncate(&mut self, len: usize) {
        if len < self.0.len() {
            self.0[len..].zeroize();
            self.0.truncate(len);
        }
    }

    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for SecretVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for SecretVec {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretVec({} bytes)", self.0.len())
    }
}

impl std::io::Write for SecretVec {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grows_and_keeps_contents() {
        let mut v = SecretVec::with_capacity(2);
        for i in 0..1000u32 {
            v.extend_from_slice(&i.to_le_bytes());
        }
        assert_eq!(v.len(), 4000);
        assert_eq!(&v[4..8], &1u32.to_le_bytes());
        v.truncate(4);
        assert_eq!(v.as_slice(), &0u32.to_le_bytes());
        v.clear();
        assert!(v.is_empty());
    }

    #[test]
    fn debug_shows_only_the_length() {
        let v = SecretVec::from_vec(b"Subject: hello".to_vec());
        assert_eq!(format!("{v:?}"), "SecretVec(14 bytes)");
    }
}
