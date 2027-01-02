//! Where things are in a file: segments and padding.

use crate::error::{Error, Result};
use crate::seal::TAG_LEN;

/// log₂ of the segment size. Provisional until the benchmark has measured others.
pub(crate) const SEGMENT_LOG2: u8 = 16;
/// Plaintext bytes in every segment but the last.
pub(crate) const SEGMENT: usize = 1 << SEGMENT_LOG2;
/// Bytes of the header.
pub(crate) const HEADER_LEN: usize = 96;
/// Bytes of the SHA-256 that ends a closed file.
pub const TRAILER_LEN: usize = 32;
/// Padded content is never shorter, which makes the smallest file 4096 bytes (STO.5).
const MIN_CONTENT: u64 = 3952;
/// Most segments in a file, far below the 2³² that the nonce allows.
const MAX_SEGMENTS: u64 = 1 << 20;

/// What `len` bytes are padded to: the least if they fit in it, otherwise Padmé.
pub(crate) fn padded(len: u64) -> u64 {
    if len <= MIN_CONTENT {
        return MIN_CONTENT;
    }
    let e = len.ilog2();
    let s = e.ilog2() + 1;
    len.next_multiple_of(1 << (e - s))
}

/// How the content is cut into segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Bytes of content, with its padding.
    pub content: u64,
    /// Number of segments, at least 1.
    pub segments: u32,
}

impl Layout {
    /// The layout of a file that holds `len` bytes before padding.
    pub fn of_content(len: u64) -> Result<Self> {
        let content = padded(len);
        let segments = content.div_ceil(SEGMENT as u64);
        if segments > MAX_SEGMENTS {
            return Err(Error::TooLarge("segments"));
        }
        Ok(Self {
            content,
            segments: u32::try_from(segments).map_err(|_| Error::TooLarge("segments"))?,
        })
    }

    /// The layout of a file of `size` bytes.
    pub fn of_file(size: u64) -> Result<Self> {
        const SEALED: u64 = (SEGMENT + TAG_LEN) as u64;
        let sealed = size
            .checked_sub((HEADER_LEN + TRAILER_LEN) as u64)
            .ok_or(Error::Damaged("cut short"))?;
        let segments = sealed.div_ceil(SEALED);
        if segments > MAX_SEGMENTS {
            return Err(Error::TooLarge("segments"));
        }
        // The last segment holds at least one byte beside its tag.
        if segments == 0 || sealed - (segments - 1) * SEALED <= TAG_LEN as u64 {
            return Err(Error::Damaged("cut short"));
        }
        Ok(Self {
            content: sealed - segments * TAG_LEN as u64,
            segments: u32::try_from(segments).map_err(|_| Error::TooLarge("segments"))?,
        })
    }

    /// The size of the file.
    pub fn file(self) -> u64 {
        (HEADER_LEN + TRAILER_LEN) as u64 + self.content + u64::from(self.segments) * TAG_LEN as u64
    }

    /// Whether segment `i` is the last.
    pub fn is_last(self, i: u32) -> bool {
        i + 1 == self.segments
    }

    /// Plaintext bytes in segment `i`.
    pub fn len_of(self, i: u32) -> usize {
        let before = u64::from(i) * SEGMENT as u64;
        usize::try_from(self.content - before).map_or(SEGMENT, |left| left.min(SEGMENT))
    }

    /// Where segment `i` starts in the file.
    pub fn offset_of(i: u32) -> u64 {
        HEADER_LEN as u64 + u64::from(i) * (SEGMENT + TAG_LEN) as u64
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn padding_follows_the_page() {
        for (len, expected) in [
            (0, 3952),
            (3840, 3952),
            (3841, 3952),
            (3952, 3952),
            (3953, 3968),
            (4096, 4096),
            (4097, 4352),
            (65_536, 65_536),
            (65_537, 67_584),
            (1_000_000, 1_015_808),
        ] {
            assert_eq!(padded(len), expected, "{len}");
        }
    }

    #[test]
    fn the_smallest_file_is_4_kib() {
        assert_eq!(Layout::of_content(4).unwrap().file(), 4096);
    }

    proptest! {
        #[test]
        fn padding_costs_at_most_an_eighth(len in 3952u64..1 << 36) {
            let to = padded(len);
            prop_assert!(to >= len);
            prop_assert!((to - len) * 100 <= len * 12);
            prop_assert_eq!(padded(to), to);
        }

        #[test]
        fn a_files_size_gives_its_layout(len in 0u64..1 << 30) {
            let layout = Layout::of_content(len).unwrap();
            prop_assert_eq!(Layout::of_file(layout.file()).unwrap(), layout);
            let sum: u64 = (0..layout.segments).map(|i| layout.len_of(i) as u64).sum();
            prop_assert_eq!(sum, layout.content);
        }
    }
}
