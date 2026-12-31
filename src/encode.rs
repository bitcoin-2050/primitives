// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Writing helpers shared by the encoders, and the destinations they write to.
//!
//! An encoder writes into any [`ByteSink`]: a buffer, a SHA-256 hasher (an identifier is
//! then computed without an intermediate buffer), or a [`ByteCounter`] (a size without
//! any allocation).

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

use crate::constants::{
    COMPACT_SIZE_SINGLE_BYTE_MAX, COMPACT_SIZE_U16_PREFIX, COMPACT_SIZE_U32_PREFIX,
    COMPACT_SIZE_U64_PREFIX,
};
use crate::hash::Sha256;

/// Where an encoder writes its bytes.
pub trait ByteSink {
    /// Appends `bytes` after what was already written.
    fn write_bytes(&mut self, bytes: &[u8]);
}

impl ByteSink for Vec<u8> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl ByteSink for Sha256 {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Counts the bytes written without keeping them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ByteCounter {
    counted_bytes: usize,
}

impl ByteCounter {
    /// The number of bytes written so far.
    #[must_use]
    pub fn counted_bytes(&self) -> usize {
        self.counted_bytes
    }
}

impl ByteSink for ByteCounter {
    fn write_bytes(&mut self, bytes: &[u8]) {
        // Every slice written lives in memory, so the total of one encoding stays far
        // below `usize::MAX`; saturating keeps a count that never wraps to a small size.
        self.counted_bytes = self.counted_bytes.saturating_add(bytes.len());
    }
}

/// Writes `value` as a `CompactSize` in its shortest (canonical) form.
pub fn write_compact_size(sink: &mut impl ByteSink, value: u64) {
    if value <= COMPACT_SIZE_SINGLE_BYTE_MAX
        && let Ok(single_byte) = u8::try_from(value)
    {
        sink.write_bytes(&[single_byte]);
    } else if let Ok(two_bytes) = u16::try_from(value) {
        sink.write_bytes(&[COMPACT_SIZE_U16_PREFIX]);
        sink.write_bytes(&two_bytes.to_le_bytes());
    } else if let Ok(four_bytes) = u32::try_from(value) {
        sink.write_bytes(&[COMPACT_SIZE_U32_PREFIX]);
        sink.write_bytes(&four_bytes.to_le_bytes());
    } else {
        sink.write_bytes(&[COMPACT_SIZE_U64_PREFIX]);
        sink.write_bytes(&value.to_le_bytes());
    }
}

/// The bytes `value` takes as a `CompactSize`: the writer's own count, so a size computed
/// and a size written never disagree.
#[must_use]
pub fn compact_size_length_bytes(value: u64) -> usize {
    let mut counter = ByteCounter::default();
    write_compact_size(&mut counter, value);
    counter.counted_bytes()
}

/// The largest length written on one byte.
pub(crate) const LARGEST_SINGLE_BYTE_LENGTH: usize = 0xfc;
const _: () = assert!(LARGEST_SINGLE_BYTE_LENGTH as u64 == COMPACT_SIZE_SINGLE_BYTE_MAX);

// A length in memory always fits the `CompactSize` value written for it.
const _: () = assert!(usize::BITS <= u64::BITS, "a usize length must fit in a u64");

/// The bytes that a size or a count takes as a `CompactSize`: what [`write_length`] writes.
#[inline]
pub(crate) fn length_size_bytes(length: usize) -> usize {
    const LARGEST_U16: usize = 0xffff;
    const LARGEST_U32: usize = 0xffff_ffff;
    if length <= LARGEST_SINGLE_BYTE_LENGTH {
        1
    } else if length <= LARGEST_U16 {
        3
    } else if length <= LARGEST_U32 {
        5
    } else {
        9
    }
}

/// The bytes that a length-prefixed byte string takes: what [`write_length_prefixed_bytes`] writes.
#[inline]
pub(crate) fn length_prefixed_size_bytes(bytes: &[u8]) -> usize {
    length_size_bytes(bytes.len()).saturating_add(bytes.len())
}

/// Writes a size in bytes or a count of elements as a `CompactSize`.
pub(crate) fn write_length(sink: &mut impl ByteSink, length: usize) {
    // Unreachable fallback: the assertion above makes every `usize` fit in a `u64`.
    let value = u64::try_from(length).unwrap_or(u64::MAX);
    write_compact_size(sink, value);
}

/// Writes a length-prefixed byte string (script, witness item).
pub(crate) fn write_length_prefixed_bytes(sink: &mut impl ByteSink, bytes: &[u8]) {
    write_length(sink, bytes.len());
    sink.write_bytes(bytes);
}

#[cfg(test)]
mod tests {
    use super::{
        ByteCounter, ByteSink, compact_size_length_bytes, write_compact_size,
        write_length_prefixed_bytes,
    };
    use crate::hash::Sha256;
    use crate::reader::{ByteReader, DecodeError, DecodeErrorKind};

    fn encoded(value: u64) -> Vec<u8> {
        let mut output = Vec::new();
        write_compact_size(&mut output, value);
        output
    }

    #[test]
    fn passing_each_width_has_its_length() {
        assert_eq!(compact_size_length_bytes(0), 1);
        assert_eq!(compact_size_length_bytes(0xfc), 1);
        assert_eq!(compact_size_length_bytes(0xfd), 3);
        assert_eq!(compact_size_length_bytes(0xffff), 3);
        assert_eq!(compact_size_length_bytes(0x1_0000), 5);
        assert_eq!(compact_size_length_bytes(0xffff_ffff), 5);
        assert_eq!(compact_size_length_bytes(0x1_0000_0000), 9);
    }

    #[test]
    fn derived_the_length_is_the_written_size() {
        let edges = [
            0,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ];
        for value in edges {
            assert_eq!(
                compact_size_length_bytes(value),
                encoded(value).len(),
                "{value}"
            );
        }
    }

    #[test]
    fn passing_each_width_uses_its_prefix() {
        assert_eq!(encoded(0), [0]);
        assert_eq!(encoded(0xfc), [0xfc]);
        assert_eq!(encoded(0xfd), [0xfd, 0xfd, 0x00]);
        assert_eq!(encoded(0x1_0000), [0xfe, 0x00, 0x00, 0x01, 0x00]);
        assert_eq!(encoded(0x1_0000_0000), [0xff, 0, 0, 0, 0, 1, 0, 0, 0]);
    }

    /// What the writer never produces, a longer form than needed, the reader refuses
    /// with the value it carried.
    #[test]
    fn breaking_non_minimal_compact_size_is_refused_with_its_value() {
        let mut longer_than_needed = vec![0xfd];
        longer_than_needed.extend_from_slice(&0x00fc_u16.to_le_bytes());
        let expected = DecodeError {
            kind: DecodeErrorKind::NonCanonicalCompactSize { value: 0xfc },
            position_bytes: 0,
        };
        assert_ne!(encoded(0xfc), longer_than_needed);
        assert_eq!(
            ByteReader::new(&longer_than_needed).read_compact_size(),
            Err(expected)
        );
    }

    #[test]
    fn neutral_empty_byte_string_is_written_as_its_zero_length_alone() {
        let mut buffer = vec![0xaa];
        write_length_prefixed_bytes(&mut buffer, &[]);
        assert_eq!(buffer, [0xaa, 0x00]);
    }

    #[test]
    fn inverse_reading_what_was_written_gives_the_value_back() {
        for value in [
            0,
            0xfc,
            0xfd,
            0xfffe,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ] {
            let bytes = encoded(value);
            let mut reader = ByteReader::new(&bytes);
            assert_eq!(reader.read_compact_size(), Ok(value));
            assert_eq!(reader.expect_end(), Ok(()));
        }
    }

    #[test]
    fn derived_encoded_width_follows_the_value_ranges() {
        assert_eq!(encoded(0xfc).len(), 1);
        assert_eq!(encoded(0xffff).len(), 3);
        assert_eq!(encoded(0xffff_ffff).len(), 5);
        assert_eq!(encoded(u64::MAX).len(), 9);
    }

    /// Every value at the edges of each form is written canonically: reading it back
    /// gives the value, never a refusal.
    #[test]
    fn derived_every_written_compact_size_is_canonical() {
        for value in [
            0,
            1,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
        ] {
            let bytes = encoded(value);
            assert_eq!(ByteReader::new(&bytes).read_compact_size(), Ok(value));
        }
    }

    #[test]
    fn passing_counter_counts_what_a_buffer_would_hold() {
        let mut buffer = Vec::new();
        let mut counter = ByteCounter::default();
        for written_bytes in [&[1_u8, 2, 3][..], &[0xff; 300][..]] {
            write_length_prefixed_bytes(&mut buffer, written_bytes);
            write_length_prefixed_bytes(&mut counter, written_bytes);
        }
        assert_eq!(counter.counted_bytes(), buffer.len());
    }

    #[test]
    fn derived_hashing_while_writing_equals_hashing_the_buffer() {
        let mut buffer = Vec::new();
        let mut hasher = Sha256::new();
        for value in [0, 0xfd, 0x1_0000, u64::MAX] {
            write_compact_size(&mut buffer, value);
            write_compact_size(&mut hasher, value);
        }
        hasher.write_bytes(b"tail");
        buffer.write_bytes(b"tail");
        assert_eq!(hasher.finalize(), Sha256::digest(&buffer));
    }
}
