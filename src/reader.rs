// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A bounded reader over received bytes.
//!
//! Every read checks the bytes actually available and returns a typed error with the
//! position where it happened. Nothing here can panic, and nothing reserves memory from
//! an announced count beyond what the input and a block can hold.

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;
use core::error::Error;
use core::fmt;
use core::num::NonZeroUsize;

use crate::constants::{
    COMPACT_SIZE_U16_MIN, COMPACT_SIZE_U16_PREFIX, COMPACT_SIZE_U32_MIN, COMPACT_SIZE_U32_PREFIX,
    COMPACT_SIZE_U64_MIN, COMPACT_SIZE_U64_PREFIX, MAX_BLOCK_BASE_SIZE_BYTES, MAX_SIZE_OR_COUNT,
    MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES, MIN_TRANSACTION_SIZE_BYTES,
};

/// Why decoding failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeErrorKind {
    /// The input ends before the value being read.
    UnexpectedEnd {
        /// Size of the value that could not be read.
        needed_bytes: usize,
        /// Bytes left in the input at the position of that value.
        available_bytes: usize,
    },
    /// A `CompactSize` used more bytes than its value needs (nodes log `non-canonical
    /// ReadCompactSize()`).
    NonCanonicalCompactSize {
        /// The value, which a shorter form would have encoded.
        value: u64,
    },
    /// A size or a count above [`MAX_SIZE_OR_COUNT`].
    SizeOrCountAboveLimit {
        /// The size in bytes or the count of elements announced.
        value: u64,
        /// [`MAX_SIZE_OR_COUNT`].
        limit: u64,
    },
    /// The witness flag is set but every witness is empty (nodes log "Superfluous witness
    /// record").
    SuperfluousWitnessRecord,
    /// Optional-data flags other than the witness bit (nodes log "Unknown transaction optional
    /// data").
    UnknownTransactionOptionalData {
        /// The flags left once the witness bit is removed.
        flags: u8,
    },
    /// Bytes remain after a value that had to use the whole input.
    TrailingBytes {
        /// Bytes left unread after the value.
        unread_bytes: usize,
    },
    /// The decoder asked for a range of the input it has not read. This is a defect of
    /// the decoder, never a fault of the input: it is reported instead of hashing an
    /// empty or wrong range into a txid.
    RangeNotRead {
        /// First position of the range asked for.
        start_position: usize,
        /// Position just after the range asked for.
        end_position: usize,
    },
}

/// What comes after a count of bytes in an error.
pub(crate) fn bytes_word(count: usize) -> &'static str {
    if count == 1 { "byte" } else { "bytes" }
}

impl fmt::Display for DecodeErrorKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeErrorKind::UnexpectedEnd {
                needed_bytes,
                available_bytes,
            } => write!(
                formatter,
                "input ends early, {needed_bytes} {} needed, {available_bytes} available",
                bytes_word(*needed_bytes)
            ),
            DecodeErrorKind::NonCanonicalCompactSize { value } => {
                write!(formatter, "non-canonical CompactSize for value {value}")
            }
            DecodeErrorKind::SizeOrCountAboveLimit { value, limit } => write!(
                formatter,
                "size or count {value} above the limit of {limit}"
            ),
            DecodeErrorKind::SuperfluousWitnessRecord => {
                write!(formatter, "witness flag set but every witness is empty")
            }
            DecodeErrorKind::UnknownTransactionOptionalData { flags } => write!(
                formatter,
                "unknown transaction optional data flags {flags:#04x}"
            ),
            DecodeErrorKind::TrailingBytes { unread_bytes } => {
                let unit = bytes_word(*unread_bytes);
                write!(formatter, "{unread_bytes} unexpected trailing {unit}")
            }
            DecodeErrorKind::RangeNotRead {
                start_position,
                end_position,
            } => write!(
                formatter,
                "decoder defect, bytes {start_position}..{end_position} were not read"
            ),
        }
    }
}

impl Error for DecodeErrorKind {}

/// A decoding failure and the byte offset of the element at fault.
///
/// Position convention: the first byte of the value that could not be read
/// ([`DecodeErrorKind::UnexpectedEnd`]), of the `CompactSize` whose value is refused, of
/// the optional-data flags byte for both flag errors, of the first unread byte for
/// [`DecodeErrorKind::TrailingBytes`], and the read position for
/// [`DecodeErrorKind::RangeNotRead`].
///
/// The fields are public so that a caller can compare a complete error; an error is a
/// report, and building one by hand changes no decoder state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError {
    /// Why decoding failed.
    pub kind: DecodeErrorKind,
    /// Offset of the element at fault from the start of the input.
    pub position_bytes: usize,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "byte {}: {}", self.position_bytes, self.kind)
    }
}

impl Error for DecodeError {}

/// The smallest encoded size of the elements of a list, which bounds how many of them
/// the decoder reserves memory for before reading them. Never zero, by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ListElement {
    min_encoded_size_bytes: NonZeroUsize,
}

impl ListElement {
    /// Transaction inputs.
    pub(crate) const INPUT: ListElement = ListElement::with_min_size(MIN_INPUT_SIZE_BYTES);
    /// Transaction outputs.
    pub(crate) const OUTPUT: ListElement = ListElement::with_min_size(MIN_OUTPUT_SIZE_BYTES);
    /// Transactions of a block.
    pub(crate) const TRANSACTION: ListElement =
        ListElement::with_min_size(MIN_TRANSACTION_SIZE_BYTES);

    /// Only used to build the constants above: a zero size stops the build.
    #[expect(
        clippy::panic,
        reason = "evaluated at compile time only: a zero size fails the build, never a running node"
    )]
    const fn with_min_size(min_encoded_size_bytes: usize) -> ListElement {
        let Some(non_zero_size) = NonZeroUsize::new(min_encoded_size_bytes) else {
            panic!("an encoded list element takes at least one byte");
        };
        ListElement {
            min_encoded_size_bytes: non_zero_size,
        }
    }

    /// How many such elements fit in the base part of the largest valid block. Inputs,
    /// outputs and transactions all live outside the witness.
    pub(crate) fn max_count_in_a_block(self) -> usize {
        MAX_BLOCK_BASE_SIZE_BYTES / self.min_encoded_size_bytes
    }
}

/// Reads values from the front of a byte slice, keeping track of the position.
#[derive(Debug, Clone)]
pub struct ByteReader<'input> {
    /// The whole input, kept to hand back the exact bytes a value was decoded from.
    input: &'input [u8],
    /// The bytes not read yet: always a suffix of `input`.
    remaining: &'input [u8],
}

impl<'input> ByteReader<'input> {
    /// A reader positioned at the start of `input`.
    #[must_use]
    pub fn new(input: &'input [u8]) -> Self {
        ByteReader {
            input,
            remaining: input,
        }
    }

    /// The bytes not read yet: to look ahead, and to read a value that is not of this crate. Then take what you used with
    /// [`read_bytes`](Self::read_bytes).
    #[inline]
    #[must_use]
    pub fn unread_bytes(&self) -> &'input [u8] {
        self.remaining
    }

    /// Number of bytes not read yet.
    #[inline]
    #[must_use]
    pub fn unread_byte_count(&self) -> usize {
        self.remaining.len()
    }

    /// Bytes read so far: the position of the next read.
    #[inline]
    #[must_use]
    pub fn consumed_bytes(&self) -> usize {
        // `remaining` is always a suffix of `input`, so this never saturates.
        self.input.len().saturating_sub(self.remaining.len())
    }

    /// The input bytes between two positions already read, as they were received.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::RangeNotRead`] when the range is reversed or not read yet: a
    /// defect of the caller, reported rather than turned into an empty range.
    #[inline]
    pub(crate) fn bytes_between(
        &self,
        start_position: usize,
        end_position: usize,
    ) -> Result<&'input [u8], DecodeError> {
        let range_not_read = DecodeErrorKind::RangeNotRead {
            start_position,
            end_position,
        };
        if end_position > self.consumed_bytes() {
            return Err(self.error(range_not_read));
        }
        let Some(range) = self.input.get(start_position..end_position) else {
            return Err(self.error(range_not_read));
        };
        Ok(range)
    }

    /// An error of `kind` at the current position.
    pub(crate) fn error(&self, kind: DecodeErrorKind) -> DecodeError {
        self.error_at(kind, self.consumed_bytes())
    }

    /// An error of `kind` at an earlier position, where the element at fault starts.
    pub(crate) fn error_at(&self, kind: DecodeErrorKind, position_bytes: usize) -> DecodeError {
        DecodeError {
            kind,
            position_bytes: position_bytes.min(self.input.len()),
        }
    }

    /// Succeeds only when the whole input was read.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::TrailingBytes`] with the number of unread bytes.
    pub fn expect_end(&self) -> Result<(), DecodeError> {
        if self.remaining.is_empty() {
            return Ok(());
        }
        Err(self.error(DecodeErrorKind::TrailingBytes {
            unread_bytes: self.remaining.len(),
        }))
    }

    /// The next `size_bytes` bytes, borrowed from the input.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when the input is shorter than the value.
    #[inline]
    pub fn read_bytes(&mut self, size_bytes: usize) -> Result<&'input [u8], DecodeError> {
        let Some((read_bytes, unread_bytes)) = self.remaining.split_at_checked(size_bytes) else {
            return Err(self.unexpected_end(size_bytes));
        };
        self.remaining = unread_bytes;
        Ok(read_bytes)
    }

    /// The next `N` bytes, copied into an array.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when the input is shorter than the value.
    #[inline]
    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.read_array_in_place().copied()
    }

    /// The next `N` bytes, borrowed from the input.
    #[inline]
    pub(crate) fn read_array_in_place<const N: usize>(
        &mut self,
    ) -> Result<&'input [u8; N], DecodeError> {
        let Some((read_bytes, unread_bytes)) = self.remaining.split_first_chunk::<N>() else {
            return Err(self.unexpected_end(N));
        };
        self.remaining = unread_bytes;
        Ok(read_bytes)
    }

    /// Reads one byte.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when the input is empty.
    #[inline]
    pub fn read_u8(&mut self) -> Result<u8, DecodeError> {
        let [byte] = self.read_array::<1>()?;
        Ok(byte)
    }

    /// Reads a 2-byte little-endian unsigned integer.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when fewer than 2 bytes remain.
    #[inline]
    pub fn read_u16_le(&mut self) -> Result<u16, DecodeError> {
        let bytes = self.read_array()?;
        Ok(u16::from_le_bytes(bytes))
    }

    /// Reads a 4-byte little-endian unsigned integer.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when fewer than 4 bytes remain.
    #[inline]
    pub fn read_u32_le(&mut self) -> Result<u32, DecodeError> {
        let bytes = self.read_array()?;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Reads a 4-byte little-endian signed integer (two's complement).
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when fewer than 4 bytes remain.
    #[inline]
    pub fn read_i32_le(&mut self) -> Result<i32, DecodeError> {
        let bytes = self.read_array()?;
        Ok(i32::from_le_bytes(bytes))
    }

    /// Reads an 8-byte little-endian unsigned integer.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when fewer than 8 bytes remain.
    #[inline]
    pub fn read_u64_le(&mut self) -> Result<u64, DecodeError> {
        let bytes = self.read_array()?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Reads an 8-byte little-endian signed integer (two's complement).
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] when fewer than 8 bytes remain.
    #[inline]
    pub fn read_i64_le(&mut self) -> Result<i64, DecodeError> {
        let bytes = self.read_array()?;
        Ok(i64::from_le_bytes(bytes))
    }

    /// A `CompactSize` integer, refused when not in its shortest form.
    ///
    /// # Errors
    ///
    /// [`DecodeErrorKind::UnexpectedEnd`] on short input,
    /// [`DecodeErrorKind::NonCanonicalCompactSize`] when a shorter form exists.
    #[inline]
    pub fn read_compact_size(&mut self) -> Result<u64, DecodeError> {
        let start_position = self.consumed_bytes();
        let prefix = self.read_u8()?;
        let (value, smallest_canonical_value) = match prefix {
            COMPACT_SIZE_U16_PREFIX => (u64::from(self.read_u16_le()?), COMPACT_SIZE_U16_MIN),
            COMPACT_SIZE_U32_PREFIX => (u64::from(self.read_u32_le()?), COMPACT_SIZE_U32_MIN),
            COMPACT_SIZE_U64_PREFIX => (self.read_u64_le()?, COMPACT_SIZE_U64_MIN),
            single_byte_value => return Ok(u64::from(single_byte_value)),
        };
        if value < smallest_canonical_value {
            let kind = DecodeErrorKind::NonCanonicalCompactSize { value };
            return Err(self.error_at(kind, start_position));
        }
        Ok(value)
    }

    /// A `CompactSize` used as a size in bytes or a count of elements, refused above
    /// [`MAX_SIZE_OR_COUNT`], 32 MiB.
    ///
    /// # Errors
    ///
    /// Those of [`ByteReader::read_compact_size`], and
    /// [`DecodeErrorKind::SizeOrCountAboveLimit`] above [`MAX_SIZE_OR_COUNT`].
    #[inline]
    pub fn read_size_or_count(&mut self) -> Result<usize, DecodeError> {
        if let Some((size_or_count, unread_bytes)) = split_usual_size(self.remaining) {
            self.remaining = unread_bytes;
            return Ok(size_or_count);
        }
        // The reader goes there and back as a value: lent to a function that is not in line, it would have to
        // live in memory, and each read would wait for the one before it.
        let (size_or_count, after) = self.clone().after_a_long_size_or_count();
        *self = after;
        size_or_count
    }

    /// [`ByteReader::read_size_or_count`] for a value written in several bytes, or a fault; with the reader as it is after
    /// it.
    #[inline(never)]
    fn after_a_long_size_or_count(mut self) -> (Result<usize, DecodeError>, Self) {
        let size_or_count = self.read_checked_size_or_count();
        (size_or_count, self)
    }

    fn read_checked_size_or_count(&mut self) -> Result<usize, DecodeError> {
        let start_position = self.consumed_bytes();
        let value = self.read_compact_size()?;
        let above_limit = DecodeErrorKind::SizeOrCountAboveLimit {
            value,
            limit: MAX_SIZE_OR_COUNT,
        };
        if value > MAX_SIZE_OR_COUNT {
            return Err(self.error_at(above_limit, start_position));
        }
        // Unreachable failure: `constants.rs` asserts at compile time that `MAX_SIZE_OR_COUNT`
        // fits in a `usize`, so a value under it always converts.
        usize::try_from(value).map_err(|_| self.error_at(above_limit, start_position))
    }

    /// A length-prefixed byte string (script, witness item), borrowed from the input.
    ///
    /// # Errors
    ///
    /// Those of [`ByteReader::read_size_or_count`] and [`ByteReader::read_bytes`].
    #[inline]
    pub fn read_length_prefixed_bytes(&mut self) -> Result<&'input [u8], DecodeError> {
        if let Some((size_bytes, after_size)) = split_usual_size(self.remaining)
            && let Some((bytes, unread_bytes)) = after_size.split_at_checked(size_bytes)
        {
            self.remaining = unread_bytes;
            return Ok(bytes);
        }
        let (bytes, after) = self.clone().after_a_long_byte_string();
        *self = after;
        bytes
    }

    /// [`ByteReader::read_length_prefixed_bytes`] for a length written in several bytes, or a fault; with the reader as it is
    /// after it.
    #[inline(never)]
    fn after_a_long_byte_string(mut self) -> (Result<&'input [u8], DecodeError>, Self) {
        let size_bytes = self.read_size_or_count();
        let bytes = size_bytes.and_then(|size_bytes| self.read_bytes(size_bytes));
        (bytes, self)
    }

    /// The capacity to reserve for `announced_count` elements without trusting the count:
    /// no more than the remaining input can hold, and no more than a block can hold.
    /// Reserving less never refuses anything: the list grows past it if the elements are
    /// really there.
    pub(crate) fn reserved_capacity(&self, announced_count: usize, element: ListElement) -> usize {
        announced_count
            .min(self.fitting_count(element))
            .min(element.max_count_in_a_block())
    }

    /// How many such elements the remaining input can hold.
    fn fitting_count(&self, element: ListElement) -> usize {
        self.remaining.len() / element.min_encoded_size_bytes
    }

    /// Makes room for one more element, `left_count` of them still announced. Past
    /// [`ByteReader::reserved_capacity`], a list has more elements than a valid block, and they were really received:
    /// it gets the room of those that the remaining input can hold, where a `Vec` left alone takes twice what it has.
    pub(crate) fn make_room<Element>(
        &self,
        elements: &mut Vec<Element>,
        left_count: usize,
        element: ListElement,
    ) {
        if elements.len() == elements.capacity() {
            elements.reserve_exact(left_count.min(self.fitting_count(element)));
        }
    }

    /// The same for the elements of a batch, `batch_count` of them already read, with `left_count` still announced after
    /// them.
    pub(crate) fn make_room_for_batch<Element>(
        &self,
        elements: &mut Vec<Element>,
        batch_count: usize,
        left_count: usize,
        element: ListElement,
    ) {
        let free_count = elements.capacity().saturating_sub(elements.len());
        if free_count < batch_count {
            let still_fitting = left_count.min(self.fitting_count(element));
            elements.reserve_exact(batch_count.saturating_add(still_fitting));
        }
    }

    /// Reads a list: its count, then each element with `read_element`. Memory is reserved
    /// from the count only within [`ByteReader::reserved_capacity`], then as [`ByteReader::make_room`] does.
    ///
    /// # Errors
    ///
    /// Those of [`ByteReader::read_size_or_count`] and the first of `read_element`.
    pub(crate) fn read_list<Element>(
        &mut self,
        element: ListElement,
        read_element: impl FnMut(&mut Self) -> Result<Element, DecodeError>,
    ) -> Result<Vec<Element>, DecodeError> {
        let announced_count = self.read_size_or_count()?;
        self.read_elements(announced_count, element, read_element)
    }

    /// [`ByteReader::read_list`], after the count.
    ///
    /// # Errors
    ///
    /// The first of `read_element`.
    pub(crate) fn read_elements<Element>(
        &mut self,
        announced_count: usize,
        element: ListElement,
        mut read_element: impl FnMut(&mut Self) -> Result<Element, DecodeError>,
    ) -> Result<Vec<Element>, DecodeError> {
        let mut elements = Vec::with_capacity(self.reserved_capacity(announced_count, element));
        for left_count in (1..=announced_count).rev() {
            self.make_room(&mut elements, left_count, element);
            let decoded_element = read_element(self)?;
            elements.push(decoded_element);
        }
        Ok(elements)
    }

    #[inline]
    fn unexpected_end(&self, needed_bytes: usize) -> DecodeError {
        unexpected_end_at(self.consumed_bytes(), needed_bytes, self.remaining.len())
    }
}

/// A size or a count written in one byte or in three, as nearly all are, and the bytes after it. `None` for a longer
/// one and for a fault.
#[inline]
fn split_usual_size(bytes: &[u8]) -> Option<(usize, &[u8])> {
    let (prefix, after_prefix) = bytes.split_first()?;
    if *prefix < COMPACT_SIZE_U16_PREFIX {
        return Some((usize::from(*prefix), after_prefix));
    }
    if *prefix != COMPACT_SIZE_U16_PREFIX {
        return None;
    }
    let (size_bytes, after_size) = after_prefix.split_first_chunk()?;
    let size = u16::from_le_bytes(*size_bytes);
    let is_canonical = u64::from(size) >= COMPACT_SIZE_U16_MIN;
    is_canonical.then_some((usize::from(size), after_size))
}

/// Out of the way of the reads that succeed.
#[cold]
fn unexpected_end_at(
    position_bytes: usize,
    needed_bytes: usize,
    available_bytes: usize,
) -> DecodeError {
    DecodeError {
        kind: DecodeErrorKind::UnexpectedEnd {
            needed_bytes,
            available_bytes,
        },
        position_bytes,
    }
}

/// Decodes a value that must use every byte of `bytes`.
///
/// # Errors
///
/// The first [`DecodeError`] of `decode`; [`DecodeErrorKind::TrailingBytes`] if bytes remain.
pub(crate) fn decode_whole<'input, Decoded>(
    bytes: &'input [u8],
    decode: impl FnOnce(&mut ByteReader<'input>) -> Result<Decoded, DecodeError>,
) -> Result<Decoded, DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let decoded = decode(&mut reader)?;
    reader.expect_end()?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        reason = "tests compute expected values from small fixed numbers"
    )]

    use core::mem::size_of;

    use super::{ByteReader, DecodeError, DecodeErrorKind, ListElement};
    use crate::constants::{
        MAX_BLOCK_BASE_SIZE_BYTES, MAX_SIZE_OR_COUNT, MIN_INPUT_SIZE_BYTES,
        MIN_TRANSACTION_SIZE_BYTES,
    };
    use crate::view::{InputView, OutputView, TransactionView};
    use crate::{Transaction, TransactionInput, TransactionOutput};

    fn compact_size_of(bytes: &[u8]) -> Result<u64, DecodeError> {
        ByteReader::new(bytes).read_compact_size()
    }

    fn max_size_or_count() -> usize {
        usize::try_from(MAX_SIZE_OR_COUNT).unwrap()
    }

    #[test]
    fn passing_compact_size_reads_every_width() {
        assert_eq!(compact_size_of(&[0xfc]), Ok(0xfc));
        assert_eq!(compact_size_of(&[0xfd, 0xfd, 0x00]), Ok(0xfd));
        assert_eq!(
            compact_size_of(&[0xfe, 0x00, 0x00, 0x01, 0x00]),
            Ok(0x1_0000)
        );
        assert_eq!(
            compact_size_of(&[0xff, 0, 0, 0, 0, 1, 0, 0, 0]),
            Ok(0x1_0000_0000)
        );
    }

    /// The largest value of each form is canonical.
    #[test]
    fn passing_largest_value_of_each_compact_size_form_is_canonical() {
        assert_eq!(compact_size_of(&[0xfd, 0xff, 0xff]), Ok(0xffff));
        assert_eq!(
            compact_size_of(&[0xfe, 0xff, 0xff, 0xff, 0xff]),
            Ok(0xffff_ffff)
        );
        assert_eq!(compact_size_of(&[0xff; 9]), Ok(u64::MAX));
    }

    #[test]
    fn breaking_non_canonical_compact_size_is_refused_at_its_start() {
        let refused = [
            (vec![0xfd, 0xfc, 0x00], 0xfc),
            (vec![0xfe, 0xff, 0xff, 0x00, 0x00], 0xffff),
            (vec![0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0], 0xffff_ffff),
        ];
        for (bytes, value) in refused {
            let expected = DecodeError {
                kind: DecodeErrorKind::NonCanonicalCompactSize { value },
                position_bytes: 0,
            };
            assert_eq!(compact_size_of(&bytes), Err(expected));
        }
    }

    #[test]
    fn breaking_length_above_the_maximum_is_refused() {
        let mut bytes = vec![0xfe];
        bytes.extend_from_slice(&(0x0200_0001_u32).to_le_bytes());
        let kind = DecodeErrorKind::SizeOrCountAboveLimit {
            value: 0x0200_0001,
            limit: MAX_SIZE_OR_COUNT,
        };
        assert_eq!(
            ByteReader::new(&bytes).read_size_or_count(),
            Err(DecodeError {
                kind,
                position_bytes: 0
            })
        );
    }

    /// The 8-byte form above the limit, up to `u64::MAX`, is refused at its start.
    #[test]
    fn breaking_eight_byte_length_above_max_size_is_refused_at_its_start() {
        let above_limit_values = [0x0000_0001_0000_0000_u64, u64::MAX];
        for value in above_limit_values {
            let mut bytes = vec![0xff];
            bytes.extend_from_slice(&value.to_le_bytes());
            let expected = DecodeError {
                kind: DecodeErrorKind::SizeOrCountAboveLimit {
                    value,
                    limit: MAX_SIZE_OR_COUNT,
                },
                position_bytes: 0,
            };
            assert_eq!(ByteReader::new(&bytes).read_size_or_count(), Err(expected));
        }
    }

    #[test]
    fn breaking_truncated_read_says_what_was_missing_and_where() {
        let mut reader = ByteReader::new(&[1, 2, 3]);
        assert_eq!(reader.read_u8(), Ok(1));
        let kind = DecodeErrorKind::UnexpectedEnd {
            needed_bytes: 4,
            available_bytes: 2,
        };
        assert_eq!(
            reader.read_u32_le(),
            Err(DecodeError {
                kind,
                position_bytes: 1
            })
        );
    }

    #[test]
    fn neutral_failed_read_does_not_move_the_position() {
        let mut reader = ByteReader::new(&[7]);
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 8,
                available_bytes: 1,
            },
            position_bytes: 0,
        };
        assert_eq!(reader.read_u64_le(), Err(expected));
        assert_eq!(reader.consumed_bytes(), 0);
        assert_eq!(reader.read_u8(), Ok(7));
    }

    #[test]
    fn neutral_length_at_the_maximum_is_accepted() {
        let mut bytes = vec![0xfe];
        bytes.extend_from_slice(&(0x0200_0000_u32).to_le_bytes());
        assert_eq!(
            ByteReader::new(&bytes).read_size_or_count(),
            Ok(0x0200_0000)
        );
    }

    #[test]
    fn inverse_trailing_bytes_are_reported_until_read() {
        let mut reader = ByteReader::new(&[1, 2]);
        let kind = DecodeErrorKind::TrailingBytes { unread_bytes: 2 };
        assert_eq!(
            reader.expect_end(),
            Err(DecodeError {
                kind,
                position_bytes: 0
            })
        );
        assert_eq!(reader.read_bytes(2), Ok(&[1_u8, 2][..]));
        assert_eq!(reader.expect_end(), Ok(()));
    }

    #[test]
    fn derived_capacity_never_exceeds_what_the_input_can_hold() {
        let input = [0_u8; 100];
        let reader = ByteReader::new(&input);
        assert_eq!(
            reader.reserved_capacity(usize::MAX, ListElement::INPUT),
            100 / MIN_INPUT_SIZE_BYTES
        );
        assert_eq!(reader.reserved_capacity(1, ListElement::INPUT), 1);
    }

    /// A reader over a large buffer reserves no more elements than a block can
    /// hold, whatever the count announced.
    #[test]
    fn derived_reserved_capacity_never_exceeds_the_consensus_maximum() {
        const LARGE_BUFFER_BYTES: usize = 128 << 20;
        let input = vec![0_u8; LARGE_BUFFER_BYTES];
        let reader = ByteReader::new(&input);
        let reserved = reader.reserved_capacity(max_size_or_count(), ListElement::INPUT);
        assert!(
            reserved <= MAX_BLOCK_BASE_SIZE_BYTES / MIN_INPUT_SIZE_BYTES,
            "{reserved} inputs reserved"
        );
    }

    /// The cap limits the reservation, never the acceptance.
    #[test]
    fn neutral_transaction_with_more_inputs_than_the_capacity_cap_still_decodes() {
        let input_count = ListElement::INPUT.max_count_in_a_block() + 1;
        let input = TransactionInput {
            previous_output: crate::OutPoint::NULL,
            script_sig: Vec::new(),
            sequence: 0,
            witness: crate::Witness::default(),
        };
        let transaction = Transaction {
            version: 1,
            inputs: vec![input; input_count],
            outputs: Vec::new(),
            lock_time: 0,
        };
        let bytes = transaction.encode(crate::TransactionEncoding::WithWitness);
        assert_eq!(Transaction::decode_exact(&bytes), Ok(transaction));
    }

    /// Whatever the target, the largest reservation fits in a 32-bit `isize`.
    /// The 64-bit sizes are used: they are the largest, so the check holds on 32 bits.
    #[test]
    fn derived_worst_case_reservation_fits_in_isize_on_every_target() {
        let announced_count = max_size_or_count();
        let input = vec![0_u8; announced_count * MIN_TRANSACTION_SIZE_BYTES];
        let reader = ByteReader::new(&input);
        let max_isize_on_32_bits = usize::try_from(i32::MAX).unwrap();
        let reservations = [
            (ListElement::TRANSACTION, size_of::<TransactionView<'_>>()),
            (ListElement::TRANSACTION, size_of::<Transaction>()),
            (ListElement::INPUT, size_of::<InputView<'_>>()),
            (ListElement::INPUT, size_of::<TransactionInput>()),
            (ListElement::OUTPUT, size_of::<OutputView<'_>>()),
            (ListElement::OUTPUT, size_of::<TransactionOutput>()),
        ];
        for (element, element_size_bytes) in reservations {
            let reserved = reader.reserved_capacity(announced_count, element);
            let reserved_bytes = reserved * element_size_bytes;
            assert!(
                reserved_bytes <= max_isize_on_32_bits,
                "{reserved_bytes} bytes reserved"
            );
        }
    }

    #[test]
    fn passing_positions_are_tracked_exactly() {
        let input = [0_u8; 10];
        let mut reader = ByteReader::new(&input);
        assert_eq!(
            (reader.consumed_bytes(), reader.unread_byte_count()),
            (0, 10)
        );
        reader.read_bytes(3).unwrap();
        assert_eq!(
            (reader.consumed_bytes(), reader.unread_byte_count()),
            (3, 7)
        );
        reader.read_u32_le().unwrap();
        assert_eq!(
            (reader.consumed_bytes(), reader.unread_byte_count()),
            (7, 3)
        );
    }

    /// The position is the input length minus what remains, after any read.
    #[test]
    fn derived_position_is_always_input_length_minus_remaining() {
        let input = [0x03, 1, 2, 3, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let mut reader = ByteReader::new(&input);
        let mut positions = vec![reader.consumed_bytes()];
        reader.read_length_prefixed_bytes().unwrap();
        positions.push(reader.consumed_bytes());
        reader.read_u32_le().unwrap();
        positions.push(reader.consumed_bytes());
        assert_eq!(
            reader.read_u16_le().map(|_| ()).unwrap_err().position_bytes,
            8
        );
        positions.push(reader.consumed_bytes());
        assert_eq!(positions, [0, 4, 8, 8]);
        assert_eq!(
            reader.consumed_bytes() + reader.unread_byte_count(),
            input.len()
        );
    }

    /// Error messages are read by operators: they must say what, where and why.
    #[test]
    fn derived_error_messages_give_the_position_and_the_values() {
        let cases = [
            (
                DecodeErrorKind::UnexpectedEnd {
                    needed_bytes: 4,
                    available_bytes: 1,
                },
                "byte 9: input ends early, 4 bytes needed, 1 available",
            ),
            (
                DecodeErrorKind::UnexpectedEnd {
                    needed_bytes: 1,
                    available_bytes: 0,
                },
                "byte 9: input ends early, 1 byte needed, 0 available",
            ),
            (
                DecodeErrorKind::NonCanonicalCompactSize { value: 252 },
                "byte 9: non-canonical CompactSize for value 252",
            ),
            (
                DecodeErrorKind::SizeOrCountAboveLimit {
                    value: 40,
                    limit: 32,
                },
                "byte 9: size or count 40 above the limit of 32",
            ),
            (
                DecodeErrorKind::SuperfluousWitnessRecord,
                "byte 9: witness flag set but every witness is empty",
            ),
            (
                DecodeErrorKind::UnknownTransactionOptionalData { flags: 2 },
                "byte 9: unknown transaction optional data flags 0x02",
            ),
            (
                DecodeErrorKind::TrailingBytes { unread_bytes: 3 },
                "byte 9: 3 unexpected trailing bytes",
            ),
            (
                DecodeErrorKind::RangeNotRead {
                    start_position: 2,
                    end_position: 5,
                },
                "byte 9: decoder defect, bytes 2..5 were not read",
            ),
        ];
        for (kind, expected_message) in cases {
            let error = DecodeError {
                kind,
                position_bytes: 9,
            };
            assert_eq!(error.to_string(), expected_message);
        }
    }

    #[test]
    fn passing_bytes_between_returns_exactly_what_was_read() {
        let input = [10_u8, 11, 12, 13, 14];
        let mut reader = ByteReader::new(&input);
        reader.read_bytes(4).unwrap();
        assert_eq!(reader.bytes_between(1, 3), Ok(&[11_u8, 12][..]));
        assert_eq!(reader.bytes_between(0, 4), Ok(&[10_u8, 11, 12, 13][..]));
    }

    /// A range not read yet, or reversed, is reported, never returned empty;
    /// an empty range that was read is an empty slice.
    #[test]
    fn breaking_unread_or_reversed_range_is_reported_not_emptied() {
        let input = [10_u8, 11, 12, 13, 14];
        let mut reader = ByteReader::new(&input);
        reader.read_bytes(2).unwrap();
        let not_read = |start_position, end_position| DecodeError {
            kind: DecodeErrorKind::RangeNotRead {
                start_position,
                end_position,
            },
            position_bytes: 2,
        };
        assert_eq!(reader.bytes_between(0, 3), Err(not_read(0, 3)));
        assert_eq!(reader.bytes_between(2, 1), Err(not_read(2, 1)));
        assert_eq!(reader.bytes_between(2, 2), Ok(&[][..]));
    }

    /// Every list element has a non-zero minimum size, and the block cap
    /// follows from it.
    #[test]
    fn derived_minimum_element_size_is_never_zero() {
        for element in [
            ListElement::INPUT,
            ListElement::OUTPUT,
            ListElement::TRANSACTION,
        ] {
            assert!(element.max_count_in_a_block() <= MAX_BLOCK_BASE_SIZE_BYTES);
        }
        assert_eq!(
            ListElement::TRANSACTION.max_count_in_a_block(),
            MAX_BLOCK_BASE_SIZE_BYTES / MIN_TRANSACTION_SIZE_BYTES
        );
    }
}
