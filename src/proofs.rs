// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Proofs checked by the Kani model checker (`cargo kani`), compiled only under Kani.
//!
//! A test tries some inputs; a proof covers every input of its domain. The reader
//! proofs cover every value of their arguments (any `u64`, any `usize`, any byte). The
//! others cover every input up to a fixed size, because model checking needs a bound: an
//! input, an output and a witness, each on its own, then the decoder that reads them one
//! after the other. The last two take more memory than most have to give, 6 and 9 GB: they are
//! left out unless they are asked for, with `--cfg long_proofs`.
//!
//! That the views and the owned transactions agree is left to the tests and to the fuzzing:
//! both keep their lists, in memory whose size depends on the input, and the checker does not
//! come to an end.

use alloc::vec::Vec;

use crate::constants::{
    COMPACT_SIZE_SINGLE_BYTE_MAX, COMPACT_SIZE_U32_MIN, COMPACT_SIZE_U64_MIN, MAX_SIZE_OR_COUNT,
    MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES,
};
use crate::decoder::{decode_input, decode_output};
use crate::encode::write_compact_size;
use crate::reader::{ByteReader, DecodeError, DecodeErrorKind, ListElement};

/// Largest encoded `CompactSize`: a prefix byte and eight value bytes.
const COMPACT_SIZE_MAX_ENCODED_BYTES: usize = 9;

/// Input size covered by the reader proofs on slices.
const READER_PROOF_INPUT_BYTES: usize = 16;

/// An input, and 8 bytes for its script or for a length written in several bytes.
const INPUT_PROOF_BYTES: usize = MIN_INPUT_SIZE_BYTES + 8;

/// The same for an output.
const OUTPUT_PROOF_BYTES: usize = MIN_OUTPUT_SIZE_BYTES + 8;

/// Any slice of at most `MAX_BYTES` bytes, with any content.
fn any_input<const MAX_BYTES: usize>(storage: &[u8; MAX_BYTES]) -> &[u8] {
    let length: usize = kani::any();
    kani::assume(length <= MAX_BYTES);
    storage.get(..length).unwrap_or_default()
}

/// Any of the list elements the decoder reserves memory for.
fn any_list_element() -> ListElement {
    let choice: u8 = kani::any();
    match choice % 3 {
        0 => ListElement::INPUT,
        1 => ListElement::OUTPUT,
        _ => ListElement::TRANSACTION,
    }
}

/// The size of the canonical `CompactSize` encoding of `value`.
fn canonical_compact_size_width(value: u64) -> usize {
    if value <= COMPACT_SIZE_SINGLE_BYTE_MAX {
        return 1;
    }
    if value < COMPACT_SIZE_U32_MIN {
        return 3;
    }
    if value < COMPACT_SIZE_U64_MIN {
        return 5;
    }
    COMPACT_SIZE_MAX_ENCODED_BYTES
}

#[kani::proof]
fn passing_compact_size_decoding_never_panics_on_any_input() {
    let storage: [u8; COMPACT_SIZE_MAX_ENCODED_BYTES] = kani::any();
    let input = any_input(&storage);
    let mut reader = ByteReader::new(input);
    let _verdict = reader.read_compact_size();
    assert!(reader.consumed_bytes() <= input.len());
}

#[kani::proof]
fn breaking_compact_size_longer_than_needed_is_always_refused() {
    let storage: [u8; COMPACT_SIZE_MAX_ENCODED_BYTES] = kani::any();
    let mut reader = ByteReader::new(&storage);
    if let Ok(value) = reader.read_compact_size() {
        assert_eq!(reader.consumed_bytes(), canonical_compact_size_width(value));
    }
}

#[kani::proof]
fn breaking_length_above_the_maximum_is_always_refused() {
    let storage: [u8; COMPACT_SIZE_MAX_ENCODED_BYTES] = kani::any();
    let mut reader = ByteReader::new(&storage);
    match reader.read_size_or_count() {
        Ok(size_or_count) => {
            assert!(u64::try_from(size_or_count).is_ok_and(|wide| wide <= MAX_SIZE_OR_COUNT))
        }
        Err(DecodeError {
            kind: DecodeErrorKind::SizeOrCountAboveLimit { value, limit },
            position_bytes,
        }) => {
            assert!(value > MAX_SIZE_OR_COUNT);
            assert_eq!(limit, MAX_SIZE_OR_COUNT);
            assert_eq!(position_bytes, 0);
        }
        Err(_) => {}
    }
}

#[kani::proof]
fn inverse_any_compact_size_written_then_read_gives_the_value_back() {
    let value: u64 = kani::any();
    let mut encoded = Vec::with_capacity(COMPACT_SIZE_MAX_ENCODED_BYTES);
    write_compact_size(&mut encoded, value);
    let mut reader = ByteReader::new(&encoded);
    assert_eq!(reader.read_compact_size(), Ok(value));
    assert_eq!(reader.unread_byte_count(), 0);
}

#[kani::proof]
fn breaking_any_read_past_the_input_is_refused_without_moving() {
    let storage: [u8; READER_PROOF_INPUT_BYTES] = kani::any();
    let input = any_input(&storage);
    let requested_bytes: usize = kani::any();
    let mut reader = ByteReader::new(input);
    match reader.read_bytes(requested_bytes) {
        Ok(read) => {
            assert_eq!(read.len(), requested_bytes);
            assert_eq!(reader.consumed_bytes(), requested_bytes);
        }
        Err(error) => {
            assert!(requested_bytes > input.len());
            assert_eq!(reader.consumed_bytes(), 0);
            assert_eq!(
                error.kind,
                DecodeErrorKind::UnexpectedEnd {
                    needed_bytes: requested_bytes,
                    available_bytes: input.len(),
                }
            );
        }
    }
}

#[kani::proof]
fn derived_reserved_capacity_never_exceeds_what_the_input_can_hold() {
    let storage: [u8; READER_PROOF_INPUT_BYTES] = kani::any();
    let input = any_input(&storage);
    let announced_count: usize = kani::any();
    let element = any_list_element();
    let reader = ByteReader::new(input);
    let capacity = reader.reserved_capacity(announced_count, element);
    assert!(capacity <= announced_count);
    assert!(capacity <= input.len());
    assert!(capacity <= element.max_count_in_a_block());
}

#[kani::proof]
fn passing_any_input_is_read_or_refused_and_takes_its_smallest_size_or_more() {
    let storage: [u8; INPUT_PROOF_BYTES] = kani::any();
    let mut reader = ByteReader::new(any_input(&storage));
    if decode_input(&mut reader).is_ok() {
        assert!(reader.consumed_bytes() >= MIN_INPUT_SIZE_BYTES);
    }
}

#[kani::proof]
fn passing_any_output_is_read_or_refused_and_takes_its_smallest_size_or_more() {
    let storage: [u8; OUTPUT_PROOF_BYTES] = kani::any();
    let mut reader = ByteReader::new(any_input(&storage));
    if decode_output(&mut reader).is_ok() {
        assert!(reader.consumed_bytes() >= MIN_OUTPUT_SIZE_BYTES);
    }
}

// Each item takes a byte at least, after the one of their number: eight turns, the last of which is refused, and one more.
#[cfg(long_proofs)]
#[kani::proof]
#[kani::unwind(9)]
fn inverse_the_items_of_any_witness_are_read_again_and_none_is_missing() {
    use crate::decoder::decode_witness;

    /// The number of items, then seven bytes for them: seven empty items, or one of six bytes.
    const INPUT_BYTES: usize = 8;

    let storage: [u8; INPUT_BYTES] = kani::any();
    let mut reader = ByteReader::new(any_input(&storage));
    if let Ok(witness) = decode_witness(&mut reader) {
        assert_eq!(witness.items().count(), witness.item_count());
    }
}

// The lists are shown and not kept. In so few bytes no input is whole, and after the eight that come before the outputs, one
// output at most is: a loop takes two turns, and one more to end.
#[cfg(long_proofs)]
#[kani::proof]
#[kani::unwind(3)]
fn passing_transaction_decoding_never_panics_on_any_small_input() {
    use crate::decoder::decode_transaction;
    use crate::walk::ShownLists;

    /// The cost grows quickly with it, and this size already reaches the BIP144 marker, the flags, empty and non-empty
    /// output lists.
    const INPUT_BYTES: usize = 24;

    let storage: [u8; INPUT_BYTES] = kani::any();
    let input = any_input(&storage);
    let mut reader = ByteReader::new(input);
    let decoded = decode_transaction(&mut reader, &mut ShownLists { visit: &mut |_| {} });
    assert!(reader.consumed_bytes() <= input.len());
    if let Ok(transaction) = decoded {
        assert_eq!(transaction.received.encoding.len(), reader.consumed_bytes());
    }
}
