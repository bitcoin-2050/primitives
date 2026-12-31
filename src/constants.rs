// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Constants the codec derives its limits from.
//!
//! Every limit comes from the rules of the network or from the encoding itself, never from a
//! number chosen here: a decoder must not reject what consensus accepts. One that did stopped a
//! whole implementation in 2022 (CVE-2022-44797).

/// Largest value nodes accept when a `CompactSize` gives the size of a byte string or the count
/// of a list (inputs, outputs, witness items, transactions): 32 MiB, the largest message there was.
pub const MAX_SIZE_OR_COUNT: u64 = 0x0200_0000;

/// Largest weight of a valid block.
///
/// Source: BIP141.
pub const MAX_BLOCK_WEIGHT_UNITS: u64 = 4_000_000;

/// Satoshis in one bitcoin (a signed 64-bit integer).
pub const COIN_SATS: i64 = 100_000_000;

/// No amount, and no sum of amounts, may exceed this (CVE-2010-5139). It bounds
/// what consensus accepts, not what a transaction can encode.
pub const MAX_MONEY_SATS: i64 = 21_000_000 * COIN_SATS;

/// The longest script that can still be spent: a longer output is unspendable.
pub const MAX_SCRIPT_SIZE_BYTES: usize = 10_000;

/// Weight of one byte outside the witness; a witness byte weighs one unit.
///
/// Source: BIP141.
pub const WITNESS_SCALE_FACTOR: u64 = 4;

/// Largest size of a valid block without its witnesses: every such byte weighs
/// [`WITNESS_SCALE_FACTOR`] units, so `MAX_BLOCK_WEIGHT_UNITS / WITNESS_SCALE_FACTOR`.
/// Inputs, outputs and transactions all live in this part of a block, which bounds how
/// many of them the decoder reserves memory for before reading them.
pub const MAX_BLOCK_BASE_SIZE_BYTES: usize = 1_000_000;

// The base size above is the weight limit divided by the scale factor, not a number of
// its own; the `as` widens a `usize` into a `u64`, which never truncates.
const _: () = assert!(
    MAX_BLOCK_BASE_SIZE_BYTES as u64 * WITNESS_SCALE_FACTOR == MAX_BLOCK_WEIGHT_UNITS,
    "the block base size must be the weight limit over the witness scale factor"
);

// Every size or count the decoder accepts fits in a `usize`, so the conversion of a
// checked `CompactSize` into a `usize` never fails on a supported target.
const _: () = assert!(
    MAX_SIZE_OR_COUNT <= usize::MAX as u64,
    "the largest size must fit in a usize"
);

/// An encoded block header is always 80 bytes: version, previous hash, merkle root,
/// time, bits and nonce.
pub const BLOCK_HEADER_SIZE_BYTES: usize = 80;

/// The smallest possible encoded input: previous txid (32), output index (4),
/// empty script length (1) and sequence (4).
pub const MIN_INPUT_SIZE_BYTES: usize = 41;

/// The smallest possible encoded output: value (8) and empty script length (1).
pub const MIN_OUTPUT_SIZE_BYTES: usize = 9;

/// The smallest possible encoded transaction: version (4), input count (1),
/// output count (1) and lock time (4).
pub const MIN_TRANSACTION_SIZE_BYTES: usize = 10;

/// The smallest possible encoded witness item: its length byte alone.
pub const MIN_WITNESS_ITEM_SIZE_BYTES: usize = 1;

/// Largest number of bytes a decoding keeps in memory for one received byte.
///
/// The worst element is the smallest transaction, of 10 bytes, decoded with its identifiers: it takes
/// 12 bytes for each. A view of it takes 9, and every other element takes less per byte:
/// an input about 3, an output about 4. The witness of an input is kept as it was
/// received, however many items it has. A test checks each type against this factor, so a change of
/// layout that would exceed it is seen at once.
///
/// Identifiers are hashed by batches of 1,024 transactions, which takes half a mebibyte besides, at most, whatever
/// the size of the block.
///
/// While it decodes a list with more elements than a valid block has room for, such as 100,001 transactions, it
/// moves it once to a larger place, and holds both for a moment: twice this factor at most.
pub const MAX_DECODED_BYTES_PER_RECEIVED_BYTE: usize = 12;

/// Segregated witness marker, written where the input count would be (BIP144).
pub const SEGWIT_MARKER: u8 = 0x00;

/// Flag bit announcing witness data (BIP144).
pub const SEGWIT_WITNESS_FLAG: u8 = 0x01;

/// `CompactSize` prefix announcing a 2-byte value.
pub const COMPACT_SIZE_U16_PREFIX: u8 = 0xfd;

/// `CompactSize` prefix announcing a 4-byte value.
pub const COMPACT_SIZE_U32_PREFIX: u8 = 0xfe;

/// `CompactSize` prefix announcing an 8-byte value.
pub const COMPACT_SIZE_U64_PREFIX: u8 = 0xff;

/// Largest value a `CompactSize` writes on its single first byte: the first prefix
/// value minus one.
pub const COMPACT_SIZE_SINGLE_BYTE_MAX: u64 = 0xfc;

/// Smallest value that needs the 2-byte form: shorter values must use a shorter form.
pub const COMPACT_SIZE_U16_MIN: u64 = COMPACT_SIZE_SINGLE_BYTE_MAX + 1;

/// Smallest value that needs the 4-byte form.
pub const COMPACT_SIZE_U32_MIN: u64 = u16::MAX as u64 + 1;

/// Smallest value that needs the 8-byte form.
pub const COMPACT_SIZE_U64_MIN: u64 = u32::MAX as u64 + 1;

#[cfg(test)]
mod tests {
    use super::{
        COMPACT_SIZE_SINGLE_BYTE_MAX, COMPACT_SIZE_U16_MIN, COMPACT_SIZE_U16_PREFIX,
        COMPACT_SIZE_U32_MIN, COMPACT_SIZE_U64_MIN,
    };

    /// Each minimum is the maximum of the shorter form plus one.
    #[test]
    fn derived_each_compact_size_minimum_follows_the_previous_form_maximum() {
        assert_eq!(COMPACT_SIZE_U16_MIN, COMPACT_SIZE_SINGLE_BYTE_MAX + 1);
        assert_eq!(COMPACT_SIZE_U32_MIN, u64::from(u16::MAX) + 1);
        assert_eq!(COMPACT_SIZE_U64_MIN, u64::from(u32::MAX) + 1);
        assert_eq!(
            COMPACT_SIZE_SINGLE_BYTE_MAX,
            u64::from(COMPACT_SIZE_U16_PREFIX) - 1,
            "single-byte values stop just below the first prefix"
        );
    }
}
