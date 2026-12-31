// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The three block decoding paths (owned, view, owned with identifiers) agree, on refusals
//! too.

use bitcoin2050_primitives::constants::{
    BLOCK_HEADER_SIZE_BYTES, SEGWIT_MARKER, SEGWIT_WITNESS_FLAG,
};
use bitcoin2050_primitives::{Block, BlockView, DecodeError, DecodeErrorKind, TransactionEncoding};

/// Mainnet block 413 567.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

/// Coinbase and one spending transaction: small enough to cut at every position.
const SMALL_BLOCK_TRANSACTION_COUNT: usize = 2;

/// Size of the version field that starts every transaction.
const VERSION_SIZE_BYTES: usize = 4;

/// Size of the lock time field that ends every transaction.
const LOCK_TIME_SIZE_BYTES: usize = 4;

/// A transaction count below 253 takes one byte.
const SMALL_COUNT_SIZE_BYTES: usize = 1;

/// An empty witness stack: its item count, zero.
const EMPTY_WITNESS: u8 = 0x00;

fn small_block() -> Block {
    let mut block = Block::decode_exact(BLOCK_413567).unwrap();
    block.transactions.truncate(SMALL_BLOCK_TRANSACTION_COUNT);
    block
}

/// The refusal of each of the three paths, which must all be the same.
fn refusals_of_every_path(bytes: &[u8]) -> [DecodeError; 3] {
    let owned_error = Block::decode_exact(bytes).unwrap_err();
    let view_error = BlockView::decode_exact(bytes).unwrap_err();
    let identifiers_error = Block::decode_exact_with_identifiers(bytes).unwrap_err();
    [owned_error, view_error, identifiers_error]
}

/// The witness marker and flag inserted into the last transaction of `block`, with an empty
/// witness for each of its inputs: the form nodes refuse as "Superfluous witness record".
/// Returns the bytes and the position of the flags byte, where the refusal points.
fn block_with_superfluous_witness_in_last_transaction(block: &Block) -> (Vec<u8>, usize) {
    let last_transaction = block.transactions.last().unwrap();
    let last_transaction_bytes = last_transaction.encode(TransactionEncoding::WithoutWitness);
    let mut bytes = block.encode(TransactionEncoding::WithoutWitness);
    let last_transaction_start = bytes.len() - last_transaction_bytes.len();
    let lock_time_start = bytes.len() - LOCK_TIME_SIZE_BYTES;
    let empty_witnesses = vec![EMPTY_WITNESS; last_transaction.inputs.len()];
    bytes.splice(lock_time_start..lock_time_start, empty_witnesses);
    let marker_position = last_transaction_start + VERSION_SIZE_BYTES;
    let witness_header = [SEGWIT_MARKER, SEGWIT_WITNESS_FLAG];
    bytes.splice(marker_position..marker_position, witness_header);
    let flags_position = marker_position + 1;
    (bytes, flags_position)
}

/// A block cut at every position is refused by the three paths with the same error at the
/// same place.
#[test]
fn breaking_view_and_owned_block_refuse_a_cut_block_with_the_same_error() {
    let bytes = small_block().encode(TransactionEncoding::WithWitness);
    for cut_len in 0..bytes.len() {
        let cut = bytes.get(..cut_len).unwrap();
        let [owned_error, view_error, identifiers_error] = refusals_of_every_path(cut);
        assert!(
            matches!(owned_error.kind, DecodeErrorKind::UnexpectedEnd { .. }),
            "cut at {cut_len}: {owned_error}"
        );
        assert_eq!(view_error, owned_error, "cut at {cut_len}");
        assert_eq!(identifiers_error, owned_error, "cut at {cut_len}");
    }
}

#[test]
fn breaking_view_and_owned_block_refuse_a_superfluous_witness_with_the_same_error() {
    let (bytes, flags_position) =
        block_with_superfluous_witness_in_last_transaction(&small_block());
    let expected = DecodeError {
        kind: DecodeErrorKind::SuperfluousWitnessRecord,
        position_bytes: flags_position,
    };
    assert_eq!(refusals_of_every_path(&bytes), [expected; 3]);
}

/// The header alone, then the count: the first refusal of a cut block falls where the
/// cut is, not earlier.
#[test]
fn neutral_cutting_after_the_header_moves_the_refusal_past_the_header() {
    let bytes = small_block().encode(TransactionEncoding::WithWitness);
    let header_and_count = bytes
        .get(..BLOCK_HEADER_SIZE_BYTES + SMALL_COUNT_SIZE_BYTES)
        .unwrap();
    let [owned_error, ..] = refusals_of_every_path(header_and_count);
    let first_transaction_start = BLOCK_HEADER_SIZE_BYTES + SMALL_COUNT_SIZE_BYTES;
    assert_eq!(owned_error.position_bytes, first_transaction_start);
}

/// The three paths give the same block, and the same txid and wtxid for each transaction.
#[test]
fn passing_the_three_paths_give_the_same_block_and_identifiers() {
    let owned = Block::decode_exact(BLOCK_413567).unwrap();
    let identified = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();

    assert_eq!(view.to_owned_block(), owned);
    assert_eq!(identified.block(), &owned);
    assert_eq!(view.transaction_identifiers(), identified.identifiers());
}
