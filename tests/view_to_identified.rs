// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The owned copy of a view, so that a received block is decoded once: a block decoded in
//! place, then copied with its identifiers, is the very block
//! [`Block::decode_exact_with_identifiers`] gives, without a second decoding.

use bitcoin2050_primitives::{Block, BlockView, ByteReader, DecodeErrorKind};

/// A real witness block, mainnet's 413,567, already in the crate's test data.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

#[test]
fn passing_the_copy_of_a_view_is_the_block_decoded_with_its_identifiers() {
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();

    let copied = view.to_identified_block();

    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    assert_eq!(copied, decoded);
}

/// No view, no copy: truncated bytes fail where the owned decoder fails, with the same
/// error, so a caller meets the same refusal whichever form it decodes first.
#[test]
fn breaking_truncated_bytes_fail_alike_as_a_view_and_as_an_owned_block() {
    let truncated = &BLOCK_413567[..BLOCK_413567.len() - 1];

    let view_error = BlockView::decode_exact(truncated).unwrap_err();

    let owned_error = Block::decode_exact_with_identifiers(truncated).unwrap_err();
    assert_eq!(view_error, owned_error);
    assert!(matches!(
        view_error.kind,
        DecodeErrorKind::UnexpectedEnd { .. }
    ));
}

/// Bytes after the block, which nodes ignore in a `block` message, change nothing to the copy
/// of the view decoded before them.
#[test]
fn neutral_bytes_after_the_block_do_not_change_the_copy() {
    let mut extended = BLOCK_413567.to_vec();
    extended.extend_from_slice(&[0xab; 7]);

    let mut reader = ByteReader::new(&extended);
    let view = BlockView::decode(&mut reader).unwrap();

    assert_eq!(reader.consumed_bytes(), BLOCK_413567.len());
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    assert_eq!(view.to_identified_block(), decoded);
}

/// The copy encodes back to the bytes the view was decoded from.
#[test]
fn inverse_the_copy_encodes_back_to_the_received_bytes() {
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();

    let copied = view.to_identified_block();

    let encoded = copied
        .block()
        .encode(bitcoin2050_primitives::TransactionEncoding::WithWitness);
    assert_eq!(encoded, BLOCK_413567);
}

/// The identifiers of the copy are the view's own, transaction by transaction.
#[test]
fn derived_the_copys_identifiers_are_the_views() {
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();

    let copied = view.to_identified_block();

    assert_eq!(
        copied.identifiers(),
        view.transaction_identifiers().as_slice()
    );
}

/// The outputs read in place and those of the owned block: the same values, the same scripts.
#[test]
fn derived_each_output_of_a_view_is_that_of_the_block() {
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();
    let block = Block::decode_exact(BLOCK_413567).unwrap();

    for (transaction_view, transaction) in view.transactions.iter().zip(&block.transactions) {
        for (output_view, output) in transaction_view.outputs().iter().zip(&transaction.outputs) {
            assert_eq!(output_view.value(), output.value);
            assert_eq!(output_view.script_pubkey(), output.script_pubkey);
        }
    }
}
