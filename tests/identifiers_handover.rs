// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Identifiers handed over with the bytes, when they were hashed on receipt: a block
//! decoded without hashing, given the identifiers hashed earlier from the same bytes, is
//! the very block decoded with its identifiers.

use bitcoin2050_primitives::{
    Block, BlockView, ByteReader, IdentifiedBlock, Transaction, TransactionIdentifiers,
    TransactionView,
};

/// A real witness block, mainnet's 413,567, already in the crate's test data.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

#[test]
fn passing_a_block_given_its_own_identifiers_equals_the_block_decoded_with_them() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let block = Block::decode_exact(BLOCK_413567).unwrap();

    let handed_over = IdentifiedBlock::from_parts(block, decoded.identifiers().to_vec());

    assert_eq!(handed_over, Some(decoded));
}

#[test]
fn breaking_identifiers_of_another_count_are_refused() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let block = Block::decode_exact(BLOCK_413567).unwrap();
    let mut identifiers = decoded.identifiers().to_vec();
    identifiers.pop();

    assert_eq!(IdentifiedBlock::from_parts(block, identifiers), None);
}

/// The block keeps its transactions whatever identifiers come with it.
#[test]
fn neutral_the_block_handed_over_keeps_its_transactions() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let block = Block::decode_exact(BLOCK_413567).unwrap();

    let handed_over =
        IdentifiedBlock::from_parts(block.clone(), decoded.identifiers().to_vec()).unwrap();

    assert_eq!(handed_over.into_block(), block);
}

/// Taken apart and put back together, a block and its identifiers are unchanged.
#[test]
fn inverse_parts_taken_apart_and_put_back_give_the_same_block() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let identifiers = decoded.identifiers().to_vec();

    let rebuilt = IdentifiedBlock::from_parts(decoded.clone().into_block(), identifiers).unwrap();

    assert_eq!(rebuilt, decoded);
}

/// The identifiers handed over are the ones the block's own transactions hash to.
#[test]
fn derived_the_identifiers_handed_over_are_each_transactions_own() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();

    for (transaction, identifiers) in decoded.transactions_with_identifiers() {
        assert_eq!(transaction.identifiers(), *identifiers);
    }
}

/// Each transaction of `decoded` paired with its identifiers, in block order.
fn identified_transactions_of(
    decoded: &IdentifiedBlock,
) -> Vec<(Transaction, TransactionIdentifiers)> {
    decoded
        .transactions_with_identifiers()
        .map(|(transaction, identifiers)| (transaction.clone(), *identifiers))
        .collect()
}

/// A block put together from transactions decoded and hashed one by one, as a node
/// rebuilds a compact block from its mempool, is the block decoded whole with its
/// identifiers.
#[test]
fn passing_a_block_paired_from_identified_transactions_equals_the_block_decoded_whole() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();

    let paired = IdentifiedBlock::from_identified_transactions(
        decoded.block().header,
        identified_transactions_of(&decoded),
    );

    assert_eq!(paired, decoded);
}

/// The pairing keeps the order it is given: two transactions swapped stay swapped, with
/// their own identifiers, and the Merkle root then no longer matches the header.
#[test]
fn derived_a_block_paired_in_another_order_keeps_that_order_and_its_root_differs() {
    let decoded = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    let mut identified_transactions = identified_transactions_of(&decoded);
    identified_transactions.swap(1, 2);

    let paired = IdentifiedBlock::from_identified_transactions(
        decoded.block().header,
        identified_transactions.clone(),
    );

    assert_eq!(paired.identifiers()[1], identified_transactions[1].1);
    assert_eq!(paired.block().transactions[2], identified_transactions[2].0);
    assert_ne!(
        paired.block().compute_merkle_root().root(),
        decoded.block().header.merkle_root
    );
}

/// Transactions that came one after the other in a message, each decoded with lists of its own, get together the identifiers
/// that each gets alone, in the same order; none for no transaction.
#[test]
fn derived_transactions_of_a_message_hashed_together_are_those_hashed_alone() {
    let block = BlockView::decode_exact(BLOCK_413567).unwrap();
    let message: Vec<u8> = block
        .transactions
        .iter()
        .flat_map(|transaction| transaction.encoding().to_vec())
        .collect();
    let mut reader = ByteReader::new(&message);
    let views: Vec<TransactionView<'_>> = block
        .transactions
        .iter()
        .map(|_| TransactionView::decode(&mut reader).unwrap())
        .collect();

    let together = TransactionView::identifiers_of_each(&views);

    let alone: Vec<TransactionIdentifiers> =
        views.iter().map(TransactionView::identifiers).collect();
    assert_eq!(together, alone);
    assert_eq!(TransactionView::identifiers_of_each(&[]), []);
}
