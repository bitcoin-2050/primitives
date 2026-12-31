// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Mainnet block 413 567 and the CVE-2012-2459 mutation.

#[path = "support/reference_identifiers.rs"]
mod reference_identifiers;
#[path = "support/witness_shapes.rs"]
mod witness_shapes;

use bitcoin::hashes::Hash;
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    Block, BlockHeader, BlockView, ByteReader, DecodeError, DecodeErrorKind, MerkleRoot,
    TransactionEncoding,
};

/// Mainnet block 413 567.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");
const BLOCK_413567_HASH: &str = "0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069";

/// The smallest odd list where duplicating the last transaction keeps the root:
/// coinbase and two others.
const ODD_TRANSACTION_COUNT: usize = 3;

/// Position of the first transaction after the coinbase.
const FIRST_SPENDING_TRANSACTION_POSITION: usize = 1;

/// Every other spending transaction gets a witness: witness and legacy transactions
/// then alternate, so each one sits at a different offset from a witness one.
const WITNESS_TRANSACTION_STEP: usize = 2;

fn decoded_block() -> Block {
    Block::decode_exact(BLOCK_413567).unwrap()
}

fn reference_block() -> bitcoin::Block {
    bitcoin::consensus::deserialize(BLOCK_413567).unwrap()
}

/// A block of the first `transaction_count` transactions, with the header committing
/// to their honest Merkle root.
fn block_of_first_transactions(transaction_count: usize) -> Block {
    let mut block = decoded_block();
    block.transactions.truncate(transaction_count);
    block.header.merkle_root = block.compute_merkle_root().root();
    block
}

/// Block 413 567 with a P2WPKH-shaped witness on every `step`-th spending transaction.
fn block_with_witnesses_every(step: usize) -> Block {
    let mut block = decoded_block();
    let spending_transactions = block
        .transactions
        .iter_mut()
        .skip(FIRST_SPENDING_TRANSACTION_POSITION);
    for transaction in spending_transactions.step_by(step) {
        transaction.inputs.first_mut().unwrap().witness = witness_shapes::p2wpkh_shaped_witness();
    }
    block
}

#[test]
fn passing_block_decodes_round_trips_and_has_its_known_hash() {
    let block = decoded_block();
    assert_eq!(block.encode(TransactionEncoding::WithWitness), BLOCK_413567);
    assert_eq!(block.block_hash().to_string(), BLOCK_413567_HASH);
}

#[test]
fn passing_merkle_root_matches_the_header_without_mutation() {
    let block = decoded_block();
    let computation = block.compute_merkle_root();
    assert_eq!(computation.root(), block.header.merkle_root);
    assert!(!computation.is_mutated());
}

#[test]
fn passing_every_txid_and_the_weight_match_rust_bitcoin() {
    let block = decoded_block();
    let reference = reference_block();
    assert_eq!(block.transactions.len(), reference.txdata.len());
    for (ours, theirs) in block.transactions.iter().zip(&reference.txdata) {
        let identifiers = ours.identifiers();
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, theirs);
        assert!(is_reference_identifiers);
    }
    assert_eq!(block.weight_units(), reference.weight().to_wu());
}

/// CVE-2012-2459: repeating the last transaction of an odd list keeps the Merkle root.
/// The block must be reported as mutated, so that it is refused without being marked
/// invalid: the honest block with the same header may still arrive.
#[test]
fn breaking_duplicated_last_transaction_keeps_the_root_and_is_reported_as_mutated() {
    let honest = block_of_first_transactions(ODD_TRANSACTION_COUNT);
    let mut mutated = honest.clone();
    let last_transaction = honest.transactions.last().unwrap().clone();
    mutated.transactions.push(last_transaction);
    let mutated_computation = mutated.compute_merkle_root();
    assert_eq!(mutated_computation.root(), honest.header.merkle_root);
    assert!(mutated_computation.is_mutated());
    assert!(!honest.compute_merkle_root().is_mutated());
}

#[test]
fn breaking_trailing_bytes_after_the_block_are_refused_at_the_block_end() {
    let mut bytes = BLOCK_413567.to_vec();
    bytes.push(0);
    let kind = DecodeErrorKind::TrailingBytes { unread_bytes: 1 };
    let expected = DecodeError {
        kind,
        position_bytes: BLOCK_413567.len(),
    };
    assert_eq!(Block::decode_exact(&bytes), Err(expected));
}

/// Without witness data the two encodings are the same bytes. The weight formula on a
/// block without witness is tested beside `Block::weight_units` (`src/block.rs`).
#[test]
fn neutral_pre_segwit_block_encodes_the_same_with_and_without_witness() {
    let block = decoded_block();
    let with_witness = block.encode(TransactionEncoding::WithWitness);
    assert_eq!(
        with_witness,
        block.encode(TransactionEncoding::WithoutWitness)
    );
    assert_eq!(block.base_size_bytes(), block.total_size_bytes());
}

#[test]
fn inverse_header_alone_decodes_from_its_first_bytes() {
    let mut reader = ByteReader::new(BLOCK_413567);
    let header = BlockHeader::decode(&mut reader).unwrap();
    assert_eq!(header, decoded_block().header);
    let header_bytes = BLOCK_413567.get(..BLOCK_HEADER_SIZE_BYTES).unwrap();
    assert_eq!(header.encode(), header_bytes);
}

#[test]
fn derived_changing_one_transaction_changes_the_merkle_root() {
    let block = decoded_block();
    let mut altered = block.clone();
    let altered_transaction = altered
        .transactions
        .get_mut(FIRST_SPENDING_TRANSACTION_POSITION)
        .unwrap();
    altered_transaction.lock_time ^= 1;
    let altered_root: MerkleRoot = altered.compute_merkle_root().root();
    assert_ne!(altered_root, block.header.merkle_root);
}

/// The witness root (BIP141) against rust-bitcoin, on the real block and on the same
/// block with witnesses added to every spending transaction.
#[test]
fn passing_witness_merkle_root_matches_rust_bitcoin() {
    let every_spending_transaction = 1;
    for candidate in [
        decoded_block(),
        block_with_witnesses_every(every_spending_transaction),
    ] {
        let bytes = candidate.encode(TransactionEncoding::WithWitness);
        let reference: bitcoin::Block = bitcoin::consensus::deserialize(&bytes).unwrap();
        let reference_root = reference.witness_root().unwrap().to_byte_array();
        let witness_root = candidate.compute_witness_merkle_root();
        assert_eq!(witness_root.as_hash().as_bytes(), &reference_root);
    }
}

#[test]
fn derived_identifiers_from_received_bytes_match_every_txid_of_the_block() {
    let identified = Block::decode_exact_with_identifiers(BLOCK_413567).unwrap();
    assert_eq!(*identified.block(), decoded_block());
    assert_eq!(
        identified.identifiers().len(),
        identified.block().transactions.len()
    );
    for (transaction, transaction_identifiers) in identified.transactions_with_identifiers() {
        assert_eq!(*transaction_identifiers, transaction.identifiers());
    }
}

#[test]
fn inverse_view_of_the_block_gives_back_the_owned_block_and_its_identifiers() {
    let view = BlockView::decode_exact(BLOCK_413567).unwrap();
    assert_eq!(view.to_owned_block(), decoded_block());
    let reference = reference_block();
    assert_eq!(view.transactions.len(), reference.txdata.len());
    for (transaction_view, theirs) in view.transactions.iter().zip(&reference.txdata) {
        let identifiers = transaction_view.identifiers();
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, theirs);
        assert!(is_reference_identifiers);
    }
}

/// With witnesses the txid and the wtxid differ: a view that gave the other one would be seen.
#[test]
fn derived_the_txid_of_a_view_is_that_of_its_transaction() {
    let block = block_with_witnesses_every(WITNESS_TRANSACTION_STEP);
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let view = BlockView::decode_exact(&bytes).unwrap();
    let mut witness_count = 0;
    for (transaction_view, owned) in view.transactions.iter().zip(&block.transactions) {
        assert_eq!(transaction_view.txid(), owned.txid());
        witness_count += usize::from(transaction_view.has_witness());
    }
    assert!(witness_count > 0);
}

/// The identifiers of a witness transaction must be right wherever it sits in the block,
/// not only at byte 0.
#[test]
fn passing_witness_transactions_inside_a_block_get_their_true_identifiers() {
    let block = block_with_witnesses_every(WITNESS_TRANSACTION_STEP);
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let reference: bitcoin::Block = bitcoin::consensus::deserialize(&bytes).unwrap();
    let view = BlockView::decode_exact(&bytes).unwrap();
    assert_eq!(view.transactions.len(), block.transactions.len());
    assert_eq!(view.transactions.len(), reference.txdata.len());
    let transaction_triples = view
        .transactions
        .iter()
        .zip(&block.transactions)
        .zip(&reference.txdata);
    for ((transaction_view, owned), theirs) in transaction_triples {
        let identifiers = transaction_view.identifiers();
        assert_eq!(identifiers, owned.identifiers());
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, theirs);
        assert!(is_reference_identifiers);
    }
}
