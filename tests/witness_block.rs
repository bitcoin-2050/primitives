// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A block with witnesses, built from mainnet block 413 567 by giving a witness to every other
//! spending transaction, checked against rust-bitcoin: weight and sizes, the identifiers of the
//! decoder that hashes the received bytes, and the entry that reads a block the way nodes read
//! a `block` message.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin::hashes::Hash;
use bitcoin2050_primitives::{
    Block, BlockView, ByteReader, DecodeError, DecodeErrorKind, TransactionEncoding, Witness,
};

/// Mainnet block 413 567.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

/// The block above with a witness given to every other spending transaction, so that
/// witness transactions sit at many positions, never only at byte 0.
fn witness_block() -> Block {
    let mut block = Block::decode_exact(BLOCK_413567).unwrap();
    for transaction in block.transactions.iter_mut().skip(1).step_by(2) {
        let first_input = transaction.inputs.first_mut().unwrap();
        first_input.witness = Witness::from_items([vec![0x30; 71], vec![0x02; 33]]);
    }
    block
}

fn reference_of(bytes: &[u8]) -> bitcoin::Block {
    bitcoin::consensus::deserialize(bytes).unwrap()
}

/// Size of the reference block once every witness is removed: rust-bitcoin keeps its
/// own base size private.
fn stripped_size_bytes(reference: &bitcoin::Block) -> usize {
    let mut stripped = reference.clone();
    for transaction in &mut stripped.txdata {
        for input in &mut transaction.input {
            input.witness.clear();
        }
    }
    bitcoin::consensus::serialize(&stripped).len()
}

/// Weight, base size and total size of a block with witnesses equal
/// rust-bitcoin's.
#[test]
fn passing_weight_of_a_witness_block_matches_rust_bitcoin() {
    let block = witness_block();
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let reference = reference_of(&bytes);
    assert_ne!(block.base_size_bytes(), block.total_size_bytes());
    assert_eq!(block.weight_units(), reference.weight().to_wu());
    assert_eq!(block.base_size_bytes(), stripped_size_bytes(&reference));
    assert_eq!(block.total_size_bytes(), reference.total_size());
}

/// The decoder that hashes the received bytes gives the true txid and wtxid of
/// every transaction of a witness block, wherever it sits.
#[test]
fn breaking_owned_block_with_identifiers_gives_true_witness_identifiers_everywhere() {
    let block = witness_block();
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let reference = reference_of(&bytes);
    let identified = Block::decode_exact_with_identifiers(&bytes).unwrap();
    assert_eq!(*identified.block(), block);
    assert_eq!(identified.identifiers().len(), reference.txdata.len());
    let pairs = identified
        .transactions_with_identifiers()
        .zip(&reference.txdata);
    for ((transaction, identifiers), theirs) in pairs {
        assert_eq!(*identifiers, transaction.identifiers());
        assert_eq!(
            identifiers.txid.as_hash().as_bytes(),
            &theirs.compute_txid().to_byte_array()
        );
        assert_eq!(
            identifiers.wtxid.as_hash().as_bytes(),
            &theirs.compute_wtxid().to_byte_array()
        );
    }
}

/// The same decoder refuses a byte after the block, at the block end.
#[test]
fn breaking_owned_block_with_identifiers_refuses_trailing_bytes_at_the_block_end() {
    let mut bytes = witness_block().encode(TransactionEncoding::WithWitness);
    let block_size_bytes = bytes.len();
    bytes.push(0x00);
    let expected = DecodeError {
        kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
        position_bytes: block_size_bytes,
    };
    assert_eq!(Block::decode_exact_with_identifiers(&bytes), Err(expected));
}

/// Nodes read a `block` message and a `submitblock` call without looking at what follows the
/// last transaction. `decode` reads the same way: the byte after is left unread, and the block
/// and its hash are those of the block alone.
#[test]
fn neutral_trailing_bytes_after_a_block_message_do_not_change_the_decoded_block() {
    let block = witness_block();
    let mut message = block.encode(TransactionEncoding::WithWitness);
    message.push(0x00);
    let mut owned_reader = ByteReader::new(&message);
    let owned = Block::decode(&mut owned_reader).unwrap();
    let mut view_reader = ByteReader::new(&message);
    let view = BlockView::decode(&mut view_reader).unwrap();
    assert_eq!(owned, block);
    assert_eq!(view.to_owned_block(), block);
    assert_eq!(owned.block_hash(), block.block_hash());
    assert_eq!(owned_reader.unread_byte_count(), 1);
    assert_eq!(view_reader.unread_byte_count(), 1);
}

/// The roots computed on the view, from the received bytes, equal those of
/// the owned block and rust-bitcoin's witness root.
#[test]
fn inverse_view_roots_of_a_witness_block_equal_the_owned_ones_and_rust_bitcoin() {
    let block = witness_block();
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let view = BlockView::decode_exact(&bytes).unwrap();
    let reference = reference_of(&bytes);
    assert_eq!(view.compute_merkle_root(), block.compute_merkle_root());
    let witness_root = view.compute_witness_merkle_root();
    assert_eq!(witness_root, block.compute_witness_merkle_root());
    assert_eq!(
        witness_root.as_hash().as_bytes(),
        &reference.witness_root().unwrap().to_byte_array()
    );
}

/// The header still commits to the original transactions: giving witnesses changes
/// no txid, so the Merkle root of the witness block is the header's.
#[test]
fn derived_witnesses_leave_the_merkle_root_of_the_header_unchanged() {
    let block = witness_block();
    let computed = block.compute_merkle_root();
    assert_eq!(computed.root(), block.header.merkle_root);
    assert!(!computed.is_mutated());
}

/// The paired iterator yields every transaction once, in block order, with its own
/// identifiers: a loop over it checks nothing if it yields nothing.
#[test]
fn derived_transactions_with_identifiers_pairs_every_transaction_in_order() {
    let block = witness_block();
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let identified = Block::decode_exact_with_identifiers(&bytes).unwrap();
    let pairs: Vec<_> = identified.transactions_with_identifiers().collect();
    assert_eq!(pairs.len(), block.transactions.len());
    for ((transaction, identifiers), expected_transaction) in pairs.iter().zip(&block.transactions)
    {
        assert_eq!(*transaction, expected_transaction);
        assert_eq!(**identifiers, expected_transaction.identifiers());
    }
}
