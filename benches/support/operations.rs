// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The operations `benches/comparison.rs` times, each written once for this crate and once
//! for the other one. `tests/measured_operations.rs` checks that both give the same result:
//! a side that stopped doing part of the work would fail a test, not improve a number.

use bitcoin::consensus::encode;
use bitcoin::hashes::Hash;
use bitcoin2050_primitives::{
    Block, DecodeError, IdentifiedBlock, Transaction, TransactionEncoding, Txid,
    compute_merkle_root,
};
use sha2::Digest;

/// Mainnet block 965 001: 1.5 MB, most of its transactions with witnesses.
pub(crate) const BLOCK_965001: &[u8] = include_bytes!("../../tests/data/block965001.raw");
/// Mainnet block 413 567: 1 MB, from before witnesses.
pub(crate) const BLOCK_413567: &[u8] = include_bytes!("../../tests/data/block413567.raw");

/// One mebibyte: long enough for the speed of the hash itself to dominate.
const MESSAGE_BYTES: usize = 1 << 20;

/// The txid and wtxid rust-bitcoin computes for one transaction.
pub(crate) type ReferenceIdentifiers = (bitcoin::Txid, bitcoin::Wtxid);

/// The message hashed.
pub(crate) fn message() -> Vec<u8> {
    (0..=255).cycle().take(MESSAGE_BYTES).collect()
}

/// Every script copied, no identifier computed.
pub(crate) fn decode_with_ours(block_bytes: &[u8]) -> Result<Block, DecodeError> {
    Block::decode_exact(block_bytes)
}

pub(crate) fn decode_with_rust_bitcoin(
    block_bytes: &[u8],
) -> Result<bitcoin::Block, encode::Error> {
    encode::deserialize(block_bytes)
}

/// Every script copied, and the txid and wtxid of every transaction.
pub(crate) fn decode_with_identifiers_with_ours(
    block_bytes: &[u8],
) -> Result<IdentifiedBlock, DecodeError> {
    Block::decode_exact_with_identifiers(block_bytes)
}

pub(crate) fn decode_with_identifiers_with_rust_bitcoin(
    block_bytes: &[u8],
) -> Result<(bitcoin::Block, Vec<ReferenceIdentifiers>), encode::Error> {
    let block: bitcoin::Block = encode::deserialize(block_bytes)?;
    let mut identifiers = Vec::with_capacity(block.txdata.len());
    for transaction in &block.txdata {
        identifiers.push((transaction.compute_txid(), transaction.compute_wtxid()));
    }
    Ok((block, identifiers))
}

/// The txids of transactions already decoded.
pub(crate) fn txids_with_ours(transactions: &[Transaction]) -> Vec<Txid> {
    transactions.iter().map(Transaction::txid).collect()
}

pub(crate) fn txids_with_rust_bitcoin(transactions: &[bitcoin::Transaction]) -> Vec<bitcoin::Txid> {
    let mut txids = Vec::with_capacity(transactions.len());
    for transaction in transactions {
        txids.push(transaction.compute_txid());
    }
    txids
}

/// The Merkle root of txids already computed.
pub(crate) fn merkle_root_with_ours(txids: &[Txid]) -> [u8; 32] {
    *compute_merkle_root(txids).root().as_hash().as_bytes()
}

pub(crate) fn merkle_root_with_rust_bitcoin(txids: &[bitcoin::Txid]) -> Option<[u8; 32]> {
    let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied())?;
    Some(root.to_byte_array())
}

pub(crate) fn encode_with_ours(block: &Block) -> Vec<u8> {
    block.encode(TransactionEncoding::WithWitness)
}

pub(crate) fn encode_with_rust_bitcoin(block: &bitcoin::Block) -> Vec<u8> {
    encode::serialize(block)
}

pub(crate) fn sha256_with_ours(message: &[u8]) -> [u8; 32] {
    bitcoin2050_primitives::Sha256::digest(message)
}

pub(crate) fn sha256_with_sha2(message: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(message).into()
}

pub(crate) fn sha256_with_ring(message: &[u8]) -> Vec<u8> {
    let digest = ring::digest::digest(&ring::digest::SHA256, message);
    digest.as_ref().to_vec()
}
