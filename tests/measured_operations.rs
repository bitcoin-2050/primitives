// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The two sides of each line of `benches/comparison.rs` give the same result.

#[path = "../benches/support/operations.rs"]
mod operations;

use bitcoin::hashes::Hash;
use operations::{BLOCK_413567, BLOCK_965001};

const BLOCKS: [&[u8]; 2] = [BLOCK_965001, BLOCK_413567];

/// The measured block is the one of mainnet, and holds transactions of both kinds.
#[test]
fn passing_block_965001_is_the_block_of_mainnet() {
    let ours = operations::decode_with_ours(BLOCK_965001).unwrap();
    let theirs = operations::decode_with_rust_bitcoin(BLOCK_965001).unwrap();

    let ours_with_witness = ours
        .transactions
        .iter()
        .filter(|transaction| transaction.has_witness());
    let theirs_with_witness = theirs.txdata.iter().filter(|transaction| {
        transaction
            .input
            .iter()
            .any(|input| !input.witness.is_empty())
    });

    assert_eq!(
        ours.header.block_hash().to_string(),
        "000000000000000000015aaf7bd406c54e2f09b97941e8ed7fc41a48a26f52a1"
    );
    assert_eq!(ours.transactions.len(), 4_800);
    assert_eq!(ours_with_witness.count(), 3_896);
    assert_eq!(theirs_with_witness.count(), 3_896);
}

#[test]
fn derived_measured_decodings_give_the_same_block() {
    for bytes in BLOCKS {
        let ours = operations::decode_with_ours(bytes).unwrap();
        let theirs = operations::decode_with_rust_bitcoin(bytes).unwrap();

        assert_eq!(ours.transactions.len(), theirs.txdata.len());
        assert_eq!(operations::encode_with_ours(&ours), bytes);
        assert_eq!(operations::encode_with_rust_bitcoin(&theirs), bytes);
    }
}

#[test]
fn derived_measured_decodings_with_identifiers_give_the_same_identifiers() {
    for bytes in BLOCKS {
        let ours = operations::decode_with_identifiers_with_ours(bytes).unwrap();
        let (block, theirs) = operations::decode_with_identifiers_with_rust_bitcoin(bytes).unwrap();

        assert_eq!(block.txdata.len(), theirs.len());
        assert_eq!(ours.identifiers().len(), theirs.len());
        for (identifiers, (txid, wtxid)) in ours.identifiers().iter().zip(&theirs) {
            let our_wtxid = *identifiers.wtxid.as_hash().as_bytes();
            assert_eq!(*identifiers.txid.as_hash().as_bytes(), txid.to_byte_array());
            assert_eq!(our_wtxid, wtxid.to_byte_array());
        }
    }
}

#[test]
fn derived_measured_txids_and_merkle_roots_are_the_same() {
    for bytes in BLOCKS {
        let ours = operations::decode_with_ours(bytes).unwrap();
        let theirs = operations::decode_with_rust_bitcoin(bytes).unwrap();

        let our_txids = operations::txids_with_ours(&ours.transactions);
        let their_txids = operations::txids_with_rust_bitcoin(&theirs.txdata);
        let our_root = operations::merkle_root_with_ours(&our_txids);
        let their_root = operations::merkle_root_with_rust_bitcoin(&their_txids).unwrap();

        assert_eq!(our_txids.len(), their_txids.len());
        for (our_txid, their_txid) in our_txids.iter().zip(&their_txids) {
            assert_eq!(*our_txid.as_hash().as_bytes(), their_txid.to_byte_array());
        }
        assert_eq!(our_root, their_root);
        assert_eq!(our_root, *ours.header.merkle_root.as_hash().as_bytes());
    }
}

#[test]
fn derived_measured_hashes_are_the_same() {
    let message = operations::message();
    let ours = operations::sha256_with_ours(&message);

    assert_eq!(ours, operations::sha256_with_sha2(&message));
    assert_eq!(ours, *operations::sha256_with_ring(&message));
}
