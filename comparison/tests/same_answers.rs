// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Each side of the comparison gives the same answer as the others.

use bitcoin2050_primitives::{DecodeErrorKind, Hash256, MerkleRoot, Txid};
use bitcoin2050_primitives_comparison::{
    BLOCK_413567, BLOCK_965001, Digest, HashMany, ROTARY, TAPE, double_with, double_with_ours,
    identifiers_with_ours, identifiers_with_slices, identifiers_with_slices_and,
    length_of_a_transaction, merkle_root_with, merkle_root_with_ours, messages,
    totals_with_our_view, totals_with_our_walk, totals_with_slices,
};

const BLOCKS: [&[u8]; 2] = [BLOCK_965001, BLOCK_413567];
const OTHERS: [HashMany; 2] = [TAPE, ROTARY];

#[test]
fn passing_every_side_finds_the_same_in_both_blocks() {
    for block in BLOCKS {
        let totals = totals_with_slices(block).unwrap();
        assert_eq!(totals_with_our_walk(block), Ok(totals));
        assert_eq!(totals_with_our_view(block), Ok(totals));

        let identifiers = identifiers_with_ours(block).unwrap();
        assert_eq!(identifiers_with_slices(block).unwrap(), identifiers);
        for hash_many in OTHERS {
            assert_eq!(
                identifiers_with_slices_and(hash_many, block).unwrap(),
                identifiers
            );
        }
    }
}

#[test]
fn breaking_every_side_refuses_a_block_cut_short() {
    let cut = &BLOCK_413567[..BLOCK_413567.len() - 1];

    let ours = [
        totals_with_our_walk(cut).unwrap_err(),
        totals_with_our_view(cut).unwrap_err(),
        identifiers_with_ours(cut).unwrap_err(),
    ];
    for refusal in ours {
        assert!(
            matches!(refusal.kind, DecodeErrorKind::UnexpectedEnd { .. }),
            "{refusal}"
        );
    }
    let theirs = [
        totals_with_slices(cut).unwrap_err(),
        identifiers_with_slices(cut).unwrap_err(),
        identifiers_with_slices_and(TAPE, cut).unwrap_err(),
    ];
    for refusal in theirs {
        assert!(
            matches!(refusal, bitcoin_slices::Error::MoreBytesNeeded),
            "{refusal:?}"
        );
    }
}

#[test]
fn neutral_the_order_of_the_messages_changes_no_hash() {
    let set = messages(200, length_of_a_transaction);
    let forwards: Vec<&[u8]> = set.iter().map(Vec::as_slice).collect();
    let backwards: Vec<&[u8]> = forwards.iter().rev().copied().collect();
    for hash_many in OTHERS {
        let mut hashes = double_with(hash_many, &backwards);
        hashes.reverse();
        assert_eq!(hashes, double_with_ours(&forwards));
    }
}

/// The root that every side computes is the one that the header of the block gives.
#[test]
fn inverse_the_root_of_the_txids_is_that_of_the_header() {
    const ROOT_IN_THE_HEADER: std::ops::Range<usize> = 36..68;
    for block in BLOCKS {
        let identifiers = identifiers_with_ours(block).unwrap();
        let txids: Vec<Txid> = identifiers.iter().map(|both| both.txid).collect();
        let txid_bytes: Vec<Digest> = txids
            .iter()
            .map(|txid| *txid.as_hash().as_bytes())
            .collect();

        assert_eq!(merkle_root_with_ours(&txids), block[ROOT_IN_THE_HEADER]);
        for hash_many in OTHERS {
            assert_eq!(
                merkle_root_with(hash_many, &txid_bytes),
                block[ROOT_IN_THE_HEADER]
            );
        }
    }
}

#[test]
fn derived_no_txid_has_the_same_root_on_every_side() {
    let zero = *MerkleRoot::default().as_hash();
    assert_eq!(zero, Hash256::ZERO);
    assert_eq!(merkle_root_with_ours(&[]), *zero.as_bytes());
    for hash_many in OTHERS {
        assert_eq!(merkle_root_with(hash_many, &[]), *zero.as_bytes());
    }
}
