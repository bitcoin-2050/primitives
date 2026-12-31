// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Merkle roots of transaction identifiers, built the way Bitcoin builds them.
//!
//! Bitcoin pairs the last node of an odd level with itself. Two different transaction
//! lists can therefore share a root (CVE-2012-2459): the computation reports such a
//! "mutation" so that the caller can refuse the block without marking it invalid forever.
//!
//! Only that flag is provided here. A node also treats as mutated a block without coinbase
//! holding a 64-byte transaction, and a block whose witness commitment does not match: those
//! checks belong to the caller.

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

use crate::hash::many::LaneEngine;
use crate::hash::{Hash256, MerkleRoot, Txid, WitnessMerkleRoot, Wtxid};

/// A computed root, and whether two identical siblings were seen on the way up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputedMerkleRoot {
    root: MerkleRoot,
    is_mutated: bool,
}

impl ComputedMerkleRoot {
    /// The root of the tree.
    #[must_use]
    pub fn root(&self) -> MerkleRoot {
        self.root
    }

    /// True when a real pair of siblings (not the duplicated last node of an odd level)
    /// holds two equal hashes, at any level: another list of transactions has the same
    /// root (CVE-2012-2459).
    #[must_use]
    pub fn is_mutated(&self) -> bool {
        self.is_mutated
    }
}

/// Root of the Merkle tree over the txids of a block, in block order. An empty list gives the
/// zero hash.
///
/// It serves for any other list, the files of an archive for example: `Txid::from_hash` takes the hash of anything.
#[must_use]
pub fn compute_merkle_root(txids: &[Txid]) -> ComputedMerkleRoot {
    let mut leaves = Vec::with_capacity(txids.len());
    for txid in txids {
        leaves.push(*txid.as_hash());
    }
    merkle_root_of_leaves(leaves)
}

/// Root of the witness tree (BIP141) over the wtxids of a block, in block order: the first
/// transaction's wtxid (the coinbase's in a valid block) is replaced by zero, whatever that
/// transaction is. An empty list gives the zero hash.
#[must_use]
pub fn compute_witness_merkle_root(wtxids: &[Wtxid]) -> WitnessMerkleRoot {
    let mut leaves = Vec::with_capacity(wtxids.len());
    for (position, wtxid) in wtxids.iter().enumerate() {
        let is_first_transaction = position == 0;
        if is_first_transaction {
            leaves.push(Hash256::ZERO);
        } else {
            leaves.push(*wtxid.as_hash());
        }
    }
    let computed = merkle_root_of_leaves(leaves);
    WitnessMerkleRoot::from_hash(*computed.root.as_hash())
}

/// Hashes level after level up to the root, watching every level for identical
/// siblings.
fn merkle_root_of_leaves(leaves: Vec<Hash256>) -> ComputedMerkleRoot {
    let mut level = leaves;
    let mut is_mutated = false;
    while level.len() > 1 {
        if has_identical_siblings(&level) {
            is_mutated = true;
        }
        level = parent_level(&level);
    }
    let root_hash = level.first().copied().unwrap_or(Hash256::ZERO);
    ComputedMerkleRoot {
        root: MerkleRoot::from_hash(root_hash),
        is_mutated,
    }
}

/// True when a real pair (not the duplicated last node) holds two equal hashes.
fn has_identical_siblings(level: &[Hash256]) -> bool {
    let (pairs, _) = level.as_chunks::<2>();
    pairs.iter().any(|[left, right]| left == right)
}

/// Hashes each pair, several at once where the processor gains from it; the last node of an odd level is paired with
/// itself.
pub(crate) fn parent_level(level: &[Hash256]) -> Vec<Hash256> {
    if let Some(engine) = LaneEngine::if_faster() {
        return engine.hash_level(level);
    }
    parents_one_by_one(level)
}

fn parents_one_by_one(level: &[Hash256]) -> Vec<Hash256> {
    let (pairs, odd_last) = level.as_chunks::<2>();
    let mut parents = Vec::with_capacity(level.len().div_ceil(2));
    for [left, right] in pairs {
        parents.push(hash_pair(left, right));
    }
    for last in odd_last {
        parents.push(hash_pair(last, last));
    }
    parents
}

/// Double SHA-256 of the two hashes written one after the other.
pub(crate) fn hash_pair(left: &Hash256, right: &Hash256) -> Hash256 {
    Hash256::double_sha256(&Hash256::joined(&[*left, *right]))
}

#[cfg(test)]
mod tests {
    use super::{compute_merkle_root, compute_witness_merkle_root, hash_pair};
    use crate::hash::many::reference_lanes::{engines, parents_by};
    use crate::hash::{Hash256, Txid, Wtxid};

    fn leaf(byte: u8) -> Txid {
        Txid::from_hash(Hash256::from_bytes([byte; 32]))
    }

    fn leaves(bytes: &[u8]) -> Vec<Txid> {
        bytes.iter().copied().map(leaf).collect()
    }

    fn wtxid(byte: u8) -> Wtxid {
        Wtxid::from_hash(Hash256::from_bytes([byte; 32]))
    }

    /// Several pairs at a time or one pair after the other, a level has the same parents.
    #[test]
    fn inverse_parents_hashed_together_are_those_of_each_pair() {
        for leaf_count in 1..=70_u8 {
            let level: Vec<Hash256> = (0..leaf_count).map(|byte| *leaf(byte).as_hash()).collect();
            let parent_of = |pair: &[Hash256]| hash_pair(&pair[0], pair.last().unwrap());
            let alone: Vec<Hash256> = level.chunks(2).map(parent_of).collect();

            for engine in engines() {
                let together = parents_by(engine, &level);

                assert_eq!(together, alone, "{leaf_count} leaves, {engine:?}");
            }
        }
    }

    /// The root by its definition, one pair at a time, for each count of leaves up to 40: pairs of
    /// pairs, a pair alone, and an odd leaf come at every level.
    #[test]
    fn derived_the_root_is_the_same_as_pair_by_pair() {
        for leaf_count in 1..=40_u8 {
            let txids: Vec<Txid> = (0..leaf_count).map(leaf).collect();
            let mut level: Vec<Hash256> = txids.iter().map(|txid| *txid.as_hash()).collect();
            while level.len() > 1 {
                let parent_of = |pair: &[Hash256]| hash_pair(&pair[0], pair.last().unwrap());
                level = level.chunks(2).map(parent_of).collect();
            }
            let computed = compute_merkle_root(&txids);
            assert_eq!(*computed.root().as_hash(), level[0], "{leaf_count} leaves");
        }
    }

    #[test]
    fn passing_two_leaves_give_the_hash_of_their_pair() {
        let computation = compute_merkle_root(&leaves(&[1, 2]));
        let expected = hash_pair(leaf(1).as_hash(), leaf(2).as_hash());
        assert_eq!(*computation.root().as_hash(), expected);
        assert!(!computation.is_mutated());
    }

    #[test]
    fn breaking_duplicated_last_leaf_keeps_the_root_but_is_reported() {
        let honest = compute_merkle_root(&leaves(&[1, 2, 3]));
        let mutated = compute_merkle_root(&leaves(&[1, 2, 3, 3]));
        assert_eq!(honest.root(), mutated.root());
        assert!(!honest.is_mutated());
        assert!(mutated.is_mutated());
    }

    /// CVE-2012-2459 one level up. Six leaves duplicate their last
    /// pair on level 1; the list with that pair repeated has the same root, and the
    /// identical siblings it creates are seen on level 1, not on the leaves.
    #[test]
    fn breaking_duplicated_subtree_keeps_the_root_and_is_reported_as_mutated() {
        let honest = compute_merkle_root(&leaves(&[1, 2, 3, 4, 5, 6]));
        let mutated = compute_merkle_root(&leaves(&[1, 2, 3, 4, 5, 6, 5, 6]));
        assert_eq!(honest.root(), mutated.root());
        assert!(!honest.is_mutated());
        assert!(mutated.is_mutated());
    }

    /// The whole list repeated: its two halves meet just under the root, and nowhere lower are two siblings the same. The
    /// root is that of no shorter list, and the repetition is told all the same: every node says so of such a block.
    #[test]
    fn breaking_a_list_given_twice_is_reported_where_its_halves_meet() {
        for half in [&[1, 2][..], &[1, 2, 3, 4], &[1, 2, 3, 4, 5, 6, 7, 8]] {
            let twice = [half, half].concat();

            assert!(!compute_merkle_root(&leaves(half)).is_mutated());
            assert!(
                compute_merkle_root(&leaves(&twice)).is_mutated(),
                "{twice:?}"
            );
        }
    }

    /// The same with ten leaves, where the pair repeated is the third of its level.
    #[test]
    fn breaking_duplicated_inner_pair_keeps_the_root_and_is_reported() {
        let honest = compute_merkle_root(&leaves(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]));
        let mutated = compute_merkle_root(&leaves(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 9, 10]));
        assert_eq!(honest.root(), mutated.root());
        assert!(mutated.is_mutated());
    }

    /// Identical siblings anywhere, even when the root differs from every honest one, are
    /// reported.
    #[test]
    fn breaking_identical_non_final_pair_is_reported_as_mutated() {
        assert!(compute_merkle_root(&leaves(&[1, 1, 2])).is_mutated());
        assert!(compute_merkle_root(&leaves(&[1, 1, 2, 3])).is_mutated());
    }

    #[test]
    fn neutral_single_leaf_is_its_own_root() {
        let computation = compute_merkle_root(&leaves(&[7]));
        assert_eq!(*computation.root().as_hash(), *leaf(7).as_hash());
        assert!(!computation.is_mutated());
    }

    /// An odd inner level duplicates its last node without any mutation.
    #[test]
    fn neutral_odd_inner_level_is_not_reported_as_mutated() {
        let computation = compute_merkle_root(&leaves(&[1, 2, 3, 4, 5]));
        assert!(!computation.is_mutated());
    }

    #[test]
    fn inverse_swapping_two_leaves_changes_the_root() {
        let forward = compute_merkle_root(&leaves(&[1, 2]));
        let backward = compute_merkle_root(&leaves(&[2, 1]));
        assert_ne!(forward.root(), backward.root());
    }

    #[test]
    fn derived_empty_list_gives_the_zero_hash() {
        let computation = compute_merkle_root(&[]);
        assert_eq!(*computation.root().as_hash(), Hash256::ZERO);
    }

    /// No transaction gives the zero hash.
    #[test]
    fn derived_witness_root_of_no_transaction_is_the_zero_hash() {
        assert_eq!(*compute_witness_merkle_root(&[]).as_hash(), Hash256::ZERO);
    }

    /// The coinbase alone counts as zero, not as its wtxid.
    #[test]
    fn derived_witness_root_of_a_lone_coinbase_is_the_zero_hash() {
        assert_eq!(
            *compute_witness_merkle_root(&[wtxid(9)]).as_hash(),
            Hash256::ZERO
        );
    }

    /// The first leaf is replaced by zero whatever the first transaction is.
    #[test]
    fn derived_witness_root_replaces_the_first_leaf_by_zero() {
        let witness_root = compute_witness_merkle_root(&[wtxid(9), wtxid(2)]);
        let expected = hash_pair(&Hash256::ZERO, wtxid(2).as_hash());
        assert_eq!(*witness_root.as_hash(), expected);
    }
}
