// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The proof that one item is under a Merkle root, without the others: some thirty bytes for each level of the tree.

use alloc::vec::Vec;

use crate::hash::{Hash256, MerkleRoot, Txid};
use crate::merkle::{hash_pair, parent_level};

/// The most levels of a proof: a place on 32 bits.
const MAX_LEVELS: usize = 32;

/// The hashes beside the way from an item to the root of its tree, and the place of the item.
///
/// ```
/// use bitcoin2050_primitives::{Hash256, MerkleProof, Txid, compute_merkle_root};
///
/// // Files here, transactions in a block: only their hashes are in the tree.
/// let files = ["contract", "invoice", "photo"].map(|name| Txid::from_hash(Hash256::double_sha256(name.as_bytes())));
/// let root = compute_merkle_root(&files).root();
///
/// let proof = MerkleProof::for_item(&files, 1).unwrap();
/// // Whoever has the root checks the invoice, without the contract nor the photo.
/// assert_eq!(proof.root_from(&files[1]), root);
/// assert_ne!(proof.root_from(&files[0]), root);
/// ```
///
/// Compute the hash of the item yourself, from the whole of it. For a transaction given by a stranger, decode it first:
/// 64 bytes that are no transaction can be two hashes of the tree side by side, and would seem to be in the block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    position: u32,
    siblings: Vec<Hash256>,
}

impl MerkleProof {
    /// The proof of the item at `position` of `items`, counted from 0; `None` when there is none.
    #[must_use]
    pub fn for_item(items: &[Txid], position: usize) -> Option<MerkleProof> {
        items.get(position)?;
        proof_in(&levels_under_the_root(items), u32::try_from(position).ok()?)
    }

    /// The proof of each of `items`, in their order. The tree is computed once, for all of them:
    /// [`MerkleProof::for_item`] computes it again at each call.
    #[must_use]
    pub fn for_every_item(items: &[Txid]) -> Vec<MerkleProof> {
        let levels = levels_under_the_root(items);
        let positions = (0..=u32::MAX).zip(items);
        positions
            .filter_map(|(position, _)| proof_in(&levels, position))
            .collect()
    }

    /// The proof made of a `position` and of the hashes beside its way up, the lowest first, as somebody sent them.
    /// `None` when no tree of so many levels has that position.
    #[must_use]
    pub fn from_parts(position: u32, siblings: Vec<Hash256>) -> Option<MerkleProof> {
        if siblings.len() > MAX_LEVELS {
            return None;
        }
        let place_above_the_root = u64::from(position) >> siblings.len();
        (place_above_the_root == 0).then_some(MerkleProof { position, siblings })
    }

    /// The place of the item, from 0.
    #[must_use]
    pub fn position(&self) -> u32 {
        self.position
    }

    /// The hashes beside the way up, the lowest first.
    #[must_use]
    pub fn siblings(&self) -> &[Hash256] {
        &self.siblings
    }

    /// The root that this proof gives to `item`. The item is in the tree when it is the root you trust, the one of a
    /// block header for instance; compare them.
    #[must_use]
    pub fn root_from(&self, item: &Txid) -> MerkleRoot {
        let mut hash = *item.as_hash();
        let mut place = self.position;
        for sibling in &self.siblings {
            let is_on_the_left = place.is_multiple_of(2);
            hash = if is_on_the_left {
                hash_pair(&hash, sibling)
            } else {
                hash_pair(sibling, &hash)
            };
            place /= 2;
        }
        MerkleRoot::from_hash(hash)
    }
}

/// Every level of the tree of `items` but the root, the items first.
fn levels_under_the_root(items: &[Txid]) -> Vec<Vec<Hash256>> {
    let mut levels = Vec::new();
    let mut level: Vec<Hash256> = items.iter().map(|item| *item.as_hash()).collect();
    while level.len() > 1 {
        let parents = parent_level(&level);
        levels.push(level);
        level = parents;
    }
    levels
}

/// The proof of the item at `position`, from what [`levels_under_the_root`] gives.
fn proof_in(levels: &[Vec<Hash256>], position: u32) -> Option<MerkleProof> {
    let mut place = usize::try_from(position).ok()?;
    let mut siblings = Vec::with_capacity(levels.len());
    for level in levels {
        // The last of an odd level is paired with itself.
        siblings.push(*level.get(place ^ 1).or(level.get(place))?);
        place /= 2;
    }
    MerkleProof::from_parts(position, siblings)
}
