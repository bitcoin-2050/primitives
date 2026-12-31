// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Whether a block holds the transactions and the witnesses that it says.
//!
//! The header holds the root of the transactions without their witnesses, which is where the signatures of segwit are. An
//! output of the coinbase commits to the witnesses (BIP141). Whoever compares the first root alone takes a block with a
//! damaged signature for a whole one.

use alloc::vec::Vec;

use crate::block::{Block, BlockView};
use crate::hash::{Hash256, MerkleRoot, WitnessMerkleRoot};
use crate::merkle::{ComputedMerkleRoot, compute_merkle_root, compute_witness_merkle_root};
use crate::transaction::{Transaction, TransactionEncoding};
use crate::view::{OutputView, TransactionView};

/// What starts the script of the output that commits to the witnesses: `OP_RETURN`, a push of 36 bytes, and the four
/// that name it (BIP141).
const COMMITMENT_HEADER: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
/// The bytes of a hash, that of the commitment, and of the value that the coinbase hides in its own witness.
const HASH_SIZE_BYTES: usize = 32;
/// What the tree of the transactions hashes at each of its nodes: two hashes. A transaction of that size may be one of
/// these nodes ("Weaknesses in Bitcoin's Merkle Root Construction", section 3.1).
const TREE_NODE_SIZE_BYTES: usize = 2 * HASH_SIZE_BYTES;

/// Whether what a block holds is what it commits to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockIntegrity {
    /// The transactions are those of its header, and the witnesses those that its coinbase commits to.
    Whole,
    /// The transactions are those of its header. The coinbase commits to witnesses, and the block has none: they were
    /// taken out, as in the blocks given to those who do not know segwit. A few miners of the main network wrote such
    /// blocks before segwit began, at block 481,824.
    WithoutItsWitnesses,
    /// The transactions are not those of its header, or some are repeated under the same root (CVE-2012-2459), or what
    /// stands in their place is made of the hashes of its tree: the block does not start with a coinbase, and holds a
    /// transaction of 64 bytes.
    OtherTransactions,
    /// The transactions are those of its header, and the witnesses are not those that its coinbase commits to.
    OtherWitnesses,
}

/// What the coinbase says of the witnesses, and what it hides in its own.
struct Coinbase<'block> {
    commitment: Option<Hash256>,
    /// The only item of its witness, when it is one of 32 bytes.
    reserved_value: Option<&'block [u8]>,
}

impl Block {
    /// Whether this block holds the transactions and the witnesses that it says.
    ///
    /// The header is the one thing believed here: compare [`Block::block_hash`] with the hash you want. Whether the block
    /// is valid is another question, that of `bitcoin2050-validation`.
    #[must_use]
    pub fn integrity(&self) -> BlockIntegrity {
        let Some(first) = self.transactions.first() else {
            return BlockIntegrity::OtherTransactions;
        };
        let scripts = first.outputs.iter().map(|output| &output.script_pubkey[..]);
        let witness = first
            .inputs
            .first()
            .and_then(|input| input.witness.only_item());
        let coinbase = Coinbase::new(scripts, witness);

        let mut txids = Vec::with_capacity(self.transactions.len());
        let mut wtxids = Vec::with_capacity(self.transactions.len());
        for transaction in &self.transactions {
            let identifiers = transaction.identifiers();
            txids.push(identifiers.txid);
            wtxids.push(identifiers.wtxid);
        }
        if !is_the_root_of_the_header(compute_merkle_root(&txids), &self.header.merkle_root)
            || may_be_made_of_the_tree(first, self.transactions.iter().map(size_without_witnesses))
        {
            return BlockIntegrity::OtherTransactions;
        }
        let has_any_witness = self.transactions.iter().any(Transaction::has_witness);
        coinbase.judge(has_any_witness, compute_witness_merkle_root(&wtxids))
    }
}

impl BlockView<'_> {
    /// [`Block::integrity`], without copying the block.
    #[must_use]
    pub fn integrity(&self) -> BlockIntegrity {
        let Some(first) = self.transactions.first() else {
            return BlockIntegrity::OtherTransactions;
        };
        let scripts = first.outputs().iter().map(OutputView::script_pubkey);
        let mut items = first.inputs().first().map(|input| input.witness().items());
        let first_item = items.as_mut().and_then(Iterator::next);
        let has_another = items.as_mut().and_then(Iterator::next).is_some();
        let coinbase = Coinbase::new(scripts, first_item.filter(|_| !has_another));

        let identifiers = self.transaction_identifiers();
        let txids: Vec<_> = identifiers.iter().map(|each| each.txid).collect();
        let sizes_bytes = self
            .transactions
            .iter()
            .map(|transaction| size_without_witnesses(&transaction.to_owned_transaction()));
        if !is_the_root_of_the_header(compute_merkle_root(&txids), &self.header.merkle_root)
            || may_be_made_of_the_tree(&first.to_owned_transaction(), sizes_bytes)
        {
            return BlockIntegrity::OtherTransactions;
        }
        let wtxids: Vec<_> = identifiers.iter().map(|each| each.wtxid).collect();
        let has_any_witness = self.transactions.iter().any(TransactionView::has_witness);
        coinbase.judge(has_any_witness, compute_witness_merkle_root(&wtxids))
    }
}

fn is_the_root_of_the_header(computed: ComputedMerkleRoot, of_the_header: &MerkleRoot) -> bool {
    computed.root() == *of_the_header && !computed.is_mutated()
}

/// Whether the transactions, whose sizes are `sizes_bytes`, may be nodes of the tree instead of its leaves. Behind a
/// coinbase they cannot: nobody finds a hash that starts as a coinbase does. The sizes are read for no other block.
fn may_be_made_of_the_tree(
    first: &Transaction,
    mut sizes_bytes: impl Iterator<Item = usize>,
) -> bool {
    !first.is_coinbase() && sizes_bytes.any(|size_bytes| size_bytes == TREE_NODE_SIZE_BYTES)
}

fn size_without_witnesses(transaction: &Transaction) -> usize {
    transaction.encoded_size_bytes(TransactionEncoding::WithoutWitness)
}

impl<'block> Coinbase<'block> {
    /// `scripts` are those of its outputs, `witness` the only item of its witness.
    fn new(
        scripts: impl Iterator<Item = &'block [u8]>,
        witness: Option<&'block [u8]>,
    ) -> Coinbase<'block> {
        Coinbase {
            // When several outputs look like a commitment, the last one is it.
            commitment: scripts.filter_map(committed_hash).last(),
            reserved_value: witness.filter(|item| item.len() == HASH_SIZE_BYTES),
        }
    }

    fn judge(&self, has_any_witness: bool, witness_root: WitnessMerkleRoot) -> BlockIntegrity {
        match (self.commitment, self.reserved_value) {
            (None, _) if has_any_witness => BlockIntegrity::OtherWitnesses,
            (None, _) => BlockIntegrity::Whole,
            (Some(_), _) if !has_any_witness => BlockIntegrity::WithoutItsWitnesses,
            (Some(commitment), Some(reserved_value)) => {
                let committed = [&witness_root.as_hash().as_bytes()[..], reserved_value].concat();
                if Hash256::double_sha256(&committed) == commitment {
                    BlockIntegrity::Whole
                } else {
                    BlockIntegrity::OtherWitnesses
                }
            }
            (Some(_), None) => BlockIntegrity::OtherWitnesses,
        }
    }
}

/// The hash that `script` commits to, when it is such an output; what follows it is for rules to come.
fn committed_hash(script: &[u8]) -> Option<Hash256> {
    let after_the_header = script.strip_prefix(&COMMITMENT_HEADER)?;
    let (hash, _) = after_the_header.split_first_chunk::<HASH_SIZE_BYTES>()?;
    Some(Hash256::from_bytes(*hash))
}
