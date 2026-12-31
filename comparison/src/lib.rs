// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The same work done by this crate and by others. `tests/same_answers.rs` checks that each side gives the same answer: one
//! that did a part of the work would fail a test, not improve a number.

use std::ops::ControlFlow;

use bitcoin_slices::sha2::Digest as _;
use bitcoin_slices::{Visit, Visitor, bsl};
use bitcoin2050_primitives::{
    BlockPiece, BlockView, DecodeError, Hash256, TransactionIdentifiers, Txid, Wtxid,
    compute_merkle_root, identifiers_of_block, walk_block,
};

/// Mainnet block 965 001: 1.5 MB, most of its transactions with witnesses.
pub const BLOCK_965001: &[u8] = include_bytes!("../../tests/data/block965001.raw");
/// Mainnet block 413 567: 1 MB, from before witnesses.
pub const BLOCK_413567: &[u8] = include_bytes!("../../tests/data/block413567.raw");

/// The bytes of a hash.
pub type Digest = [u8; 32];

/// Two hashes, one after the other.
const PAIR_SIZE_BYTES: usize = 64;

/// A crate that hashes each message into the digest at the same place.
pub type HashMany = fn(&[&[u8]], &mut [Digest]);

/// `tape-sha256`.
pub const TAPE: HashMany = tape_sha256::hash_many;
/// `rotary-sha256`.
pub const ROTARY: HashMany = rotary_sha256::hash_many;

/// What there is in a block, every piece looked at.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    /// Its transactions.
    pub transactions: usize,
    /// Their inputs.
    pub inputs: usize,
    /// What their outputs hold.
    pub output_sats: u64,
    /// The bytes of every script.
    pub script_bytes: usize,
    /// The bytes of every witness item.
    pub witness_bytes: usize,
}

/// With the walk, which keeps nothing.
///
/// # Errors
///
/// When the block does not decode.
pub fn totals_with_our_walk(block: &[u8]) -> Result<Totals, DecodeError> {
    let mut totals = Totals::default();
    walk_block(block, |piece| match piece {
        BlockPiece::Header(_) => {}
        BlockPiece::Input { script_sig, .. } => {
            totals.inputs += 1;
            totals.script_bytes += script_sig.len();
        }
        BlockPiece::Output {
            value,
            script_pubkey,
            ..
        } => {
            totals.output_sats += value.0.unsigned_abs();
            totals.script_bytes += script_pubkey.len();
        }
        BlockPiece::WitnessItem { item, .. } => totals.witness_bytes += item.len(),
        BlockPiece::Transaction(_) => totals.transactions += 1,
    })?;
    Ok(totals)
}

/// With a view, which can then be read again, in any order.
///
/// # Errors
///
/// When the block does not decode.
pub fn totals_with_our_view(block: &[u8]) -> Result<Totals, DecodeError> {
    let view = BlockView::decode_exact(block)?;
    let mut totals = Totals {
        transactions: view.transactions.len(),
        ..Totals::default()
    };
    for transaction in &view.transactions {
        totals.inputs += transaction.inputs().len();
        for input in transaction.inputs() {
            totals.script_bytes += input.script_sig().len();
            for item in input.witness().items() {
                totals.witness_bytes += item.len();
            }
        }
        for output in transaction.outputs() {
            totals.output_sats += output.value().0.unsigned_abs();
            totals.script_bytes += output.script_pubkey().len();
        }
    }
    Ok(totals)
}

impl Visitor for Totals {
    fn visit_tx_in(&mut self, _place: usize, input: &bsl::TxIn) -> ControlFlow<()> {
        self.inputs += 1;
        self.script_bytes += input.script_sig().len();
        ControlFlow::Continue(())
    }

    fn visit_tx_out(&mut self, _place: usize, output: &bsl::TxOut) -> ControlFlow<()> {
        self.output_sats += output.value();
        self.script_bytes += output.script_pubkey().len();
        ControlFlow::Continue(())
    }

    fn visit_witness_element(&mut self, _place: usize, item: &[u8]) {
        self.witness_bytes += item.len();
    }

    fn visit_transaction(&mut self, _transaction: &bsl::Transaction) -> ControlFlow<()> {
        self.transactions += 1;
        ControlFlow::Continue(())
    }
}

/// With `bitcoin_slices`.
///
/// # Errors
///
/// When the block does not decode, or has bytes after it.
pub fn totals_with_slices(block: &[u8]) -> Result<Totals, bitcoin_slices::Error> {
    let mut totals = Totals::default();
    visit_whole(block, &mut totals)?;
    Ok(totals)
}

fn visit_whole(block: &[u8], visitor: &mut impl Visitor) -> Result<(), bitcoin_slices::Error> {
    let visited = bsl::Block::visit(block, visitor)?;
    if visited.remaining().is_empty() {
        return Ok(());
    }
    Err(bitcoin_slices::Error::MoreBytesNeeded)
}

/// The txid and the wtxid of every transaction, with this crate.
///
/// # Errors
///
/// When the block does not decode.
pub fn identifiers_with_ours(block: &[u8]) -> Result<Vec<TransactionIdentifiers>, DecodeError> {
    identifiers_of_block(block)
}

/// With `bitcoin_slices`, one transaction after the other: it gives the txid, and the whole bytes make the wtxid.
///
/// # Errors
///
/// When the block does not decode.
pub fn identifiers_with_slices(
    block: &[u8],
) -> Result<Vec<TransactionIdentifiers>, bitcoin_slices::Error> {
    struct Identify(Vec<TransactionIdentifiers>);
    impl Visitor for Identify {
        fn visit_transaction(&mut self, transaction: &bsl::Transaction) -> ControlFlow<()> {
            let txid: Digest = transaction.txid_sha2().into();
            let has_witness = !transaction.txid_preimage().1.is_empty();
            let wtxid = if has_witness {
                double_with_sha2(transaction.as_ref())
            } else {
                txid
            };
            self.0.push(identifiers_of(txid, wtxid));
            ControlFlow::Continue(())
        }
    }
    let mut identify = Identify(Vec::new());
    visit_whole(block, &mut identify)?;
    Ok(identify.0)
}

fn identifiers_of(txid: Digest, wtxid: Digest) -> TransactionIdentifiers {
    TransactionIdentifiers {
        txid: Txid::from_hash(Hash256::from_bytes(txid)),
        wtxid: Wtxid::from_hash(Hash256::from_bytes(wtxid)),
    }
}

fn double_with_sha2(message: &[u8]) -> Digest {
    let digest = bitcoin_slices::sha2::Sha256::digest(message);
    bitcoin_slices::sha2::Sha256::digest(digest).into()
}

/// What `bitcoin_slices` shows of the transactions of a block, for another crate to hash. Its slices cannot be kept: a transaction
/// is found again in the block from the lengths of those before it. What a txid hashes is copied when it stands in three
/// places, and only then.
struct Preimages {
    transaction_lens: Vec<usize>,
    /// The transactions that have a witness, without it, one after the other.
    stripped: Vec<u8>,
    /// Where each ends, or `None` for a transaction without witness.
    stripped_ends: Vec<Option<usize>>,
}

impl Visitor for Preimages {
    fn visit_transaction(&mut self, transaction: &bsl::Transaction) -> ControlFlow<()> {
        self.transaction_lens.push(transaction.as_ref().len());
        let (version, middle, lock_time) = transaction.txid_preimage();
        let stripped_end = (!middle.is_empty()).then(|| {
            for piece in [version, middle, lock_time] {
                self.stripped.extend_from_slice(piece);
            }
            self.stripped.len()
        });
        self.stripped_ends.push(stripped_end);
        ControlFlow::Continue(())
    }
}

/// The most that can be put together from two of the others: `bitcoin_slices` goes through the block, and `hash_many` hashes
/// every message at once.
///
/// # Errors
///
/// When the block does not decode.
pub fn identifiers_with_slices_and(
    hash_many: HashMany,
    block: &[u8],
) -> Result<Vec<TransactionIdentifiers>, bitcoin_slices::Error> {
    let mut preimages = Preimages {
        transaction_lens: Vec::new(),
        stripped: Vec::with_capacity(block.len()),
        stripped_ends: Vec::new(),
    };
    visit_whole(block, &mut preimages)?;
    let transactions = preimages
        .transaction_lens
        .iter()
        .zip(&preimages.stripped_ends);

    // The transactions are the end of the block.
    let transactions_len: usize = preimages.transaction_lens.iter().sum();
    let mut left = block
        .get(block.len() - transactions_len..)
        .unwrap_or_default();
    let mut stripped_start = 0;
    let mut txid_messages = Vec::with_capacity(2 * preimages.transaction_lens.len());
    let mut wtxid_messages = Vec::new();
    for (transaction_len, stripped_end) in transactions {
        let (whole, after) = left.split_at_checked(*transaction_len).unwrap_or_default();
        left = after;
        if let Some(end) = stripped_end {
            txid_messages.push(
                preimages
                    .stripped
                    .get(stripped_start..*end)
                    .unwrap_or_default(),
            );
            wtxid_messages.push(whole);
            stripped_start = *end;
        } else {
            txid_messages.push(whole);
        }
    }
    txid_messages.append(&mut wtxid_messages);

    let hashes = double_with(hash_many, &txid_messages);
    let (txids, wtxids) = hashes.split_at(preimages.transaction_lens.len());
    let mut next_wtxid = wtxids.iter();
    let mut identifiers = Vec::with_capacity(txids.len());
    for (txid, stripped_end) in txids.iter().zip(&preimages.stripped_ends) {
        let wtxid = stripped_end.and_then(|_end| next_wtxid.next());
        identifiers.push(identifiers_of(*txid, *wtxid.unwrap_or(txid)));
    }
    Ok(identifiers)
}

/// The double SHA-256 of every message, with this crate.
#[must_use]
pub fn double_with_ours(messages: &[&[u8]]) -> Vec<Digest> {
    let mut digests = Vec::with_capacity(messages.len());
    for hash in Hash256::double_sha256_many(messages) {
        digests.push(*hash.as_bytes());
    }
    digests
}

/// The same with another crate, which hashes the digests in a second call.
#[must_use]
pub fn double_with(hash_many: HashMany, messages: &[&[u8]]) -> Vec<Digest> {
    let mut first = vec![[0; 32]; messages.len()];
    hash_many(messages, &mut first);
    let digests: Vec<&[u8]> = first.iter().map(<[u8; 32]>::as_slice).collect();
    let mut second = vec![[0; 32]; messages.len()];
    hash_many(&digests, &mut second);
    second
}

/// The Merkle root of the txids, with this crate.
#[must_use]
pub fn merkle_root_with_ours(txids: &[Txid]) -> Digest {
    *compute_merkle_root(txids).root().as_hash().as_bytes()
}

/// Level after level with another crate, each pair a message of 64 bytes read where it stands.
#[must_use]
pub fn merkle_root_with(hash_many: HashMany, txids: &[Digest]) -> Digest {
    let mut level = txids.to_vec();
    while level.len() > 1 {
        if !level.len().is_multiple_of(2) {
            level.extend(level.last().copied());
        }
        let (pairs, _) = level.as_flattened().as_chunks::<PAIR_SIZE_BYTES>();
        let pairs: Vec<&[u8]> = pairs
            .iter()
            .map(<[u8; PAIR_SIZE_BYTES]>::as_slice)
            .collect();
        level = double_with(hash_many, &pairs);
    }
    level.first().copied().unwrap_or_default()
}

/// `count` messages of the lengths that `len_of` gives, the same each time.
#[must_use]
pub fn messages(count: usize, len_of: impl Fn(usize) -> usize) -> Vec<Vec<u8>> {
    let mut messages = Vec::with_capacity(count);
    for number in 0..count {
        messages.push(
            (0..=250)
                .cycle()
                .skip(number % 251)
                .take(len_of(number))
                .collect(),
        );
    }
    messages
}

/// The lengths of the transactions of a block, about: most of a few hundred bytes, some far longer.
#[must_use]
pub fn length_of_a_transaction(number: usize) -> usize {
    if number.is_multiple_of(50) {
        return 20_000;
    }
    150 + number * 37 % 500
}
