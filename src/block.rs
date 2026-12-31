// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Block headers and blocks: decoding, encoding, hash, Merkle roots, size and weight.
//!
//! Which entry reads what:
//!
//! - `decode` (from a reader) reads one block and leaves what follows unread. Nodes read the
//!   `block` message of a peer and the `submitblock` call of a miner this way, and ignore any
//!   byte after the last transaction: `decode` is the entry for these paths.
//! - `decode_exact` also refuses bytes after the block. It is stricter than nodes on those two
//!   paths, on purpose: it serves tests, fuzzing and stored blocks whose size is known, where a
//!   trailing byte reveals a fault.

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

use crate::constants::{BLOCK_HEADER_SIZE_BYTES, WITNESS_SCALE_FACTOR};
use crate::decoder::{IdentifierBatch, identifiers_of, txids_of, wtxids_of};
use crate::encode::{ByteSink, length_size_bytes, write_length};
use crate::hash::{BlockHash, Hash256, MerkleRoot, Txid, WitnessMerkleRoot, Wtxid};
use crate::merkle::{ComputedMerkleRoot, compute_merkle_root, compute_witness_merkle_root};
use crate::reader::{ByteReader, DecodeError, ListElement, decode_whole};
use crate::transaction::{Transaction, TransactionEncoding, TransactionIdentifiers};
use crate::view::TransactionView;

/// The 80-byte block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    /// Block version, signed; its high bits signal soft forks (BIP9).
    pub version: i32,
    /// Hash of the previous block's header.
    pub previous_block_hash: BlockHash,
    /// Root of the Merkle tree of the block's txids.
    pub merkle_root: MerkleRoot,
    /// Unix time in seconds, as claimed by the miner.
    pub time: u32,
    /// Compact encoding of the proof-of-work target ("nBits").
    pub bits: u32,
    /// Value the miner varies to meet the target.
    pub nonce: u32,
}

impl BlockHeader {
    /// Decodes the 80 header bytes.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<BlockHeader, DecodeError> {
        let version = reader.read_i32_le()?;
        let previous_block_hash_bytes = reader.read_array()?;
        let merkle_root_bytes = reader.read_array()?;
        let time = reader.read_u32_le()?;
        let bits = reader.read_u32_le()?;
        let nonce = reader.read_u32_le()?;
        Ok(BlockHeader {
            version,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(
                previous_block_hash_bytes,
            )),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(merkle_root_bytes)),
            time,
            bits,
            nonce,
        })
    }

    /// Decodes a header that must use every byte of `bytes`: 80 of them.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position;
    /// [`DecodeErrorKind::TrailingBytes`](crate::DecodeErrorKind::TrailingBytes) if bytes remain.
    pub fn decode_exact(bytes: &[u8]) -> Result<BlockHeader, DecodeError> {
        decode_whole(bytes, BlockHeader::decode)
    }

    /// Writes the 80 header bytes into `sink`: a buffer, a hasher or a counter.
    pub fn encode_into(&self, sink: &mut impl ByteSink) {
        sink.write_bytes(&self.version.to_le_bytes());
        sink.write_bytes(self.previous_block_hash.as_hash().as_bytes());
        sink.write_bytes(self.merkle_root.as_hash().as_bytes());
        sink.write_bytes(&self.time.to_le_bytes());
        sink.write_bytes(&self.bits.to_le_bytes());
        sink.write_bytes(&self.nonce.to_le_bytes());
    }

    /// The 80 header bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(BLOCK_HEADER_SIZE_BYTES);
        self.encode_into(&mut encoded);
        encoded
    }

    /// Double SHA-256 of the header, laid out on the stack: its two blocks are compressed in one call.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        let mut on_the_stack = HeaderBytes::default();
        self.encode_into(&mut on_the_stack);
        BlockHash::from_hash(Hash256::double_sha256_in_two_blocks(&on_the_stack.bytes))
    }
}

/// The 80 bytes of a header, written one field after the other.
struct HeaderBytes {
    bytes: [u8; BLOCK_HEADER_SIZE_BYTES],
    written_bytes: usize,
}

impl Default for HeaderBytes {
    fn default() -> Self {
        HeaderBytes {
            bytes: [0; BLOCK_HEADER_SIZE_BYTES],
            written_bytes: 0,
        }
    }
}

impl ByteSink for HeaderBytes {
    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        let end = self.written_bytes.saturating_add(bytes.len());
        // The fields of a header are 80 bytes together: each has its place.
        if let Some(place) = self.bytes.get_mut(self.written_bytes..end) {
            place.copy_from_slice(bytes);
            self.written_bytes = end;
        }
    }
}

/// The block decoding with the identifiers of each transaction beside it. The two lists are filled together: a list of
/// pairs, taken apart afterwards, would take as much memory again.
fn decode_identified_block(reader: &mut ByteReader<'_>) -> Result<IdentifiedBlock, DecodeError> {
    const ELEMENT: ListElement = ListElement::TRANSACTION;
    let header = BlockHeader::decode(reader)?;
    let announced_count = reader.read_size_or_count()?;
    let capacity = reader.reserved_capacity(announced_count, ELEMENT);
    let mut transactions = Vec::with_capacity(capacity);
    let mut identifiers = Vec::with_capacity(capacity);
    let mut batch = IdentifierBatch::new();
    for left_count in (1..=announced_count).rev() {
        reader.make_room(&mut transactions, left_count, ELEMENT);
        let (transaction, received) = Transaction::decode_with_received_bytes(reader)?;
        transactions.push(transaction);
        batch.push(received);
        if batch.is_full() || left_count == 1 {
            identifiers.reserve_exact(transactions.capacity().saturating_sub(identifiers.len()));
            batch.hash_into(&mut identifiers);
        }
    }
    let block = Block {
        header,
        transactions,
    };
    Ok(IdentifiedBlock { block, identifiers })
}

/// A block decoded in place: its transactions borrow the received bytes (see
/// [`TransactionView`]). It copies no script and hashes identifiers from the received
/// bytes. For its weight, take the owned block: [`Self::to_identified_block`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockView<'input> {
    /// The block header.
    pub header: BlockHeader,
    /// The transactions, in block order.
    pub transactions: Vec<TransactionView<'input>>,
}

impl<'input> BlockView<'input> {
    /// Decodes one block from the reader, leaving what follows unread: what nodes do with a
    /// `block` message and a `submitblock` call (see the module documentation).
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode(reader: &mut ByteReader<'input>) -> Result<BlockView<'input>, DecodeError> {
        Ok(BlockView {
            header: BlockHeader::decode(reader)?,
            transactions: TransactionView::decode_those_of_a_block(reader)?,
        })
    }

    /// Decodes a block that must use every byte of `bytes`: stricter than what nodes do with a
    /// `block` message (see the module documentation).
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position;
    /// [`DecodeErrorKind::TrailingBytes`](crate::DecodeErrorKind::TrailingBytes) if
    /// bytes remain.
    pub fn decode_exact(bytes: &'input [u8]) -> Result<BlockView<'input>, DecodeError> {
        decode_whole(bytes, BlockView::decode)
    }

    /// A block owning copies of everything the view borrows.
    #[must_use]
    pub fn to_owned_block(&self) -> Block {
        let transactions = self
            .transactions
            .iter()
            .map(TransactionView::to_owned_transaction)
            .collect();
        Block {
            header: self.header,
            transactions,
        }
    }

    /// An owned copy of the block, with the txid and wtxid of each transaction hashed from the
    /// received bytes: what [`Block::decode_exact_with_identifiers`] gives, from the view
    /// already decoded, so that the bytes are not decoded a second time. A node can then check
    /// a block in place and hand an owned copy to its validation, having decoded it once.
    #[must_use]
    pub fn to_identified_block(&self) -> IdentifiedBlock {
        IdentifiedBlock {
            block: self.to_owned_block(),
            identifiers: self.transaction_identifiers(),
        }
    }

    /// Double SHA-256 of the header.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// Txid and wtxid of every transaction, in block order, hashed from the received bytes.
    #[must_use]
    pub fn transaction_identifiers(&self) -> Vec<TransactionIdentifiers> {
        identifiers_of(&self.transactions)
    }

    /// Txid of every transaction, in block order, hashed from the received bytes. For the wtxids too, ask once for the two,
    /// with [`transaction_identifiers`](BlockView::transaction_identifiers).
    #[must_use]
    pub fn txids(&self) -> Vec<Txid> {
        txids_of(&self.transactions)
    }

    /// Merkle root recomputed from the txids of the received bytes, with mutation
    /// detection.
    #[must_use]
    pub fn compute_merkle_root(&self) -> ComputedMerkleRoot {
        compute_merkle_root(&txids_of(&self.transactions))
    }

    /// Witness Merkle root (BIP141) from the wtxids of the received bytes.
    #[must_use]
    pub fn compute_witness_merkle_root(&self) -> WitnessMerkleRoot {
        compute_witness_merkle_root(&wtxids_of(&self.transactions))
    }
}

/// A block: header and transactions, as decoded. No consensus rule has been checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// The block header.
    pub header: BlockHeader,
    /// The transactions, in block order.
    pub transactions: Vec<Transaction>,
}

/// A block decoded with the txid and wtxid of each transaction, hashed from the received
/// bytes. The fields are private, so the identifiers stay in the order and number of the
/// transactions they belong to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentifiedBlock {
    block: Block,
    identifiers: Vec<TransactionIdentifiers>,
}

impl IdentifiedBlock {
    /// The decoded block.
    #[must_use]
    pub fn block(&self) -> &Block {
        &self.block
    }

    /// The identifiers of the transactions, in block order.
    #[must_use]
    pub fn identifiers(&self) -> &[TransactionIdentifiers] {
        &self.identifiers
    }

    /// Each transaction with its identifiers, in block order.
    pub fn transactions_with_identifiers(
        &self,
    ) -> impl Iterator<Item = (&Transaction, &TransactionIdentifiers)> {
        self.block.transactions.iter().zip(&self.identifiers)
    }

    /// The block alone, once the identifiers are no longer needed.
    #[must_use]
    pub fn into_block(self) -> Block {
        self.block
    }

    /// `block` with `identifiers` computed earlier from the same received bytes, so that they
    /// are hashed once: the caller answers for them being the block's own. `None` when their
    /// number is not the number of transactions, which no block's own can be.
    #[must_use]
    pub fn from_parts(
        block: Block,
        identifiers: Vec<TransactionIdentifiers>,
    ) -> Option<IdentifiedBlock> {
        if identifiers.len() != block.transactions.len() {
            return None;
        }
        Some(IdentifiedBlock { block, identifiers })
    }

    /// The block of `header` and of each transaction with its identifiers computed earlier from
    /// its own bytes, as [`IdentifiedBlock::from_parts`] takes them, paired so that their
    /// numbers cannot differ: the caller answers for them being each transaction's own. It
    /// rebuilds a compact block (BIP152) from transactions decoded and hashed when they
    /// arrived, as a node does with those of its mempool.
    #[must_use]
    pub fn from_identified_transactions(
        header: BlockHeader,
        identified_transactions: Vec<(Transaction, TransactionIdentifiers)>,
    ) -> IdentifiedBlock {
        let mut transactions = Vec::with_capacity(identified_transactions.len());
        let mut identifiers = Vec::with_capacity(identified_transactions.len());
        for (transaction, transaction_identifiers) in identified_transactions {
            transactions.push(transaction);
            identifiers.push(transaction_identifiers);
        }
        let block = Block {
            header,
            transactions,
        };
        IdentifiedBlock { block, identifiers }
    }
}

impl Block {
    /// Decodes one block from the reader, leaving what follows unread: what nodes do with a
    /// `block` message and a `submitblock` call (see the module documentation).
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Block, DecodeError> {
        Ok(Block {
            header: BlockHeader::decode(reader)?,
            transactions: reader.read_list(ListElement::TRANSACTION, Transaction::decode)?,
        })
    }

    /// Decodes a block that must use every byte of `bytes`, and computes the txid and
    /// wtxid of each transaction from the received bytes (see
    /// [`Transaction::decode_with_identifiers`]).
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position;
    /// [`DecodeErrorKind::TrailingBytes`](crate::DecodeErrorKind::TrailingBytes) if
    /// bytes remain.
    pub fn decode_exact_with_identifiers(bytes: &[u8]) -> Result<IdentifiedBlock, DecodeError> {
        decode_whole(bytes, decode_identified_block)
    }

    /// Decodes a block that must use every byte of `bytes`: stricter than what nodes do with a
    /// `block` message (see the module documentation).
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position;
    /// [`DecodeErrorKind::TrailingBytes`](crate::DecodeErrorKind::TrailingBytes) if
    /// bytes remain.
    pub fn decode_exact(bytes: &[u8]) -> Result<Block, DecodeError> {
        decode_whole(bytes, Block::decode)
    }

    /// The serialized block. The limits of [`Transaction::encode`] apply.
    #[must_use]
    pub fn encode(&self, encoding: TransactionEncoding) -> Vec<u8> {
        let mut buffer = Vec::with_capacity(self.encoded_size_bytes(encoding));
        self.encode_into(&mut buffer, encoding);
        buffer
    }

    /// Writes the serialized block into `sink`: a buffer, a hasher or a counter.
    pub fn encode_into(&self, sink: &mut impl ByteSink, encoding: TransactionEncoding) {
        self.header.encode_into(sink);
        write_length(sink, self.transactions.len());
        for transaction in &self.transactions {
            transaction.encode_into(sink, encoding);
        }
    }

    /// Encoded size in bytes, added up without building the encoding.
    #[must_use]
    pub fn encoded_size_bytes(&self, encoding: TransactionEncoding) -> usize {
        let count_size_bytes = length_size_bytes(self.transactions.len());
        let sizes = self
            .transactions
            .iter()
            .map(|transaction| transaction.encoded_size_bytes(encoding));
        sizes.fold(
            BLOCK_HEADER_SIZE_BYTES.saturating_add(count_size_bytes),
            usize::saturating_add,
        )
    }

    /// Double SHA-256 of the header.
    #[must_use]
    pub fn block_hash(&self) -> BlockHash {
        self.header.block_hash()
    }

    /// Merkle root recomputed from the transactions, with mutation detection.
    #[must_use]
    pub fn compute_merkle_root(&self) -> ComputedMerkleRoot {
        let txids: Vec<Txid> = self.transactions.iter().map(Transaction::txid).collect();
        compute_merkle_root(&txids)
    }

    /// Witness Merkle root (BIP141) recomputed from the transactions.
    #[must_use]
    pub fn compute_witness_merkle_root(&self) -> WitnessMerkleRoot {
        let wtxids: Vec<Wtxid> = self.transactions.iter().map(Transaction::wtxid).collect();
        compute_witness_merkle_root(&wtxids)
    }

    /// Size without witness data ("stripped size").
    #[must_use]
    pub fn base_size_bytes(&self) -> usize {
        self.encoded_size_bytes(TransactionEncoding::WithoutWitness)
    }

    /// Size with witness data.
    #[must_use]
    pub fn total_size_bytes(&self) -> usize {
        self.encoded_size_bytes(TransactionEncoding::WithWitness)
    }

    /// Block weight: base size × (scale − 1) + total size (BIP141).
    #[must_use]
    pub fn weight_units(&self) -> u64 {
        weight_units_from_sizes(self.base_size_bytes(), self.total_size_bytes())
    }
}

/// Extra weight of a byte outside the witness, on top of the one unit every byte weighs.
const BASE_BYTE_EXTRA_WEIGHT_UNITS: u64 = WITNESS_SCALE_FACTOR - 1;

/// Weight from the two sizes: base × (scale − 1) + total (BIP141). A weight above
/// `u64::MAX` is far above `MAX_BLOCK_WEIGHT` anyway: it saturates there, so a block
/// that heavy stays too heavy instead of wrapping to a small weight.
#[must_use]
pub fn weight_units_from_sizes(base_size_bytes: usize, total_size_bytes: usize) -> u64 {
    let base_size = u64::try_from(base_size_bytes).unwrap_or(u64::MAX);
    let total_size = u64::try_from(total_size_bytes).unwrap_or(u64::MAX);
    base_size
        .saturating_mul(BASE_BYTE_EXTRA_WEIGHT_UNITS)
        .saturating_add(total_size)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::arithmetic_side_effects,
        reason = "tests compute expected sizes from small fixed numbers"
    )]

    use core::mem::size_of;

    use super::{Block, BlockHeader, BlockView, weight_units_from_sizes};
    use crate::constants::{
        BLOCK_HEADER_SIZE_BYTES, MAX_DECODED_BYTES_PER_RECEIVED_BYTE, MAX_SIZE_OR_COUNT,
        MIN_INPUT_SIZE_BYTES, MIN_OUTPUT_SIZE_BYTES, MIN_TRANSACTION_SIZE_BYTES,
        WITNESS_SCALE_FACTOR,
    };
    use crate::decoder::IdentifierBatch;
    use crate::encode::write_compact_size;
    use crate::hash::tests::engine_calls_of;
    use crate::hash::{BlockHash, Hash256, MerkleRoot, Sha256, Txid};
    use crate::merkle::{compute_merkle_root, compute_witness_merkle_root};
    use crate::reader::{ByteReader, DecodeError, DecodeErrorKind};
    use crate::transaction::{
        OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionIdentifiers,
        TransactionInput, TransactionOutput,
    };
    use crate::view::{InputView, OutputView, TransactionView};
    use crate::witness::Witness;

    /// Size of the version, the first field of a transaction.
    const TRANSACTION_VERSION_SIZE_BYTES: usize = 4;

    fn sample_header() -> BlockHeader {
        BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([3; 32])),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([4; 32])),
            time: 1_700_000_000,
            bits: 0x1703_4219,
            nonce: 42,
        }
    }

    /// The engine loads and stores its state once for the two blocks of a header, and once for the digest of these.
    #[test]
    fn derived_the_hash_of_a_header_takes_two_calls_of_the_engine() {
        let header = sample_header();

        assert_eq!(engine_calls_of(|| header.block_hash()), 2);
    }

    /// Whatever its fields hold, the hash of a header is that of its 80 bytes, made by the portable code one byte at a time.
    #[test]
    fn neutral_the_hash_of_a_header_is_that_of_its_bytes() {
        let first_header = sample_header();
        for number in 0..=u8::MAX {
            let word = u32::from(number).wrapping_mul(0x9e37_79b9);
            let header = BlockHeader {
                version: i32::from_le_bytes(word.to_be_bytes()),
                previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([number; 32])),
                merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([!number; 32])),
                time: word,
                bits: !word,
                nonce: first_header.nonce.wrapping_add(word),
            };
            let mut first_pass = Sha256::new_portable();
            for byte in header.encode() {
                first_pass.update(&[byte]);
            }
            let mut second_pass = Sha256::new_portable();
            second_pass.update(&first_pass.finalize());

            assert_eq!(
                header.block_hash().as_hash().as_bytes(),
                &second_pass.finalize()
            );
        }
    }

    /// A coinbase with a witness of one 32-byte item.
    fn coinbase() -> Transaction {
        Transaction {
            version: 1,
            inputs: vec![TransactionInput {
                previous_output: OutPoint::NULL,
                script_sig: vec![0x03, 0x01, 0x02, 0x03],
                sequence: u32::MAX,
                witness: Witness::from_items([[0; 32]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(312_500_000),
                script_pubkey: vec![0x51].into(),
            }],
            lock_time: 0,
        }
    }

    fn sample_block() -> Block {
        Block {
            header: sample_header(),
            transactions: vec![coinbase()],
        }
    }

    /// Forty transactions of forty lengths, one in three without witness.
    fn block_of_many_lengths() -> Block {
        let mut transactions = Vec::new();
        for number in 0..40_u8 {
            let mut transaction = coinbase();
            transaction.lock_time = u32::from(number);
            transaction.outputs[0].script_pubkey = vec![number; usize::from(number) * 11].into();
            if number % 3 == 0 {
                transaction.inputs[0].witness = Witness::from_items(Vec::<[u8; 0]>::new());
            }
            transactions.push(transaction);
        }
        Block {
            header: sample_header(),
            transactions,
        }
    }

    /// Hashed together, the transactions have the identifiers they have alone, each its own.
    #[test]
    fn inverse_identifiers_hashed_together_are_those_of_each_transaction() {
        let bytes = block_of_many_lengths().encode(TransactionEncoding::WithWitness);
        let view = BlockView::decode_exact(&bytes).unwrap();

        let together = view.transaction_identifiers();

        let alone: Vec<TransactionIdentifiers> = view
            .transactions
            .iter()
            .map(TransactionView::identifiers)
            .collect();
        assert_eq!(together, alone);
    }

    /// The txids alone are those that come with the wtxids, on more transactions than a batch holds, and one by one.
    #[test]
    fn inverse_txids_hashed_without_the_wtxids_are_the_same() {
        let mut block = block_of_many_lengths();
        while block.transactions.len() <= IdentifierBatch::CAPACITY {
            block
                .transactions
                .extend(block_of_many_lengths().transactions);
        }
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let view = BlockView::decode_exact(&bytes).unwrap();

        let identifiers = view.transaction_identifiers();
        let expected: Vec<Txid> = identifiers.iter().map(|both| both.txid).collect();

        assert_eq!(view.txids(), expected);
        let one_by_one: Vec<Txid> = view
            .transactions
            .iter()
            .map(TransactionView::txid)
            .collect();
        assert_eq!(one_by_one, expected);
        assert!(
            identifiers
                .iter()
                .any(|both| both.wtxid.as_hash() != both.txid.as_hash())
        );
    }

    /// The header followed by a transaction count, and nothing else.
    fn header_and_count(transaction_count: u64) -> Vec<u8> {
        let mut bytes = sample_header().encode();
        write_compact_size(&mut bytes, transaction_count);
        bytes
    }

    /// The verdicts of the three block decoders on `bytes`, as comparable values.
    fn verdicts_of_the_three_decoders(bytes: &[u8]) -> [Result<Block, DecodeError>; 3] {
        let owned = Block::decode_exact(bytes);
        let view = BlockView::decode_exact(bytes).map(|view| view.to_owned_block());
        let identified =
            Block::decode_exact_with_identifiers(bytes).map(super::IdentifiedBlock::into_block);
        [owned, view, identified]
    }

    #[test]
    fn passing_header_round_trips_on_80_bytes() {
        let bytes = sample_header().encode();
        assert_eq!(bytes.len(), BLOCK_HEADER_SIZE_BYTES);
        assert_eq!(
            BlockHeader::decode(&mut ByteReader::new(&bytes)),
            Ok(sample_header())
        );
    }

    #[test]
    fn breaking_truncated_header_is_an_unexpected_end() {
        const NONCE_SIZE_BYTES: usize = 4;
        let bytes = sample_header().encode();
        let cut = &bytes[..BLOCK_HEADER_SIZE_BYTES - 1];
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: NONCE_SIZE_BYTES,
                available_bytes: NONCE_SIZE_BYTES - 1,
            },
            position_bytes: BLOCK_HEADER_SIZE_BYTES - NONCE_SIZE_BYTES,
        };
        assert_eq!(
            BlockHeader::decode(&mut ByteReader::new(cut)),
            Err(expected)
        );
    }

    #[test]
    fn neutral_block_without_witness_has_weight_scale_factor_times_its_size() {
        let mut block = sample_block();
        block.transactions[0].inputs[0].witness = Witness::default();
        let total_size = u64::try_from(block.total_size_bytes()).unwrap();
        assert_eq!(block.weight_units(), WITNESS_SCALE_FACTOR * total_size);
    }

    #[test]
    fn inverse_block_round_trips_with_witness() {
        let bytes = sample_block().encode(TransactionEncoding::WithWitness);
        assert_eq!(Block::decode_exact(&bytes), Ok(sample_block()));
    }

    /// Sizes counted by hand, not with the functions under test.
    /// Base: header 80, count 1, version 4, input count 1, input 32 + 4 + 1 + 4 + 4,
    /// output count 1, output 8 + 1 + 1, lock time 4, so 146. Witness: marker and flag
    /// 2, item count 1, item length 1, item 32, so 36. Weight: 146 × 4 + 36.
    #[test]
    fn derived_witness_bytes_weigh_one_unit_and_base_bytes_four() {
        const BASE_SIZE_BYTES: usize = 146;
        const WITNESS_SIZE_BYTES: usize = 36;
        let block = sample_block();
        assert_eq!(block.base_size_bytes(), BASE_SIZE_BYTES);
        assert_eq!(
            block.total_size_bytes(),
            BASE_SIZE_BYTES + WITNESS_SIZE_BYTES
        );
        assert_eq!(block.weight_units(), 146 * 4 + 36);
    }

    /// A weight that does not fit in 64 bits saturates, far above any limit,
    /// instead of wrapping to a small weight.
    #[test]
    fn breaking_weight_overflow_saturates_instead_of_wrapping() {
        assert_eq!(weight_units_from_sizes(usize::MAX, usize::MAX), u64::MAX);
        let almost_overflowing = usize::try_from(u64::MAX / 3).unwrap();
        assert_eq!(
            weight_units_from_sizes(almost_overflowing, almost_overflowing),
            u64::MAX
        );
        assert_eq!(weight_units_from_sizes(10, 12), 42);
    }

    /// A huge count with no transaction behind it fails at the first missing
    /// version, in all three decoders.
    #[test]
    fn breaking_huge_announced_transaction_count_fails_without_trusting_it() {
        let bytes = header_and_count(MAX_SIZE_OR_COUNT);
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: TRANSACTION_VERSION_SIZE_BYTES,
                available_bytes: 0,
            },
            position_bytes: bytes.len(),
        };
        for verdict in verdicts_of_the_three_decoders(&bytes) {
            assert_eq!(verdict, Err(expected));
        }
    }

    /// A count above the limit is refused at its start, in all three.
    #[test]
    fn breaking_transaction_count_above_max_size_is_refused() {
        let above_limit = MAX_SIZE_OR_COUNT + 1;
        let bytes = header_and_count(above_limit);
        let expected = DecodeError {
            kind: DecodeErrorKind::SizeOrCountAboveLimit {
                value: above_limit,
                limit: MAX_SIZE_OR_COUNT,
            },
            position_bytes: BLOCK_HEADER_SIZE_BYTES,
        };
        for verdict in verdicts_of_the_three_decoders(&bytes) {
            assert_eq!(verdict, Err(expected));
        }
    }

    /// A block without transaction decodes, though consensus refuses it later, and encodes back
    /// to the same bytes.
    #[test]
    fn neutral_block_without_transactions_decodes_and_round_trips() {
        let bytes = header_and_count(0);
        let empty_block = Block {
            header: sample_header(),
            transactions: Vec::new(),
        };
        for verdict in verdicts_of_the_three_decoders(&bytes) {
            assert_eq!(verdict, Ok(empty_block.clone()));
        }
        assert_eq!(empty_block.encode(TransactionEncoding::WithWitness), bytes);
    }

    /// The view of such a block has its header and no transaction.
    #[test]
    fn passing_block_without_transactions_decodes() {
        let bytes = header_and_count(0);
        let view = BlockView::decode_exact(&bytes).unwrap();
        assert_eq!(view.header, sample_header());
        assert_eq!(view.transactions, []);
    }

    /// The three decoders give the same verdict, error and position included,
    /// on a witness block and on every truncation of it.
    #[test]
    fn derived_every_block_decoder_agrees_on_the_same_bytes() {
        let mut block = sample_block();
        block.transactions.push(coinbase());
        let bytes = block.encode(TransactionEncoding::WithWitness);
        for cut_length in 0..=bytes.len() {
            let [owned, view, identified] = verdicts_of_the_three_decoders(&bytes[..cut_length]);
            assert_eq!(owned, view, "cut at {cut_length}");
            assert_eq!(owned, identified, "cut at {cut_length}");
        }
    }

    /// No decoded element takes more memory per received byte than the
    /// documented factor, whatever the layout chosen by the compiler.
    #[test]
    fn derived_reserved_bytes_per_received_byte_stay_below_the_documented_factor() {
        let element_sizes = [
            (size_of::<TransactionInput>(), MIN_INPUT_SIZE_BYTES),
            (size_of::<TransactionOutput>(), MIN_OUTPUT_SIZE_BYTES),
            (
                size_of::<Transaction>() + size_of::<TransactionIdentifiers>(),
                MIN_TRANSACTION_SIZE_BYTES,
            ),
            (size_of::<InputView<'_>>(), MIN_INPUT_SIZE_BYTES),
            (size_of::<OutputView<'_>>(), MIN_OUTPUT_SIZE_BYTES),
            (size_of::<TransactionView<'_>>(), MIN_TRANSACTION_SIZE_BYTES),
        ];
        for (memory_size_bytes, min_encoded_size_bytes) in element_sizes {
            let bytes_per_received_byte = memory_size_bytes.div_ceil(min_encoded_size_bytes);
            assert!(
                bytes_per_received_byte <= MAX_DECODED_BYTES_PER_RECEIVED_BYTE,
                "{memory_size_bytes} bytes for {min_encoded_size_bytes} received"
            );
        }
    }

    /// The view gives the same hash and roots as the owned block,
    /// and the streamed header hash is the hash of the header bytes.
    /// Each root of a view hashes what is under it, and nothing else: the witnesses are half of a block of today.
    #[test]
    fn derived_a_root_of_a_view_hashes_nothing_of_the_other_root() {
        let mut block = sample_block();
        block.transactions.push(coinbase());
        assert!(block.transactions.iter().any(Transaction::has_witness));
        let encoded = block.encode(TransactionEncoding::WithWitness);
        let view = BlockView::decode_exact(&encoded).unwrap();
        let identifiers = view.transaction_identifiers();
        let txids: Vec<_> = identifiers.iter().map(|each| each.txid).collect();
        let wtxids: Vec<_> = identifiers.iter().map(|each| each.wtxid).collect();

        let tree_calls = engine_calls_of(|| compute_merkle_root(&txids));
        let witness_tree_calls = engine_calls_of(|| compute_witness_merkle_root(&wtxids));
        let transactions = block.transactions.iter();
        let encodings: Vec<_> = transactions
            .map(|each| each.encode(TransactionEncoding::WithWitness))
            .collect();
        let wtxids_calls = engine_calls_of(|| Hash256::double_sha256_many(&encodings));

        assert_eq!(
            engine_calls_of(|| view.compute_merkle_root()),
            engine_calls_of(|| view.txids()) + tree_calls
        );
        assert_eq!(
            engine_calls_of(|| view.compute_witness_merkle_root()),
            wtxids_calls + witness_tree_calls
        );
    }

    #[test]
    fn inverse_view_roots_and_hash_equal_those_of_the_owned_block() {
        let mut block = sample_block();
        block.transactions.push(coinbase());
        let bytes = block.encode(TransactionEncoding::WithWitness);
        let view = BlockView::decode_exact(&bytes).unwrap();
        assert_eq!(view.block_hash(), block.block_hash());
        let header_hash = Hash256::double_sha256(&block.header.encode());
        assert_eq!(*view.block_hash().as_hash(), header_hash);
        assert_eq!(view.compute_merkle_root(), block.compute_merkle_root());
        assert_eq!(
            view.compute_witness_merkle_root(),
            block.compute_witness_merkle_root()
        );
    }
}
