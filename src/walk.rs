// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A block shown piece by piece while it is decoded. Nothing is kept and no memory is asked for: the fastest way to go through
//! many blocks, for who wants one thing of each.
//!
//! The pieces come from the crate's single decoder (`decoder.rs`), so a walk accepts and refuses what [`BlockView`] does, with
//! the same errors.
//!
//! [`BlockView`]: crate::BlockView

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

use crate::block::BlockHeader;
use crate::decoder::{
    DecodedOutput, IdentifierBatch, ReceivedBytes, ReceivedFormat, TransactionLists, WitnessesRead,
    decode_input, decode_output, decode_transaction,
};
use crate::hash::Txid;
use crate::reader::{ByteReader, DecodeError, ListElement, decode_whole};
use crate::transaction::{OutPoint, SerializedAmount, TransactionIdentifiers};

/// A piece of a block, as [`walk_block`] shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockPiece<'input> {
    /// The header, first.
    Header(BlockHeader),
    /// An input of the transaction being read.
    Input {
        /// Its place in the transaction, from 0.
        input_index: usize,
        /// The output this input spends.
        previous_output: OutPoint,
        /// The unlocking script, as received.
        script_sig: &'input [u8],
        /// The sequence number, as encoded.
        sequence: u32,
    },
    /// An output of the transaction being read, after its inputs.
    Output {
        /// Its place in the transaction, from 0.
        output_index: usize,
        /// The value, as serialized: not judged by the decoder.
        value: SerializedAmount,
        /// The locking script, as received.
        script_pubkey: &'input [u8],
    },
    /// An item of the witness of an input, after the outputs.
    WitnessItem {
        /// The input that this item unlocks.
        input_index: usize,
        /// The item, as received.
        item: &'input [u8],
    },
    /// The transaction whose pieces were just shown, now that it is whole.
    Transaction(ReceivedTransaction<'input>),
}

/// A transaction that decoded, without its inputs and its outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedTransaction<'input> {
    version: i32,
    lock_time: u32,
    received: ReceivedBytes<'input>,
}

impl<'input> ReceivedTransaction<'input> {
    /// The transaction version, signed.
    #[must_use]
    pub fn version(&self) -> i32 {
        self.version
    }

    /// The lock time, as encoded (a height or a Unix time, BIP65).
    #[must_use]
    pub fn lock_time(&self) -> u32 {
        self.lock_time
    }

    /// The exact bytes of the transaction.
    #[must_use]
    pub fn encoding(&self) -> &'input [u8] {
        self.received.encoding
    }

    /// True when at least one input has a witness.
    #[must_use]
    pub fn has_witness(&self) -> bool {
        self.received.format != ReceivedFormat::Legacy
    }

    /// Txid and wtxid, hashed from the received bytes.
    #[must_use]
    pub fn identifiers(&self) -> TransactionIdentifiers {
        self.received.identifiers()
    }

    /// Its txid alone.
    #[must_use]
    pub fn txid(&self) -> Txid {
        self.identifiers().txid
    }
}

/// Shows every piece of a block to `visit`, in the order of its bytes, and keeps none. The block must use every byte of `bytes`.
///
/// For each transaction: its inputs, its outputs, the items of its witnesses, and the transaction itself, whose identifiers are
/// known once all its bytes are.
///
/// ```
/// use bitcoin2050_primitives::{BlockPiece, DecodeError, walk_block};
///
/// /// What the outputs of a block hold, in satoshis. A block that decodes may still be false, and say any amounts: their sum
/// /// takes more than 64 bits.
/// fn total_paid(block: &[u8]) -> Result<i128, DecodeError> {
///     let mut total_sats = 0;
///     walk_block(block, |piece| {
///         if let BlockPiece::Output { value, .. } = piece {
///             total_sats += i128::from(value.0);
///         }
///     })?;
///     Ok(total_sats)
/// }
/// # assert!(total_paid(&[]).is_err());
/// # // A header, then a transaction of one input and two outputs of the largest amount.
/// # let mut block = [&[0; 80][..], &[1], &[1, 0, 0, 0], &[1], &[0; 36], &[0], &[0xff; 4], &[2]].concat();
/// # for _ in 0..2 {
/// #     block.extend(i64::MAX.to_le_bytes());
/// #     block.push(0);
/// # }
/// # block.extend([0; 4]);
/// # assert_eq!(total_paid(&block), Ok(2 * i128::from(i64::MAX)));
/// ```
///
/// # Errors
///
/// The first [`DecodeError`] met, with its position: that of [`BlockView::decode_exact`](crate::BlockView::decode_exact). What
/// was shown before it is not a block, and counts for nothing.
#[inline]
pub fn walk_block<'input>(
    bytes: &'input [u8],
    mut visit: impl FnMut(BlockPiece<'input>),
) -> Result<(), DecodeError> {
    decode_whole(bytes, |reader| {
        visit(BlockPiece::Header(BlockHeader::decode(reader)?));
        for _ in 0..reader.read_size_or_count()? {
            let transaction = decode_transaction(reader, &mut ShownLists { visit: &mut visit })?;
            visit(BlockPiece::Transaction(ReceivedTransaction {
                version: transaction.version,
                lock_time: transaction.lock_time,
                received: transaction.received,
            }));
        }
        Ok(())
    })
}

/// Txid and wtxid of every transaction of a block, in block order, from its bytes: the fastest way to them when nothing else of
/// the block is wanted. The block must use every byte of `bytes`.
///
/// # Errors
///
/// Those of [`walk_block`].
pub fn identifiers_of_block(bytes: &[u8]) -> Result<Vec<TransactionIdentifiers>, DecodeError> {
    decode_whole(bytes, |reader| {
        BlockHeader::decode(reader)?;
        let announced_count = reader.read_size_or_count()?;
        let capacity = reader.reserved_capacity(announced_count, ListElement::TRANSACTION);
        let mut identifiers = Vec::with_capacity(capacity);
        let mut batch = IdentifierBatch::new();
        for left_count in (0..announced_count).rev() {
            let transaction = decode_transaction(reader, &mut ShownLists { visit: &mut |_| {} })?;
            batch.push(transaction.received);
            if batch.is_full() || left_count == 0 {
                reader.make_room_for_batch(
                    &mut identifiers,
                    batch.len(),
                    left_count,
                    ListElement::TRANSACTION,
                );
                batch.hash_into(&mut identifiers);
            }
        }
        Ok(identifiers)
    })
}

/// Shows the lists of a transaction instead of keeping them.
pub(crate) struct ShownLists<'visit, Visit> {
    pub(crate) visit: &'visit mut Visit,
}

impl<'input, Visit: FnMut(BlockPiece<'input>)> TransactionLists<'input> for ShownLists<'_, Visit> {
    #[inline]
    fn read_inputs(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<(), DecodeError> {
        for input_index in 0..input_count {
            let input = decode_input(reader)?;
            (self.visit)(BlockPiece::Input {
                input_index,
                previous_output: input.previous_output(),
                script_sig: input.script_sig,
                sequence: input.sequence,
            });
        }
        Ok(())
    }

    #[inline]
    fn read_outputs(&mut self, reader: &mut ByteReader<'input>) -> Result<(), DecodeError> {
        let output_count = reader.read_size_or_count()?;
        for output_index in 0..output_count {
            let DecodedOutput {
                value,
                script_pubkey,
            } = decode_output(reader)?;
            (self.visit)(BlockPiece::Output {
                output_index,
                value,
                script_pubkey,
            });
        }
        Ok(())
    }

    #[inline]
    fn read_witnesses(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<WitnessesRead, DecodeError> {
        let mut witnesses_read = WitnessesRead::None;
        for input_index in 0..input_count {
            let item_count = reader.read_size_or_count()?;
            if item_count != 0 {
                witnesses_read = WitnessesRead::AtLeastOne;
            }
            for _ in 0..item_count {
                let item = reader.read_length_prefixed_bytes()?;
                (self.visit)(BlockPiece::WitnessItem { input_index, item });
            }
        }
        Ok(witnesses_read)
    }
}
