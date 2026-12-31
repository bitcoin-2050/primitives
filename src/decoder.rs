// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The transaction decoder of the crate, written once and used to build two results:
//! views that borrow the received bytes (`ViewParts` in `view.rs`), and transactions
//! that own copies (`OwnedParts` in `transaction.rs`). A [`DecodedParts`] implementation
//! only says what to build from each decoded piece; reading, checks and order live here,
//! once.
//!
//! Decoding follows BIP144 as nodes apply it to the `tx` and `block` messages, step by step,
//! including the historical ambiguity of an empty input list: it accepts exactly what they
//! accept, no more, no less. Read without BIP144, `version, 0x00, 0x01, ...` would be an empty
//! input list and one output; that reading is not provided.

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;

use crate::constants::SEGWIT_WITNESS_FLAG;
use crate::hash::many::{FRAME_SIZE_BYTES, Message, Passes, hash_of_each};
use crate::hash::{Hash256, Txid, Wtxid};
use crate::reader::{ByteReader, DecodeError, DecodeErrorKind, ListElement};
use crate::transaction::{OutPoint, SerializedAmount, TransactionIdentifiers};
use crate::view::{TransactionView, WitnessView};

/// What becomes of the lists of a transaction while they are read: kept, or shown as they come.
pub(crate) trait TransactionLists<'input> {
    /// Reads the inputs, after their number.
    fn read_inputs(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<(), DecodeError>;

    fn read_outputs(&mut self, reader: &mut ByteReader<'input>) -> Result<(), DecodeError>;

    /// Reads the witness of each of the `input_count` inputs.
    fn read_witnesses(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<WitnessesRead, DecodeError>;
}

/// What to build from each decoded piece of a transaction, when its lists are kept.
pub(crate) trait DecodedParts<'input> {
    type Input;
    type Output;

    fn input(input: DecodedInput<'input>) -> Self::Input;
    fn output(output: DecodedOutput<'input>) -> Self::Output;
    /// Gives an input the witness read for it; its items were all checked already.
    fn attach_witness(input: &mut Self::Input, witness: WitnessView<'input>);
}

/// An input as read, before its witness.
pub(crate) struct DecodedInput<'input> {
    /// Copied only when somebody wants it: [`DecodedInput::previous_output`].
    previous_txid: &'input [u8; TXID_SIZE_BYTES],
    output_index: u32,
    pub(crate) script_sig: &'input [u8],
    pub(crate) sequence: u32,
}

impl DecodedInput<'_> {
    #[inline]
    pub(crate) fn previous_output(&self) -> OutPoint {
        OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes(*self.previous_txid)),
            output_index: self.output_index,
        }
    }
}

/// An output as read.
pub(crate) struct DecodedOutput<'input> {
    pub(crate) value: SerializedAmount,
    pub(crate) script_pubkey: &'input [u8],
}

/// The lists of a transaction, kept.
pub(crate) struct KeptLists<'input, Parts: DecodedParts<'input>> {
    pub(crate) inputs: Vec<Parts::Input>,
    pub(crate) outputs: Vec<Parts::Output>,
}

impl<'input, Parts: DecodedParts<'input>> KeptLists<'input, Parts> {
    pub(crate) fn new() -> Self {
        KeptLists {
            inputs: Vec::new(),
            outputs: Vec::new(),
        }
    }
}

impl<'input, Parts: DecodedParts<'input>> TransactionLists<'input> for KeptLists<'input, Parts> {
    fn read_inputs(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<(), DecodeError> {
        self.inputs = reader.read_elements(input_count, ListElement::INPUT, |reader| {
            decode_input(reader).map(Parts::input)
        })?;
        Ok(())
    }

    fn read_outputs(&mut self, reader: &mut ByteReader<'input>) -> Result<(), DecodeError> {
        self.outputs = reader.read_list(ListElement::OUTPUT, |reader| {
            decode_output(reader).map(Parts::output)
        })?;
        Ok(())
    }

    fn read_witnesses(
        &mut self,
        reader: &mut ByteReader<'input>,
        _input_count: usize,
    ) -> Result<WitnessesRead, DecodeError> {
        attach_witnesses::<Parts>(reader, &mut self.inputs)
    }
}

/// Reads a witness for each input; an input has a witness when its stack is not empty, as nodes do.
#[inline]
pub(crate) fn attach_witnesses<'input, Parts: DecodedParts<'input>>(
    reader: &mut ByteReader<'input>,
    inputs: &mut [Parts::Input],
) -> Result<WitnessesRead, DecodeError> {
    let mut witnesses_read = WitnessesRead::None;
    for input in inputs {
        let witness = decode_witness(reader)?;
        if !witness.is_empty() {
            witnesses_read = WitnessesRead::AtLeastOne;
        }
        Parts::attach_witness(input, witness);
    }
    Ok(witnesses_read)
}

/// What a transaction has beside its lists, with the bytes it was decoded from.
pub(crate) struct DecodedTransaction<'input> {
    pub(crate) version: i32,
    pub(crate) lock_time: u32,
    pub(crate) received: ReceivedBytes<'input>,
}

/// The format a transaction was received in, known for certain while decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceivedFormat<'input> {
    /// Legacy format: the txid hashes the whole encoding, and the wtxid is the txid.
    Legacy,
    /// BIP144 format with at least one witness. The txid hashes the version, these bytes, and the lock time:
    /// everything but the marker, the flag and the witnesses.
    Witness { inputs_and_outputs: &'input [u8] },
}

/// The exact bytes a transaction was decoded from, and its format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReceivedBytes<'input> {
    pub(crate) encoding: &'input [u8],
    pub(crate) format: ReceivedFormat<'input>,
}

impl<'input> ReceivedBytes<'input> {
    /// What the txid hashes: the bytes received, without the witnesses.
    fn txid_message(&self) -> Message<'input> {
        match self.format {
            ReceivedFormat::Legacy => Message::Whole(self.encoding),
            ReceivedFormat::Witness { inputs_and_outputs } => Message::Framed {
                // A transaction starts with its version and ends with its lock time, read from these bytes: neither
                // can be missing.
                first: self
                    .encoding
                    .first_chunk()
                    .unwrap_or(&[0; FRAME_SIZE_BYTES]),
                middle: inputs_and_outputs,
                last: self.encoding.last_chunk().unwrap_or(&[0; FRAME_SIZE_BYTES]),
            },
        }
    }

    /// The txid alone, hashed from the received bytes.
    pub(crate) fn txid(&self) -> Txid {
        Txid::from_hash(self.txid_message().hash_alone(Passes::Two))
    }

    /// What the wtxid hashes, when it is another hash than the txid.
    fn wtxid_message(&self) -> Option<Message<'input>> {
        match self.format {
            ReceivedFormat::Legacy => None,
            ReceivedFormat::Witness { .. } => Some(Message::Whole(self.encoding)),
        }
    }

    /// The message whose hash is the wtxid. Without a witness, it is that of the txid too (BIP141).
    fn full_message(&self) -> Message<'input> {
        Message::Whole(self.encoding)
    }

    /// Txid and wtxid hashed from the received bytes, chosen by the format recorded while
    /// decoding, never by fields a caller could change. The decoder refuses every
    /// non-canonical encoding, so these bytes are the encoding (shown by tests and
    /// fuzzing on the bytes the decoder accepts). Without witness both are the same hash
    /// (BIP141).
    pub(crate) fn identifiers(&self) -> TransactionIdentifiers {
        let txid = self.txid();
        match self.wtxid_message() {
            None => TransactionIdentifiers::without_witness(txid),
            Some(message) => TransactionIdentifiers {
                txid,
                wtxid: Wtxid::from_hash(message.hash_alone(Passes::Two)),
            },
        }
    }
}

/// The txid and the wtxid of each of `transactions`, in their order, hashed together.
pub(crate) fn identifiers_of(transactions: &[TransactionView<'_>]) -> Vec<TransactionIdentifiers> {
    let mut identifiers = Vec::with_capacity(transactions.len());
    let mut batch = IdentifierBatch::new();
    for together in transactions.chunks(IdentifierBatch::CAPACITY) {
        for transaction in together {
            batch.push(transaction.received_bytes());
        }
        batch.hash_into(&mut identifiers);
    }
    identifiers
}

/// The txid of each of `transactions`, in their order, hashed together and without the wtxids.
pub(crate) fn txids_of(transactions: &[TransactionView<'_>]) -> Vec<Txid> {
    hash_together(transactions, ReceivedBytes::txid_message, Txid::from_hash)
}

/// The wtxid of each of `transactions`, in their order, hashed together and without the other txids.
pub(crate) fn wtxids_of(transactions: &[TransactionView<'_>]) -> Vec<Wtxid> {
    hash_together(transactions, ReceivedBytes::full_message, Wtxid::from_hash)
}

/// The identifier of each of `transactions` that hashing its message gives, a batch at a time.
fn hash_together<'input, Identifier>(
    transactions: &[TransactionView<'input>],
    message_of: impl Fn(&ReceivedBytes<'input>) -> Message<'input>,
    identifier_of: fn(Hash256) -> Identifier,
) -> Vec<Identifier> {
    let mut identifiers = Vec::with_capacity(transactions.len());
    let mut messages = Vec::new();
    for batch in transactions.chunks(IdentifierBatch::CAPACITY) {
        messages.clear();
        for transaction in batch {
            messages.push(message_of(&transaction.received_bytes()));
        }
        let hashes = hash_of_each(&messages, Passes::Two);
        identifiers.extend(hashes.into_iter().map(identifier_of));
    }
    identifiers
}

/// Transactions whose identifiers are hashed together: as many as a batch holds, so that hashing takes the same memory
/// however many transactions a block has.
pub(crate) struct IdentifierBatch<'input> {
    received: Vec<ReceivedBytes<'input>>,
}

impl<'input> IdentifierBatch<'input> {
    /// Enough for the messages of a batch to fill the lanes, whatever their lengths.
    pub(crate) const CAPACITY: usize = 1024;

    pub(crate) fn new() -> Self {
        IdentifierBatch {
            received: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, received: ReceivedBytes<'input>) {
        self.received.push(received);
    }

    pub(crate) fn len(&self) -> usize {
        self.received.len()
    }

    pub(crate) fn is_full(&self) -> bool {
        self.len() >= Self::CAPACITY
    }

    /// Adds to `identifiers` those of each transaction of the batch, in their order, and empties it.
    pub(crate) fn hash_into(&mut self, identifiers: &mut Vec<TransactionIdentifiers>) {
        let mut messages = Vec::with_capacity(self.received.len().saturating_mul(2));
        for received in &self.received {
            messages.push(received.txid_message());
            messages.extend(received.wtxid_message());
        }
        let mut hashes = hash_of_each(&messages, Passes::Two).into_iter();
        // One hash for each message, in the order they were pushed: none can be missing.
        let mut next_hash = || hashes.next().unwrap_or(Hash256::ZERO);
        for received in self.received.drain(..) {
            let txid = Txid::from_hash(next_hash());
            identifiers.push(match received.format {
                ReceivedFormat::Legacy => TransactionIdentifiers::without_witness(txid),
                ReceivedFormat::Witness { .. } => TransactionIdentifiers {
                    txid,
                    wtxid: Wtxid::from_hash(next_hash()),
                },
            });
        }
    }
}

/// The optional-data flags byte of the BIP144 format, and where it was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OptionalDataFlags {
    flags: u8,
    position_bytes: usize,
}

impl OptionalDataFlags {
    fn has_witness_flag(self) -> bool {
        self.flags & SEGWIT_WITNESS_FLAG != 0
    }

    /// The flags no version of the format defines.
    fn unknown_flags(self) -> u8 {
        self.flags & !SEGWIT_WITNESS_FLAG
    }
}

/// Positions taken while decoding one transaction, to hand back the bytes it hashes.
struct TransactionPositions {
    start: usize,
    version_end: usize,
    lists_end: usize,
}

/// Decodes one transaction from the reader, leaving what follows unread. Its lists go to `lists`.
#[inline]
pub(crate) fn decode_transaction<'input>(
    reader: &mut ByteReader<'input>,
    lists: &mut impl TransactionLists<'input>,
) -> Result<DecodedTransaction<'input>, DecodeError> {
    let start = reader.consumed_bytes();
    let version = reader.read_i32_le()?;
    let version_end = reader.consumed_bytes();
    let (input_count, flags) = read_inputs_and_outputs(reader, lists)?;
    let lists_end = reader.consumed_bytes();
    let witnesses_read = read_witnesses_if_flagged(reader, lists, input_count, flags)?;
    let lock_time = reader.read_u32_le()?;
    let positions = TransactionPositions {
        start,
        version_end,
        lists_end,
    };
    let received = received_bytes(reader, &positions, witnesses_read)?;
    Ok(DecodedTransaction {
        version,
        lock_time,
        received,
    })
}

/// Whether witnesses were read: the format of the encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WitnessesRead {
    None,
    AtLeastOne,
}

/// The encoding just read and, in the BIP144 format, the part of it that its txid hashes.
#[inline]
fn received_bytes<'input>(
    reader: &ByteReader<'input>,
    positions: &TransactionPositions,
    witnesses_read: WitnessesRead,
) -> Result<ReceivedBytes<'input>, DecodeError> {
    let encoding = reader.bytes_between(positions.start, reader.consumed_bytes())?;
    let format = match witnesses_read {
        // Also the empty transaction `version, 0x00, 0x00, lock_time`: its zero flags byte
        // reads as an empty output list in the legacy format, so hashing the whole
        // encoding gives its true txid.
        WitnessesRead::None => ReceivedFormat::Legacy,
        WitnessesRead::AtLeastOne => {
            // The marker and the flag were read just after the version, so this cannot
            // overflow; it saturates rather than wrap if that ever changed.
            let lists_start = positions
                .version_end
                .saturating_add(SEGWIT_HEADER_SIZE_BYTES);
            ReceivedFormat::Witness {
                inputs_and_outputs: reader.bytes_between(lists_start, positions.lists_end)?,
            }
        }
    };
    Ok(ReceivedBytes { encoding, format })
}

/// The txid of the output that an input spends.
const TXID_SIZE_BYTES: usize = 32;

/// Marker and flag bytes of the BIP144 encoding, skipped by the txid.
const SEGWIT_HEADER_SIZE_BYTES: usize = 2;

/// Reads inputs and outputs; gives the number of inputs, and the optional-data flags of the BIP144 format.
///
/// An empty input list may be the segwit marker: nodes then read the next byte as the flags.
/// When those flags are zero, nodes read no output list at all.
#[inline]
fn read_inputs_and_outputs<'input>(
    reader: &mut ByteReader<'input>,
    lists: &mut impl TransactionLists<'input>,
) -> Result<(usize, Option<OptionalDataFlags>), DecodeError> {
    let mut input_count = reader.read_size_or_count()?;
    let mut flags = None;
    if input_count == 0 {
        let position_bytes = reader.consumed_bytes();
        let optional_data = OptionalDataFlags {
            flags: reader.read_u8()?,
            position_bytes,
        };
        flags = Some(optional_data);
        if optional_data.flags == 0 {
            return Ok((input_count, flags));
        }
        input_count = reader.read_size_or_count()?;
    }
    lists.read_inputs(reader, input_count)?;
    lists.read_outputs(reader)?;
    Ok((input_count, flags))
}

/// Reads one witness per input when the witness flag is set, then refuses superfluous witnesses
/// before unknown flags, in the network's order. Both errors point at the flags byte.
#[inline]
fn read_witnesses_if_flagged<'input>(
    reader: &mut ByteReader<'input>,
    lists: &mut impl TransactionLists<'input>,
    input_count: usize,
    flags: Option<OptionalDataFlags>,
) -> Result<WitnessesRead, DecodeError> {
    let Some(flags) = flags else {
        return Ok(WitnessesRead::None);
    };
    let mut witnesses_read = WitnessesRead::None;
    if flags.has_witness_flag() {
        witnesses_read = lists.read_witnesses(reader, input_count)?;
        if witnesses_read == WitnessesRead::None {
            let kind = DecodeErrorKind::SuperfluousWitnessRecord;
            return Err(reader.error_at(kind, flags.position_bytes));
        }
    }
    let unknown_flags = flags.unknown_flags();
    if unknown_flags != 0 {
        let kind = DecodeErrorKind::UnknownTransactionOptionalData {
            flags: unknown_flags,
        };
        return Err(reader.error_at(kind, flags.position_bytes));
    }
    Ok(witnesses_read)
}

#[inline(always)]
#[expect(
    clippy::inline_always,
    reason = "a call for each takes as long as the reading"
)]
pub(crate) fn decode_input<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<DecodedInput<'input>, DecodeError> {
    let previous_txid = reader.read_array_in_place()?;
    let output_index = reader.read_u32_le()?;
    let script_sig = reader.read_length_prefixed_bytes()?;
    let sequence = reader.read_u32_le()?;
    Ok(DecodedInput {
        previous_txid,
        output_index,
        script_sig,
        sequence,
    })
}

#[inline(always)]
#[expect(
    clippy::inline_always,
    reason = "a call for each takes as long as the reading"
)]
pub(crate) fn decode_output<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<DecodedOutput<'input>, DecodeError> {
    let value = SerializedAmount(reader.read_i64_le()?);
    let script_pubkey = reader.read_length_prefixed_bytes()?;
    Ok(DecodedOutput {
        value,
        script_pubkey,
    })
}

/// Reads a witness stack, checking every item, and keeps it as one borrowed slice.
pub(crate) fn decode_witness<'input>(
    reader: &mut ByteReader<'input>,
) -> Result<WitnessView<'input>, DecodeError> {
    let item_count = reader.read_size_or_count()?;
    let items_start = reader.consumed_bytes();
    // The count is not trusted and nothing is allocated from it: each item is read, so
    // a short input fails here.
    for _ in 0..item_count {
        reader.read_length_prefixed_bytes()?;
    }
    let encoded_items = reader.bytes_between(items_start, reader.consumed_bytes())?;
    Ok(WitnessView::from_checked_items(encoded_items, item_count))
}
