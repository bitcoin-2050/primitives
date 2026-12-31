// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Transactions decoded in place: scripts and witness items borrow the received bytes.
//!
//! A view copies nothing: it points into the bytes it was decoded from, which a node
//! keeps anyway while it validates a block. It is built by the crate's single decoder
//! (`decoder.rs`), through [`ViewParts`].
//!
//! A view is read-only: its fields are private, so what it says always matches the bytes
//! it was decoded from, and its identifiers are those of these bytes. To change a
//! transaction, take an owned copy with [`TransactionView::to_owned_transaction`].

#![warn(clippy::arithmetic_side_effects)]

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::iter::FusedIterator;
use core::ops::Range;

use crate::decoder::{
    DecodedInput, DecodedOutput, DecodedParts, DecodedTransaction, KeptLists, ReceivedBytes,
    ReceivedFormat, TransactionLists, WitnessesRead, attach_witnesses, decode_input, decode_output,
    decode_transaction, identifiers_of,
};
use crate::hash::Txid;
use crate::reader::{ByteReader, DecodeError, ListElement};
use crate::transaction::{
    OutPoint, OwnedParts, SerializedAmount, Transaction, TransactionIdentifiers, TransactionInput,
    TransactionOutput,
};
use crate::witness::Witness;

/// A transaction decoded in place.
///
/// Those of a [`BlockView`](crate::BlockView) share one list of inputs and one of outputs: a copy of one of them keeps
/// both in memory, for the whole block. [`TransactionView::to_owned_transaction`] keeps the transaction alone.
#[derive(Clone)]
pub struct TransactionView<'input> {
    version: i32,
    lists: ViewLists<'input>,
    lock_time: u32,
    /// The bytes the transaction was decoded from, and their format.
    received: ReceivedBytes<'input>,
}

/// Where the inputs and the outputs of a transaction are.
#[derive(Clone)]
enum ViewLists<'input> {
    /// Decoded alone, it has its own.
    Own(InputsAndOutputs<'input>),
    /// Decoded with its block, it has a part of those that the transactions of the block share. Two lists for a block take
    /// a third of the time of two for each transaction.
    OfBlock {
        /// `None` while the block is decoded. A cell that is filled once would spare the second pass over the transactions,
        /// but a view could then no longer be used where one of a shorter life is asked for.
        lists: Option<Arc<InputsAndOutputs<'input>>>,
        inputs: Range<usize>,
        outputs: Range<usize>,
    },
}

/// The inputs and the outputs of a transaction, or of every transaction of a block, one after the other.
#[derive(Clone)]
struct InputsAndOutputs<'input> {
    inputs: Vec<InputView<'input>>,
    outputs: Vec<OutputView<'input>>,
}

/// A transaction input decoded in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputView<'input> {
    previous_output: OutPoint,
    script_sig: &'input [u8],
    sequence: u32,
    witness: WitnessView<'input>,
}

/// A transaction output decoded in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutputView<'input> {
    value: SerializedAmount,
    script_pubkey: &'input [u8],
}

/// The witness stack of one input, read item by item from the received bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WitnessView<'input> {
    /// The items, each with its length prefix, as received.
    encoded_items: &'input [u8],
    item_count: usize,
}

impl<'input> WitnessView<'input> {
    /// The witness of an input before its witness is read, or without witness.
    pub(crate) const EMPTY: WitnessView<'static> = WitnessView {
        encoded_items: &[],
        item_count: 0,
    };

    /// A witness whose `item_count` items, each with its length prefix, fill exactly
    /// `encoded_items`, as the decoder has just checked.
    pub(crate) fn from_checked_items(encoded_items: &'input [u8], item_count: usize) -> Self {
        WitnessView {
            encoded_items,
            item_count,
        }
    }

    /// True when the stack has no item: the input has no witness. A stack of one empty item is
    /// not empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.item_count == 0
    }

    /// Number of items on the stack.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.item_count
    }

    /// The stack items, in order.
    #[must_use]
    pub fn items(&self) -> WitnessItems<'input> {
        WitnessItems {
            reader: ByteReader::new(self.encoded_items),
            unread_item_count: self.item_count,
        }
    }

    /// An owned copy of the stack.
    pub(crate) fn to_owned_witness(self) -> Witness {
        Witness::from_checked_items(self.encoded_items, self.item_count)
    }
}

/// Iterator over the items of a [`WitnessView`]. It yields exactly `item_count` items:
/// the witness bytes hold exactly those items, each with its length prefix.
#[derive(Debug, Clone)]
pub struct WitnessItems<'input> {
    reader: ByteReader<'input>,
    unread_item_count: usize,
}

impl<'input> Iterator for WitnessItems<'input> {
    type Item = &'input [u8];

    fn next(&mut self) -> Option<&'input [u8]> {
        let still_unread = self.unread_item_count.checked_sub(1)?;
        self.unread_item_count = still_unread;
        let length = self.reader.read_compact_size();
        let item = length.and_then(|length| {
            self.reader
                .read_bytes(usize::try_from(length).unwrap_or(usize::MAX))
        });
        // These bytes were read item by item when the view was decoded, or written so by a
        // `Witness`, so this read cannot fail. If that invariant ever broke, debug builds and
        // fuzzing stop here; release builds end the iteration, never panic.
        debug_assert!(item.is_ok(), "witness bytes no longer hold their items");
        if item.is_err() {
            self.unread_item_count = 0;
        }
        item.ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.unread_item_count, Some(self.unread_item_count))
    }
}

impl ExactSizeIterator for WitnessItems<'_> {}

impl FusedIterator for WitnessItems<'_> {}

impl<'input> TransactionView<'input> {
    /// Decodes one transaction from the reader, leaving what follows unread.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode(reader: &mut ByteReader<'input>) -> Result<TransactionView<'input>, DecodeError> {
        let mut lists = KeptLists::<ViewParts>::new();
        let decoded = decode_transaction(reader, &mut lists)?;
        let lists = InputsAndOutputs {
            inputs: lists.inputs,
            outputs: lists.outputs,
        };
        Ok(TransactionView::new(&decoded, ViewLists::Own(lists)))
    }

    /// Decodes the transactions of a block: their number, then each of them.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub(crate) fn decode_those_of_a_block(
        reader: &mut ByteReader<'input>,
    ) -> Result<Vec<TransactionView<'input>>, DecodeError> {
        let mut block_lists = InputsAndOutputs {
            inputs: Vec::new(),
            outputs: Vec::new(),
        };
        let mut transactions = reader.read_list(ListElement::TRANSACTION, |reader| {
            let first_input = block_lists.inputs.len();
            let first_output = block_lists.outputs.len();
            let decoded = decode_transaction(reader, &mut block_lists)?;
            let lists = ViewLists::OfBlock {
                lists: None,
                inputs: first_input..block_lists.inputs.len(),
                outputs: first_output..block_lists.outputs.len(),
            };
            Ok(TransactionView::new(&decoded, lists))
        })?;
        let shared_lists = Arc::new(block_lists);
        for transaction in &mut transactions {
            if let ViewLists::OfBlock { lists, .. } = &mut transaction.lists {
                *lists = Some(Arc::clone(&shared_lists));
            }
        }
        Ok(transactions)
    }

    fn new(decoded: &DecodedTransaction<'input>, lists: ViewLists<'input>) -> Self {
        TransactionView {
            version: decoded.version,
            lists,
            lock_time: decoded.lock_time,
            received: decoded.received,
        }
    }

    /// The transaction version, signed.
    #[must_use]
    pub fn version(&self) -> i32 {
        self.version
    }

    /// The inputs, in order.
    #[must_use]
    pub fn inputs(&self) -> &[InputView<'input>] {
        match &self.lists {
            ViewLists::Own(lists) => &lists.inputs,
            ViewLists::OfBlock { lists, inputs, .. } => {
                let of_block = lists
                    .as_ref()
                    .and_then(|lists| lists.inputs.get(inputs.clone()));
                debug_assert!(of_block.is_some(), "a block decoded without its inputs");
                of_block.unwrap_or_default()
            }
        }
    }

    /// The outputs, in order.
    #[must_use]
    pub fn outputs(&self) -> &[OutputView<'input>] {
        match &self.lists {
            ViewLists::Own(lists) => &lists.outputs,
            ViewLists::OfBlock { lists, outputs, .. } => {
                let of_block = lists
                    .as_ref()
                    .and_then(|lists| lists.outputs.get(outputs.clone()));
                debug_assert!(of_block.is_some(), "a block decoded without its outputs");
                of_block.unwrap_or_default()
            }
        }
    }

    /// The lock time, as encoded (a height or a Unix time, BIP65).
    #[must_use]
    pub fn lock_time(&self) -> u32 {
        self.lock_time
    }

    /// The exact bytes the transaction was decoded from: its encoding, since the decoder
    /// refuses every non-canonical one.
    #[must_use]
    pub fn encoding(&self) -> &'input [u8] {
        self.received.encoding
    }

    /// True when the transaction was received in the BIP144 format, which the decoder
    /// accepts only when at least one input carries witness data.
    #[must_use]
    pub fn has_witness(&self) -> bool {
        match self.received.format {
            ReceivedFormat::Legacy => false,
            ReceivedFormat::Witness { .. } => true,
        }
    }

    /// Txid and wtxid, hashed from the received bytes: the whole encoding for the wtxid,
    /// and version, inputs and outputs, lock time for the txid. Without witness both are
    /// the same hash (BIP141).
    #[must_use]
    pub fn identifiers(&self) -> TransactionIdentifiers {
        self.received.identifiers()
    }

    /// The [`identifiers`](TransactionView::identifiers) of each of `transactions`, in their order. They are hashed together,
    /// several at a time where the processor can: faster than one after the other for transactions that came in one message.
    ///
    /// ```
    /// # use bitcoin2050_primitives::{ByteReader, TransactionView};
    /// # let message = [[2, 0, 0, 0, 1].as_slice(), &[7; 36], &[0, 255, 255, 255, 255, 1], &[0; 8], &[0, 0, 0, 0, 0]].concat();
    /// let transaction = TransactionView::decode(&mut ByteReader::new(&message))?;
    /// let identifiers = TransactionView::identifiers_of_each(&[transaction.clone()]);
    /// assert_eq!(identifiers, [transaction.identifiers()]);
    /// # Ok::<(), bitcoin2050_primitives::DecodeError>(())
    /// ```
    #[must_use]
    pub fn identifiers_of_each(
        transactions: &[TransactionView<'_>],
    ) -> Vec<TransactionIdentifiers> {
        identifiers_of(transactions)
    }

    /// Its txid alone, as [`Transaction::txid`] gives it. For the wtxid too, ask once for the two, with
    /// [`identifiers`](TransactionView::identifiers).
    #[must_use]
    pub fn txid(&self) -> Txid {
        self.received.txid()
    }

    pub(crate) fn received_bytes(&self) -> ReceivedBytes<'input> {
        self.received
    }

    /// A transaction owning copies of the scripts and witness items.
    #[must_use]
    pub fn to_owned_transaction(&self) -> Transaction {
        let inputs = self
            .inputs()
            .iter()
            .copied()
            .map(InputView::to_owned_input)
            .collect();
        let outputs = self
            .outputs()
            .iter()
            .copied()
            .map(OutputView::to_owned_output)
            .collect();
        Transaction {
            version: self.version,
            inputs,
            outputs,
            lock_time: self.lock_time,
        }
    }
}

/// Two views are equal when they were decoded from the same bytes: everything else comes from them.
impl PartialEq for TransactionView<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.received == other.received
    }
}

impl Eq for TransactionView<'_> {}

/// The transaction alone, without the lists of its block.
impl fmt::Debug for TransactionView<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TransactionView")
            .field("version", &self.version)
            .field("inputs", &self.inputs())
            .field("outputs", &self.outputs())
            .field("lock_time", &self.lock_time)
            .field("received", &self.received)
            .finish()
    }
}

impl<'input> InputView<'input> {
    /// The output this input spends.
    #[must_use]
    pub fn previous_output(&self) -> OutPoint {
        self.previous_output
    }

    /// The unlocking script, as received.
    #[must_use]
    pub fn script_sig(&self) -> &'input [u8] {
        self.script_sig
    }

    /// The sequence number, as encoded (BIP68 relative lock time when enabled).
    #[must_use]
    pub fn sequence(&self) -> u32 {
        self.sequence
    }

    /// The witness stack; empty for an input without witness.
    #[must_use]
    pub fn witness(&self) -> WitnessView<'input> {
        self.witness
    }

    fn to_owned_input(self) -> TransactionInput {
        TransactionInput {
            previous_output: self.previous_output,
            script_sig: self.script_sig.to_vec(),
            sequence: self.sequence,
            witness: self.witness.to_owned_witness(),
        }
    }
}

impl<'input> OutputView<'input> {
    /// The value, as serialized: not judged by the decoder.
    #[must_use]
    pub fn value(&self) -> SerializedAmount {
        self.value
    }

    /// The locking script, as received.
    #[must_use]
    pub fn script_pubkey(&self) -> &'input [u8] {
        self.script_pubkey
    }

    fn to_owned_output(self) -> TransactionOutput {
        OwnedParts::output(DecodedOutput {
            value: self.value,
            script_pubkey: self.script_pubkey,
        })
    }
}

impl<'input> TransactionLists<'input> for InputsAndOutputs<'input> {
    #[inline]
    fn read_inputs(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<(), DecodeError> {
        for _ in 0..input_count {
            self.inputs.push(ViewParts::input(decode_input(reader)?));
        }
        Ok(())
    }

    #[inline]
    fn read_outputs(&mut self, reader: &mut ByteReader<'input>) -> Result<(), DecodeError> {
        for _ in 0..reader.read_size_or_count()? {
            self.outputs.push(ViewParts::output(decode_output(reader)?));
        }
        Ok(())
    }

    #[inline]
    fn read_witnesses(
        &mut self,
        reader: &mut ByteReader<'input>,
        input_count: usize,
    ) -> Result<WitnessesRead, DecodeError> {
        let first_input = self.inputs.len().saturating_sub(input_count);
        let inputs = self.inputs.get_mut(first_input..).unwrap_or_default();
        attach_witnesses::<ViewParts>(reader, inputs)
    }
}

/// Builds views: every piece borrows the received bytes.
pub(crate) struct ViewParts;

impl<'input> DecodedParts<'input> for ViewParts {
    type Input = InputView<'input>;
    type Output = OutputView<'input>;

    fn input(input: DecodedInput<'input>) -> InputView<'input> {
        InputView {
            previous_output: input.previous_output(),
            script_sig: input.script_sig,
            sequence: input.sequence,
            witness: WitnessView::EMPTY,
        }
    }

    fn output(output: DecodedOutput<'input>) -> OutputView<'input> {
        OutputView {
            value: output.value,
            script_pubkey: output.script_pubkey,
        }
    }

    fn attach_witness(input: &mut InputView<'input>, witness: WitnessView<'input>) {
        input.witness = witness;
    }
}

#[cfg(test)]
mod tests {
    use super::{TransactionView, ViewLists, WitnessView};
    use crate::reader::{ByteReader, DecodeError, DecodeErrorKind};
    use crate::transaction::{
        OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionInput,
        TransactionOutput,
    };
    use crate::witness::Witness;

    /// Size of the lock time, the last field of a transaction.
    const LOCK_TIME_SIZE_BYTES: usize = 4;

    fn witness_transaction() -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![TransactionInput {
                previous_output: OutPoint {
                    output_index: 1,
                    ..OutPoint::NULL
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Witness::from_items([vec![0x30; 72], Vec::new(), vec![0x02; 33]]),
            }],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(1_000),
                script_pubkey: vec![0x51, 0x20].into(),
            }],
            lock_time: 7,
        }
    }

    fn decoded_view(bytes: &[u8]) -> TransactionView<'_> {
        TransactionView::decode(&mut ByteReader::new(bytes)).unwrap()
    }

    #[test]
    fn passing_view_borrows_scripts_and_witness_items_from_the_input() {
        let bytes = witness_transaction().encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        let items: Vec<&[u8]> = view.inputs()[0].witness().items().collect();
        assert_eq!(items, [&[0x30; 72][..], &[][..], &[0x02; 33][..]]);
        let script_pubkey = view.outputs()[0].script_pubkey();
        assert_eq!(script_pubkey, [0x51, 0x20]);
        assert!(bytes.as_ptr_range().contains(&script_pubkey.as_ptr()));
    }

    /// Cutting the lock time and two bytes of the last item truncates that
    /// item: the exact error says so.
    #[test]
    fn breaking_truncated_witness_item_is_an_unexpected_end() {
        const CUT_BYTES: usize = LOCK_TIME_SIZE_BYTES + 2;
        const LAST_ITEM_SIZE_BYTES: usize = 33;
        let bytes = witness_transaction().encode(TransactionEncoding::WithWitness);
        let cut = &bytes[..bytes.len() - CUT_BYTES];
        let last_item_start = bytes.len() - LOCK_TIME_SIZE_BYTES - LAST_ITEM_SIZE_BYTES;
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: LAST_ITEM_SIZE_BYTES,
                available_bytes: LAST_ITEM_SIZE_BYTES - 2,
            },
            position_bytes: last_item_start,
        };
        assert_eq!(
            TransactionView::decode(&mut ByteReader::new(cut)),
            Err(expected)
        );
    }

    #[test]
    fn neutral_view_without_witness_has_no_witness_items() {
        let mut transaction = witness_transaction();
        transaction.inputs[0].witness = Witness::default();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        assert!(!view.has_witness());
        assert_eq!(view.inputs()[0].witness().items().count(), 0);
    }

    /// Every accessor returns its own field, as received. The values are chosen so that
    /// no constant answer (0, 1, -1, an empty or one-byte script) can match them: the
    /// round trip through `to_owned_transaction` reads the fields directly, so without
    /// this test the accessors could return anything.
    #[test]
    fn passing_every_accessor_returns_its_field_as_received() {
        let mut transaction = witness_transaction();
        transaction.version = 3;
        transaction.lock_time = 840_000;
        transaction.inputs[0].script_sig = vec![0x16, 0x00, 0x14];
        transaction.inputs[0].sequence = 0xffff_fffd;
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        let input = transaction.inputs[0].clone();
        let input_view = view.inputs()[0];
        assert_eq!(view.version(), 3);
        assert_eq!(view.lock_time(), 840_000);
        assert_eq!(input_view.script_sig(), input.script_sig.as_slice());
        assert_eq!(input_view.sequence(), 0xffff_fffd);
        assert_eq!(input_view.previous_output(), input.previous_output);
    }

    #[test]
    fn inverse_owned_copy_of_the_view_is_the_original_transaction() {
        let transaction = witness_transaction();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        assert_eq!(decoded_view(&bytes).to_owned_transaction(), transaction);
    }

    #[test]
    fn derived_view_encoding_and_identifiers_match_the_owned_transaction() {
        let transaction = witness_transaction();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        assert_eq!(view.encoding(), bytes);
        assert_eq!(view.identifiers(), transaction.identifiers());
        assert_eq!(view.inputs()[0].witness().item_count(), 3);
    }

    /// Even a witness emptied inside the crate (the only place the fields can
    /// still be written) cannot turn the txid of the received bytes into their wtxid:
    /// the identifiers follow the format recorded while decoding.
    #[test]
    fn breaking_emptying_a_view_witness_cannot_change_its_txid() {
        let transaction = witness_transaction();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let mut view = decoded_view(&bytes);
        let ViewLists::Own(lists) = &mut view.lists else {
            panic!("a transaction decoded alone has its own lists");
        };
        lists.inputs[0].witness = WitnessView::EMPTY;
        assert_eq!(view.identifiers().txid, transaction.txid());
        assert!(view.has_witness(), "the received bytes have a witness");
    }

    /// The item count is known, so collecting the items reserves it at once.
    #[test]
    fn derived_witness_items_size_hint_is_the_item_count() {
        let bytes = witness_transaction().encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        let mut items = view.inputs()[0].witness().items();
        assert_eq!(items.size_hint(), (3, Some(3)));
        items.next();
        assert_eq!(items.len(), 2);
    }

    /// The items yielded are exactly `item_count`, then the iterator stays done.
    #[test]
    fn derived_witness_items_yield_exactly_item_count_items() {
        let bytes = witness_transaction().encode(TransactionEncoding::WithWitness);
        let view = decoded_view(&bytes);
        let witness = view.inputs()[0].witness();
        let mut items = witness.items();
        assert_eq!(items.by_ref().count(), witness.item_count());
        assert_eq!(items.next(), None);
        assert_eq!(items.next(), None);
    }
}
