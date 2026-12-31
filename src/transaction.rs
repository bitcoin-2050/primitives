// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Transactions: types, decoding, encoding, txid and wtxid.
//!
//! Decoding is written once, in `decoder.rs`; a `Transaction` is built by it through
//! `OwnedParts`, directly, without going through a view.

#![warn(clippy::arithmetic_side_effects)]

use alloc::vec::Vec;
use core::fmt;

use crate::block::weight_units_from_sizes;
use crate::constants::{
    COIN_SATS, MIN_INPUT_SIZE_BYTES, SEGWIT_MARKER, SEGWIT_WITNESS_FLAG, WITNESS_SCALE_FACTOR,
};
use crate::decoder::{
    DecodedInput, DecodedOutput, DecodedParts, KeptLists, ReceivedBytes, decode_transaction,
};
use crate::encode::{
    ByteSink, LARGEST_SINGLE_BYTE_LENGTH, length_prefixed_size_bytes, length_size_bytes,
    write_length, write_length_prefixed_bytes,
};
use crate::hash::{Hash256, Sha256, Txid, Wtxid};
use crate::reader::{ByteReader, DecodeError, decode_whole};
use crate::script_bytes::ScriptBytes;
use crate::view::WitnessView;
use crate::witness::Witness;

/// An output value as serialized, in satoshis: any `i64`. It is shown in bitcoins, `0.00050000 BTC`, and read from
/// them: `"0.0005".parse()`.
///
/// The decoder does not judge it. The range check `[0, MAX_MONEY]` is a consensus rule
/// (CVE-2010-5139), applied later by the rule engine, not by the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SerializedAmount(pub i64);

const SATOSHIS_IN_ONE: u64 = COIN_SATS.unsigned_abs();

impl fmt::Display for SerializedAmount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let satoshis = self.0.unsigned_abs();
        let whole = satoshis / SATOSHIS_IN_ONE;
        let rest = satoshis % SATOSHIS_IN_ONE;
        write!(formatter, "{sign}{whole}.{rest:08} BTC")
    }
}

/// A reference to an output of an earlier transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OutPoint {
    /// The transaction that created the output.
    pub txid: Txid,
    /// Position of the output in that transaction's output list.
    pub output_index: u32,
}

impl OutPoint {
    /// The "null" previous output of a coinbase input: zero txid, index `u32::MAX`.
    pub const NULL: OutPoint = OutPoint {
        txid: Txid::from_hash(Hash256::ZERO),
        output_index: u32::MAX,
    };
}

/// A transaction input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInput {
    /// The output this input spends.
    pub previous_output: OutPoint,
    /// The unlocking script.
    pub script_sig: Vec<u8>,
    /// The sequence number, as encoded (BIP68 relative lock time when enabled).
    pub sequence: u32,
    /// The witness stack; empty for an input without witness.
    pub witness: Witness,
}

impl TransactionInput {
    /// True when the input carries witness data.
    #[must_use]
    pub fn has_witness(&self) -> bool {
        !self.witness.is_empty()
    }
}

/// A transaction output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionOutput {
    /// The value, as serialized: not judged by the decoder.
    pub value: SerializedAmount,
    /// The locking script.
    pub script_pubkey: ScriptBytes,
}

/// A transaction, as decoded: no consensus rule has been checked.
///
/// In three places, the network and rust-bitcoin 0.32 disagree on what decodes. This decoder
/// follows the network:
///
/// - Nodes decode a transaction without inputs whose flags byte is zero, such as
///   `01000000000000000000`. rust-bitcoin refuses it.
/// - Nodes refuse a transaction with the witness flag and no input ("Superfluous witness
///   record"). rust-bitcoin accepts it.
/// - Nodes cap every length at 32 MiB. rust-bitcoin caps the witness of an input at 4,000,000
///   bytes.
///
/// Whether a block is valid does not change: consensus refuses such transactions anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    /// The transaction version, signed.
    pub version: i32,
    /// The inputs, in order.
    pub inputs: Vec<TransactionInput>,
    /// The outputs, in order.
    pub outputs: Vec<TransactionOutput>,
    /// The lock time, as encoded (a height or a Unix time, BIP65).
    pub lock_time: u32,
}

/// Which serialization to produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionEncoding {
    /// BIP144 format when the transaction has a witness, legacy format otherwise: the
    /// encoding a node sends to its peers.
    WithWitness,
    /// Legacy format: the bytes hashed into the txid.
    WithoutWitness,
}

impl Transaction {
    /// Decodes one transaction from the reader, leaving what follows unread.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Transaction, DecodeError> {
        let (transaction, _) = Transaction::decode_with_received_bytes(reader)?;
        Ok(transaction)
    }

    /// Decodes one transaction and computes its identifiers from the bytes it was
    /// decoded from, without encoding it again.
    ///
    /// The decoder refuses every non-canonical encoding, so the received bytes are
    /// exactly the encoding (shown by tests and fuzzing on the bytes the decoder
    /// accepts): hashing them gives the same identifiers as hashing a fresh encoding.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position.
    pub fn decode_with_identifiers(
        reader: &mut ByteReader<'_>,
    ) -> Result<(Transaction, TransactionIdentifiers), DecodeError> {
        let (transaction, received) = Transaction::decode_with_received_bytes(reader)?;
        Ok((transaction, received.identifiers()))
    }

    pub(crate) fn decode_with_received_bytes<'input>(
        reader: &mut ByteReader<'input>,
    ) -> Result<(Transaction, ReceivedBytes<'input>), DecodeError> {
        let mut lists = KeptLists::<OwnedParts>::new();
        let decoded = decode_transaction(reader, &mut lists)?;
        let transaction = Transaction {
            version: decoded.version,
            inputs: lists.inputs,
            outputs: lists.outputs,
            lock_time: decoded.lock_time,
        };
        Ok((transaction, decoded.received))
    }

    /// Decodes a transaction that must use every byte of `bytes`, as a node does with a raw
    /// transaction.
    ///
    /// # Errors
    ///
    /// The first [`DecodeError`] met, with its position;
    /// [`DecodeErrorKind::TrailingBytes`](crate::DecodeErrorKind::TrailingBytes) if
    /// bytes remain.
    pub fn decode_exact(bytes: &[u8]) -> Result<Transaction, DecodeError> {
        decode_whole(bytes, Transaction::decode)
    }

    /// True when at least one input carries witness data.
    #[must_use]
    pub fn has_witness(&self) -> bool {
        self.inputs.iter().any(TransactionInput::has_witness)
    }

    /// True for the first transaction of a block: one input spending the null outpoint.
    #[must_use]
    pub fn is_coinbase(&self) -> bool {
        match self.inputs.as_slice() {
            [only_input] => only_input.previous_output == OutPoint::NULL,
            _ => false,
        }
    }

    /// The serialized transaction.
    ///
    /// Encoding writes any transaction, but not every one decodes back to itself: a transaction
    /// without input and with outputs is written `version, 0x00, 0x01, ...`, which every
    /// decoder reads as the BIP144 marker and flag; and a script or item longer than
    /// [`MAX_SIZE_OR_COUNT`](crate::constants::MAX_SIZE_OR_COUNT) is written, then refused by
    /// the decoder. Bytes the decoder accepted always encode back to themselves.
    #[must_use]
    pub fn encode(&self, encoding: TransactionEncoding) -> Vec<u8> {
        let mut buffer = Vec::with_capacity(self.encoded_size_bytes(encoding));
        self.encode_into(&mut buffer, encoding);
        buffer
    }

    /// Writes the serialized transaction into `sink`: a buffer, a hasher or a counter.
    /// The limits of [`Transaction::encode`] apply.
    pub fn encode_into(&self, sink: &mut impl ByteSink, encoding: TransactionEncoding) {
        let writes_witness = encoding == TransactionEncoding::WithWitness && self.has_witness();
        sink.write_bytes(&self.version.to_le_bytes());
        if writes_witness {
            sink.write_bytes(&[SEGWIT_MARKER, SEGWIT_WITNESS_FLAG]);
        }
        encode_inputs(sink, &self.inputs);
        encode_outputs(sink, &self.outputs);
        if writes_witness {
            encode_witnesses(sink, &self.inputs);
        }
        sink.write_bytes(&self.lock_time.to_le_bytes());
    }

    /// Encoded size in bytes, added up without building the encoding.
    #[must_use]
    pub fn encoded_size_bytes(&self, encoding: TransactionEncoding) -> usize {
        let fixed_size_bytes = VERSION_SIZE_BYTES.saturating_add(LOCK_TIME_SIZE_BYTES);
        let base_size_bytes = fixed_size_bytes
            .saturating_add(inputs_size_bytes(&self.inputs))
            .saturating_add(outputs_size_bytes(&self.outputs));
        if encoding == TransactionEncoding::WithoutWitness || !self.has_witness() {
            return base_size_bytes;
        }
        let marker_and_flag_size_bytes = [SEGWIT_MARKER, SEGWIT_WITNESS_FLAG].len();
        base_size_bytes
            .saturating_add(marker_and_flag_size_bytes)
            .saturating_add(witnesses_size_bytes(&self.inputs))
    }

    /// The weight of the transaction (BIP141): each byte outside the witnesses counts four times.
    #[must_use]
    pub fn weight_units(&self) -> u64 {
        weight_units_from_sizes(
            self.encoded_size_bytes(TransactionEncoding::WithoutWitness),
            self.encoded_size_bytes(TransactionEncoding::WithWitness),
        )
    }

    /// The virtual size, in vbytes: a quarter of the weight, rounded up. The fee divided by it is the fee
    /// rate.
    #[must_use]
    pub fn virtual_size_vbytes(&self) -> u64 {
        self.weight_units().div_ceil(WITNESS_SCALE_FACTOR)
    }

    /// Double SHA-256 of the serialization without witness, hashed while encoding.
    #[must_use]
    pub fn txid(&self) -> Txid {
        let txid_hash = self.double_sha256_of_encoding(TransactionEncoding::WithoutWitness);
        Txid::from_hash(txid_hash)
    }

    /// Double SHA-256 of the full serialization; equal to the txid without witness (BIP141).
    #[must_use]
    pub fn wtxid(&self) -> Wtxid {
        let wtxid_hash = self.double_sha256_of_encoding(TransactionEncoding::WithWitness);
        Wtxid::from_hash(wtxid_hash)
    }

    /// Txid and wtxid together, hashing only once when there is no witness: both are then the
    /// same hash (BIP141).
    #[must_use]
    pub fn identifiers(&self) -> TransactionIdentifiers {
        let txid = self.txid();
        if !self.has_witness() {
            return TransactionIdentifiers::without_witness(txid);
        }
        TransactionIdentifiers {
            txid,
            wtxid: self.wtxid(),
        }
    }

    /// Streams the encoding into the first SHA-256 pass: no intermediate buffer.
    fn double_sha256_of_encoding(&self, encoding: TransactionEncoding) -> Hash256 {
        let mut first_pass = Sha256::new();
        self.encode_into(&mut first_pass, encoding);
        Hash256::from_first_sha256_pass(first_pass)
    }
}

/// The txid and the wtxid of one transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransactionIdentifiers {
    /// Hash of the encoding without witness.
    pub txid: Txid,
    /// Hash of the full encoding.
    pub wtxid: Wtxid,
}

impl TransactionIdentifiers {
    /// Without witness, the wtxid is the txid (BIP141).
    pub(crate) fn without_witness(txid: Txid) -> TransactionIdentifiers {
        TransactionIdentifiers {
            txid,
            wtxid: Wtxid::from_hash(*txid.as_hash()),
        }
    }
}

/// Builds a transaction that owns its data: scripts and witness items are copied once,
/// straight from the received bytes. Also used to copy a view into owned data, so the
/// two paths build inputs and outputs in a single place.
pub(crate) struct OwnedParts;

impl<'input> DecodedParts<'input> for OwnedParts {
    type Input = TransactionInput;
    type Output = TransactionOutput;

    fn input(input: DecodedInput<'input>) -> TransactionInput {
        TransactionInput {
            previous_output: input.previous_output(),
            script_sig: input.script_sig.to_vec(),
            sequence: input.sequence,
            witness: Witness::default(),
        }
    }

    fn output(output: DecodedOutput<'input>) -> TransactionOutput {
        TransactionOutput {
            value: output.value,
            script_pubkey: ScriptBytes::from(output.script_pubkey),
        }
    }

    fn attach_witness(input: &mut TransactionInput, witness: WitnessView<'input>) {
        input.witness = witness.to_owned_witness();
    }
}

/// Sizes of the fields that have one, in bytes.
const VERSION_SIZE_BYTES: usize = 4;
const LOCK_TIME_SIZE_BYTES: usize = 4;
const TXID_SIZE_BYTES: usize = 32;
const OUTPUT_INDEX_SIZE_BYTES: usize = 4;
const VALUE_SIZE_BYTES: usize = 8;
/// An input whose script is empty: the smallest one.
const INPUT_WITHOUT_SCRIPT_SIZE_BYTES: usize = MIN_INPUT_SIZE_BYTES;

fn encode_inputs(sink: &mut impl ByteSink, inputs: &[TransactionInput]) {
    write_length(sink, inputs.len());
    for input in inputs {
        if input.script_sig.is_empty() {
            sink.write_bytes(&input_without_script(input));
            continue;
        }
        sink.write_bytes(input.previous_output.txid.as_hash().as_bytes());
        sink.write_bytes(&input.previous_output.output_index.to_le_bytes());
        write_length_prefixed_bytes(sink, &input.script_sig);
        sink.write_bytes(&input.sequence.to_le_bytes());
    }
}

/// An input that spends by its witness alone, as most do: a size known beforehand, so one write instead of
/// five.
fn input_without_script(input: &TransactionInput) -> [u8; INPUT_WITHOUT_SCRIPT_SIZE_BYTES] {
    const NO_SCRIPT: u8 = 0;
    let mut encoded = [NO_SCRIPT; INPUT_WITHOUT_SCRIPT_SIZE_BYTES];
    let (txid, after_txid) = encoded.split_at_mut(TXID_SIZE_BYTES);
    let (output_index, after_index) = after_txid.split_at_mut(OUTPUT_INDEX_SIZE_BYTES);
    let (_script_length, sequence) = after_index.split_at_mut(1);
    txid.copy_from_slice(input.previous_output.txid.as_hash().as_bytes());
    output_index.copy_from_slice(&input.previous_output.output_index.to_le_bytes());
    sequence.copy_from_slice(&input.sequence.to_le_bytes());
    encoded
}

fn inputs_size_bytes(inputs: &[TransactionInput]) -> usize {
    let without_script_length = INPUT_WITHOUT_SCRIPT_SIZE_BYTES - 1;
    let sizes = inputs.iter().map(|input| {
        without_script_length.saturating_add(length_prefixed_size_bytes(&input.script_sig))
    });
    sizes.fold(length_size_bytes(inputs.len()), usize::saturating_add)
}

fn encode_outputs(sink: &mut impl ByteSink, outputs: &[TransactionOutput]) {
    write_length(sink, outputs.len());
    for output in outputs {
        match u8::try_from(output.script_pubkey.len()) {
            Ok(script_length) if output.script_pubkey.len() <= LARGEST_SINGLE_BYTE_LENGTH => {
                // Nearly every output: the amount and the length in one write.
                let mut value_and_length = [script_length; VALUE_SIZE_BYTES + 1];
                let (value, _length) = value_and_length.split_at_mut(VALUE_SIZE_BYTES);
                value.copy_from_slice(&output.value.0.to_le_bytes());
                sink.write_bytes(&value_and_length);
                sink.write_bytes(&output.script_pubkey);
            }
            Ok(_) | Err(_) => {
                sink.write_bytes(&output.value.0.to_le_bytes());
                write_length_prefixed_bytes(sink, &output.script_pubkey);
            }
        }
    }
}

fn outputs_size_bytes(outputs: &[TransactionOutput]) -> usize {
    let sizes = outputs.iter().map(|output| {
        VALUE_SIZE_BYTES.saturating_add(length_prefixed_size_bytes(&output.script_pubkey))
    });
    sizes.fold(length_size_bytes(outputs.len()), usize::saturating_add)
}

fn encode_witnesses(sink: &mut impl ByteSink, inputs: &[TransactionInput]) {
    for input in inputs {
        write_length(sink, input.witness.item_count());
        sink.write_bytes(input.witness.encoded_items());
    }
}

fn witnesses_size_bytes(inputs: &[TransactionInput]) -> usize {
    let sizes = inputs.iter().map(|input| {
        let count_size_bytes = length_size_bytes(input.witness.item_count());
        count_size_bytes.saturating_add(input.witness.encoded_items().len())
    });
    sizes.fold(0, usize::saturating_add)
}

#[cfg(test)]
mod tests {
    use super::{
        OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionIdentifiers,
        TransactionInput, TransactionOutput,
    };
    use crate::encode::ByteCounter;
    use crate::reader::{ByteReader, DecodeError, DecodeErrorKind};
    use crate::witness::Witness;

    /// Size of the version, the first field of a transaction.
    const VERSION_SIZE_BYTES: usize = 4;
    /// Position of the optional-data flags byte, after the version and the marker.
    const FLAGS_POSITION: usize = VERSION_SIZE_BYTES + 1;

    fn spending_input(witness_items: Vec<Vec<u8>>) -> TransactionInput {
        TransactionInput {
            previous_output: OutPoint {
                output_index: 0,
                ..OutPoint::NULL
            },
            script_sig: vec![0x51],
            sequence: 0xffff_ffff,
            witness: Witness::from_items(witness_items),
        }
    }

    fn sample_transaction(witness_items: Vec<Vec<u8>>) -> Transaction {
        Transaction {
            version: 2,
            inputs: vec![spending_input(witness_items)],
            outputs: vec![TransactionOutput {
                value: SerializedAmount(50_000),
                script_pubkey: vec![0x00, 0x14].into(),
            }],
            lock_time: 0,
        }
    }

    #[test]
    fn passing_witness_transaction_round_trips() {
        let transaction = sample_transaction(vec![vec![0xaa; 72], vec![0x02; 33]]);
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        assert_eq!(Transaction::decode_exact(&bytes), Ok(transaction));
    }

    #[test]
    fn breaking_witness_flag_with_only_empty_witnesses_is_refused() {
        let mut bytes = sample_transaction(Vec::new()).encode(TransactionEncoding::WithoutWitness);
        bytes.splice(4..4, [0x00, 0x01]);
        let lock_time_start = bytes.len() - 4;
        bytes.insert(lock_time_start, 0x00);
        let expected = DecodeError {
            kind: DecodeErrorKind::SuperfluousWitnessRecord,
            position_bytes: FLAGS_POSITION,
        };
        assert_eq!(Transaction::decode_exact(&bytes), Err(expected));
    }

    #[test]
    fn breaking_unknown_optional_data_flags_are_refused() {
        let mut bytes = sample_transaction(Vec::new()).encode(TransactionEncoding::WithoutWitness);
        bytes.splice(4..4, [0x00, 0x02]);
        let expected = DecodeError {
            kind: DecodeErrorKind::UnknownTransactionOptionalData { flags: 0x02 },
            position_bytes: FLAGS_POSITION,
        };
        assert_eq!(Transaction::decode_exact(&bytes), Err(expected));
    }

    #[test]
    fn breaking_every_truncation_is_an_unexpected_end() {
        let bytes =
            sample_transaction(vec![vec![0xaa; 10]]).encode(TransactionEncoding::WithWitness);
        for cut in 0..bytes.len() {
            let error = Transaction::decode_exact(&bytes[..cut]).unwrap_err();
            assert!(
                matches!(error.kind, DecodeErrorKind::UnexpectedEnd { .. }),
                "cut {cut}: {error}"
            );
        }
    }

    #[test]
    fn breaking_huge_announced_count_fails_without_trusting_it() {
        let bytes = [2, 0, 0, 0, 0xfe, 0xff, 0xff, 0xff, 0x01];
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 32,
                available_bytes: 0,
            },
            position_bytes: bytes.len(),
        };
        assert_eq!(Transaction::decode_exact(&bytes), Err(expected));
    }

    #[test]
    fn neutral_values_outside_the_money_range_are_decoded_not_judged() {
        let mut transaction = sample_transaction(Vec::new());
        transaction.outputs[0].value = SerializedAmount(-1);
        let bytes = transaction.encode(TransactionEncoding::WithoutWitness);
        assert_eq!(
            Transaction::decode_exact(&bytes).map(|decoded| decoded.outputs[0].value),
            Ok(SerializedAmount(-1))
        );
    }

    #[test]
    fn neutral_witness_encoding_without_witness_is_the_legacy_encoding() {
        let transaction = sample_transaction(Vec::new());
        let with_witness = transaction.encode(TransactionEncoding::WithWitness);
        assert_eq!(
            with_witness,
            transaction.encode(TransactionEncoding::WithoutWitness)
        );
        assert_eq!(transaction.txid().as_hash(), transaction.wtxid().as_hash());
    }

    /// Nodes read an empty input list followed by a zero byte as an empty transaction: the zero
    /// byte is taken as the flags, and no output list is read.
    #[test]
    fn inverse_empty_input_list_with_zero_flags_reads_no_outputs() {
        let bytes = [1, 0, 0, 0, 0x00, 0x00, 0, 0, 0, 0];
        let transaction = Transaction::decode_exact(&bytes).unwrap();
        assert_eq!(transaction.inputs, Vec::new());
        assert_eq!(transaction.outputs, Vec::new());
        assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
    }

    #[test]
    fn derived_txid_ignores_the_witness_and_wtxid_does_not() {
        let without_witness = sample_transaction(Vec::new());
        let with_witness = sample_transaction(vec![vec![0x01]]);
        assert_eq!(without_witness.txid(), with_witness.txid());
        assert_ne!(
            with_witness.txid().as_hash(),
            with_witness.wtxid().as_hash()
        );
    }

    #[test]
    fn derived_trailing_bytes_after_a_transaction_are_refused() {
        let mut bytes = sample_transaction(Vec::new()).encode(TransactionEncoding::WithoutWitness);
        let transaction_len = bytes.len();
        bytes.push(0x00);
        let expected = DecodeError {
            kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            position_bytes: transaction_len,
        };
        assert_eq!(Transaction::decode_exact(&bytes), Err(expected));
    }

    #[test]
    fn inverse_identifiers_equal_the_separate_computations() {
        for transaction in [
            sample_transaction(Vec::new()),
            sample_transaction(vec![vec![0x01; 3]]),
        ] {
            let separately = TransactionIdentifiers {
                txid: transaction.txid(),
                wtxid: transaction.wtxid(),
            };
            assert_eq!(transaction.identifiers(), separately);
        }
    }

    #[test]
    fn passing_single_input_spending_the_null_outpoint_is_a_coinbase() {
        let mut coinbase = sample_transaction(Vec::new());
        coinbase.inputs[0].previous_output = OutPoint::NULL;
        assert!(coinbase.is_coinbase());
    }

    /// Output 0 of the zero txid is not the null outpoint, whose index is `u32::MAX`.
    #[test]
    fn breaking_spending_output_zero_of_the_zero_txid_is_not_a_coinbase() {
        assert!(!sample_transaction(Vec::new()).is_coinbase());
    }

    #[test]
    fn breaking_null_outpoint_among_two_inputs_is_not_a_coinbase() {
        let mut two_inputs = sample_transaction(Vec::new());
        two_inputs.inputs[0].previous_output = OutPoint::NULL;
        two_inputs.inputs.push(spending_input(Vec::new()));
        assert!(!two_inputs.is_coinbase());
    }

    #[test]
    fn breaking_transaction_without_input_is_not_a_coinbase() {
        let mut no_input = sample_transaction(Vec::new());
        no_input.inputs.clear();
        assert!(!no_input.is_coinbase());
    }

    /// Without input but with an output, the legacy encoding starts like the BIP144 marker and
    /// flag; every decoder reads it that way and then finds no witness. Documented on `encode`.
    #[test]
    fn breaking_encoding_without_inputs_but_with_outputs_is_not_decoded_back() {
        let mut without_inputs = sample_transaction(Vec::new());
        without_inputs.inputs.clear();
        without_inputs.outputs = vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: Vec::new().into(),
        }];
        let bytes = without_inputs.encode(TransactionEncoding::WithWitness);
        let expected = DecodeError {
            kind: DecodeErrorKind::SuperfluousWitnessRecord,
            position_bytes: FLAGS_POSITION,
        };
        assert_eq!(Transaction::decode_exact(&bytes), Err(expected));
    }

    #[test]
    fn derived_counted_size_equals_the_encoded_length() {
        for transaction in [
            sample_transaction(Vec::new()),
            sample_transaction(vec![vec![0x01; 300]]),
        ] {
            for encoding in [
                TransactionEncoding::WithWitness,
                TransactionEncoding::WithoutWitness,
            ] {
                assert_eq!(
                    transaction.encoded_size_bytes(encoding),
                    transaction.encode(encoding).len()
                );
            }
        }
    }

    /// The size is added up from the parts, and the encoding written from them: around each length whose
    /// `CompactSize` grows, for a script, an item and each count, both say the same, and so does a sink that
    /// counts what it is given.
    #[test]
    fn derived_the_size_is_right_around_each_length_that_takes_more_bytes() {
        let assert_size = |transaction: &Transaction, what: &str| {
            for encoding in [
                TransactionEncoding::WithWitness,
                TransactionEncoding::WithoutWitness,
            ] {
                let mut counter = ByteCounter::default();
                transaction.encode_into(&mut counter, encoding);
                let size_bytes = transaction.encoded_size_bytes(encoding);
                assert_eq!(size_bytes, counter.counted_bytes(), "{what}");
                assert_eq!(size_bytes, transaction.encode(encoding).len(), "{what}");
            }
        };
        for length in [0, 1, 0xfc, 0xfd, 0xffff, 0x1_0000] {
            let base = || sample_transaction(vec![vec![1]]);
            let mut long_script_sig = base();
            long_script_sig.inputs[0].script_sig = vec![1; length];
            assert_size(&long_script_sig, &format!("script_sig of {length}"));
            let mut long_script_pubkey = base();
            long_script_pubkey.outputs[0].script_pubkey = vec![1; length].into();
            assert_size(&long_script_pubkey, &format!("script_pubkey of {length}"));
            let long_item = sample_transaction(vec![vec![1; length]]);
            assert_size(&long_item, &format!("witness item of {length}"));
            let many_items = sample_transaction(vec![Vec::new(); length]);
            assert_size(&many_items, &format!("{length} witness items"));
            let mut many_inputs = base();
            many_inputs.inputs = vec![spending_input(Vec::new()); length];
            assert_size(&many_inputs, &format!("{length} inputs"));
            let mut many_outputs = base();
            many_outputs.outputs = vec![many_outputs.outputs[0].clone(); length];
            assert_size(&many_outputs, &format!("{length} outputs"));
        }
    }

    /// An input without script is written at once: its bytes are those of its fields, one after the other.
    #[test]
    fn neutral_an_input_without_script_is_written_as_its_fields() {
        let mut transaction = sample_transaction(Vec::new());
        transaction.inputs[0].script_sig.clear();
        transaction.inputs[0].previous_output.output_index = 0x0403_0201;
        transaction.inputs[0].sequence = 0x0807_0605;
        let input = &transaction.inputs[0];
        let expected = [
            &input.previous_output.txid.as_hash().as_bytes()[..],
            &[1, 2, 3, 4, 0, 5, 6, 7, 8],
        ]
        .concat();
        let encoded = transaction.encode(TransactionEncoding::WithoutWitness);
        let after_version_and_count = VERSION_SIZE_BYTES + 1;
        assert_eq!(encoded[after_version_and_count..][..41], expected);
    }

    /// Hashing the received bytes gives the identifiers of a fresh encoding, with and without
    /// witness, including the empty transaction.
    #[test]
    fn derived_identifiers_from_received_bytes_equal_those_of_a_fresh_encoding() {
        let mut empty_transaction = sample_transaction(Vec::new());
        empty_transaction.inputs.clear();
        empty_transaction.outputs.clear();
        for transaction in [
            sample_transaction(Vec::new()),
            sample_transaction(vec![vec![0x01; 3], vec![]]),
            empty_transaction,
        ] {
            let bytes = transaction.encode(TransactionEncoding::WithWitness);
            let (decoded, identifiers) =
                Transaction::decode_with_identifiers(&mut ByteReader::new(&bytes)).unwrap();
            assert_eq!(decoded, transaction);
            assert_eq!(identifiers, transaction.identifiers());
        }
    }

    #[test]
    fn breaking_decoding_with_identifiers_refuses_what_decoding_refuses() {
        let bytes =
            sample_transaction(vec![vec![0xaa; 10]]).encode(TransactionEncoding::WithWitness);
        for cut in [0, 5, bytes.len() - 1] {
            let with_identifiers =
                Transaction::decode_with_identifiers(&mut ByteReader::new(&bytes[..cut]));
            let plain = Transaction::decode(&mut ByteReader::new(&bytes[..cut]));
            assert_eq!(
                with_identifiers
                    .map(|(_, identifiers)| identifiers)
                    .unwrap_err(),
                plain.unwrap_err()
            );
        }
    }
}
