// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Transaction vectors known to be valid or invalid on the network, decoded by this crate and
//! by rust-bitcoin, must give the same verdicts, the same bytes and the same identifiers.

#[path = "support/exact_view.rs"]
mod exact_view;
#[path = "support/reference_identifiers.rs"]
mod reference_identifiers;

use bitcoin::consensus::encode;
use bitcoin::hex::FromHex;
use bitcoin2050_primitives::constants::{
    COMPACT_SIZE_U16_PREFIX, SEGWIT_MARKER, SEGWIT_WITNESS_FLAG,
};
use bitcoin2050_primitives::{
    ByteReader, DecodeError, DecodeErrorKind, Transaction, TransactionEncoding,
};

/// Position of the serialized transaction in each entry of the vector files.
const SERIALIZED_TRANSACTION_POSITION: usize = 1;

/// Transactions in `tx_valid.json` (comment entries aside), counted apart: a parsing change
/// that loses some of them is seen.
const VALID_VECTOR_COUNT: usize = 121;

/// Transactions in `tx_invalid.json`, comment entries aside.
const INVALID_VECTOR_COUNT: usize = 93;

/// Valid vectors without witness (the others start with the BIP144 marker and flag),
/// counted apart: a parsing change that loses some of them is seen.
const VALID_LEGACY_VECTOR_COUNT: usize = 93;

/// Size of the version field that starts every transaction (`int32_t`).
const VERSION_SIZE_BYTES: usize = 4;

/// Size of the lock time field that ends every transaction (`uint32_t`).
const LOCK_TIME_SIZE_BYTES: usize = 4;

/// An empty witness stack: its item count, zero.
const EMPTY_WITNESS: u8 = 0x00;

/// Optional-data flags with only an unknown bit set (BIP144 defines only bit 0).
const UNKNOWN_FLAGS: u8 = 0x02;

/// The serialized transactions of a vector file; comment entries are skipped.
fn serialized_transactions(json_text: &str) -> Vec<Vec<u8>> {
    let entries: Vec<serde_json::Value> = serde_json::from_str(json_text).unwrap();
    let mut transactions = Vec::new();
    for entry in entries {
        let Some(serialized_hex) = entry
            .get(SERIALIZED_TRANSACTION_POSITION)
            .and_then(|value| value.as_str())
        else {
            continue;
        };
        transactions.push(Vec::<u8>::from_hex(serialized_hex).unwrap());
    }
    transactions
}

fn valid_vectors() -> Vec<Vec<u8>> {
    let vectors = serialized_transactions(include_str!("data/tx_valid.json"));
    assert_eq!(vectors.len(), VALID_VECTOR_COUNT);
    vectors
}

fn invalid_vectors() -> Vec<Vec<u8>> {
    let vectors = serialized_transactions(include_str!("data/tx_invalid.json"));
    assert_eq!(vectors.len(), INVALID_VECTOR_COUNT);
    vectors
}

#[test]
fn passing_every_valid_vector_decodes_and_round_trips_to_the_byte() {
    for bytes in valid_vectors() {
        let transaction = Transaction::decode_exact(&bytes).unwrap();
        assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
    }
}

#[test]
fn passing_txid_and_wtxid_match_rust_bitcoin_on_every_valid_vector() {
    for bytes in valid_vectors() {
        let ours = Transaction::decode_exact(&bytes).unwrap();
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        let identifiers = ours.identifiers();
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, &reference);
        assert!(is_reference_identifiers, "{bytes:02x?}");
    }
}

/// The invalid vectors break consensus rules, not the encoding: all of them must decode,
/// because judging consensus is not the decoder's job. Both decoders agree.
#[test]
fn derived_invalid_vectors_are_consensus_invalid_but_decodable() {
    for bytes in invalid_vectors() {
        let ours = Transaction::decode_exact(&bytes);
        let reference = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&bytes);
        assert!(ours.is_ok(), "refused: {bytes:02x?}");
        assert!(reference.is_ok(), "rust-bitcoin refused: {bytes:02x?}");
    }
}

/// rust-bitcoin 0.32's refusal, named once per malformed encoding below.
#[derive(Debug, Clone, Copy)]
enum ReferenceRefusal {
    ParseFailed(&'static str),
    UnsupportedSegwitFlag(u8),
    NonMinimalVarInt,
}

/// rust-bitcoin's message for a witness flag with only empty witnesses
/// (`bitcoin-0.32.103 src/blockdata/transaction.rs`, `Decodable for Transaction`).
const REFERENCE_NO_WITNESS_MESSAGE: &str = "witness flag set but no witnesses present";

/// rust-bitcoin's message for bytes left after a value (`src/consensus/encode.rs`,
/// `deserialize`).
const REFERENCE_TRAILING_DATA_MESSAGE: &str =
    "data not consumed entirely when explicitly deserializing";

fn is_reference_refusal(error: &encode::Error, expected: ReferenceRefusal) -> bool {
    match (error, expected) {
        (encode::Error::ParseFailed(message), ReferenceRefusal::ParseFailed(expected_message)) => {
            *message == expected_message
        }
        (
            encode::Error::UnsupportedSegwitFlag(flags),
            ReferenceRefusal::UnsupportedSegwitFlag(expected_flags),
        ) => *flags == expected_flags,
        (encode::Error::NonMinimalVarInt, ReferenceRefusal::NonMinimalVarInt) => true,
        _ => false,
    }
}

/// One deliberately broken encoding, with the exact refusal of each decoder.
struct MalformedEncoding {
    description: &'static str,
    bytes: Vec<u8>,
    expected_kind: DecodeErrorKind,
    expected_reference_refusal: ReferenceRefusal,
}

/// The broken variants below insert a single witness count: they need exactly one input,
/// whatever the order of the vector file.
fn is_one_input_one_output_legacy(transaction: &Transaction) -> bool {
    !transaction.has_witness() && transaction.inputs.len() == 1 && transaction.outputs.len() == 1
}

/// A valid one-input, one-output legacy transaction, then deliberately broken variants.
fn malformed_encodings() -> Vec<MalformedEncoding> {
    let legacy_transaction = valid_vectors()
        .into_iter()
        .map(|bytes| Transaction::decode_exact(&bytes).unwrap())
        .find(is_one_input_one_output_legacy)
        .unwrap();
    assert_eq!(legacy_transaction.inputs.len(), 1);
    let legacy = legacy_transaction.encode(TransactionEncoding::WithoutWitness);
    let lock_time_start = legacy.len() - LOCK_TIME_SIZE_BYTES;
    let input_count_position = VERSION_SIZE_BYTES;
    let input_count_byte = *legacy.get(input_count_position).unwrap();

    let mut superfluous_witness = legacy.clone();
    superfluous_witness.insert(lock_time_start, EMPTY_WITNESS);
    let witness_header = [SEGWIT_MARKER, SEGWIT_WITNESS_FLAG];
    superfluous_witness.splice(input_count_position..input_count_position, witness_header);

    let mut unknown_flags = legacy.clone();
    let unknown_header = [SEGWIT_MARKER, UNKNOWN_FLAGS];
    unknown_flags.splice(input_count_position..input_count_position, unknown_header);

    let mut non_canonical_input_count = legacy.clone();
    let three_byte_count = [COMPACT_SIZE_U16_PREFIX, input_count_byte, 0x00];
    let input_count_range = input_count_position..=input_count_position;
    non_canonical_input_count.splice(input_count_range, three_byte_count);

    let mut trailing_byte = legacy.clone();
    trailing_byte.push(0x00);

    vec![
        MalformedEncoding {
            description: "superfluous witness record",
            bytes: superfluous_witness,
            expected_kind: DecodeErrorKind::SuperfluousWitnessRecord,
            expected_reference_refusal: ReferenceRefusal::ParseFailed(REFERENCE_NO_WITNESS_MESSAGE),
        },
        MalformedEncoding {
            description: "unknown optional data",
            bytes: unknown_flags,
            expected_kind: DecodeErrorKind::UnknownTransactionOptionalData {
                flags: UNKNOWN_FLAGS,
            },
            expected_reference_refusal: ReferenceRefusal::UnsupportedSegwitFlag(UNKNOWN_FLAGS),
        },
        MalformedEncoding {
            description: "non-canonical input count",
            bytes: non_canonical_input_count,
            expected_kind: DecodeErrorKind::NonCanonicalCompactSize {
                value: u64::from(input_count_byte),
            },
            expected_reference_refusal: ReferenceRefusal::NonMinimalVarInt,
        },
        MalformedEncoding {
            description: "trailing byte",
            bytes: trailing_byte,
            expected_kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            expected_reference_refusal: ReferenceRefusal::ParseFailed(
                REFERENCE_TRAILING_DATA_MESSAGE,
            ),
        },
    ]
}

#[test]
fn breaking_malformed_encodings_are_refused_by_both_decoders_with_the_exact_reason() {
    for malformed in malformed_encodings() {
        let description = malformed.description;
        let ours = Transaction::decode_exact(&malformed.bytes).unwrap_err();
        assert_eq!(ours.kind, malformed.expected_kind, "{description}");
        let view_error = exact_view::decode_transaction_view_exact(&malformed.bytes).unwrap_err();
        assert_eq!(view_error, ours, "view: {description}");
        let reference_error =
            bitcoin::consensus::deserialize::<bitcoin::Transaction>(&malformed.bytes).unwrap_err();
        let is_expected_reference_refusal =
            is_reference_refusal(&reference_error, malformed.expected_reference_refusal);
        assert!(
            is_expected_reference_refusal,
            "rust-bitcoin: {reference_error:?}, {description}"
        );
    }
}

/// Cutting the last byte leaves three of the four lock-time bytes: the refusal says so,
/// at the position where the lock time starts.
#[test]
fn breaking_a_cut_valid_vector_is_refused_as_an_unexpected_end_of_the_lock_time() {
    for bytes in valid_vectors() {
        let cut = bytes.split_last().unwrap().1;
        let expected = DecodeError {
            kind: DecodeErrorKind::UnexpectedEnd {
                needed_bytes: LOCK_TIME_SIZE_BYTES,
                available_bytes: LOCK_TIME_SIZE_BYTES - 1,
            },
            position_bytes: bytes.len() - LOCK_TIME_SIZE_BYTES,
        };
        assert_eq!(Transaction::decode_exact(cut), Err(expected));
        let view_error = exact_view::decode_transaction_view_exact(cut).unwrap_err();
        assert_eq!(view_error, expected);
    }
}

#[test]
fn neutral_legacy_vectors_have_equal_txid_and_wtxid() {
    let mut legacy_vector_count = 0;
    for bytes in valid_vectors() {
        let transaction = Transaction::decode_exact(&bytes).unwrap();
        if transaction.has_witness() {
            continue;
        }
        legacy_vector_count += 1;
        assert_eq!(transaction.txid().as_hash(), transaction.wtxid().as_hash());
    }
    assert_eq!(legacy_vector_count, VALID_LEGACY_VECTOR_COUNT);
}

#[test]
fn inverse_stripping_the_witness_gives_the_bytes_rust_bitcoin_hashes_for_the_txid() {
    for bytes in valid_vectors() {
        let ours = Transaction::decode_exact(&bytes).unwrap();
        let mut reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        for input in &mut reference.input {
            input.witness.clear();
        }
        let reference_legacy_bytes = bitcoin::consensus::serialize(&reference);
        assert_eq!(
            ours.encode(TransactionEncoding::WithoutWitness),
            reference_legacy_bytes
        );
    }
}

#[test]
fn derived_identifiers_from_received_bytes_match_rust_bitcoin_on_every_valid_vector() {
    for bytes in valid_vectors() {
        let mut reader = ByteReader::new(&bytes);
        let (_, identifiers) = Transaction::decode_with_identifiers(&mut reader).unwrap();
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, &reference);
        assert!(is_reference_identifiers, "{bytes:02x?}");
    }
}
