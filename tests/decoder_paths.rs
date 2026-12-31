// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Paths the decoder must take exactly as nodes do: order of the flag checks, witnesses of one
//! empty item, the limit on every count and length, and the position each refusal points at.
//! Every case goes through both constructions, owned and view, which must agree.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin::hex::FromHex;
use bitcoin2050_primitives::constants::MAX_SIZE_OR_COUNT;
use bitcoin2050_primitives::{
    ByteReader, DecodeError, DecodeErrorKind, Hash256, Transaction, TransactionEncoding,
    TransactionView,
};

/// Position of the optional-data flags byte: after the 4-byte version and the marker.
const FLAGS_POSITION: usize = 5;

/// Position of the input count: after the 4-byte version.
const INPUT_COUNT_POSITION: usize = 4;

/// Version 2, the BIP144 marker, then the flags byte given by the caller.
const VERSION_TWO_AND_MARKER_HEX: &str = "0200000000";

/// One input spending output 0 of the zero txid, with an empty script and the final
/// sequence.
const ONE_INPUT_HEX: &str = concat!(
    "01",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "00000000",
    "00",
    "ffffffff"
);

/// Index 0, empty script length, final sequence: the 36 bytes of an input before its
/// script length are the txid and the index.
const INPUT_BEFORE_SCRIPT_SIZE_BYTES: usize = 32 + 4;

const NO_OUTPUT_HEX: &str = "00";

const LOCK_TIME_ZERO_HEX: &str = "00000000";

fn bytes_of(hex_parts: &[&str]) -> Vec<u8> {
    Vec::<u8>::from_hex(&hex_parts.concat()).unwrap()
}

/// Decodes `bytes` as a whole through both constructions, checks that they agree, and
/// returns the verdict.
fn decode_both_ways(bytes: &[u8]) -> Result<Transaction, DecodeError> {
    let owned = Transaction::decode_exact(bytes);
    let mut reader = ByteReader::new(bytes);
    let view = TransactionView::decode(&mut reader).and_then(|view| {
        reader.expect_end()?;
        Ok(view.to_owned_transaction())
    });
    assert_eq!(owned, view, "owned and view decoding disagree");
    owned
}

fn error_at(kind: DecodeErrorKind, position_bytes: usize) -> Result<Transaction, DecodeError> {
    Err(DecodeError {
        kind,
        position_bytes,
    })
}

/// Flags `0x03` with only empty witnesses. Nodes read the witnesses, find none, and stop with
/// "Superfluous witness record" before they look at the unknown bit.
#[test]
fn breaking_flags_three_without_witness_is_superfluous_before_unknown() {
    let empty_witness = "00";
    let bytes = bytes_of(&[
        VERSION_TWO_AND_MARKER_HEX,
        "03",
        ONE_INPUT_HEX,
        NO_OUTPUT_HEX,
        empty_witness,
        LOCK_TIME_ZERO_HEX,
    ]);
    let expected = error_at(DecodeErrorKind::SuperfluousWitnessRecord, FLAGS_POSITION);
    assert_eq!(decode_both_ways(&bytes), expected);
}

/// Flags `0x03` with a real witness. The witness bit is consumed, and the
/// bit left is unknown: refused with flags `0x02`.
#[test]
fn breaking_witness_flag_with_unknown_bit_is_refused_as_unknown_flags_two() {
    let one_item_witness = "0101aa";
    let bytes = bytes_of(&[
        VERSION_TWO_AND_MARKER_HEX,
        "03",
        ONE_INPUT_HEX,
        NO_OUTPUT_HEX,
        one_item_witness,
        LOCK_TIME_ZERO_HEX,
    ]);
    let kind = DecodeErrorKind::UnknownTransactionOptionalData { flags: 0x02 };
    assert_eq!(decode_both_ways(&bytes), error_at(kind, FLAGS_POSITION));
}

/// A witness of one empty item is a witness (the stack is looked at, not at its items):
/// accepted, and it round-trips.
#[test]
fn neutral_witness_of_one_empty_item_is_not_superfluous() {
    let one_empty_item_witness = "0100";
    let bytes = bytes_of(&[
        VERSION_TWO_AND_MARKER_HEX,
        "01",
        ONE_INPUT_HEX,
        NO_OUTPUT_HEX,
        one_empty_item_witness,
        LOCK_TIME_ZERO_HEX,
    ]);
    let transaction = decode_both_ways(&bytes).unwrap();
    assert!(transaction.has_witness());
    assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
    let view = TransactionView::decode(&mut ByteReader::new(&bytes)).unwrap();
    assert!(view.has_witness());
}

/// Non-zero flags without the witness bit, then an empty second input list: nodes read inputs
/// and outputs again, read no witness, and meet the unknown flags.
#[test]
fn breaking_unknown_flag_after_an_empty_second_input_list() {
    let bytes = bytes_of(&["01000000", "00", "02", "00", "00", LOCK_TIME_ZERO_HEX]);
    let kind = DecodeErrorKind::UnknownTransactionOptionalData { flags: 0x02 };
    assert_eq!(decode_both_ways(&bytes), error_at(kind, FLAGS_POSITION));
}

/// The unknown-flags error points at the flags byte, not at the lock time
/// read dozens of bytes later.
#[test]
fn derived_unknown_flags_error_points_at_the_flag_byte() {
    let one_output_hex = "01000000000000000000";
    let bytes = bytes_of(&[
        "01000000",
        "00",
        "02",
        ONE_INPUT_HEX,
        one_output_hex,
        LOCK_TIME_ZERO_HEX,
    ]);
    let error = decode_both_ways(&bytes).unwrap_err();
    assert_eq!(error.position_bytes, FLAGS_POSITION);
}

/// An input count above the limit is refused where the count starts.
#[test]
fn breaking_input_count_above_max_size_is_refused_at_position_four() {
    let bytes = bytes_of(&["02000000", "fe01000002"]);
    let kind = DecodeErrorKind::SizeOrCountAboveLimit {
        value: MAX_SIZE_OR_COUNT + 1,
        limit: MAX_SIZE_OR_COUNT,
    };
    assert_eq!(
        decode_both_ways(&bytes),
        error_at(kind, INPUT_COUNT_POSITION)
    );
}

/// A script length above the limit is refused where the length starts.
#[test]
fn breaking_script_length_above_max_size_is_refused_at_its_position() {
    let input_before_script_hex = "00".repeat(INPUT_BEFORE_SCRIPT_SIZE_BYTES);
    let bytes = bytes_of(&["02000000", "01", &input_before_script_hex, "fe01000002"]);
    let script_length_position = INPUT_COUNT_POSITION + 1 + INPUT_BEFORE_SCRIPT_SIZE_BYTES;
    let kind = DecodeErrorKind::SizeOrCountAboveLimit {
        value: MAX_SIZE_OR_COUNT + 1,
        limit: MAX_SIZE_OR_COUNT,
    };
    assert_eq!(
        decode_both_ways(&bytes),
        error_at(kind, script_length_position)
    );
}

/// The network's empty transaction `version, 0x00, 0x00, lock_time` has as txid and wtxid the
/// hash of its ten bytes, through both constructions.
#[test]
fn derived_empty_transaction_txid_is_the_hash_of_its_ten_bytes() {
    let bytes = bytes_of(&["01000000", "00", "00", LOCK_TIME_ZERO_HEX]);
    let expected_hash = Hash256::double_sha256(&bytes);
    let view = TransactionView::decode(&mut ByteReader::new(&bytes)).unwrap();
    let (_, owned_identifiers) =
        Transaction::decode_with_identifiers(&mut ByteReader::new(&bytes)).unwrap();
    for identifiers in [view.identifiers(), owned_identifiers] {
        assert_eq!(*identifiers.txid.as_hash(), expected_hash);
        assert_eq!(*identifiers.wtxid.as_hash(), expected_hash);
    }
}

/// The format recorded while decoding (which `TransactionView::has_witness` reports) is the
/// presence of a witness in the decoded inputs, on every valid vector.
#[test]
fn derived_received_format_matches_the_presence_of_witnesses() {
    const SERIALIZED_TRANSACTION_POSITION: usize = 1;
    let entries: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("data/tx_valid.json")).unwrap();
    let mut checked_count = 0_usize;
    let mut witness_count = 0_usize;
    for entry in entries {
        let Some(serialized_hex) = entry
            .get(SERIALIZED_TRANSACTION_POSITION)
            .and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let bytes = Vec::<u8>::from_hex(serialized_hex).unwrap();
        let view = TransactionView::decode(&mut ByteReader::new(&bytes)).unwrap();
        let has_witness_in_inputs = view.to_owned_transaction().has_witness();
        assert_eq!(
            view.has_witness(),
            has_witness_in_inputs,
            "{serialized_hex}"
        );
        checked_count += 1;
        witness_count += usize::from(has_witness_in_inputs);
    }
    assert!(checked_count > 100, "only {checked_count} vectors checked");
    assert!(witness_count > 0, "no witness vector checked");
}
