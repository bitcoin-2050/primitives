// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Where rust-bitcoin 0.32 departs from nodes, and this decoder follows nodes.
//!
//! The network's rule for transactions without inputs is written once in
//! `tests/support/network_rule.rs`. The `derived_documented_divergence_*` tests pin what the
//! documentation of `Transaction` says of rust-bitcoin: if rust-bitcoin changes, they fail and
//! the documentation is updated.

#[path = "support/exact_view.rs"]
mod exact_view;
#[path = "support/network_rule.rs"]
mod network_rule;
#[path = "support/reference_identifiers.rs"]
mod reference_identifiers;

use std::fs;
use std::path::PathBuf;

use bitcoin::consensus::encode;
use bitcoin::hex::FromHex;
use bitcoin2050_primitives::{
    Block, DecodeErrorKind, OutPoint, SerializedAmount, Transaction, TransactionEncoding,
    TransactionInput, TransactionOutput, Witness,
};
use network_rule::Verdict;

/// Inputs found by the `decode_transaction` fuzz target:
/// empty input list, witness flag, then again no input and no output. They are read
/// from the files the fuzzer wrote, so that the tests and the kept artifacts cannot
/// drift apart.
const FUZZ_ARTIFACTS_DIRECTORY: &str = "fuzz/artifacts/decode_transaction";

/// The artifacts kept: an input that found a bug is never deleted, so removing one fails the
/// tests, and adding one asks for this count.
const FUZZ_ARTIFACT_COUNT: usize = 4;

/// Version, empty input list, zero flags, lock time: the only transaction without inputs that
/// nodes decode. rust-bitcoin reads the zero byte as an unsupported segwit flag.
const EMPTY_TRANSACTION_HEX: &str = "01000000000000000000";

/// The same form with another version and lock time, found with random bytes: accepted by
/// this decoder, refused by rust-bitcoin.
const RANDOM_BYTES_EMPTY_TRANSACTION_HEX: &str = "24a8eb240000fc11fd7a";

/// The flag rust-bitcoin reports for the network's empty transaction: the zero byte.
const ZERO_FLAGS: u8 = 0x00;

fn bytes_of(hex: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex).unwrap()
}

/// The fuzz artifacts, in file-name order, with their names.
fn fuzz_artifacts() -> Vec<(String, Vec<u8>)> {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(FUZZ_ARTIFACTS_DIRECTORY);
    let mut artifacts = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        artifacts.push((name, fs::read(&path).unwrap()));
    }
    artifacts.sort();
    assert_eq!(artifacts.len(), FUZZ_ARTIFACT_COUNT);
    artifacts
}

/// On the network, the witness flag is set and no input means no witness: "Superfluous witness
/// record". rust-bitcoin only checks this when inputs exist.
#[test]
fn breaking_every_fuzz_artifact_is_refused() {
    for (name, bytes) in fuzz_artifacts() {
        let error = Transaction::decode_exact(&bytes).unwrap_err();
        assert_eq!(
            error.kind,
            DecodeErrorKind::SuperfluousWitnessRecord,
            "{name}"
        );
        let network_verdict = network_rule::network_verdict_without_inputs(&bytes);
        assert_eq!(network_verdict, Verdict::Refused, "{name}");
    }
}

/// The views must refuse a superfluous witness exactly like the owned decoding.
#[test]
fn breaking_views_refuse_a_superfluous_witness() {
    for (name, bytes) in fuzz_artifacts() {
        let view_error = exact_view::decode_transaction_view_exact(&bytes).unwrap_err();
        let owned_error = Transaction::decode_exact(&bytes).unwrap_err();
        assert_eq!(
            view_error.kind,
            DecodeErrorKind::SuperfluousWitnessRecord,
            "{name}"
        );
        assert_eq!(view_error, owned_error, "{name}");
    }
}

#[test]
fn neutral_both_divergences_disappear_as_soon_as_there_is_an_input() {
    let with_input_and_witness = bytes_of(concat!(
        "02000000",                                                         // version 2
        "0001", // segwit marker and witness flag
        "01",   // one input
        "0000000000000000000000000000000000000000000000000000000000000000", // previous txid
        "00000000", // previous output index
        "00",   // empty scriptSig
        "ffffffff", // sequence
        "00",   // no output
        "01",   // witness of the input: one item
        "0101", // the item: one byte, 0x01
        "00000000"  // lock time
    ));
    let ours = Transaction::decode_exact(&with_input_and_witness).unwrap();
    let reference: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&with_input_and_witness).unwrap();
    let identifiers = ours.identifiers();
    let is_reference_identifiers =
        reference_identifiers::matches_reference_identifiers(&identifiers, &reference);
    assert!(is_reference_identifiers);
}

/// The first documented departure: rust-bitcoin 0.32 refuses the network's empty transaction,
/// and says why with `UnsupportedSegwitFlag(0)`.
#[test]
fn derived_documented_divergence_rust_bitcoin_refuses_the_empty_transaction_with_flag_zero() {
    for hex in [EMPTY_TRANSACTION_HEX, RANDOM_BYTES_EMPTY_TRANSACTION_HEX] {
        let bytes = bytes_of(hex);
        let reference_error =
            bitcoin::consensus::deserialize::<bitcoin::Transaction>(&bytes).unwrap_err();
        let is_zero_flag_refusal = matches!(
            reference_error,
            encode::Error::UnsupportedSegwitFlag(ZERO_FLAGS)
        );
        assert!(is_zero_flag_refusal, "{hex}: {reference_error:?}");
        assert!(Transaction::decode_exact(&bytes).is_ok(), "{hex}");
    }
}

/// The second documented departure, in the other direction.
#[test]
fn derived_documented_divergence_rust_bitcoin_accepts_a_superfluous_witness_without_inputs() {
    for (name, bytes) in fuzz_artifacts() {
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        assert!(reference.input.is_empty(), "{name}");
    }
}

/// The oracle shared with the generated tests and the fuzz targets settles both departures as
/// nodes do: rust-bitcoin's verdict alone would refuse them.
#[test]
fn derived_the_rule_settles_the_documented_divergences() {
    let mut cases = vec![
        bytes_of(EMPTY_TRANSACTION_HEX),
        bytes_of(RANDOM_BYTES_EMPTY_TRANSACTION_HEX),
    ];
    cases.extend(fuzz_artifacts().into_iter().map(|(_, bytes)| bytes));
    for bytes in cases {
        let ours = Transaction::decode_exact(&bytes);
        let reads_no_inputs = ours
            .as_ref()
            .is_ok_and(|transaction| transaction.inputs.is_empty());
        // Only the verdict matters here; the reasons are asserted by the tests above.
        let reference = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&bytes).ok();
        let expected_verdict =
            network_rule::network_verdict(&bytes, reads_no_inputs, reference.as_ref());
        assert_eq!(
            Verdict::of_decoding(&ours),
            expected_verdict,
            "{bytes:02x?}"
        );
    }
}

/// The transaction-level departure seen through a block: nodes decode a block holding the empty
/// transaction, rust-bitcoin refuses it for the same zero flag.
#[test]
fn inverse_a_block_holding_an_empty_transaction_decodes() {
    let empty_transaction = Transaction::decode_exact(&bytes_of(EMPTY_TRANSACTION_HEX));
    let mut block = Block::decode_exact(include_bytes!("data/block413567.raw")).unwrap();
    block.transactions.truncate(1);
    block.transactions.push(empty_transaction.unwrap());
    let bytes = block.encode(TransactionEncoding::WithWitness);
    assert_eq!(Block::decode_exact(&bytes), Ok(block));
    let reference_error = bitcoin::consensus::deserialize::<bitcoin::Block>(&bytes).unwrap_err();
    let is_zero_flag_refusal = matches!(
        reference_error,
        encode::Error::UnsupportedSegwitFlag(ZERO_FLAGS)
    );
    assert!(is_zero_flag_refusal, "{reference_error:?}");
}

/// One more byte than rust-bitcoin's `MAX_VEC_SIZE`; still far below the limit of 32 MiB, which
/// this decoder applies.
const ABOVE_REFERENCE_CAP_LEN_BYTES: usize = encode::MAX_VEC_SIZE + 1;

/// A one-input, one-output transaction with the given input script and witness.
fn transaction_holding(script_sig: Vec<u8>, witness_items: Vec<Vec<u8>>) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig,
            sequence: u32::MAX,
            witness: Witness::from_items(witness_items),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(0),
            script_pubkey: Vec::new().into(),
        }],
        lock_time: 0,
    }
}

/// The third documented departure: rust-bitcoin caps witness stacks at `MAX_VEC_SIZE`
/// (`bitcoin-0.32.103 src/blockdata/witness.rs`, `Decodable for Witness`), but reads a script
/// of any length in chunks. This decoder follows the network, with 32 MiB for both.
#[test]
fn derived_documented_divergence_rust_bitcoin_caps_only_witness_sizes() {
    let long_item = vec![0x00; ABOVE_REFERENCE_CAP_LEN_BYTES];
    let long_witness = transaction_holding(Vec::new(), vec![long_item.clone()]);
    let long_witness_bytes = long_witness.encode(TransactionEncoding::WithWitness);
    assert_eq!(
        Transaction::decode_exact(&long_witness_bytes),
        Ok(long_witness)
    );
    let reference_error =
        bitcoin::consensus::deserialize::<bitcoin::Transaction>(&long_witness_bytes).unwrap_err();
    let is_oversized_refusal = matches!(
        reference_error,
        encode::Error::OversizedVectorAllocation {
            max: encode::MAX_VEC_SIZE,
            ..
        }
    );
    assert!(is_oversized_refusal, "{reference_error:?}");

    let long_script = transaction_holding(long_item, Vec::new());
    let long_script_bytes = long_script.encode(TransactionEncoding::WithWitness);
    assert_eq!(
        Transaction::decode_exact(&long_script_bytes),
        Ok(long_script)
    );
    let reference = bitcoin::consensus::deserialize::<bitcoin::Transaction>(&long_script_bytes);
    assert!(reference.is_ok());
}
