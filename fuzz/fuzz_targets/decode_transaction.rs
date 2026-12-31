// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Transaction decoding on arbitrary bytes:
//!
//! - it never panics;
//! - the three decoding paths agree on every input, errors included: owned
//!   (`Transaction::decode_exact`), view (`TransactionView::decode`) and
//!   owned with identifiers (`Transaction::decode_with_identifiers`);
//! - what decodes re-encodes to the same bytes, and its identifiers computed from the
//!   received bytes equal those of a fresh encoding;
//! - it gives the network's verdict: rust-bitcoin's, except for transactions without inputs,
//!   where rust-bitcoin departs from nodes in both directions and the network's rule itself
//!   decides (`tests/support/network_rule.rs`, shared with the tests);
//! - when both accept, the txid and wtxid are rust-bitcoin's, so that a decoder and an
//!   encoder wrong in the same way cannot pass on the round trip alone.

#![no_main]

#[path = "../../tests/support/exact_view.rs"]
mod exact_view;
#[path = "../../tests/support/network_rule.rs"]
mod network_rule;
#[path = "../../tests/support/reference_identifiers.rs"]
mod reference_identifiers;

use bitcoin2050_primitives::{
    ByteReader, DecodeError, Transaction, TransactionEncoding, TransactionIdentifiers,
};
use libfuzzer_sys::fuzz_target;
use network_rule::Verdict;

type OwnedDecoding = Result<Transaction, DecodeError>;

fuzz_target!(|bytes: &[u8]| {
    let owned = Transaction::decode_exact(bytes);
    check_view_agrees_with_owned(bytes, &owned);
    check_identifier_path_agrees_with_owned(bytes, &owned);
    if let Ok(transaction) = &owned {
        let encoding = transaction.encode(TransactionEncoding::WithWitness);
        assert_eq!(encoding, bytes, "round trip");
    }
    check_against_the_network(bytes, &owned);
});

/// The view gives the same transaction, or the same error at the same position.
fn check_view_agrees_with_owned(bytes: &[u8], owned: &OwnedDecoding) {
    let view = exact_view::decode_transaction_view_exact(bytes);
    let view_made_owned = view
        .as_ref()
        .map(bitcoin2050_primitives::TransactionView::to_owned_transaction)
        .map_err(|error| *error);
    assert_eq!(&view_made_owned, owned, "owned and view decoding agree");
    if let (Ok(view), Ok(transaction)) = (&view, owned) {
        let view_identifiers = view.identifiers();
        assert_eq!(
            view_identifiers,
            transaction.identifiers(),
            "view identifiers"
        );
    }
}

fn decode_exact_with_identifiers(
    bytes: &[u8],
) -> Result<(Transaction, TransactionIdentifiers), DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let decoded = Transaction::decode_with_identifiers(&mut reader)?;
    reader.expect_end()?;
    Ok(decoded)
}

/// Decoding with identifiers gives the same transaction or error, and the identifiers
/// hashed from the received bytes are those of a fresh encoding.
fn check_identifier_path_agrees_with_owned(bytes: &[u8], owned: &OwnedDecoding) {
    let with_identifiers = decode_exact_with_identifiers(bytes);
    let transaction_part = with_identifiers
        .as_ref()
        .map(|(transaction, _)| transaction.clone())
        .map_err(|error| *error);
    assert_eq!(
        &transaction_part, owned,
        "owned and identifier decoding agree"
    );
    if let Ok((transaction, identifiers)) = &with_identifiers {
        let fresh_identifiers = transaction.identifiers();
        assert_eq!(
            *identifiers, fresh_identifiers,
            "identifiers from received bytes"
        );
    }
}

/// The network's verdict, then rust-bitcoin's identifiers when both decoders accept.
fn check_against_the_network(bytes: &[u8], owned: &OwnedDecoding) {
    // Only rust-bitcoin's verdict and decoding matter here, not its refusal reason.
    let reference = bitcoin::consensus::deserialize::<bitcoin::Transaction>(bytes).ok();
    let reads_no_inputs = owned
        .as_ref()
        .is_ok_and(|transaction| transaction.inputs.is_empty());
    let expected_verdict =
        network_rule::network_verdict(bytes, reads_no_inputs, reference.as_ref());
    assert_eq!(
        Verdict::of_decoding(owned),
        expected_verdict,
        "departs from the network's verdict"
    );
    if let (Ok(transaction), Some(reference)) = (owned, &reference) {
        let identifiers = transaction.identifiers();
        let is_reference_identifiers =
            reference_identifiers::matches_reference_identifiers(&identifiers, reference);
        assert!(
            is_reference_identifiers,
            "identifiers differ from rust-bitcoin's"
        );
    }
}
