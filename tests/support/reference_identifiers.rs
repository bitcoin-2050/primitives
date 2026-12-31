// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Identifiers of this crate compared with those rust-bitcoin computes.

use bitcoin::hashes::Hash;
use bitcoin2050_primitives::TransactionIdentifiers;

/// True when the txid and the wtxid are those rust-bitcoin computes for `reference`.
pub(crate) fn matches_reference_identifiers(
    identifiers: &TransactionIdentifiers,
    reference: &bitcoin::Transaction,
) -> bool {
    let reference_txid_bytes = reference.compute_txid().to_byte_array();
    let reference_witness_txid_bytes = reference.compute_wtxid().to_byte_array();
    let is_same_txid = identifiers.txid.as_hash().as_bytes() == &reference_txid_bytes;
    let is_same_witness_txid =
        identifiers.wtxid.as_hash().as_bytes() == &reference_witness_txid_bytes;
    is_same_txid && is_same_witness_txid
}
