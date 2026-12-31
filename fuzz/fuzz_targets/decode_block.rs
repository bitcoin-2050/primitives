// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Block decoding on arbitrary bytes:
//!
//! - it never panics;
//! - the three decoding paths agree on every input, errors included, in both
//!   directions: owned (`Block::decode_exact`), view (`BlockView::decode_exact`) and
//!   owned with identifiers
//!   (`Block::decode_exact_with_identifiers`);
//! - so do the two that keep no block: the walk (`walk_block`) shows as many pieces as the view
//!   has, and `identifiers_of_block` gives the view's identifiers;
//! - what decodes re-encodes to the same bytes, and the identifiers of every
//!   transaction, hashed from the received bytes wherever the transaction sits in the
//!   block, equal those of a fresh encoding;
//! - it gives the network's verdict: rust-bitcoin's, except for blocks holding a transaction
//!   without inputs, where rust-bitcoin departs from nodes and the network's rule is applied to
//!   each such transaction (`tests/support/network_rule.rs`);
//! - when both accept, the block hash, every txid and wtxid, the Merkle root, the
//!   witness root, the size and the weight are rust-bitcoin's.

#![no_main]

#[path = "../../tests/support/network_rule.rs"]
mod network_rule;
#[path = "../../tests/support/reference_identifiers.rs"]
mod reference_identifiers;

use bitcoin::hashes::Hash;
use bitcoin2050_primitives::{
    Block, BlockPiece, BlockView, DecodeError, TransactionEncoding, identifiers_of_block,
    walk_block,
};
use libfuzzer_sys::fuzz_target;
use network_rule::Verdict;

type OwnedDecoding = Result<Block, DecodeError>;

fuzz_target!(|bytes: &[u8]| {
    let owned = Block::decode_exact(bytes);
    check_view_agrees_with_owned(bytes, &owned);
    check_identifier_path_agrees_with_view(bytes);
    check_walk_agrees_with_view(bytes);
    if let Ok(block) = &owned {
        let encoding = block.encode(TransactionEncoding::WithWitness);
        assert_eq!(encoding, bytes, "round trip");
    }
    check_against_the_network(bytes, &owned);
});

/// The view gives the same block, or the same error at the same position, and the
/// same hash and roots, which it computes from the received bytes.
fn check_view_agrees_with_owned(bytes: &[u8], owned: &OwnedDecoding) {
    let view = BlockView::decode_exact(bytes);
    let view_made_owned = view
        .as_ref()
        .map(BlockView::to_owned_block)
        .map_err(|error| *error);
    assert_eq!(&view_made_owned, owned, "owned and view decoding agree");
    let (Ok(view), Ok(block)) = (&view, owned) else {
        return;
    };
    assert_eq!(view.block_hash(), block.block_hash(), "view block hash");
    assert_eq!(
        view.compute_merkle_root(),
        block.compute_merkle_root(),
        "view Merkle root"
    );
    let view_witness_root = view.compute_witness_merkle_root();
    assert_eq!(
        view_witness_root,
        block.compute_witness_merkle_root(),
        "view witness root"
    );
}

/// Decoding with identifiers gives the view's block and identifiers, or its error, and
/// the identifiers hashed from the received bytes are those of a fresh encoding.
fn check_identifier_path_agrees_with_view(bytes: &[u8]) {
    let with_identifiers = Block::decode_exact_with_identifiers(bytes).map(|identified| {
        let identifiers = identified.identifiers().to_vec();
        (identified.into_block(), identifiers)
    });
    let from_view = BlockView::decode_exact(bytes)
        .map(|view| (view.to_owned_block(), view.transaction_identifiers()));
    assert_eq!(
        with_identifiers, from_view,
        "identifier decoding and view agree"
    );
    let Ok((block, identifiers)) = &with_identifiers else {
        return;
    };
    for (transaction, transaction_identifiers) in block.transactions.iter().zip(identifiers) {
        let fresh_identifiers = transaction.identifiers();
        assert_eq!(
            *transaction_identifiers, fresh_identifiers,
            "identifiers from received bytes"
        );
    }
}

/// What a block has of each piece.
#[derive(Debug, Default, PartialEq, Eq)]
struct Counts {
    transactions: usize,
    inputs: usize,
    witness_items: usize,
    script_bytes: usize,
    satoshis: i64,
}

/// The walk has the view's verdict, error and position included, and shows what the view has.
fn check_walk_agrees_with_view(bytes: &[u8]) {
    let view = BlockView::decode_exact(bytes);
    let mut shown = Counts::default();
    let walk = walk_block(bytes, |piece| match piece {
        BlockPiece::Header(_) => {}
        BlockPiece::Input { script_sig, .. } => {
            shown.inputs += 1;
            shown.script_bytes += script_sig.len();
        }
        BlockPiece::Output {
            value,
            script_pubkey,
            ..
        } => {
            shown.satoshis = shown.satoshis.wrapping_add(value.0);
            shown.script_bytes += script_pubkey.len();
        }
        BlockPiece::WitnessItem { .. } => shown.witness_items += 1,
        BlockPiece::Transaction(_) => shown.transactions += 1,
    });
    let from_view = view.as_ref().map(BlockView::transaction_identifiers);
    assert_eq!(
        identifiers_of_block(bytes).as_ref(),
        from_view.as_ref().map_err(|error| *error)
    );
    let view = match view {
        Ok(view) => view,
        Err(error) => {
            assert_eq!(walk, Err(error), "walk and view refuse alike");
            return;
        }
    };
    assert_eq!(walk, Ok(()), "walk and view accept alike");
    let mut kept = Counts {
        transactions: view.transactions.len(),
        ..Counts::default()
    };
    for transaction in &view.transactions {
        kept.inputs += transaction.inputs().len();
        for input in transaction.inputs() {
            kept.script_bytes += input.script_sig().len();
            kept.witness_items += input.witness().item_count();
        }
        for output in transaction.outputs() {
            kept.satoshis = kept.satoshis.wrapping_add(output.value().0);
            kept.script_bytes += output.script_pubkey().len();
        }
    }
    assert_eq!(shown, kept, "walk and view have the same pieces");
}

fn has_transaction_without_inputs(block: &Block) -> bool {
    block
        .transactions
        .iter()
        .any(|transaction| transaction.inputs.is_empty())
}

fn reference_has_transaction_without_inputs(reference: &bitcoin::Block) -> bool {
    reference
        .txdata
        .iter()
        .any(|transaction| transaction.input.is_empty())
}

/// The network's verdict, then rust-bitcoin's results when both decoders accept.
fn check_against_the_network(bytes: &[u8], owned: &OwnedDecoding) {
    // Only rust-bitcoin's verdict and decoding matter here, not its refusal reason.
    let reference = bitcoin::consensus::deserialize::<bitcoin::Block>(bytes).ok();
    let reads_no_inputs = owned.as_ref().is_ok_and(has_transaction_without_inputs);
    let reference_reads_no_inputs = reference
        .as_ref()
        .is_some_and(reference_has_transaction_without_inputs);
    if reads_no_inputs || reference_reads_no_inputs {
        check_transactions_without_inputs_follow_the_network(bytes);
        return;
    }
    let reference_verdict = Verdict::of_decoding(&reference.as_ref().ok_or(()));
    assert_eq!(
        Verdict::of_decoding(owned),
        reference_verdict,
        "departs from the network's verdict"
    );
    if let (Ok(block), Some(reference)) = (owned, &reference) {
        check_block_results_match_reference(block, reference);
    }
}

/// Where rust-bitcoin departs from nodes, each transaction without inputs this crate accepted
/// must have the only form nodes accept. A refusal by this crate is checked by the transaction
/// target, which compares each transaction with the network's rule.
fn check_transactions_without_inputs_follow_the_network(bytes: &[u8]) {
    let Ok(view) = BlockView::decode_exact(bytes) else {
        return;
    };
    for transaction in &view.transactions {
        if !transaction.inputs().is_empty() {
            continue;
        }
        let this_crate_reads_no_inputs = true;
        let verdict =
            network_rule::network_verdict(transaction.encoding(), this_crate_reads_no_inputs, None);
        assert_eq!(
            verdict,
            Verdict::Accepted,
            "accepted a transaction nodes refuse"
        );
    }
}

fn check_block_results_match_reference(block: &Block, reference: &bitcoin::Block) {
    let reference_hash = reference.block_hash().to_byte_array();
    assert_eq!(
        block.block_hash().as_hash().as_bytes(),
        &reference_hash,
        "block hash"
    );
    assert_eq!(
        block.transactions.len(),
        reference.txdata.len(),
        "transaction count"
    );
    for (transaction, reference_transaction) in block.transactions.iter().zip(&reference.txdata) {
        let identifiers = transaction.identifiers();
        let is_reference_identifiers = reference_identifiers::matches_reference_identifiers(
            &identifiers,
            reference_transaction,
        );
        assert!(
            is_reference_identifiers,
            "identifiers differ from rust-bitcoin's"
        );
    }
    check_roots_match_reference(block, reference);
    let reference_weight_units = reference.weight().to_wu();
    assert_eq!(block.weight_units(), reference_weight_units, "weight");
    assert_eq!(
        block.total_size_bytes(),
        reference.total_size(),
        "total size"
    );
}

/// rust-bitcoin computes no root for a block without transactions; this crate gives
/// the zero hash there, which no comparison needs.
fn check_roots_match_reference(block: &Block, reference: &bitcoin::Block) {
    let Some(reference_root) = reference.compute_merkle_root() else {
        return;
    };
    let root = block.compute_merkle_root().root();
    assert_eq!(
        root.as_hash().as_bytes(),
        &reference_root.to_byte_array(),
        "Merkle root"
    );
    let Some(reference_witness_root) = reference.witness_root() else {
        return;
    };
    let witness_root = block.compute_witness_merkle_root();
    let reference_witness_bytes = reference_witness_root.to_byte_array();
    assert_eq!(
        witness_root.as_hash().as_bytes(),
        &reference_witness_bytes,
        "witness root"
    );
}
