// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! This crate against those that walk a block or hash many messages at once, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml`, about two minutes.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed input does not decode must stop, not measure nothing"
)]

#[path = "../../benches/support/alternated.rs"]
mod alternated;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use bitcoin2050_primitives::{Hash256, Txid};
use bitcoin2050_primitives_comparison::{
    BLOCK_413567, BLOCK_965001, Digest, ROTARY, TAPE, double_with, identifiers_with_ours,
    identifiers_with_slices, identifiers_with_slices_and, length_of_a_transaction,
    merkle_root_with, merkle_root_with_ours, messages, totals_with_our_view, totals_with_our_walk,
    totals_with_slices,
};

fn main() {
    println!(
        "`tape-sha256` uses {}, `rotary-sha256` {}.\n",
        tape_sha256::backend(),
        rotary_sha256::backend()
    );
    print_table_header();
    for (size, block) in [
        ("1.5 MB", BLOCK_965001),
        ("1 MB without witnesses", BLOCK_413567),
    ] {
        compare_block(size, block);
    }
    let sets = [
        ("100 bytes", messages(1_000, |_number| 100)),
        ("250 bytes", messages(1_000, |_number| 250)),
        (
            "the lengths of transactions",
            messages(1_000, length_of_a_transaction),
        ),
    ];
    for (lengths, set) in &sets {
        compare_messages(lengths, set);
    }
}

fn compare_block(size: &str, block: &[u8]) {
    let slices = || totals_with_slices(black_box(block)).unwrap();
    compare(
        &format!("Go through a block of {size}"),
        || totals_with_our_walk(black_box(block)).unwrap(),
        "bitcoin_slices",
        slices,
    );
    compare(
        &format!("The same, with a view to read again, of {size}"),
        || totals_with_our_view(black_box(block)).unwrap(),
        "bitcoin_slices",
        slices,
    );
    let identifiers = format!("Txids and wtxids from a block of {size}");
    let ours = || identifiers_with_ours(black_box(block)).unwrap();
    compare(&identifiers, ours, "bitcoin_slices", || {
        identifiers_with_slices(black_box(block)).unwrap()
    });
    compare(&identifiers, ours, "bitcoin_slices + rotary-sha256", || {
        identifiers_with_slices_and(ROTARY, black_box(block)).unwrap()
    });
    let txids: Vec<Txid> = ours().iter().map(|both| both.txid).collect();
    let txid_bytes: Vec<Digest> = txids
        .iter()
        .map(|txid| *txid.as_hash().as_bytes())
        .collect();
    for (name, hash_many) in [("tape-sha256", TAPE), ("rotary-sha256", ROTARY)] {
        compare(
            &format!("Merkle root of {} txids", txids.len()),
            || merkle_root_with_ours(black_box(&txids)),
            name,
            || merkle_root_with(hash_many, black_box(&txid_bytes)),
        );
    }
}

fn compare_messages(lengths: &str, set: &[Vec<u8>]) {
    let slices: Vec<&[u8]> = set.iter().map(Vec::as_slice).collect();
    for (name, hash_many) in [("tape-sha256", TAPE), ("rotary-sha256", ROTARY)] {
        compare(
            &format!("Double SHA-256 of 1,000 messages of {lengths}"),
            || Hash256::double_sha256_many(black_box(&slices)),
            name,
            || double_with(hash_many, black_box(&slices)),
        );
    }
}
