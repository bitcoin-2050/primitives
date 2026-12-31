// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! This crate against rust-bitcoin, `sha2` and `ring`, on one thread:
//! `cargo bench --bench comparison`, about a minute.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed input does not decode must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "support/operations.rs"]
mod operations;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use operations::{BLOCK_413567, BLOCK_965001};

fn main() {
    print_table_header();
    compare_decoding();
    compare_decoded_block();
    compare_sha256();
}

fn compare_decoding() {
    compare(
        "Decode a block of 1.5 MB",
        || operations::decode_with_ours(black_box(BLOCK_965001)).unwrap(),
        "bitcoin",
        || operations::decode_with_rust_bitcoin(black_box(BLOCK_965001)).unwrap(),
    );
    compare(
        "Decode a block of 1.5 MB, with its txids and wtxids",
        || operations::decode_with_identifiers_with_ours(black_box(BLOCK_965001)).unwrap(),
        "bitcoin",
        || operations::decode_with_identifiers_with_rust_bitcoin(black_box(BLOCK_965001)).unwrap(),
    );
    compare(
        "Decode a block of 1 MB without witnesses",
        || operations::decode_with_ours(black_box(BLOCK_413567)).unwrap(),
        "bitcoin",
        || operations::decode_with_rust_bitcoin(black_box(BLOCK_413567)).unwrap(),
    );
}

/// The block of 1.5 MB, already decoded.
fn compare_decoded_block() {
    let ours = operations::decode_with_ours(BLOCK_965001).unwrap();
    let theirs = operations::decode_with_rust_bitcoin(BLOCK_965001).unwrap();
    compare(
        "Encode a block of 1.5 MB",
        || operations::encode_with_ours(black_box(&ours)),
        "bitcoin",
        || operations::encode_with_rust_bitcoin(black_box(&theirs)),
    );
    compare(
        "Compute the txids of a block of 1.5 MB",
        || operations::txids_with_ours(black_box(&ours.transactions)),
        "bitcoin",
        || operations::txids_with_rust_bitcoin(black_box(&theirs.txdata)),
    );
    let our_txids = operations::txids_with_ours(&ours.transactions);
    let their_txids = operations::txids_with_rust_bitcoin(&theirs.txdata);
    compare(
        "Compute the Merkle root of a block of 1.5 MB, from its txids",
        || operations::merkle_root_with_ours(black_box(&our_txids)),
        "bitcoin",
        || operations::merkle_root_with_rust_bitcoin(black_box(&their_txids)).unwrap(),
    );
}

fn compare_sha256() {
    let message = operations::message();
    compare(
        "SHA-256 of 1 MiB",
        || operations::sha256_with_ours(black_box(&message)),
        "sha2",
        || operations::sha256_with_sha2(black_box(&message)),
    );
    compare(
        "SHA-256 of 1 MiB",
        || operations::sha256_with_ours(black_box(&message)),
        "ring",
        || operations::sha256_with_ring(black_box(&message)),
    );
}
