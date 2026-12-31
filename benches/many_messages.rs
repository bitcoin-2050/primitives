// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Many messages given at once, against the same messages one after the other, on one thread:
//! `cargo bench --bench many_messages`, about three minutes. Together, no length may take longer.

#[path = "support/alternated.rs"]
mod alternated;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use bitcoin2050_primitives::{Hash256, Sha256};

/// On each side of the lengths where a processor goes from one way to the other, then longer ones.
const MESSAGE_LENGTHS_BYTES: [usize; 8] = [16, 64, 119, 120, 247, 248, 1_000, 5_000];
/// Too few for the lanes, and many.
const MESSAGE_COUNTS: [usize; 2] = [8, 2_000];
const ONE_BY_ONE: &str = "one by one";

fn main() {
    print_table_header();
    for message_count in MESSAGE_COUNTS {
        for length_bytes in MESSAGE_LENGTHS_BYTES {
            compare_together(message_count, length_bytes);
        }
    }
}

fn compare_together(message_count: usize, length_bytes: usize) {
    let messages: Vec<Vec<u8>> = (0..=u8::MAX)
        .cycle()
        .take(message_count)
        .map(|byte| vec![byte; length_bytes])
        .collect();
    let what = format!("{message_count} messages of {length_bytes} bytes");
    compare(
        &format!("SHA-256 of {what}"),
        || Sha256::digest_many(black_box(&messages)),
        ONE_BY_ONE,
        || {
            let digests = black_box(&messages)
                .iter()
                .map(|message| Sha256::digest(message));
            digests.collect::<Vec<_>>()
        },
    );
    compare(
        &format!("SHA-256 twice of {what}"),
        || Hash256::double_sha256_many(black_box(&messages)),
        ONE_BY_ONE,
        || {
            let hashes = black_box(&messages)
                .iter()
                .map(|message| Hash256::double_sha256(message));
            hashes.collect::<Vec<_>>()
        },
    );
}
