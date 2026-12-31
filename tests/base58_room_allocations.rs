// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A private key is written and read in Base58 in a room that its owner wipes: nothing of it goes to another place of the heap.
//!
//! Every heap allocation of this test binary goes through the `dhat` allocator, which counts them. The count covers every thread: this test is alone in its
//! binary, and what the test harness asks for on another thread only adds to a count, so the lowest of several is the one of what is measured.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_primitives::address::{
    decode_base58_check_in, encode_base58_check_bytes, encode_base58_check_in,
};

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

const MEASURE_COUNT: usize = 16;
/// The bytes of an extended private key, its version among them: the longest secret that is written so.
const EXTENDED_KEY_BYTES: usize = 78;

fn extended_key() -> [u8; EXTENDED_KEY_BYTES] {
    let mut key = [0; EXTENDED_KEY_BYTES];
    for (byte, value) in key.iter_mut().zip(0x80..) {
        *byte = value;
    }
    key
}

/// The blocks of memory that `work` asks for, those that a growing one leaves behind included.
fn blocks_asked_by(mut work: impl FnMut()) -> u64 {
    let mut fewest = u64::MAX;
    for _ in 0..MEASURE_COUNT {
        let before = dhat::HeapStats::get().total_blocks;
        work();
        let after = dhat::HeapStats::get().total_blocks;
        fewest = fewest.min(after.saturating_sub(before));
    }
    fewest
}

#[test]
fn derived_a_key_is_nowhere_but_in_the_room_and_in_the_text() {
    let key = extended_key();
    let text = encode_base58_check_bytes(&key);
    let mut used_room = Vec::new();
    decode_base58_check_in(&mut used_room, &text, EXTENDED_KEY_BYTES).unwrap();
    drop(encode_base58_check_in(&mut used_room, &key));
    let profiler = dhat::Profiler::builder().testing().build();

    let written_in_a_new_room = blocks_asked_by(|| {
        std::hint::black_box(encode_base58_check_in(&mut Vec::new(), &key));
    });
    let written = blocks_asked_by(|| {
        std::hint::black_box(encode_base58_check_in(&mut used_room, &key));
    });
    let read_in_a_new_room = blocks_asked_by(|| {
        decode_base58_check_in(&mut Vec::new(), &text, EXTENDED_KEY_BYTES).unwrap();
    });
    let read = blocks_asked_by(|| {
        decode_base58_check_in(&mut used_room, &text, EXTENDED_KEY_BYTES).unwrap();
    });

    drop(profiler);
    // The room and the text, then the text alone; the room, then nothing.
    assert_eq!([written_in_a_new_room, written], [2, 1]);
    assert_eq!([read_in_a_new_room, read], [1, 0]);
}
