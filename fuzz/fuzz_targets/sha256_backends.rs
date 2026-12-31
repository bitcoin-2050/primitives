// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Differential fuzzing of SHA-256: the fastest backend
//! (`Sha256::new`, the processor's SHA instructions when present) must give the same
//! digest as the portable reference (`Sha256::new_portable`) and as the `sha2` crate,
//! however the message is split into `update` calls. Two messages hashed side by side, many hashed
//! together, and many that begin alike must give the hashes of each alone.
//!
//! Input layout: the first byte says how many split lengths follow (0 to 7); the split
//! lengths come next, one byte each; the rest is the message. The message is fed in
//! chunks of those lengths, in a cycle. A length of 0 sends an empty `update`, then one
//! byte, so that the feeding always progresses.

#![no_main]

use bitcoin2050_primitives::{Hash256, Sha256};
use libfuzzer_sys::fuzz_target;
use sha2::Digest;

/// At most this many split lengths, so that most of the input stays message.
const MAX_SPLIT_LENGTHS: usize = 7;

/// At most this many parts in [`check_many`]: every lane full several times.
const MOST_PARTS: usize = 40;
const REPEATS: usize = 100;
/// SHA-256 works on blocks of this size (FIPS 180-4, figure 1).
const BLOCK_SIZE_BYTES: usize = 64;

/// The split lengths and the message, read from the fuzzer's input.
struct SplitMessage<'input> {
    split_lengths: &'input [u8],
    message: &'input [u8],
}

fn read_split_message(input: &[u8]) -> Option<SplitMessage<'_>> {
    let (length_count_byte, after_count) = input.split_first()?;
    let split_length_count = usize::from(*length_count_byte) % (MAX_SPLIT_LENGTHS + 1);
    let (split_lengths, message) = after_count.split_at_checked(split_length_count)?;
    Some(SplitMessage {
        split_lengths,
        message,
    })
}

/// Feeds `message` to both hashers in the same chunks.
fn feed_in_chunks(hashers: &mut [Sha256; 2], split_message: &SplitMessage<'_>) {
    let mut remaining = split_message.message;
    if split_message.split_lengths.is_empty() {
        for hasher in hashers.iter_mut() {
            hasher.update(remaining);
        }
        return;
    }
    for split_length in split_message.split_lengths.iter().cycle() {
        if remaining.is_empty() {
            return;
        }
        if *split_length == 0 {
            for hasher in hashers.iter_mut() {
                hasher.update(&[]);
            }
        }
        let chunk_len = usize::from(*split_length).max(1).min(remaining.len());
        let (chunk, rest) = remaining.split_at(chunk_len);
        for hasher in hashers.iter_mut() {
            hasher.update(chunk);
        }
        remaining = rest;
    }
}

/// The message cut in two, at the place its first byte says, and hashed as a pair: the hashes of each
/// part alone.
fn check_pair(message: &[u8]) {
    let cut_position = message.first().map_or(0, |byte| usize::from(*byte));
    let (first, second) = message.split_at(cut_position.min(message.len()));
    let alone = [
        Hash256::double_sha256(first),
        Hash256::double_sha256(second),
    ];
    assert_eq!(Hash256::double_sha256_pair([first, second]), alone);
}

/// The message cut in many, of the lengths that its own first bytes say, and hashed together: the hashes of
/// each part alone, by the portable code. Each length is also taken a hundred times longer, for the messages that
/// do not go by groups.
fn check_many(message: &[u8]) {
    let mut parts = Vec::new();
    let mut remaining = message;
    for length_byte in message.iter().take(MOST_PARTS) {
        let part_len = usize::from(*length_byte).min(remaining.len());
        let (part, rest) = remaining.split_at(part_len);
        parts.push(part.to_vec());
        parts.push(part.repeat(REPEATS));
        remaining = rest;
    }
    let alone: Vec<[u8; 32]> = parts.iter().map(|part| portable_digest(part)).collect();
    assert_eq!(Sha256::digest_many(&parts), alone);
    let doubles = Hash256::double_sha256_many(&parts);
    for (double, digest) in doubles.iter().zip(&alone) {
        assert_eq!(*double.as_bytes(), portable_digest(digest));
    }
}

/// The message cut in a beginning and what follows it, which is cut in many: each part after the beginning has the hash of
/// both in one piece, by the portable code. A beginning of whole blocks has a way of its own: both are tried.
fn check_after(message: &[u8]) {
    let beginning_len = message.first().map_or(0, |byte| usize::from(*byte));
    let (beginning, rest) = message.split_at(beginning_len.min(message.len()));
    let whole_blocks_len = beginning.len() / BLOCK_SIZE_BYTES * BLOCK_SIZE_BYTES;
    let whole_blocks = beginning.get(..whole_blocks_len).unwrap_or_default();
    let part_len = message.get(1).map_or(1, |byte| usize::from(*byte).max(1));
    let parts: Vec<&[u8]> = rest.chunks(part_len).take(MOST_PARTS).collect();
    for same_beginning in [beginning, whole_blocks] {
        let expected: Vec<[u8; 32]> = parts
            .iter()
            .map(|part| portable_digest(&[same_beginning, part].concat()))
            .collect();
        for mut hasher in [Sha256::new(), Sha256::new_portable()] {
            hasher.update(same_beginning);
            assert_eq!(hasher.digest_many_after(&parts), expected);
            for (part, digest) in parts.iter().zip(&expected) {
                assert_eq!(hasher.digest_after(part), *digest);
            }
        }
    }
}

fn portable_digest(message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new_portable();
    hasher.update(message);
    hasher.finalize()
}

fuzz_target!(|input: &[u8]| {
    let Some(split_message) = read_split_message(input) else {
        return;
    };
    let mut hashers = [Sha256::new(), Sha256::new_portable()];
    feed_in_chunks(&mut hashers, &split_message);
    let [fastest, portable] = hashers;
    let fastest_backend = fastest.backend();
    let fastest_digest = fastest.finalize();
    let portable_digest = portable.finalize();
    let reference_digest: [u8; 32] = sha2::Sha256::digest(split_message.message).into();
    assert_eq!(
        fastest_digest, portable_digest,
        "backend {fastest_backend} differs from the portable reference"
    );
    assert_eq!(
        portable_digest, reference_digest,
        "portable differs from sha2"
    );
    check_pair(split_message.message);
    check_many(split_message.message);
    check_after(split_message.message);
    assert_eq!(Sha256::digest(split_message.message), reference_digest);
});
