// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The messages and the digests that nodes check their hashes against
//! (`tests/data/reference/hashes.json`): every row is played, and counted.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_primitives::{Sha256, ripemd160, sha1};
use serde_json::Value;

const RIPEMD160_COUNT: usize = 10;
const SHA1_COUNT: usize = 10;
const SHA256_COUNT: usize = 11;
/// Rounds of the generator of the longest message, five bytes each.
const LONG_MESSAGE_ROUNDS: u32 = 200_000;
/// The size of a block of the three hashes.
const BLOCK_SIZE_BYTES: usize = 64;

struct KnownDigest {
    message: Vec<u8>,
    digest_hex: String,
}

/// Every round adds its number, shifted by 0, 4, 8, 12 then 16 bits, a byte each.
fn long_message() -> Vec<u8> {
    let mut message = Vec::new();
    for round in 0..LONG_MESSAGE_ROUNDS {
        for shift in [0, 4, 8, 12, 16] {
            message.push((round >> shift).to_le_bytes()[0]);
        }
    }
    message
}

fn message_of(value: &Value) -> Vec<u8> {
    if let Some(text) = value.as_str() {
        return text.as_bytes().to_vec();
    }
    if let Some(repeated) = value["repeated"].as_str() {
        let count = usize::try_from(value["count"].as_u64().unwrap()).unwrap();
        return repeated.repeat(count).into_bytes();
    }
    assert_eq!(value["made_by"], "long_test_string");
    long_message()
}

fn known_digests(hash_name: &str, expected_count: usize) -> Vec<KnownDigest> {
    let vectors: Value = serde_json::from_str(include_str!("data/reference/hashes.json")).unwrap();
    let mut known = Vec::new();
    for row in vectors[hash_name].as_array().unwrap() {
        known.push(KnownDigest {
            message: message_of(&row["message"]),
            digest_hex: row["digest"].as_str().unwrap().to_owned(),
        });
    }
    assert_eq!(known.len(), expected_count, "{hash_name}");
    known
}

fn hex(bytes: &[u8]) -> String {
    let mut digits = Vec::new();
    for byte in bytes {
        digits.push(format!("{byte:02x}"));
    }
    digits.concat()
}

#[test]
fn passing_every_known_message_has_its_ripemd160() {
    for known in known_digests("ripemd160", RIPEMD160_COUNT) {
        assert_eq!(hex(&ripemd160(&known.message)), known.digest_hex);
    }
}

#[test]
fn passing_every_known_message_has_its_sha1() {
    for known in known_digests("sha1", SHA1_COUNT) {
        assert_eq!(hex(&sha1(&known.message)), known.digest_hex);
    }
}

#[test]
fn passing_every_known_message_has_its_sha256() {
    for known in known_digests("sha256", SHA256_COUNT) {
        assert_eq!(hex(&Sha256::digest(&known.message)), known.digest_hex);
    }
}

#[test]
fn neutral_a_message_cut_anywhere_has_the_same_sha256_on_every_backend() {
    for known in known_digests("sha256", SHA256_COUNT) {
        for cut in [1, BLOCK_SIZE_BYTES - 1, BLOCK_SIZE_BYTES + 1] {
            for mut hasher in [Sha256::new(), Sha256::new_portable()] {
                for part in known.message.chunks(cut) {
                    hasher.update(part);
                }
                assert_eq!(hex(&hasher.finalize()), known.digest_hex);
            }
        }
    }
}
