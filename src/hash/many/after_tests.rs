// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Messages that begin alike, hashed in lanes: each against the same message hashed whole, by the portable lanes and by
//! those of this processor.

use proptest::prelude::{ProptestConfig, any, prop, proptest};

use super::super::tests::engine_calls_of;
use super::super::{BLOCK_SIZE_BYTES, Sha256};
use super::Hash256;
use super::after::hash_after;
use super::reference_lanes::{Engine, ReferenceLanes, engines};

const BEGINNING: [u8; 2 * BLOCK_SIZE_BYTES] = [0x5a; 2 * BLOCK_SIZE_BYTES];

fn hasher_after_the_beginning() -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(&BEGINNING);
    hasher
}

fn hashes_by(engine: Engine, messages: &[Vec<u8>]) -> Vec<Hash256> {
    let beginning = hasher_after_the_beginning().as_beginning().unwrap();
    let messages = messages.iter().map(Vec::as_slice);
    match engine {
        Engine::Reference => hash_after::<8>(ReferenceLanes, &beginning, messages),
        Engine::TwoReferenceLanes => hash_after::<2>(ReferenceLanes, &beginning, messages),
        Engine::OfThisProcessor(lanes) => lanes.hash_after(&beginning, messages),
    }
}

fn hashes_whole(messages: &[Vec<u8>]) -> Vec<Hash256> {
    let whole = |message: &Vec<u8>| {
        let whole_message = [BEGINNING.as_slice(), message].concat();
        Hash256(Sha256::digest(&whole_message))
    };
    messages.iter().map(whole).collect()
}

/// Every length around the ends of the first four blocks, in an order that mixes the shapes.
fn messages_of_every_shape() -> Vec<Vec<u8>> {
    (0..4 * BLOCK_SIZE_BYTES)
        .map(|number| {
            let length = number * 37 % (4 * BLOCK_SIZE_BYTES);
            (0..=u8::MAX).cycle().skip(number).take(length).collect()
        })
        .collect()
}

#[test]
fn passing_each_message_has_the_hash_of_the_beginning_and_itself() {
    let messages = messages_of_every_shape();
    let expected = hashes_whole(&messages);
    for engine in engines() {
        assert!(hashes_by(engine, &messages) == expected, "{engine:?}");
    }
}

/// A hasher of the portable code is what the lanes are compared with: it takes none of them.
#[test]
fn neutral_a_portable_hasher_hashes_many_messages_with_the_portable_code() {
    let mut portable = Sha256::new_portable();
    portable.update(&BEGINNING);
    let rows = [[1_u8; 40]; 8];
    let calls = engine_calls_of(|| portable.digest_many_after(&rows));
    assert_eq!(calls, rows.len(), "one call of the portable code for each");
}

/// As many as the lanes, fewer, more, and none: those that are left at the end are hashed too, and take their own place.
#[test]
fn inverse_every_count_of_messages_comes_back_in_order() {
    let messages: Vec<Vec<u8>> = (0..=20_u8).map(|number| vec![number; 90]).collect();
    let expected = hashes_whole(&messages);
    for engine in engines() {
        for count in 0..=messages.len() {
            let given = messages.get(..count).unwrap();
            assert_eq!(hashes_by(engine, given), expected[..count], "{engine:?}");
        }
    }
}

/// A beginning that is no whole block, or none at all, gives the same hashes as one message after the other.
#[test]
fn neutral_any_beginning_gives_the_hashes_of_the_messages_alone() {
    let rows: Vec<String> = (0..30).map(|number| format!("{number};apples")).collect();
    for beginning_len in [0, 1, 63, 64, 65, 128] {
        let mut hasher = Sha256::new();
        hasher.update(&vec![7; beginning_len]);
        let alone: Vec<_> = rows
            .iter()
            .map(|row| hasher.digest_after(row.as_bytes()))
            .collect();
        assert_eq!(hasher.digest_many_after(&rows), alone);
    }
    let nothing: [&str; 0] = [];
    assert_eq!(Sha256::new().digest_many_after(&nothing).len(), 0);
}

/// A message longer than the lanes take goes alone, between others that do not.
#[test]
fn breaking_a_long_message_does_not_move_its_neighbours() {
    let mut messages: Vec<Vec<u8>> = (0..12_u8).map(|number| vec![number; 40]).collect();
    messages.insert(5, vec![9; 100_000]);
    messages.insert(6, vec![8; 3 * BLOCK_SIZE_BYTES]);
    let expected = hashes_whole(&messages);
    for engine in engines() {
        assert!(hashes_by(engine, &messages) == expected, "{engine:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn derived_random_rows_hash_as_they_do_alone(
        rows in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..300), 0..40)
    ) {
        let expected = hashes_whole(&rows);
        for engine in engines() {
            assert_eq!(hashes_by(engine, &rows), expected);
        }
    }
}
