// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The reference is the hash of one message after the other, which has its own official vectors.

use proptest::prelude::{ProptestConfig, any, prop, proptest};

use super::super::{BLOCK_SIZE_BYTES, Sha256, Sha256Backend};
use super::reference_lanes::{Engine, double_sha256_by, engines};
use super::{FRAME_SIZE_BYTES, Hash256, LaneEngine, LaneLoad, Message, Passes};

/// The numbers around which messages are counted: two full groups of eight lanes, and a group that is not full.
const TWO_FULL_GROUPS: usize = 16;
const A_GROUP_NOT_FULL: usize = 6;

fn message_of(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| u8::try_from((index * 7 + length) % 251).unwrap())
        .collect()
}

fn whole(messages: &[Vec<u8>]) -> Vec<Message<'_>> {
    messages
        .iter()
        .map(|message| Message::Whole(message))
        .collect()
}

fn one_after_the_other(messages: &[Vec<u8>]) -> Vec<Hash256> {
    messages
        .iter()
        .map(|message| Hash256::double_sha256(message))
        .collect()
}

/// Every length up to four blocks: the padding takes a block of its own, or shares the last one.
#[test]
fn passing_messages_of_every_length_hash_as_they_do_alone() {
    let messages: Vec<Vec<u8>> = (0..=4 * BLOCK_SIZE_BYTES).map(message_of).collect();

    for engine in engines() {
        let hashes = double_sha256_by(engine, &whole(&messages));

        assert_eq!(hashes, one_after_the_other(&messages), "{engine:?}");
    }
}

/// One byte changed in one message changes its hash, and no other.
#[test]
fn breaking_a_message_changed_changes_its_own_hash_alone() {
    let mut messages: Vec<Vec<u8>> = (100..100 + TWO_FULL_GROUPS).map(message_of).collect();
    let before = double_sha256_by(Engine::Reference, &whole(&messages));
    messages[3][50] ^= 1;

    let after = double_sha256_by(Engine::Reference, &whole(&messages));

    for position in 0..messages.len() {
        assert_eq!(after[position] == before[position], position != 3);
    }
    assert_eq!(after[3], Hash256::double_sha256(&messages[3]));
}

/// None, fewer than the lanes, as many, and more: each has its hash, in its place.
#[test]
fn neutral_the_number_of_messages_changes_no_hash() {
    let around = |count: usize| [count - 1, count, count + 1];
    let mut counts = vec![0, 1];
    counts.extend(around(A_GROUP_NOT_FULL));
    counts.extend(around(TWO_FULL_GROUPS));
    counts.extend(around(3 * TWO_FULL_GROUPS));
    for count in counts {
        let messages: Vec<Vec<u8>> = (0..count).map(|number| message_of(number * 13)).collect();

        for engine in engines() {
            let hashes = double_sha256_by(engine, &whole(&messages));

            assert_eq!(hashes, one_after_the_other(&messages), "{count} messages");
        }
    }
}

/// A message whose first and last bytes stand apart hashes as the same bytes in one piece, whatever its length.
#[test]
fn inverse_the_parts_of_a_message_hash_as_the_whole() {
    let message = message_of(200);
    let mut in_parts = Vec::new();
    let mut wholes = Vec::new();
    for len_bytes in 2 * FRAME_SIZE_BYTES..=200 {
        let (whole, _) = message.split_at(len_bytes);
        let (first, rest) = whole.split_first_chunk().unwrap();
        let (middle, last) = rest.split_last_chunk().unwrap();
        in_parts.push(Message::Framed {
            first,
            middle,
            last,
        });
        wholes.push(whole.to_vec());
    }

    for engine in engines() {
        let hashes = double_sha256_by(engine, &in_parts);

        assert_eq!(hashes, one_after_the_other(&wholes), "{engine:?}");
    }
}

/// A single message, two short ones, or one far longer than a few others: alone, each takes less time.
#[test]
fn derived_messages_take_the_lanes_when_they_give_back_the_time() {
    let Some(engine) = LaneEngine::of_this_processor() else {
        return;
    };
    let has_gains = |lengths_bytes: &[usize], passes| {
        let messages: Vec<Vec<u8>> = lengths_bytes
            .iter()
            .map(|&length| message_of(length))
            .collect();
        engine.gains_from(&LaneLoad::of_messages(whole(&messages).into_iter()), passes)
    };
    for passes in [Passes::One, Passes::Two] {
        assert!(!has_gains(&[1_000], passes));
        assert!(!has_gains(&[20, 120], passes));
        assert!(has_gains(&[1_000; 9], passes));
        assert!(has_gains(&[300; 2_000], passes));
    }
    assert!(!has_gains(&[20, 20], Passes::One));
    assert!(!has_gains(
        &[1_000, 20, 20, 20, 20, 20, 20, 20, 20],
        Passes::One
    ));
}

/// The x86 instructions for SHA-256 are faster than eight lanes: a processor that has them never takes
/// these.
#[test]
fn derived_a_processor_with_sha_instructions_hashes_one_message_after_the_other() {
    let has_sha_instructions = Sha256::new().backend() == Sha256Backend::X86ShaNi;

    assert!(!has_sha_instructions || LaneEngine::if_faster().is_none());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Messages of very different lengths leave their lanes at very different times.
    #[test]
    fn derived_random_messages_hash_as_they_do_alone(
        messages in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..700), 0..70)
    ) {
        for engine in engines() {
            let hashes = double_sha256_by(engine, &whole(&messages));

            assert_eq!(hashes, one_after_the_other(&messages));
        }
    }
}
