// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The lanes of this processor against those of the portable code, and what `tests.rs` leaves out: a single pass, messages of
//! very different lengths together, and the order in which they go.

use proptest::prelude::{ProptestConfig, any, prop, proptest};

use super::super::{BLOCK_SIZE_BYTES, Sha256, Sha256State};
use super::order::longest_first;
use super::reference_lanes::{ReferenceLanes, double_sha256_by, engines, hash_by};
use super::{BATCH_SIZE, Hash256, Lanes, Message, MessageBlock, Passes};

/// One block less, as many, and one more than what makes a message long.
const AROUND_A_LONG_MESSAGE: [usize; 3] = [
    60 * BLOCK_SIZE_BYTES,
    61 * BLOCK_SIZE_BYTES,
    62 * BLOCK_SIZE_BYTES,
];

fn message_of(len_bytes: usize) -> Vec<u8> {
    (0..=250_u8)
        .cycle()
        .skip(len_bytes % 7)
        .take(len_bytes)
        .collect()
}

fn whole(messages: &[Vec<u8>]) -> Vec<Message<'_>> {
    messages
        .iter()
        .map(|message| Message::Whole(message))
        .collect()
}

/// Lengths as different as those of the transactions of a block: most of a few hundred bytes, some of tens of thousands, and
/// some around the limit between the two ways to go.
fn messages_of_a_block() -> Vec<Vec<u8>> {
    let mut messages: Vec<Vec<u8>> = (0..90)
        .map(|number| message_of(60 + number * 37 % 900))
        .collect();
    for (number, len_bytes) in [65_000, 21_000, 9_000].into_iter().enumerate() {
        messages.insert(number * 40, message_of(len_bytes));
    }
    messages.extend(AROUND_A_LONG_MESSAGE.map(message_of));
    messages
}

#[test]
fn passing_one_pass_gives_the_sha256_of_each_message() {
    let messages = messages_of_a_block();
    let alone: Vec<[u8; 32]> = messages
        .iter()
        .map(|message| Sha256::digest(message))
        .collect();

    assert_eq!(Sha256::digest_many(&messages), alone);
    for engine in engines() {
        let hashes = hash_by(engine, &whole(&messages), Passes::One);

        assert_eq!(
            hashes,
            alone.iter().copied().map(Hash256).collect::<Vec<_>>(),
            "{engine:?}"
        );
    }
}

/// One bit changed at the start, in the middle or at the end of a long message changes its hash, and no other.
#[test]
fn breaking_a_bit_changed_in_a_long_message_changes_its_own_hash_alone() {
    let messages = messages_of_a_block();
    for engine in engines() {
        let before = double_sha256_by(engine, &whole(&messages));
        for place in [0, 30_000, 64_999] {
            let mut changed = messages.clone();
            changed[0][place] ^= 0x10;

            let after = double_sha256_by(engine, &whole(&changed));

            assert_eq!(after[0], Hash256::double_sha256(&changed[0]), "{engine:?}");
            assert_ne!(after[0], before[0]);
            assert_eq!(after[1..], before[1..]);
        }
    }
}

#[test]
fn neutral_the_order_of_the_messages_changes_no_hash() {
    let messages = messages_of_a_block();
    let mut backwards = messages.clone();
    backwards.reverse();
    for engine in engines() {
        let mut hashes = double_sha256_by(engine, &whole(&backwards));
        hashes.reverse();

        assert_eq!(
            hashes,
            double_sha256_by(engine, &whole(&messages)),
            "{engine:?}"
        );
    }
}

/// None at all, one alone, some among many short ones, and nothing else: long messages hash as they do alone.
#[test]
fn inverse_long_messages_hash_as_they_do_alone_whatever_goes_with_them() {
    let long = |count: usize| (0..count).map(|number| message_of(4_000 + number * 1_111));
    let short = |count: usize| (0..count).map(|number| message_of(number * 29 % 700));
    for (long_count, short_count) in [(1, 0), (1, 1), (1, 40), (3, 5), (9, 0), (17, 60)] {
        let messages: Vec<Vec<u8>> = short(short_count).chain(long(long_count)).collect();
        let alone: Vec<Hash256> = messages
            .iter()
            .map(|message| Hash256::double_sha256(message))
            .collect();

        assert_eq!(Hash256::double_sha256_many(&messages), alone);
        for engine in engines() {
            let hashes = double_sha256_by(engine, &whole(&messages));

            assert_eq!(
                hashes, alone,
                "{long_count} long, {short_count} short, {engine:?}"
            );
        }
    }
}

/// The short ones take no lane where that is faster, and messages are put in order by batches: every hash is in the place of its
/// message all the same, at the ends of a batch as in its middle.
#[test]
fn neutral_short_messages_among_long_ones_keep_their_places() {
    for count in [BATCH_SIZE - 1, BATCH_SIZE, 2 * BATCH_SIZE + 17] {
        for longest_bytes in [55, 56, 300] {
            let messages: Vec<Vec<u8>> = (0..count)
                .map(|number| message_of(number * 7_919 % (longest_bytes + 1)))
                .collect();
            let digests: Vec<[u8; 32]> = messages.iter().map(|one| Sha256::digest(one)).collect();
            let doubles: Vec<Hash256> = messages
                .iter()
                .map(|message| Hash256::double_sha256(message))
                .collect();

            assert_eq!(Sha256::digest_many(&messages), digests);
            assert_eq!(Hash256::double_sha256_many(&messages), doubles);
        }
    }
}

/// Every message has its turn, once, and none goes before one that has more blocks.
#[test]
fn derived_messages_go_from_the_longest_to_the_shortest() {
    let messages = messages_of_a_block();

    let positions = longest_first(&whole(&messages));

    let mut sorted = positions.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..messages.len()).collect::<Vec<usize>>());
    let block_counts = positions
        .iter()
        .map(|position| (messages[*position].len() + 9).div_ceil(64));
    assert!(block_counts.is_sorted_by(|before, after| before >= after));
}

/// What the lanes do from any state, on any blocks, against the portable code.
fn assert_same_as_the_reference<const LANES: usize>(
    lanes: impl Lanes<LANES>,
    start_states: &[Sha256State],
    bytes: &[[u8; BLOCK_SIZE_BYTES]],
) {
    let states: [Sha256State; LANES] = core::array::from_fn(|lane| start_states[lane]);
    let steps = bytes.len() / LANES;
    let blocks: [&[MessageBlock]; LANES] =
        core::array::from_fn(|lane| &bytes[lane * steps..][..steps]);

    let (mut compressed, mut expected) = (states, states);
    lanes.compress(&mut compressed, &blocks);
    ReferenceLanes.compress(&mut expected, &blocks);
    assert_eq!(compressed, expected);

    for passes in [Passes::One, Passes::Two] {
        let hashes = lanes.finish(&mut states.clone(), &blocks, passes);
        assert_eq!(
            hashes,
            ReferenceLanes.finish(&mut states.clone(), &blocks, passes)
        );
    }

    let pairs = states.map(|state| {
        let hash = Hash256::from_state_words(&state);
        [hash, hash.hashed_again()]
    });
    assert_eq!(lanes.hash_pairs(&pairs), ReferenceLanes.hash_pairs(&pairs));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn derived_the_lanes_of_this_processor_do_what_the_portable_code_does(
        start_states in prop::collection::vec(any::<Sha256State>(), 8),
        halves in prop::collection::vec(any::<[u8; 32]>(), 0..=64),
    ) {
        let (blocks, _half_a_block) = halves.as_flattened().as_chunks::<BLOCK_SIZE_BYTES>();
        assert_same_as_the_reference::<8>(ReferenceLanes, &start_states, blocks);
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let Some(arm_instructions) = crate::sha256_arm::ArmSha2::detect() {
            assert_same_as_the_reference(arm_instructions, &start_states, blocks);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(x86_vectors) = crate::sha256_avx2::X86Avx2::detect() {
            assert_same_as_the_reference(x86_vectors, &start_states, blocks);
        }
    }

    /// Any lengths, long or short, whole or framed.
    #[test]
    fn derived_random_lengths_hash_as_they_do_alone(
        lengths in prop::collection::vec((0_usize..6_000, any::<bool>()), 0..40)
    ) {
        let contents: Vec<Vec<u8>> = lengths.iter().map(|(len_bytes, _)| message_of(*len_bytes)).collect();
        let mut messages = Vec::new();
        for (bytes, (_, is_framed)) in contents.iter().zip(&lengths) {
            let framed = bytes.split_first_chunk().and_then(|(first, rest)| {
                let (middle, last) = rest.split_last_chunk()?;
                Some(Message::Framed { first, middle, last })
            });
            messages.push(framed.filter(|_| *is_framed).unwrap_or(Message::Whole(bytes)));
        }
        for engine in engines() {
            let hashes = double_sha256_by(engine, &messages);

            for (hash, bytes) in hashes.iter().zip(&contents) {
                assert_eq!(*hash, Hash256::double_sha256(bytes));
            }
        }
    }
}

/// The states of the lanes that wait are the initial ones again when their messages start.
#[test]
fn neutral_a_lane_that_waits_does_not_mark_its_message() {
    let messages = [
        message_of(3_000),
        message_of(0),
        message_of(55),
        message_of(56),
        message_of(64),
    ];
    let alone = messages
        .each_ref()
        .map(|message| Hash256::double_sha256(message));

    for engine in engines() {
        assert_eq!(
            double_sha256_by(engine, &whole(&messages)),
            alone,
            "{engine:?}"
        );
    }
}
