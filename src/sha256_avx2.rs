// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-256 compiled for the processors that have AVX2, BMI1 and BMI2.
//!
//! One of the three modules of the crate allowed to hold `unsafe` code, and it holds one call. The
//! computations are the safe Rust of `hash/eight.rs`, eight messages at once, and of
//! `hash/two_blocks.rs`, one message: here the compiler is only told that it may use these instructions
//! for them, which a program built for every x86-64 processor cannot assume. An [`X86Avx2`] value can
//! only be built by [`X86Avx2::detect`], after the running processor reported the instructions.

#![expect(
    unsafe_code,
    reason = "a function compiled for AVX2, reachable only with a proof of its presence"
)]

use crate::hash::eight::{LANE_COUNT, compress_eight, double_hash_eight_pairs, finish_eight};
use crate::hash::many::{Lanes, Passes};
use crate::hash::two_blocks::compress_blocks_by_two;
use crate::hash::{BLOCK_SIZE_BYTES, Hash256, MessageBlock, Sha256State};

/// Proof that the running processor has AVX2, BMI1 and BMI2, which came together. The field is private
/// and only [`X86Avx2::detect`] builds the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct X86Avx2 {
    proof_of_detection: (),
}

/// What the function compiled for these instructions is asked: one function, called at one place.
enum Work<'work> {
    BlocksOfOneMessage {
        state: &'work mut Sha256State,
        blocks: &'work [[u8; BLOCK_SIZE_BYTES]],
    },
    BlocksOfEight {
        states: &'work mut [Sha256State; LANE_COUNT],
        blocks: &'work [&'work [MessageBlock]; LANE_COUNT],
    },
    LastBlocksOfEight {
        states: &'work [Sha256State; LANE_COUNT],
        last_blocks: &'work [&'work [MessageBlock]; LANE_COUNT],
        passes: Passes,
        hashes: &'work mut [Hash256; LANE_COUNT],
    },
    EightPairs {
        pairs: &'work [[Hash256; 2]; LANE_COUNT],
        parents: &'work mut [Hash256; LANE_COUNT],
    },
}

impl Lanes<LANE_COUNT> for X86Avx2 {
    fn compress(
        self,
        states: &mut [Sha256State; LANE_COUNT],
        blocks: &[&[MessageBlock]; LANE_COUNT],
    ) {
        self.run(Work::BlocksOfEight { states, blocks });
    }

    fn finish(
        self,
        states: &mut [Sha256State; LANE_COUNT],
        last_blocks: &[&[MessageBlock]; LANE_COUNT],
        passes: Passes,
    ) -> [Hash256; LANE_COUNT] {
        let mut hashes = [Hash256::ZERO; LANE_COUNT];
        self.run(Work::LastBlocksOfEight {
            states,
            last_blocks,
            passes,
            hashes: &mut hashes,
        });
        hashes
    }

    fn hash_pairs(self, pairs: &[[Hash256; 2]; LANE_COUNT]) -> [Hash256; LANE_COUNT] {
        let mut parents = [Hash256::ZERO; LANE_COUNT];
        self.run(Work::EightPairs {
            pairs,
            parents: &mut parents,
        });
        parents
    }
}

impl X86Avx2 {
    /// The proof, if and only if the processor reports the three.
    pub(crate) fn detect() -> Option<X86Avx2> {
        let has_every_instruction =
            processor_has!("avx2") && processor_has!("bmi1") && processor_has!("bmi2");
        has_every_instruction.then_some(X86Avx2 {
            proof_of_detection: (),
        })
    }

    /// Compresses the blocks into `state`, in order.
    pub(crate) fn compress_blocks(
        self,
        state: &mut Sha256State,
        blocks: &[[u8; BLOCK_SIZE_BYTES]],
    ) {
        self.run(Work::BlocksOfOneMessage { state, blocks });
    }

    fn run(self, work: Work<'_>) {
        // Destructuring names the proof this call consumes: no `X86Avx2`, no instructions.
        let X86Avx2 {
            proof_of_detection: (),
        } = self;
        // SAFETY: the function asks for the target features `avx2`, `bmi1` and `bmi2` and nothing else. An
        // `X86Avx2` value exists only if `detect` found the three on the running processor.
        unsafe { run_with_these_instructions(work) }
    }
}

#[target_feature(enable = "avx2,bmi1,bmi2")]
fn run_with_these_instructions(work: Work<'_>) {
    match work {
        Work::BlocksOfOneMessage { state, blocks } => compress_blocks_by_two(state, blocks),
        Work::BlocksOfEight { states, blocks } => compress_eight(states, blocks),
        Work::LastBlocksOfEight {
            states,
            last_blocks,
            passes,
            hashes,
        } => *hashes = finish_eight(states, last_blocks, passes),
        Work::EightPairs { pairs, parents } => *parents = double_hash_eight_pairs(pairs),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::*;
    use crate::hash::tests::assert_fastest_backend_is_the_expected_one;
    use crate::hash::{INITIAL_STATE, compress_blocks_portably};

    /// The proof of the instructions; without them, fails if the machine was said to have them.
    fn detected_instructions() -> Option<X86Avx2> {
        let instructions = X86Avx2::detect();
        if instructions.is_none() {
            assert_fastest_backend_is_the_expected_one();
        }
        instructions
    }

    fn blocks_of(count: usize) -> Vec<[u8; BLOCK_SIZE_BYTES]> {
        let bytes: Vec<u8> = (0..=250_u8)
            .cycle()
            .take(count * BLOCK_SIZE_BYTES)
            .collect();
        bytes.as_chunks::<BLOCK_SIZE_BYTES>().0.to_vec()
    }

    /// Pairs, then a last block alone: every number of blocks takes both ways.
    #[test]
    fn passing_any_number_of_blocks_is_compressed_as_by_the_portable_code() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        for count in 1..=9 {
            let blocks = blocks_of(count);
            let mut expected = INITIAL_STATE;
            compress_blocks_portably(&mut expected, &blocks);

            let mut state = INITIAL_STATE;
            instructions.compress_blocks(&mut state, &blocks);

            assert_eq!(state, expected, "{count} blocks");
        }
    }

    /// Each bit of each block of a pair reaches the state.
    #[test]
    fn breaking_one_bit_changed_in_either_block_of_a_pair_changes_the_state() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let blocks = blocks_of(2);
        let mut state = INITIAL_STATE;
        instructions.compress_blocks(&mut state, &blocks);
        for position in 0..blocks.len() * BLOCK_SIZE_BYTES {
            let mut changed = blocks.clone();
            changed.as_flattened_mut()[position] ^= 1 << (position % 8);

            let mut changed_state = INITIAL_STATE;
            instructions.compress_blocks(&mut changed_state, &changed);

            assert_ne!(changed_state, state, "byte {position}");
        }
    }

    #[test]
    fn neutral_compressing_no_block_leaves_the_state_unchanged() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let mut state = INITIAL_STATE;

        instructions.compress_blocks(&mut state, &[]);

        assert_eq!(state, INITIAL_STATE);
    }

    /// The same blocks given in two calls, wherever they are cut: a block is the first of its pair in one
    /// way, and the second in the other.
    #[test]
    fn inverse_blocks_given_in_two_calls_end_in_the_same_state() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let blocks = blocks_of(7);
        let mut in_one_call = INITIAL_STATE;
        instructions.compress_blocks(&mut in_one_call, &blocks);
        for cut in 0..=blocks.len() {
            let (first_part, second_part) = blocks.split_at(cut);
            let mut state = INITIAL_STATE;

            instructions.compress_blocks(&mut state, first_part);
            instructions.compress_blocks(&mut state, second_part);

            assert_eq!(state, in_one_call, "cut after {cut} blocks");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn derived_blocks_are_compressed_as_by_the_portable_code_from_any_state(
            start_state in any::<Sha256State>(),
            message in prop::collection::vec(any::<[u8; 32]>(), 0..=10),
        ) {
            let Some(instructions) = detected_instructions() else {
                return Ok(());
            };
            let (blocks, _half_a_block) = message.as_flattened().as_chunks::<BLOCK_SIZE_BYTES>();
            let mut expected = start_state;
            compress_blocks_portably(&mut expected, blocks);

            let mut state = start_state;
            instructions.compress_blocks(&mut state, blocks);

            assert_eq!(state, expected);
        }
    }
}
