// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! One message compressed two blocks at a time, for the processors that have AVX2, BMI1 and BMI2 and no
//! instructions for SHA-256.
//!
//! Each round waits for the one before it, so that nothing in the rounds goes side by side. The schedule
//! does: the words of two blocks are extended together in vectors of eight, four of each block. The
//! rounds then run one block after the other, and gain from the rotations of BMI2, which leave the word
//! they rotate as it was.

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_alignr_epi8, _mm256_extract_epi32, _mm256_or_si256,
    _mm256_setr_epi8, _mm256_setr_epi32, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_shuffle_epi32, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_srli_epi64,
    _mm256_xor_si256,
};

use super::{
    BLOCK_SIZE_BYTES, ROUND_CONSTANTS, ROUNDS_PER_BLOCK, Sha256State, WORD_SIZE_BYTES,
    big_sigma_one, big_sigma_zero, compress, slot,
};

type MessageBlock = [u8; BLOCK_SIZE_BYTES];

/// The words of each block that a vector holds.
const WORDS_PER_GROUP: usize = 4;
/// The words of a vector: a group of each block.
const WORDS_PER_VECTOR: usize = 2 * WORDS_PER_GROUP;
const GROUPS_PER_BLOCK: usize = ROUNDS_PER_BLOCK / WORDS_PER_GROUP;
/// The groups that hold the words of the block itself (section 6.2.2, step 1).
const GROUPS_IN_BLOCK: usize = BLOCK_SIZE_BYTES / GROUP_SIZE_BYTES;

/// The bytes of a group.
const GROUP_SIZE_BYTES: usize = WORDS_PER_GROUP * WORD_SIZE_BYTES;
/// Among the places of a shuffle, a byte of zeros.
const NIL: i8 = i8::MIN;

/// `K_t + W_t` for four rounds of the first block, then for the same rounds of the second.
type RoundInputs = [u32; WORDS_PER_VECTOR];

/// Which block of the pair.
#[derive(Clone, Copy)]
enum Turn {
    First,
    Second,
}

/// Section 6.2.2 on each block, in order, two at a time.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub(crate) fn compress_blocks_by_two(state: &mut Sha256State, blocks: &[MessageBlock]) {
    let (pairs, last_block) = blocks.as_chunks::<2>();
    for [first, second] in pairs {
        let inputs = round_inputs_of(first, second);
        run_rounds(state, &inputs, Turn::First);
        run_rounds(state, &inputs, Turn::Second);
    }
    for block in last_block {
        compress(state, block);
    }
}

/// The input of every round of the two blocks.
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn round_inputs_of(first: &MessageBlock, second: &MessageBlock) -> [RoundInputs; GROUPS_PER_BLOCK] {
    let (constants_by_group, _) = ROUND_CONSTANTS.as_chunks::<WORDS_PER_GROUP>();
    let mut window = groups_of(first, second);
    let mut inputs = [[0; WORDS_PER_VECTOR]; GROUPS_PER_BLOCK];
    let mut inputs_and_constants = inputs.iter_mut().zip(constants_by_group);
    for (group, (input, constants)) in window.iter().zip(&mut inputs_and_constants) {
        *input = with_constants(*group, *constants);
    }
    for (input, constants) in inputs_and_constants {
        let [_, second_oldest, second_newest, newest] = window;
        let next = next_group(window);
        *input = with_constants(next, *constants);
        window = [second_oldest, second_newest, newest, next];
    }
    inputs
}

/// `K_t + W_t`, for the words `W_t` of both blocks that `group` holds.
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn with_constants(group: __m256i, constants: [u32; WORDS_PER_GROUP]) -> RoundInputs {
    let [constant_0, constant_1, constant_2, constant_3] = constants.map(u32::cast_signed);
    let constants_of_both = _mm256_setr_epi32(
        constant_0, constant_1, constant_2, constant_3, constant_0, constant_1, constant_2,
        constant_3,
    );
    words_of(_mm256_add_epi32(group, constants_of_both))
}

/// The words of the two blocks themselves, group by group.
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn groups_of(first: &MessageBlock, second: &MessageBlock) -> [__m256i; GROUPS_IN_BLOCK] {
    // Each word is big-endian: its bytes turn round, in both halves of the vector.
    let turn_words = _mm256_setr_epi8(
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8,
        15, 14, 13, 12,
    );
    let (first_groups, _) = first.as_chunks::<GROUP_SIZE_BYTES>();
    let (second_groups, _) = second.as_chunks::<GROUP_SIZE_BYTES>();
    let mut groups = [_mm256_setzero_si256(); GROUPS_IN_BLOCK];
    for (group, both) in groups
        .iter_mut()
        .zip(first_groups.iter().zip(second_groups))
    {
        let [word_0, word_1, word_2, word_3] = words_as_received(both.0);
        let [word_4, word_5, word_6, word_7] = words_as_received(both.1);
        let as_received = _mm256_setr_epi32(
            word_0, word_1, word_2, word_3, word_4, word_5, word_6, word_7,
        );
        *group = _mm256_shuffle_epi8(as_received, turn_words);
    }
    groups
}

/// The bytes of four words, in the order they came.
#[inline]
fn words_as_received(group: &[u8; GROUP_SIZE_BYTES]) -> [i32; WORDS_PER_GROUP] {
    let mut words = [0; WORDS_PER_GROUP];
    let (word_bytes, _) = group.as_chunks::<WORD_SIZE_BYTES>();
    for (word, bytes) in words.iter_mut().zip(word_bytes) {
        *word = i32::from_le_bytes(*bytes);
    }
    words
}

/// The four words of each block that follow the sixteen of `window`:
/// `W_t = σ1(W_t-2) + W_t-7 + σ0(W_t-15) + W_t-16` (section 6.2.2, step 1).
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn next_group([sixteen_back, twelve_back, eight_back, four_back]: [__m256i; 4]) -> __m256i {
    let fifteen_back = _mm256_alignr_epi8::<4>(twelve_back, sixteen_back);
    let seven_back = _mm256_alignr_epi8::<4>(four_back, eight_back);
    let without_sigma_one = _mm256_add_epi32(
        _mm256_add_epi32(sixteen_back, seven_back),
        small_sigma_zero_of_each(fifteen_back),
    );
    // The last two words need `σ1` of the first two of the same group.
    let last_two_before = _mm256_shuffle_epi32::<0b11_11_10_10>(four_back);
    let first_two_done = _mm256_add_epi32(
        without_sigma_one,
        small_sigma_one_of_two(last_two_before, HalfFilled::Low),
    );
    let first_two = _mm256_shuffle_epi32::<0b01_01_00_00>(first_two_done);
    _mm256_add_epi32(
        first_two_done,
        small_sigma_one_of_two(first_two, HalfFilled::High),
    )
}

/// `σ0` of every word (section 4.1.2, equation 4.6).
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn small_sigma_zero_of_each(words: __m256i) -> __m256i {
    let rotated_by_7 = _mm256_or_si256(
        _mm256_srli_epi32::<7>(words),
        _mm256_slli_epi32::<25>(words),
    );
    let rotated_by_18 = _mm256_or_si256(
        _mm256_srli_epi32::<18>(words),
        _mm256_slli_epi32::<14>(words),
    );
    _mm256_xor_si256(
        _mm256_xor_si256(rotated_by_7, rotated_by_18),
        _mm256_srli_epi32::<3>(words),
    )
}

/// The half of a group that receives two words; the other is filled with zeros.
#[derive(Clone, Copy)]
enum HalfFilled {
    Low,
    High,
}

/// `σ1` of two words of each block (section 4.1.2, equation 4.7), each given twice in a row, so that a
/// shift of the 64 bits rotates the 32.
#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn small_sigma_one_of_two(doubled_words: __m256i, half: HalfFilled) -> __m256i {
    let rotated = _mm256_xor_si256(
        _mm256_srli_epi64::<17>(doubled_words),
        _mm256_srli_epi64::<19>(doubled_words),
    );
    let sigma = _mm256_xor_si256(rotated, _mm256_srli_epi32::<10>(doubled_words));
    let places = match half {
        HalfFilled::Low => _mm256_setr_epi8(
            0, 1, 2, 3, 8, 9, 10, 11, NIL, NIL, NIL, NIL, NIL, NIL, NIL, NIL, 0, 1, 2, 3, 8, 9, 10,
            11, NIL, NIL, NIL, NIL, NIL, NIL, NIL, NIL,
        ),
        HalfFilled::High => _mm256_setr_epi8(
            NIL, NIL, NIL, NIL, NIL, NIL, NIL, NIL, 0, 1, 2, 3, 8, 9, 10, 11, NIL, NIL, NIL, NIL,
            NIL, NIL, NIL, NIL, 0, 1, 2, 3, 8, 9, 10, 11,
        ),
    };
    _mm256_shuffle_epi8(sigma, places)
}

#[target_feature(enable = "avx2,bmi1,bmi2")]
#[inline]
fn words_of(vector: __m256i) -> RoundInputs {
    [
        _mm256_extract_epi32::<0>(vector),
        _mm256_extract_epi32::<1>(vector),
        _mm256_extract_epi32::<2>(vector),
        _mm256_extract_epi32::<3>(vector),
        _mm256_extract_epi32::<4>(vector),
        _mm256_extract_epi32::<5>(vector),
        _mm256_extract_epi32::<6>(vector),
        _mm256_extract_epi32::<7>(vector),
    ]
    .map(i32::cast_unsigned)
}

/// The 64 rounds of the block whose `turn` it is (section 6.2.2, steps 2 to 4).
#[target_feature(enable = "avx2,bmi1,bmi2")]
fn run_rounds(state: &mut Sha256State, inputs: &[RoundInputs; GROUPS_PER_BLOCK], turn: Turn) {
    let [_, word_b, word_c, ..] = *state;
    let mut variables = WorkingVariables {
        words: *state,
        b_xor_c: word_b ^ word_c,
    };
    let (groups_by_two, _) = inputs.as_chunks::<2>();
    for [first_group, second_group] in groups_by_two {
        let [input_0, input_1, input_2, input_3] = inputs_of_turn(first_group, turn);
        variables.round::<0>(input_0);
        variables.round::<1>(input_1);
        variables.round::<2>(input_2);
        variables.round::<3>(input_3);
        let [input_4, input_5, input_6, input_7] = inputs_of_turn(second_group, turn);
        variables.round::<4>(input_4);
        variables.round::<5>(input_5);
        variables.round::<6>(input_6);
        variables.round::<7>(input_7);
    }
    for (state_word, word) in state.iter_mut().zip(variables.words) {
        *state_word = state_word.wrapping_add(word);
    }
}

#[inline]
fn inputs_of_turn(group: &RoundInputs, turn: Turn) -> [u32; WORDS_PER_GROUP] {
    let [
        first_0,
        first_1,
        first_2,
        first_3,
        second_0,
        second_1,
        second_2,
        second_3,
    ] = *group;
    match turn {
        Turn::First => [first_0, first_1, first_2, first_3],
        Turn::Second => [second_0, second_1, second_2, second_3],
    }
}

/// The variables `a` to `h`, whose roles turn from one round to the next as in the portable code.
#[derive(Clone, Copy)]
struct WorkingVariables {
    words: Sha256State,
    /// `b ^ c`: what `a ^ b` was a round before.
    b_xor_c: u32,
}

impl WorkingVariables {
    /// One round (step 3), written for its fewest operations: the bits of the two terms of `Ch` never
    /// meet, so that they are added; `Maj(a, b, c)` is `((a ^ b) & (b ^ c)) ^ b`.
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "slot() returns a value below 8, computed from compile-time constants"
    )]
    fn round<const ROUND_IN_GROUP: usize>(&mut self, round_input: u32) {
        let word_a = self.words[slot(0, ROUND_IN_GROUP)];
        let word_b = self.words[slot(1, ROUND_IN_GROUP)];
        let word_d = self.words[slot(3, ROUND_IN_GROUP)];
        let word_e = self.words[slot(4, ROUND_IN_GROUP)];
        let word_f = self.words[slot(5, ROUND_IN_GROUP)];
        let word_g = self.words[slot(6, ROUND_IN_GROUP)];
        let word_h = self.words[slot(7, ROUND_IN_GROUP)];
        let round_choice = (word_e & word_f).wrapping_add(!word_e & word_g);
        let temporary_one = word_h
            .wrapping_add(round_input)
            .wrapping_add(round_choice)
            .wrapping_add(big_sigma_one(word_e));
        let a_xor_b = word_a ^ word_b;
        let round_majority = (a_xor_b & self.b_xor_c) ^ word_b;
        self.b_xor_c = a_xor_b;
        self.words[slot(3, ROUND_IN_GROUP)] = word_d.wrapping_add(temporary_one);
        self.words[slot(7, ROUND_IN_GROUP)] = temporary_one
            .wrapping_add(round_majority)
            .wrapping_add(big_sigma_zero(word_a));
    }
}
