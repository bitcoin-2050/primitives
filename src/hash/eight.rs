// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Eight messages compressed at once, for the processors that have AVX2 and no instructions for SHA-256.
//!
//! The rounds of one message wait for each other; those of eight messages do not. A vector holds the same
//! word of each message, and every step of FIPS 180-4 (section 6.2.2) is written once, for the eight.
//!
//! Safe Rust: none of these instructions takes a pointer, and the functions can be called only where AVX2 is
//! known to be there (`sha256_avx2.rs`).

use core::arch::x86_64::{
    __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_extract_epi32, _mm256_or_si256,
    _mm256_permute2x128_si256, _mm256_set1_epi32, _mm256_setr_epi8, _mm256_setr_epi32,
    _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32, _mm256_unpackhi_epi32,
    _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64, _mm256_xor_si256,
};

use super::many::{Passes, blocks_at};
use super::{
    BLOCK_SIZE_BYTES, DIGEST_SIZE_BYTES, Hash256, INITIAL_STATE, MessageBlock,
    PADDING_AFTER_A_BLOCK, PADDING_START_BYTE, ROUND_CONSTANTS, ROUNDS_PER_BLOCK,
    SCHEDULE_WINDOW_WORDS, STATE_WORDS, Sha256State, WORD_SIZE_BYTES, length_in_bits, slot,
    small_sigma_one, small_sigma_zero, window_offset,
};

/// The messages compressed at once: a vector of AVX2 has eight words.
pub(crate) const LANE_COUNT: usize = 8;

/// The length of the message that a digest makes.
const DIGEST_LEN_BITS: u32 = 256;
const _: () = assert!(length_in_bits(DIGEST_SIZE_BYTES as u64) == DIGEST_LEN_BITS as u64);

/// After eight rounds, each working variable is back in its place.
const ROUNDS_PER_GROUP: usize = 8;

/// Half a block: eight words, a vector.
type HalfBlock = [u8; BLOCK_SIZE_BYTES / 2];
/// The hash value of eight messages, one word of each in a vector.
type StateVectors = [__m256i; STATE_WORDS];
/// The last sixteen words of the schedule of eight messages.
type Window = [__m256i; SCHEDULE_WINDOW_WORDS];

/// `K_t + W_t` for the second block of a message of 64 bytes, which is its padding: the same for every message.
const INPUTS_OF_THE_PADDING: [u32; ROUNDS_PER_BLOCK] = round_inputs_of(&PADDING_AFTER_A_BLOCK);

/// `K_t + W_t` for every round of a block (section 6.2.2, step 1).
#[expect(
    clippy::indexing_slicing,
    reason = "evaluated at compile time only: an index out of bounds fails the build"
)]
const fn round_inputs_of(block: &MessageBlock) -> [u32; ROUNDS_PER_BLOCK] {
    let mut words = [0; ROUNDS_PER_BLOCK];
    let (block_words, _) = block.as_chunks::<WORD_SIZE_BYTES>();
    let mut index = 0;
    while index < ROUNDS_PER_BLOCK {
        words[index] = if index < SCHEDULE_WINDOW_WORDS {
            u32::from_be_bytes(block_words[index])
        } else {
            small_sigma_one(words[index - 2])
                .wrapping_add(words[index - 7])
                .wrapping_add(small_sigma_zero(words[index - 15]))
                .wrapping_add(words[index - 16])
        };
        index += 1;
    }
    let mut inputs = [0; ROUNDS_PER_BLOCK];
    while index > 0 {
        index -= 1;
        inputs[index] = words[index].wrapping_add(ROUND_CONSTANTS[index]);
    }
    inputs
}

/// Compresses the blocks of eight messages, as many for each, into their states.
#[target_feature(enable = "avx2")]
pub(crate) fn compress_eight(
    states: &mut [Sha256State; LANE_COUNT],
    blocks: &[&[MessageBlock]; LANE_COUNT],
) {
    let vectors = compress_all(vectors_of(states), blocks);
    *states = transposed(vectors).map(|vector| words_of(vector));
}

/// Compresses the last blocks of eight messages, as many for each, and gives their hashes.
#[target_feature(enable = "avx2")]
pub(crate) fn finish_eight(
    states: &[Sha256State; LANE_COUNT],
    last_blocks: &[&[MessageBlock]; LANE_COUNT],
    passes: Passes,
) -> [Hash256; LANE_COUNT] {
    let mut digests = compress_all(vectors_of(states), last_blocks);
    if passes == Passes::Two {
        digests = hash_of_digests(digests);
    }
    transposed(digests).map(|digest| Hash256(bytes_of(digest)))
}

#[target_feature(enable = "avx2")]
#[inline]
fn vectors_of(states: &[Sha256State; LANE_COUNT]) -> StateVectors {
    transposed(states.each_ref().map(|state| vector_of(state)))
}

#[target_feature(enable = "avx2")]
#[inline]
fn compress_all(mut vectors: StateVectors, blocks: &[&[MessageBlock]; LANE_COUNT]) -> StateVectors {
    let [first, ..] = blocks;
    for index in 0..first.len() {
        let Some(block_of_each) = blocks_at(blocks, index) else {
            break;
        };
        vectors = compress(
            vectors,
            &mut window_of(block_of_each.map(first_half), block_of_each.map(last_half)),
        );
    }
    vectors
}

/// The double SHA-256 of eight pairs of hashes, each pair a message of 64 bytes. Its second block holds the padding alone,
/// the same for every message: no schedule to compute.
#[target_feature(enable = "avx2")]
#[expect(
    clippy::indexing_slicing,
    reason = "a group has eight rounds, and as many inputs"
)]
pub(crate) fn double_hash_eight_pairs(pairs: &[[Hash256; 2]; LANE_COUNT]) -> [Hash256; LANE_COUNT] {
    let left = pairs.each_ref().map(|[left, _]| left.as_bytes());
    let right = pairs.each_ref().map(|[_, right]| right.as_bytes());
    let mut window = window_of(left, right);
    let after_the_pair = compress(initial_state(), &mut window);
    let mut variables = Variables::new(after_the_pair);
    let (groups, _) = INPUTS_OF_THE_PADDING.as_chunks::<ROUNDS_PER_GROUP>();
    for inputs in groups {
        eight_rounds(&mut variables, |round_in_group| {
            repeated(inputs[round_in_group])
        });
    }
    let digests = added(after_the_pair, variables.words);
    let hashes = transposed(hash_of_digests(digests));
    hashes.map(|hash| Hash256(bytes_of(hash)))
}

/// The hash value of the message that `digests` makes, a digest for each lane.
#[target_feature(enable = "avx2")]
#[inline]
fn hash_of_digests(digests: StateVectors) -> StateVectors {
    // Section 5.1.1: the bit `1` after the message, zeros, and its length in bits.
    let mut window = [repeated(0); SCHEDULE_WINDOW_WORDS];
    if let ([message, [padding_start, .., length]], _) = window.as_chunks_mut::<STATE_WORDS>() {
        *message = digests;
        *padding_start = repeated(u32::from_be_bytes([PADDING_START_BYTE, 0, 0, 0]));
        *length = repeated(DIGEST_LEN_BITS);
    }
    compress(initial_state(), &mut window)
}

#[target_feature(enable = "avx2")]
#[inline]
fn initial_state() -> StateVectors {
    INITIAL_STATE.map(|word| repeated(word))
}

/// Section 6.2.2 on a block of each message. Each word of the schedule is computed when its round needs it: sixteen in
/// advance would not fit in the registers, and the round trip through memory takes a quarter of the time.
#[target_feature(enable = "avx2")]
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "sixteen words, and eight constants for the eight rounds of a group"
)]
fn compress(state: StateVectors, window: &mut Window) -> StateVectors {
    let mut variables = Variables::new(state);
    let (constant_windows, _) = ROUND_CONSTANTS.as_chunks::<SCHEDULE_WINDOW_WORDS>();
    for (window_index, window_constants) in constant_windows.iter().enumerate() {
        let (constant_groups, _) = window_constants.as_chunks::<ROUNDS_PER_GROUP>();
        for (group_in_window, constants) in constant_groups.iter().enumerate() {
            let first_word = group_in_window * ROUNDS_PER_GROUP;
            eight_rounds(&mut variables, |round_in_group| {
                let index = first_word + round_in_group;
                if window_index > 0 {
                    extend(window, index);
                }
                _mm256_add_epi32(window[index], repeated(constants[round_in_group]))
            });
        }
    }
    added(state, variables.words)
}

#[target_feature(enable = "avx2")]
#[inline]
fn added(mut state: StateVectors, variables: StateVectors) -> StateVectors {
    for (word, variable) in state.iter_mut().zip(variables) {
        *word = _mm256_add_epi32(*word, variable);
    }
    state
}

/// The word of the schedule sixteen after the one at `index`, in its place (step 1).
#[target_feature(enable = "avx2")]
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "every index is reduced modulo the window length of 16"
)]
fn extend(window: &mut Window, index: usize) {
    let back = |count: usize| window[(index + window_offset(count)) % SCHEDULE_WINDOW_WORDS];
    let (two_back, seven_back, fifteen_back) = (back(2), back(7), back(15));
    let sums = _mm256_add_epi32(window[index], seven_back);
    let sigmas = _mm256_add_epi32(
        small_sigma_zero_of_each(fifteen_back),
        small_sigma_one_of_each(two_back),
    );
    window[index] = _mm256_add_epi32(sums, sigmas);
}

/// The working variables between two rounds.
struct Variables {
    /// `a` to `h`. As in the portable code, the roles turn and the words stay in place.
    words: StateVectors,
    /// `b XOR c`, which was `a XOR b` in the round before.
    second_xor_third: __m256i,
}

impl Variables {
    #[target_feature(enable = "avx2")]
    #[inline]
    fn new(words: StateVectors) -> Variables {
        let [_, word_b, word_c, ..] = words;
        Variables {
            words,
            second_xor_third: _mm256_xor_si256(word_b, word_c),
        }
    }
}

/// `input_of` gives `K_t + W_t` for a round of the group.
#[target_feature(enable = "avx2")]
#[inline]
fn eight_rounds(variables: &mut Variables, mut input_of: impl FnMut(usize) -> __m256i) {
    round::<0>(variables, input_of(0));
    round::<1>(variables, input_of(1));
    round::<2>(variables, input_of(2));
    round::<3>(variables, input_of(3));
    round::<4>(variables, input_of(4));
    round::<5>(variables, input_of(5));
    round::<6>(variables, input_of(6));
    round::<7>(variables, input_of(7));
}

/// One round (step 3), `input` being `K_t + W_t`.
#[target_feature(enable = "avx2")]
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "slot() returns a value below 8, computed from compile-time constants"
)]
fn round<const ROUND_IN_GROUP: usize>(variables: &mut Variables, input: __m256i) {
    let words = &mut variables.words;
    let [
        word_a,
        word_b,
        _word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h,
    ] = core::array::from_fn(|role| words[slot(role, ROUND_IN_GROUP)]);
    let temporary_one = _mm256_add_epi32(
        _mm256_add_epi32(word_h, input),
        _mm256_add_epi32(big_sigma_one(word_e), choice(word_e, word_f, word_g)),
    );
    // `Maj(a, b, c)` is `b`, but where `a` and `c` both differ from it.
    let first_xor_second = _mm256_xor_si256(word_a, word_b);
    let both_differ = _mm256_and_si256(first_xor_second, variables.second_xor_third);
    let majority = _mm256_xor_si256(word_b, both_differ);
    variables.second_xor_third = first_xor_second;
    let temporary_two = _mm256_add_epi32(big_sigma_zero(word_a), majority);
    words[slot(3, ROUND_IN_GROUP)] = _mm256_add_epi32(word_d, temporary_one);
    words[slot(7, ROUND_IN_GROUP)] = _mm256_add_epi32(temporary_one, temporary_two);
}

/// `Ch(e, f, g)` (section 4.1.2, equation 4.2).
#[target_feature(enable = "avx2")]
#[inline]
fn choice(selector: __m256i, when_set: __m256i, when_clear: __m256i) -> __m256i {
    let differing = _mm256_xor_si256(when_set, when_clear);
    _mm256_xor_si256(when_clear, _mm256_and_si256(selector, differing))
}

#[target_feature(enable = "avx2")]
#[inline]
fn rotated<const RIGHT: i32, const LEFT: i32>(words: __m256i) -> __m256i {
    const { assert!(RIGHT + LEFT == 32) };
    _mm256_or_si256(
        _mm256_srli_epi32::<RIGHT>(words),
        _mm256_slli_epi32::<LEFT>(words),
    )
}

#[target_feature(enable = "avx2")]
#[inline]
fn xor_of([first, second, third]: [__m256i; 3]) -> __m256i {
    _mm256_xor_si256(_mm256_xor_si256(first, second), third)
}

#[target_feature(enable = "avx2")]
#[inline]
fn big_sigma_zero(words: __m256i) -> __m256i {
    xor_of([
        rotated::<2, 30>(words),
        rotated::<13, 19>(words),
        rotated::<22, 10>(words),
    ])
}

#[target_feature(enable = "avx2")]
#[inline]
fn big_sigma_one(words: __m256i) -> __m256i {
    xor_of([
        rotated::<6, 26>(words),
        rotated::<11, 21>(words),
        rotated::<25, 7>(words),
    ])
}

#[target_feature(enable = "avx2")]
#[inline]
fn small_sigma_zero_of_each(words: __m256i) -> __m256i {
    xor_of([
        rotated::<7, 25>(words),
        rotated::<18, 14>(words),
        _mm256_srli_epi32::<3>(words),
    ])
}

#[target_feature(enable = "avx2")]
#[inline]
fn small_sigma_one_of_each(words: __m256i) -> __m256i {
    xor_of([
        rotated::<17, 15>(words),
        rotated::<19, 13>(words),
        _mm256_srli_epi32::<10>(words),
    ])
}

/// The first sixteen words of the schedule: those of a block of each message, given by halves.
#[target_feature(enable = "avx2")]
#[inline]
fn window_of(
    first_halves: [&HalfBlock; LANE_COUNT],
    last_halves: [&HalfBlock; LANE_COUNT],
) -> Window {
    let mut window = [repeated(0); SCHEDULE_WINDOW_WORDS];
    if let ([first_words, last_words], _) = window.as_chunks_mut::<LANE_COUNT>() {
        *first_words = transposed(first_halves.map(|half| big_endian_words(half)));
        *last_words = transposed(last_halves.map(|half| big_endian_words(half)));
    }
    window
}

#[inline]
fn first_half(block: &MessageBlock) -> &HalfBlock {
    // The block is twice as long: neither half can be missing.
    block.first_chunk().unwrap_or(&[0; BLOCK_SIZE_BYTES / 2])
}

#[inline]
fn last_half(block: &MessageBlock) -> &HalfBlock {
    block.last_chunk().unwrap_or(&[0; BLOCK_SIZE_BYTES / 2])
}

/// Eight words that messages and digests hold with their largest byte first.
#[target_feature(enable = "avx2")]
#[inline]
fn big_endian_words(bytes: &HalfBlock) -> __m256i {
    let mut words = [0; LANE_COUNT];
    let (word_bytes, _) = bytes.as_chunks::<WORD_SIZE_BYTES>();
    for (word, bytes_of_word) in words.iter_mut().zip(word_bytes) {
        *word = u32::from_le_bytes(*bytes_of_word);
    }
    bytes_turned(vector_of(&words))
}

/// Each word with its bytes the other way round.
#[target_feature(enable = "avx2")]
#[inline]
fn bytes_turned(words: __m256i) -> __m256i {
    let places = _mm256_setr_epi8(
        3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8,
        15, 14, 13, 12,
    );
    _mm256_shuffle_epi8(words, places)
}

/// The digest that eight words make: the largest byte of each comes first.
#[target_feature(enable = "avx2")]
#[inline]
fn bytes_of(words: __m256i) -> HalfBlock {
    let mut bytes = [0; BLOCK_SIZE_BYTES / 2];
    let (word_bytes, _) = bytes.as_chunks_mut::<WORD_SIZE_BYTES>();
    for (place, word) in word_bytes.iter_mut().zip(words_of(bytes_turned(words))) {
        *place = word.to_le_bytes();
    }
    bytes
}

#[target_feature(enable = "avx2")]
#[inline]
fn repeated(word: u32) -> __m256i {
    _mm256_set1_epi32(word.cast_signed())
}

#[target_feature(enable = "avx2")]
#[inline]
fn vector_of(words: &[u32; LANE_COUNT]) -> __m256i {
    let [
        word_0,
        word_1,
        word_2,
        word_3,
        word_4,
        word_5,
        word_6,
        word_7,
    ] = words.map(u32::cast_signed);
    _mm256_setr_epi32(
        word_0, word_1, word_2, word_3, word_4, word_5, word_6, word_7,
    )
}

#[target_feature(enable = "avx2")]
#[inline]
fn words_of(vector: __m256i) -> [u32; LANE_COUNT] {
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

/// The first half of both vectors, for a shuffle of halves.
const FIRST_HALVES: i32 = 0x20;
/// Their second half.
const SECOND_HALVES: i32 = 0x31;

/// Rows become columns: from the words of each message to the same word of every message, and back.
#[target_feature(enable = "avx2")]
#[inline]
fn transposed(rows: [__m256i; LANE_COUNT]) -> [__m256i; LANE_COUNT] {
    let [row_0, row_1, row_2, row_3, row_4, row_5, row_6, row_7] = rows;
    let [top_0, top_1, top_2, top_3] = four_columns([row_0, row_1, row_2, row_3]);
    let [low_0, low_1, low_2, low_3] = four_columns([row_4, row_5, row_6, row_7]);
    [
        _mm256_permute2x128_si256::<FIRST_HALVES>(top_0, low_0),
        _mm256_permute2x128_si256::<FIRST_HALVES>(top_1, low_1),
        _mm256_permute2x128_si256::<FIRST_HALVES>(top_2, low_2),
        _mm256_permute2x128_si256::<FIRST_HALVES>(top_3, low_3),
        _mm256_permute2x128_si256::<SECOND_HALVES>(top_0, low_0),
        _mm256_permute2x128_si256::<SECOND_HALVES>(top_1, low_1),
        _mm256_permute2x128_si256::<SECOND_HALVES>(top_2, low_2),
        _mm256_permute2x128_si256::<SECOND_HALVES>(top_3, low_3),
    ]
}

/// Four rows turned into columns, in each half of the vectors.
#[target_feature(enable = "avx2")]
#[inline]
fn four_columns([row_0, row_1, row_2, row_3]: [__m256i; 4]) -> [__m256i; 4] {
    let first_two_low = _mm256_unpacklo_epi32(row_0, row_1);
    let first_two_high = _mm256_unpackhi_epi32(row_0, row_1);
    let last_two_low = _mm256_unpacklo_epi32(row_2, row_3);
    let last_two_high = _mm256_unpackhi_epi32(row_2, row_3);
    [
        _mm256_unpacklo_epi64(first_two_low, last_two_low),
        _mm256_unpackhi_epi64(first_two_low, last_two_low),
        _mm256_unpacklo_epi64(first_two_high, last_two_high),
        _mm256_unpackhi_epi64(first_two_high, last_two_high),
    ]
}
