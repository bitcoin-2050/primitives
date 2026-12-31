// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-256 compression with the x86 SHA extensions (SHA-NI).
//!
//! One of the three modules of the crate allowed to hold `unsafe` code, with
//! `sha256_arm.rs` and `sha256_avx2.rs`, and built like the first: an [`X86ShaNi`] value can only be
//! built by [`X86ShaNi::detect`], after the running processor reported the
//! instructions, and the instructions can only be reached through that value. The
//! portable code in `hash.rs` stays the reference; the tests below and the
//! `sha256_backends` fuzz target compare both, on a processor that has the instructions. On
//! another one these tests have nothing to compare: `EXPECTED_SHA256_BACKEND=x86-sha-ni` makes
//! them fail there instead of passing.
//!
//! Why `unsafe`: as in `sha256_arm.rs`, Rust reaches these instructions in no other way.
//!
//! Lane order in names: a vector name lists its 32-bit lanes from the highest to the
//! lowest, as Intel's SHA extensions documentation does. `abef` holds `a` in lane 3 and
//! `f` in lane 0; `dcba` is `[a, b, c, d]` loaded from memory (lane 0 is `a`).

#![expect(
    unsafe_code,
    reason = "SHA extensions, reachable only with a proof of their presence"
)]

use core::arch::x86_64::{
    __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_loadu_si128, _mm_setzero_si128,
    _mm_sha256msg1_epu32, _mm_sha256msg2_epu32, _mm_sha256rnds2_epu32, _mm_shuffle_epi8,
    _mm_shuffle_epi32, _mm_storeu_si128,
};

use crate::hash::vector_layout::{
    ROUNDS_PER_VECTOR, SCHEDULE_EXTENSION_GROUPS, VECTOR_SIZE_BYTES, VECTORS_PER_BLOCK,
};
use crate::hash::{BLOCK_SIZE_BYTES, ROUND_CONSTANTS, Sha256State};

/// `PSHUFB` control: destination byte `i` takes source byte `mask[i]`, which reverses
/// the bytes of each 32-bit lane and turns little-endian loads into the big-endian
/// words of FIPS 180-4.
const BIG_ENDIAN_WORDS_MASK: [u8; VECTOR_SIZE_BYTES] =
    [3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12];

/// `PSHUFD` control `0b10_11_00_01`: swaps the lanes of each pair (`dcba` → `cdab`).
const SWAP_LANE_PAIRS: i32 = 0xB1;
/// `PSHUFD` control `0b00_01_10_11`: reverses the four lanes (`hgfe` → `efgh`).
const REVERSE_LANES: i32 = 0x1B;
/// `PSHUFD` control `0b00_00_11_10`: moves lanes 3 and 2 down to lanes 1 and 0, where
/// the second `SHA256RNDS2` of a group reads its two round inputs.
const HIGH_HALF_TO_LOW: i32 = 0x0E;
/// `PBLENDW` mask: the four high 16-bit elements (lanes 3 and 2) from the second operand.
const HIGH_LANES_FROM_SECOND: i32 = 0xF0;
/// `PALIGNR` shifts, in bytes.
const ONE_LANE_BYTES: i32 = 4;
const TWO_LANES_BYTES: i32 = 8;

/// Proof that the running processor has the SHA extensions and the SSE levels they need.
/// The field is private and only [`X86ShaNi::detect`] builds the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct X86ShaNi {
    proof_of_detection: (),
}

impl X86ShaNi {
    /// The proof, if and only if the processor reports SHA, SSSE3 and SSE4.1. SSE2 is
    /// part of every `x86_64` processor, so it is not detected.
    pub(crate) fn detect() -> Option<X86ShaNi> {
        let has_sha = processor_has!("sha");
        let has_ssse3 = processor_has!("ssse3");
        let has_sse41 = processor_has!("sse4.1");
        if has_sha && has_ssse3 && has_sse41 {
            return Some(X86ShaNi {
                proof_of_detection: (),
            });
        }
        None
    }

    /// Compresses `blocks` into `state`, in order.
    pub(crate) fn compress_blocks(
        self,
        state: &mut Sha256State,
        blocks: &[[u8; BLOCK_SIZE_BYTES]],
    ) {
        // Destructuring names the proof this call consumes: no `X86ShaNi`, no instructions.
        let X86ShaNi {
            proof_of_detection: (),
        } = self;
        // SAFETY: the precondition of `compress_blocks_with_instructions` (its `# Safety`
        // section) is the target features `sha`, `ssse3` and `sse4.1` (`sse2` is in the
        // x86_64 baseline). An `X86ShaNi` value exists only if `detect` found all three
        // on the running processor.
        unsafe { compress_blocks_with_instructions(state, blocks) }
    }
}

// SSE2 is enabled by every x86_64 target; the helpers below that need nothing more
// rely on it.
const _: () = assert!(cfg!(target_feature = "sse2"));

/// FIPS 180-4, section 6.2.2, on each block in order.
///
/// The instructions keep the working variables as two vectors, `abef` and `cdgh`; the
/// state is rearranged into that order before the blocks and back after them.
///
/// # Safety
///
/// The running processor must have the target features `sha`, `ssse3` and `sse4.1`.
/// Memory safety asks nothing of the caller: every load and store below works on a
/// reference of the exact size, with unaligned instructions.
#[target_feature(enable = "sha,ssse3,sse4.1")]
unsafe fn compress_blocks_with_instructions(
    state: &mut Sha256State,
    blocks: &[[u8; BLOCK_SIZE_BYTES]],
) {
    let (mut abef, mut cdgh) = state_to_abef_cdgh(state);
    for block in blocks {
        (abef, cdgh) = compress_block(abef, cdgh, block);
    }
    *state = abef_cdgh_to_state(abef, cdgh);
}

/// One block, four rounds per pair of `SHA256RNDS2`: first the groups that extend the
/// schedule, then the groups that only read it. Two loops rather than a test on the
/// group index: no branch in the hot loop, and no comparison whose `<` could become `<=`
/// unnoticed (one extension too many changes no output). The per-block
/// loops mirror those of `sha256_arm.rs`; they are not shared because each must be
/// compiled with the target features of its own instruction set.
#[target_feature(enable = "sha,ssse3")]
fn compress_block(
    abef_before_block: __m128i,
    cdgh_before_block: __m128i,
    block: &[u8; BLOCK_SIZE_BYTES],
) -> (__m128i, __m128i) {
    let (mut abef, mut cdgh) = (abef_before_block, cdgh_before_block);
    let mut message = load_message(block);
    let (constant_groups, _) = ROUND_CONSTANTS.as_chunks::<ROUNDS_PER_VECTOR>();
    let (extending_groups, final_groups) = constant_groups.split_at(SCHEDULE_EXTENSION_GROUPS);
    for group_constants in extending_groups {
        let [current, second, third, fourth] = message;
        let round_input = _mm_add_epi32(current, load_words(group_constants));
        (abef, cdgh) = four_rounds(abef, cdgh, round_input);
        let next_words = extend_schedule(current, second, third, fourth);
        message = [second, third, fourth, next_words];
    }
    for group_constants in final_groups {
        let [current, second, third, fourth] = message;
        let round_input = _mm_add_epi32(current, load_words(group_constants));
        (abef, cdgh) = four_rounds(abef, cdgh, round_input);
        message = [second, third, fourth, current];
    }
    (
        _mm_add_epi32(abef, abef_before_block),
        _mm_add_epi32(cdgh, cdgh_before_block),
    )
}

/// Four rounds: two in `SHA256RNDS2` with the low half of the round input, two with the
/// high half moved down. The `a, b, e, f` after two rounds are the `c, d, g, h` after
/// four, so `abef` and `cdgh` hold their roles again at the end.
#[target_feature(enable = "sha")]
fn four_rounds(abef: __m128i, cdgh: __m128i, round_input: __m128i) -> (__m128i, __m128i) {
    let abef_after_two = _mm_sha256rnds2_epu32(cdgh, abef, round_input);
    let high_half_input = _mm_shuffle_epi32::<HIGH_HALF_TO_LOW>(round_input);
    let abef_after_four = _mm_sha256rnds2_epu32(abef, abef_after_two, high_half_input);
    let cdgh_after_four = abef_after_two;
    (abef_after_four, cdgh_after_four)
}

/// Words `t+16 … t+19` of the schedule from words `t … t+15`, held in four vectors:
/// `SHA256MSG1` adds σ0, the shifted vector adds `W_t-7`, `SHA256MSG2` adds σ1.
#[target_feature(enable = "sha,ssse3")]
fn extend_schedule(current: __m128i, second: __m128i, third: __m128i, fourth: __m128i) -> __m128i {
    let with_sigma_zero = _mm_sha256msg1_epu32(current, second);
    let seven_back = _mm_alignr_epi8::<ONE_LANE_BYTES>(fourth, third);
    let with_seven_back = _mm_add_epi32(with_sigma_zero, seven_back);
    _mm_sha256msg2_epu32(with_seven_back, fourth)
}

/// The 16 message words of a block, as four vectors of big-endian words.
#[target_feature(enable = "ssse3")]
fn load_message(block: &[u8; BLOCK_SIZE_BYTES]) -> [__m128i; VECTORS_PER_BLOCK] {
    let big_endian_mask = load_bytes(&BIG_ENDIAN_WORDS_MASK);
    // `VECTORS_PER_BLOCK * VECTOR_SIZE_BYTES == BLOCK_SIZE_BYTES` is asserted at compile
    // time in `hash.rs`: the four quarters fill every vector.
    let (quarters, _) = block.as_chunks::<VECTOR_SIZE_BYTES>();
    let mut message = [_mm_setzero_si128(); VECTORS_PER_BLOCK];
    for (message_vector, quarter) in message.iter_mut().zip(quarters) {
        let little_endian_bytes = load_bytes(quarter);
        *message_vector = _mm_shuffle_epi8(little_endian_bytes, big_endian_mask);
    }
    message
}

/// Sixteen bytes into one vector, byte 0 in the lowest position.
#[target_feature(enable = "sse2")]
fn load_bytes(bytes: &[u8; VECTOR_SIZE_BYTES]) -> __m128i {
    // SAFETY: `_mm_loadu_si128` reads 16 bytes from the pointer, with no alignment
    // requirement; `bytes` is a reference to exactly 16 readable bytes.
    unsafe { _mm_loadu_si128(bytes.as_ptr().cast()) }
}

/// Four words into one vector, lane 0 first.
#[target_feature(enable = "sse2")]
fn load_words(words: &[u32; ROUNDS_PER_VECTOR]) -> __m128i {
    // SAFETY: `_mm_loadu_si128` reads 16 bytes from the pointer, with no alignment
    // requirement; `words` is a reference to exactly four `u32`, 16 readable bytes.
    unsafe { _mm_loadu_si128(words.as_ptr().cast()) }
}

/// One vector into four words, lane 0 first.
#[target_feature(enable = "sse2")]
fn store_words(vector: __m128i) -> [u32; ROUNDS_PER_VECTOR] {
    let mut words = [0_u32; ROUNDS_PER_VECTOR];
    // SAFETY: `_mm_storeu_si128` writes 16 bytes to the pointer, with no alignment
    // requirement; `words` is a mutable reference to exactly four `u32`, 16 bytes.
    unsafe { _mm_storeu_si128(words.as_mut_ptr().cast(), vector) };
    words
}

/// `[a, b, c, d, e, f, g, h]` into the `abef` and `cdgh` vectors the instructions expect.
#[target_feature(enable = "ssse3,sse4.1")]
fn state_to_abef_cdgh(state: &Sha256State) -> (__m128i, __m128i) {
    let [
        word_a,
        word_b,
        word_c,
        word_d,
        word_e,
        word_f,
        word_g,
        word_h,
    ] = *state;
    let dcba = load_words(&[word_a, word_b, word_c, word_d]);
    let hgfe = load_words(&[word_e, word_f, word_g, word_h]);
    let cdab = _mm_shuffle_epi32::<SWAP_LANE_PAIRS>(dcba);
    let efgh = _mm_shuffle_epi32::<REVERSE_LANES>(hgfe);
    let abef = _mm_alignr_epi8::<TWO_LANES_BYTES>(cdab, efgh);
    let cdgh = _mm_blend_epi16::<HIGH_LANES_FROM_SECOND>(efgh, cdab);
    (abef, cdgh)
}

/// The `abef` and `cdgh` vectors back into `[a, b, c, d, e, f, g, h]`.
#[target_feature(enable = "ssse3,sse4.1")]
fn abef_cdgh_to_state(abef: __m128i, cdgh: __m128i) -> Sha256State {
    let feba = _mm_shuffle_epi32::<REVERSE_LANES>(abef);
    let dchg = _mm_shuffle_epi32::<SWAP_LANE_PAIRS>(cdgh);
    let dcba = _mm_blend_epi16::<HIGH_LANES_FROM_SECOND>(feba, dchg);
    let hgfe = _mm_alignr_epi8::<TWO_LANES_BYTES>(dchg, feba);
    let [word_a, word_b, word_c, word_d] = store_words(dcba);
    let [word_e, word_f, word_g, word_h] = store_words(hgfe);
    [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::{X86ShaNi, abef_cdgh_to_state, state_to_abef_cdgh, store_words};
    use crate::hash::tests::assert_fastest_backend_is_the_expected_one;
    use crate::hash::{BLOCK_SIZE_BYTES, compress_blocks_portably};

    /// The proof when the processor has the instructions. Without them, the test has
    /// nothing to run, unless the runner promised them: then it fails.
    fn detected_instructions() -> Option<X86ShaNi> {
        let detected = X86ShaNi::detect();
        if detected.is_none() {
            assert_fastest_backend_is_the_expected_one();
        }
        detected
    }

    const NUMBERED_STATE: [u32; 8] = [0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x11];

    #[test]
    fn inverse_abef_cdgh_layout_round_trips_the_state() {
        if detected_instructions().is_none() {
            return;
        }
        // SAFETY: `detected_instructions` found SSSE3 and SSE4.1 (with SHA) on this processor.
        let round_tripped = unsafe {
            let (abef, cdgh) = state_to_abef_cdgh(&NUMBERED_STATE);
            abef_cdgh_to_state(abef, cdgh)
        };
        assert_eq!(round_tripped, NUMBERED_STATE);
    }

    /// The names follow Intel's order, highest lane first: `abef` stores as
    /// `[f, e, b, a]` and `cdgh` as `[h, g, d, c]`.
    #[test]
    fn derived_abef_and_cdgh_hold_the_lanes_their_names_say() {
        if detected_instructions().is_none() {
            return;
        }
        let [
            word_a,
            word_b,
            word_c,
            word_d,
            word_e,
            word_f,
            word_g,
            word_h,
        ] = NUMBERED_STATE;
        // SAFETY: `detected_instructions` found SSSE3 and SSE4.1 (with SHA) on this processor.
        let (abef_lanes, cdgh_lanes) = unsafe {
            let (abef, cdgh) = state_to_abef_cdgh(&NUMBERED_STATE);
            (store_words(abef), store_words(cdgh))
        };
        assert_eq!(abef_lanes, [word_f, word_e, word_b, word_a]);
        assert_eq!(cdgh_lanes, [word_h, word_g, word_d, word_c]);
    }

    #[test]
    fn neutral_compressing_no_block_leaves_the_state_unchanged() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let mut state = NUMBERED_STATE;
        instructions.compress_blocks(&mut state, &[]);
        assert_eq!(state, NUMBERED_STATE);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Any state, not only those reachable from the initial value, and zero to four
        /// blocks: the instructions and the portable code agree.
        #[test]
        fn derived_hardware_compression_matches_portable_on_arbitrary_states(
            start_state in any::<[u32; 8]>(),
            message in prop::collection::vec(any::<u8>(), 0..=4 * BLOCK_SIZE_BYTES),
        ) {
            let Some(instructions) = detected_instructions() else {
                return Ok(());
            };
            let (blocks, _) = message.as_chunks::<BLOCK_SIZE_BYTES>();
            let mut hardware_state = start_state;
            instructions.compress_blocks(&mut hardware_state, blocks);
            let mut portable_state = start_state;
            compress_blocks_portably(&mut portable_state, blocks);
            assert_eq!(hardware_state, portable_state);
        }
    }
}
