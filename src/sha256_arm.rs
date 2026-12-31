// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-256 compression with the `ARMv8` SHA-2 instructions.
//!
//! One of the three modules of the crate allowed to hold `unsafe` code, with
//! `sha256_x86.rs` and `sha256_avx2.rs`. Safety rests on a type: an [`ArmSha2`] value can only be
//! built by [`ArmSha2::detect`], after the running processor reported the instructions,
//! and the instructions can only be reached through that value. The portable code in
//! `hash.rs` stays the reference; the tests below and the `sha256_backends` fuzz target
//! compare both.
//!
//! Why `unsafe`: Rust reaches these instructions in no other way. Without them every result is the same,
//! and slower: SHA-256 about five times, decoding a block with its identifiers more than three.
//!
//! Compiled for little-endian aarch64 only (`lib.rs`): [`load_message`] reinterprets
//! byte lanes as 32-bit lanes, which yields the big-endian words of FIPS 180-4 only on
//! a little-endian target.

#![expect(
    unsafe_code,
    reason = "SHA-2 instructions, reachable only with a proof of their presence"
)]

use core::arch::aarch64::{
    uint32x4_t, vaddq_u32, vdupq_n_u32, vld1q_u8, vld1q_u32, vreinterpretq_u32_u8, vrev32q_u8,
    vsha256su0q_u32, vsha256su1q_u32, vst1q_u32,
};
use core::arch::asm;
use core::slice;

use crate::hash::many::{Lanes, Passes};
use crate::hash::vector_layout::{
    ROUNDS_PER_VECTOR, SCHEDULE_EXTENSION_GROUPS, VECTOR_SIZE_BYTES, VECTORS_PER_BLOCK,
};
use crate::hash::{
    BLOCK_SIZE_BYTES, Hash256, INITIAL_STATE, MessageBlock, PADDING_AFTER_A_BLOCK, ROUND_CONSTANTS,
    Sha256State,
};

// The helpers below need NEON only. Every aarch64 target of `std` enables it; this
// assertion turns a target without it into a build error rather than a fault.
const _: () = assert!(cfg!(target_feature = "neon"));

/// Proof that the running processor has the SHA-2 instructions. The field is private
/// and only [`ArmSha2::detect`] builds the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ArmSha2 {
    proof_of_detection: (),
}

impl ArmSha2 {
    /// The proof, if and only if the processor reports the SHA-2 instructions.
    pub(crate) fn detect() -> Option<ArmSha2> {
        if processor_has!("sha2") {
            return Some(ArmSha2 {
                proof_of_detection: (),
            });
        }
        None
    }

    /// Taking the value apart names the proof that a call into the instructions needs: no `ArmSha2`,
    /// no instructions.
    #[inline]
    fn consume_proof(self) {
        let ArmSha2 {
            proof_of_detection: (),
        } = self;
    }

    /// Compresses `blocks` into `state`, in order.
    pub(crate) fn compress_blocks(
        self,
        state: &mut Sha256State,
        blocks: &[[u8; BLOCK_SIZE_BYTES]],
    ) {
        self.consume_proof();
        // SAFETY: the one precondition of `compress_blocks_with_instructions` (its
        // `# Safety` section) is the `sha2` target feature. An `ArmSha2` value exists only
        // if `detect` found that feature on the running processor.
        unsafe { compress_blocks_with_instructions(state, blocks) }
    }

    /// Compresses the blocks of two messages into their states, side by side: the instructions of one
    /// run while those of the other wait for their result. When one has more blocks than the other,
    /// those in excess are left out.
    pub(crate) fn compress_two_messages(
        self,
        states: [&mut Sha256State; 2],
        blocks: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
    ) {
        self.consume_proof();
        // SAFETY: the one precondition is the target feature `sha2`, which `detect` found.
        unsafe { compress_two_messages_with_instructions(states, blocks) }
    }

    /// Compresses the last blocks of two messages, as many for each, then hashes their digests again:
    /// `states` then hold the double hashes.
    pub(crate) fn finish_two_double_hashes(
        self,
        states: [&mut Sha256State; 2],
        last_blocks: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
    ) {
        self.consume_proof();
        // SAFETY: the one precondition is the target feature `sha2`, which `detect` found.
        unsafe { finish_two_double_hashes_with_instructions(states, last_blocks) }
    }
}

/// Two messages side by side keep the instructions busy: with four, their states would not stay in registers.
const LANE_COUNT: usize = 2;

impl Lanes<LANE_COUNT> for ArmSha2 {
    fn compress(
        self,
        states: &mut [Sha256State; LANE_COUNT],
        blocks: &[&[MessageBlock]; LANE_COUNT],
    ) {
        self.compress_two_messages(states.each_mut(), *blocks);
    }

    fn finish(
        self,
        states: &mut [Sha256State; LANE_COUNT],
        last_blocks: &[&[MessageBlock]; LANE_COUNT],
        passes: Passes,
    ) -> [Hash256; LANE_COUNT] {
        match passes {
            Passes::One => self.compress_two_messages(states.each_mut(), *last_blocks),
            Passes::Two => self.finish_two_double_hashes(states.each_mut(), *last_blocks),
        }
        states.each_ref().map(Hash256::from_state_words)
    }

    fn hash_pairs(self, pairs: &[[Hash256; 2]; LANE_COUNT]) -> [Hash256; LANE_COUNT] {
        const PADDING: &[MessageBlock] = &[PADDING_AFTER_A_BLOCK];
        let messages = pairs.each_ref().map(Hash256::joined);
        let mut states = [INITIAL_STATE; LANE_COUNT];
        self.compress(&mut states, &messages.each_ref().map(slice::from_ref));
        self.finish(&mut states, &[PADDING; LANE_COUNT], Passes::Two)
    }
}

/// FIPS 180-4, section 6.2.2, on each block in order.
///
/// # Safety
///
/// The running processor must have the `ARMv8` SHA-2 instructions (target feature
/// `sha2`). Memory safety asks nothing of the caller: every load and store below works
/// on a reference of the exact size.
#[target_feature(enable = "sha2")]
unsafe fn compress_blocks_with_instructions(
    state: &mut Sha256State,
    blocks: &[[u8; BLOCK_SIZE_BYTES]],
) {
    let (mut abcd, mut efgh) = load_state(state);
    for block in blocks {
        (abcd, efgh) = compress_block(abcd, efgh, block);
    }
    *state = store_state(abcd, efgh);
}

/// Takes two messages to the end of their double hash: compresses `last_blocks`, as many for each, into
/// the states, then hashes the digests they hold again. The digests stay in registers in between: a
/// digest written to memory in words and read back in vectors makes the second hash wait.
///
/// # Safety
///
/// The running processor must have the target feature `sha2`.
#[target_feature(enable = "sha2")]
unsafe fn finish_two_double_hashes_with_instructions(
    [first_state, second_state]: [&mut Sha256State; 2],
    [first_blocks, second_blocks]: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
) {
    let mut first = load_state(first_state);
    let mut second = load_state(second_state);
    for (first_block, second_block) in first_blocks.iter().zip(second_blocks) {
        let messages = [load_message(first_block), load_message(second_block)];
        (first, second) = compress_two_loaded_blocks([first, second], messages);
    }
    // The words of a digest are those of the state: nothing to reorder.
    let (zeros_after_start, length) = (
        load_words(&PADDING_START_WORDS),
        load_words(&DIGEST_LENGTH_WORDS),
    );
    let messages = [
        [first.0, first.1, zeros_after_start, length],
        [second.0, second.1, zeros_after_start, length],
    ];
    let initial = load_state(&INITIAL_STATE);
    (first, second) = compress_two_loaded_blocks([initial, initial], messages);
    *first_state = store_state(first.0, first.1);
    *second_state = store_state(second.0, second.1);
}

/// The padding of a message of 32 bytes (FIPS 180-4, section 5.1.1), the words 8 to 11 of its block.
const PADDING_START_WORDS: [u32; ROUNDS_PER_VECTOR] = [0x8000_0000, 0, 0, 0];
/// The words 12 to 15: its length, 256 bits.
const DIGEST_LENGTH_WORDS: [u32; ROUNDS_PER_VECTOR] = [0, 0, 0, 256];

/// [`compress_blocks_with_instructions`] for two messages at once.
///
/// # Safety
///
/// The running processor must have the target feature `sha2`.
#[target_feature(enable = "sha2")]
unsafe fn compress_two_messages_with_instructions(
    [first_state, second_state]: [&mut Sha256State; 2],
    [first_blocks, second_blocks]: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
) {
    let mut first = load_state(first_state);
    let mut second = load_state(second_state);
    for (first_block, second_block) in first_blocks.iter().zip(second_blocks) {
        let messages = [load_message(first_block), load_message(second_block)];
        (first, second) = compress_two_loaded_blocks([first, second], messages);
    }
    *first_state = store_state(first.0, first.1);
    *second_state = store_state(second.0, second.1);
}

/// [`compress_block`] for one block of each of two messages.
#[target_feature(enable = "sha2")]
fn compress_two_loaded_blocks(
    [first_before, second_before]: [(uint32x4_t, uint32x4_t); 2],
    [mut first_message, mut second_message]: [[uint32x4_t; VECTORS_PER_BLOCK]; 2],
) -> ((uint32x4_t, uint32x4_t), (uint32x4_t, uint32x4_t)) {
    let (mut first, mut second) = (first_before, second_before);
    let (constant_groups, _) = ROUND_CONSTANTS.as_chunks::<ROUNDS_PER_VECTOR>();
    let (extending_groups, final_groups) = constant_groups.split_at(SCHEDULE_EXTENSION_GROUPS);
    for group_constants in extending_groups {
        let constants = load_words(group_constants);
        first = four_rounds(first.0, first.1, first_message[0], constants);
        second = four_rounds(second.0, second.1, second_message[0], constants);
        first_message = next_message_words(first_message);
        second_message = next_message_words(second_message);
    }
    let last_words = first_message.into_iter().zip(second_message);
    for (group_constants, (first_words, second_words)) in final_groups.iter().zip(last_words) {
        let constants = load_words(group_constants);
        first = four_rounds(first.0, first.1, first_words, constants);
        second = four_rounds(second.0, second.1, second_words, constants);
    }
    (
        add_states(first, first_before),
        add_states(second, second_before),
    )
}

/// Both vectors of a state, added to those from before the block.
#[target_feature(enable = "neon")]
fn add_states(
    after_rounds: (uint32x4_t, uint32x4_t),
    before_block: (uint32x4_t, uint32x4_t),
) -> (uint32x4_t, uint32x4_t) {
    (
        vaddq_u32(after_rounds.0, before_block.0),
        vaddq_u32(after_rounds.1, before_block.1),
    )
}

/// The window of 16 schedule words, moved four words on.
#[target_feature(enable = "sha2")]
fn next_message_words(
    [current, second, third, fourth]: [uint32x4_t; VECTORS_PER_BLOCK],
) -> [uint32x4_t; VECTORS_PER_BLOCK] {
    let next_words = extend_schedule(current, second, third, fourth);
    [second, third, fourth, next_words]
}

/// One block, four rounds per `SHA256H`/`SHA256H2` pair: first the groups that extend
/// the schedule, then the groups that only read it. Two loops rather than a test on the
/// group index: no branch in the hot loop, and no comparison whose `<` could become `<=`
/// unnoticed (one extension too many changes no output). The per-block
/// loops mirror those of `sha256_x86.rs`; they are not shared because each must be
/// compiled with the target features of its own instruction set.
#[target_feature(enable = "sha2")]
fn compress_block(
    abcd_before_block: uint32x4_t,
    efgh_before_block: uint32x4_t,
    block: &[u8; BLOCK_SIZE_BYTES],
) -> (uint32x4_t, uint32x4_t) {
    let (mut abcd, mut efgh) = (abcd_before_block, efgh_before_block);
    let mut message = load_message(block);
    let (constant_groups, _) = ROUND_CONSTANTS.as_chunks::<ROUNDS_PER_VECTOR>();
    let (extending_groups, final_groups) = constant_groups.split_at(SCHEDULE_EXTENSION_GROUPS);
    for group_constants in extending_groups {
        (abcd, efgh) = four_rounds(abcd, efgh, message[0], load_words(group_constants));
        message = next_message_words(message);
    }
    for (group_constants, words) in final_groups.iter().zip(message) {
        (abcd, efgh) = four_rounds(abcd, efgh, words, load_words(group_constants));
    }
    (
        vaddq_u32(abcd, abcd_before_block),
        vaddq_u32(efgh, efgh_before_block),
    )
}

/// Four rounds on the four schedule words of `words` and their round constants.
///
/// Written as three instructions and not as two intrinsics for the place of the copy. `SHA256H2` needs
/// the `abcd` from before the rounds, so one of the two inputs is copied; the compiler then lets a
/// result go through the copy, and each group of four rounds waits one cycle more: a long message
/// takes a fifth more time.
#[target_feature(enable = "sha2")]
fn four_rounds(
    abcd: uint32x4_t,
    efgh: uint32x4_t,
    words: uint32x4_t,
    group_constants: uint32x4_t,
) -> (uint32x4_t, uint32x4_t) {
    let round_input = vaddq_u32(words, group_constants);
    let (abcd_after_four, efgh_after_four);
    // SAFETY: the three instructions read and write the vector registers named here, and nothing else:
    // no memory, no flag, no stack. `SHA256H` and `SHA256H2` exist, by the target feature of this function.
    unsafe {
        asm!(
            "mov {abcd_before:v}.16b, {abcd:v}.16b",
            "sha256h {abcd:q}, {efgh:q}, {round_input:v}.4s",
            "sha256h2 {efgh:q}, {abcd_before:q}, {round_input:v}.4s",
            abcd = inout(vreg) abcd => abcd_after_four,
            efgh = inout(vreg) efgh => efgh_after_four,
            round_input = in(vreg) round_input,
            abcd_before = out(vreg) _,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    (abcd_after_four, efgh_after_four)
}

/// Words `t+16 … t+19` of the schedule from words `t … t+15`, held in four vectors:
/// `SHA256SU0` adds σ0, `SHA256SU1` adds `W_t-7` and σ1.
#[target_feature(enable = "sha2")]
fn extend_schedule(
    current: uint32x4_t,
    second: uint32x4_t,
    third: uint32x4_t,
    fourth: uint32x4_t,
) -> uint32x4_t {
    let with_sigma_zero = vsha256su0q_u32(current, second);
    vsha256su1q_u32(with_sigma_zero, third, fourth)
}

/// The 16 message words of a block, as four vectors of big-endian words.
#[target_feature(enable = "neon")]
fn load_message(block: &[u8; BLOCK_SIZE_BYTES]) -> [uint32x4_t; VECTORS_PER_BLOCK] {
    // `VECTORS_PER_BLOCK * VECTOR_SIZE_BYTES == BLOCK_SIZE_BYTES` is asserted at compile
    // time in `hash.rs`: the four quarters fill every vector.
    let (quarters, _) = block.as_chunks::<VECTOR_SIZE_BYTES>();
    let mut message = [vdupq_n_u32(0); VECTORS_PER_BLOCK];
    for (message_vector, quarter) in message.iter_mut().zip(quarters) {
        // SAFETY: `vld1q_u8` reads 16 bytes from the pointer, with no alignment
        // requirement; `quarter` is a reference to exactly 16 readable bytes.
        let little_endian_bytes = unsafe { vld1q_u8(quarter.as_ptr()) };
        *message_vector = vreinterpretq_u32_u8(vrev32q_u8(little_endian_bytes));
    }
    message
}

/// Four words into one vector, lane 0 first.
#[target_feature(enable = "neon")]
fn load_words(words: &[u32; ROUNDS_PER_VECTOR]) -> uint32x4_t {
    // SAFETY: `vld1q_u32` reads four `u32` from the pointer, aligned as `u32`; `words` is
    // a reference to exactly four `u32`, so it is readable and aligned by its type.
    unsafe { vld1q_u32(words.as_ptr()) }
}

/// The state as the two vectors the instructions use: `a b c d` and `e f g h`.
#[target_feature(enable = "neon")]
fn load_state(state: &Sha256State) -> (uint32x4_t, uint32x4_t) {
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
    let abcd = load_words(&[word_a, word_b, word_c, word_d]);
    let efgh = load_words(&[word_e, word_f, word_g, word_h]);
    (abcd, efgh)
}

/// The two vectors back into the state, `a` to `h`.
#[target_feature(enable = "neon")]
fn store_state(abcd: uint32x4_t, efgh: uint32x4_t) -> Sha256State {
    let mut abcd_words = [0_u32; ROUNDS_PER_VECTOR];
    let mut efgh_words = [0_u32; ROUNDS_PER_VECTOR];
    // SAFETY: `vst1q_u32` writes four `u32` to the pointer, aligned as `u32`; each
    // destination is a mutable reference to exactly four `u32`.
    unsafe {
        vst1q_u32(abcd_words.as_mut_ptr(), abcd);
        vst1q_u32(efgh_words.as_mut_ptr(), efgh);
    }
    let [word_a, word_b, word_c, word_d] = abcd_words;
    let [word_e, word_f, word_g, word_h] = efgh_words;
    [
        word_a, word_b, word_c, word_d, word_e, word_f, word_g, word_h,
    ]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{ProptestConfig, any, prop, proptest};

    use super::{ArmSha2, load_state, store_state};
    use crate::hash::tests::assert_fastest_backend_is_the_expected_one;
    use crate::hash::{BLOCK_SIZE_BYTES, INITIAL_STATE, compress_blocks_portably};

    /// The proof when the processor has the instructions. Without them, the test has
    /// nothing to run, unless the runner promised them: then it fails.
    fn detected_instructions() -> Option<ArmSha2> {
        let detected = ArmSha2::detect();
        if detected.is_none() {
            assert_fastest_backend_is_the_expected_one();
        }
        detected
    }

    #[test]
    fn inverse_state_loaded_then_stored_is_unchanged() {
        let state = [1, 2, 3, 4, 5, 6, 7, 0xffff_ffff];
        // SAFETY: both functions need NEON only, which the build enables (asserted at
        // compile time at the top of the module).
        let stored_state = unsafe {
            let (abcd, efgh) = load_state(&state);
            store_state(abcd, efgh)
        };
        assert_eq!(stored_state, state);
    }

    #[test]
    fn neutral_compressing_no_block_leaves_the_state_unchanged() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let original_state = [9, 8, 7, 6, 5, 4, 3, 2];
        let mut state = original_state;
        instructions.compress_blocks(&mut state, &[]);
        assert_eq!(state, original_state);
    }

    /// The two words of padding written by hand are those of a message of 32 bytes.
    #[test]
    fn derived_two_messages_are_finished_as_by_the_portable_code() {
        let Some(instructions) = detected_instructions() else {
            return;
        };
        let blocks = [[0x11; BLOCK_SIZE_BYTES], [0x22; BLOCK_SIZE_BYTES]];
        let start_states = [[1, 2, 3, 4, 5, 6, 7, 8], [9; 8]];
        let [mut first, mut second] = start_states;
        let last_blocks = [&blocks[..1], &blocks[1..]];
        instructions.finish_two_double_hashes([&mut first, &mut second], last_blocks);
        for (finished, (start_state, block)) in [first, second]
            .into_iter()
            .zip(start_states.into_iter().zip(&blocks))
        {
            let mut first_pass = start_state;
            compress_blocks_portably(&mut first_pass, core::slice::from_ref(block));
            let mut padded_digest = [0; BLOCK_SIZE_BYTES];
            for (slot, word) in padded_digest
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(first_pass)
            {
                *slot = word.to_be_bytes();
            }
            padded_digest[32] = 0x80;
            padded_digest[62] = 1;
            let mut second_pass = INITIAL_STATE;
            compress_blocks_portably(&mut second_pass, &[padded_digest]);
            assert_eq!(finished, second_pass);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// Two messages side by side, of any states: each as if it were alone, up to the blocks of
        /// the shorter one.
        #[test]
        fn derived_two_messages_compress_as_each_alone(
            start_states in any::<[[u32; 8]; 2]>(),
            first_message in prop::collection::vec(any::<u8>(), 0..=4 * BLOCK_SIZE_BYTES),
            second_message in prop::collection::vec(any::<u8>(), 0..=4 * BLOCK_SIZE_BYTES),
        ) {
            let Some(instructions) = detected_instructions() else {
                return Ok(());
            };
            let (first_blocks, _) = first_message.as_chunks::<BLOCK_SIZE_BYTES>();
            let (second_blocks, _) = second_message.as_chunks::<BLOCK_SIZE_BYTES>();
            let shared_count = first_blocks.len().min(second_blocks.len());
            let [mut first, mut second] = start_states;
            instructions.compress_two_messages([&mut first, &mut second], [first_blocks, second_blocks]);
            let [mut first_alone, mut second_alone] = start_states;
            compress_blocks_portably(&mut first_alone, &first_blocks[..shared_count]);
            compress_blocks_portably(&mut second_alone, &second_blocks[..shared_count]);
            assert_eq!([first, second], [first_alone, second_alone]);
        }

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
