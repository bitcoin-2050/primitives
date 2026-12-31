// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-1 (FIPS 180-4, section 6.1), which `OP_SHA1` hashes with.
//!
//! Collisions are known: it must stay out of anything but that opcode. An element of 520 bytes
//! hashed again and again fills a block with nothing but this function, so it is written to run
//! as fast as it can: its speed bounds what such a block costs the network.

use crate::hash::{BLOCK_SIZE_BYTES, FinalBlocks, length_field};

/// Section 1, figure 1: the digest has 160 bits.
const DIGEST_SIZE_BYTES: usize = 20;
/// Section 3.1: SHA-1 works on 32-bit words.
const WORD_SIZE_BYTES: usize = 4;
/// Section 6.1: the hash value `H` is five 32-bit words, `a` to `e` at each round.
const STATE_WORDS: usize = 5;
/// Section 6.1.2, step 1: the first 16 schedule words are the words of the block.
const BLOCK_WORDS: usize = BLOCK_SIZE_BYTES / WORD_SIZE_BYTES;

/// Section 5.3.1: initial hash value.
const INITIAL_STATE: [u32; STATE_WORDS] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// Section 4.2.1: one constant for 20 rounds in a row, as one function (section 4.1.1).
const FIRST_PHASE_CONSTANT: u32 = 0x5a82_7999;
const SECOND_PHASE_CONSTANT: u32 = 0x6ed9_eba1;
const THIRD_PHASE_CONSTANT: u32 = 0x8f1b_bcdc;
const FOURTH_PHASE_CONSTANT: u32 = 0xca62_c1d6;

/// The SHA-1 digest of `message`.
#[must_use]
pub fn sha1(message: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
    let mut state = INITIAL_STATE;
    let (whole_blocks, tail) = message.as_chunks::<BLOCK_SIZE_BYTES>();
    for block in whole_blocks {
        compress(&mut state, block);
    }
    // Lossless: `usize` fits in 64 bits (asserted in `hash.rs`).
    let final_blocks = FinalBlocks::pad(tail, length_field(message.len() as u64));
    for block in final_blocks.as_blocks() {
        compress(&mut state, block);
    }
    let mut digest = [0; DIGEST_SIZE_BYTES];
    let (digest_words, _) = digest.as_chunks_mut::<WORD_SIZE_BYTES>();
    for (digest_word, state_word) in digest_words.iter_mut().zip(state) {
        *digest_word = state_word.to_be_bytes();
    }
    digest
}

/// Runs the 20 rounds of a phase, five at a time, from the numbers of the rounds that open
/// each five: the compiler then knows which words of the schedule each round takes.
macro_rules! run_phase {
    ($rounds:ident, $constant:ident, $mix:ident, $($first_round:literal)*) => {
        $($rounds.five_rounds::<$first_round>($constant, $mix);)*
    };
}

/// Section 6.1.2: processes one 64-byte block.
fn compress(state: &mut [u32; STATE_WORDS], block: &[u8; BLOCK_SIZE_BYTES]) {
    let mut rounds = Rounds {
        working: *state,
        schedule_window: first_schedule_words(block),
    };
    run_phase!(rounds, FIRST_PHASE_CONSTANT, choice, 0 5 10 15);
    run_phase!(rounds, SECOND_PHASE_CONSTANT, parity, 20 25 30 35);
    run_phase!(rounds, THIRD_PHASE_CONSTANT, majority, 40 45 50 55);
    run_phase!(rounds, FOURTH_PHASE_CONSTANT, parity, 60 65 70 75);
    for (state_word, working_word) in state.iter_mut().zip(rounds.working) {
        *state_word = state_word.wrapping_add(working_word);
    }
}

/// Section 6.1.2, step 1, words 0 to 15: the block as big-endian words.
fn first_schedule_words(block: &[u8; BLOCK_SIZE_BYTES]) -> [u32; BLOCK_WORDS] {
    let mut words = [0; BLOCK_WORDS];
    let (block_words, _) = block.as_chunks::<WORD_SIZE_BYTES>();
    for (word, block_word) in words.iter_mut().zip(block_words) {
        *word = u32::from_be_bytes(*block_word);
    }
    words
}

/// The working variables `a` to `e`, and the last 16 words of the schedule: a round never
/// reads further back.
struct Rounds {
    working: [u32; STATE_WORDS],
    schedule_window: [u32; BLOCK_WORDS],
}

impl Rounds {
    /// Section 6.1.2, step 3, for five rounds from `FIRST_ROUND`: they bring the five
    /// working variables back to their starting places, so each round names them one place
    /// further and none is ever moved.
    #[inline]
    fn five_rounds<const FIRST_ROUND: usize>(
        &mut self,
        constant: u32,
        mix: impl Fn(u32, u32, u32) -> u32,
    ) {
        let words = [
            self.schedule_word(FIRST_ROUND),
            self.schedule_word(FIRST_ROUND + 1),
            self.schedule_word(FIRST_ROUND + 2),
            self.schedule_word(FIRST_ROUND + 3),
            self.schedule_word(FIRST_ROUND + 4),
        ];
        let round = |first: u32, second: &mut u32, others: (u32, u32), last: &mut u32, word| {
            // `first` was made by the round before: added last, the rest does not wait.
            *last = last
                .wrapping_add(constant.wrapping_add(word))
                .wrapping_add(mix(*second, others.0, others.1))
                .wrapping_add(first.rotate_left(5));
            *second = second.rotate_left(30);
        };
        let [word_a, word_b, word_c, word_d, word_e] = &mut self.working;
        round(*word_a, word_b, (*word_c, *word_d), word_e, words[0]);
        round(*word_e, word_a, (*word_b, *word_c), word_d, words[1]);
        round(*word_d, word_e, (*word_a, *word_b), word_c, words[2]);
        round(*word_c, word_d, (*word_e, *word_a), word_b, words[3]);
        round(*word_b, word_c, (*word_d, *word_e), word_a, words[4]);
    }

    /// Section 6.1.2, step 1: the word of round `round`, the block's own up to 15, then made
    /// from four earlier ones and kept in place of the oldest.
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "every position is taken modulo the size of the window"
    )]
    fn schedule_word(&mut self, round: usize) -> u32 {
        let position = round % BLOCK_WORDS;
        if round >= BLOCK_WORDS {
            let mixed = self.schedule_window[(round - 3) % BLOCK_WORDS]
                ^ self.schedule_window[(round - 8) % BLOCK_WORDS]
                ^ self.schedule_window[(round - 14) % BLOCK_WORDS]
                ^ self.schedule_window[position];
            self.schedule_window[position] = mixed.rotate_left(1);
        }
        self.schedule_window[position]
    }
}

/// `Ch(x, y, z)` of section 4.1.1: bits of `y` where `x` is set, of `z` elsewhere.
#[inline]
fn choice(selector: u32, when_set: u32, when_clear: u32) -> u32 {
    when_clear ^ (selector & (when_set ^ when_clear))
}

/// `Parity(x, y, z)` of section 4.1.1.
#[inline]
fn parity(first: u32, second: u32, third: u32) -> u32 {
    first ^ second ^ third
}

/// `Maj(x, y, z)` of section 4.1.1: the majority value of each bit.
#[inline]
fn majority(first: u32, second: u32, third: u32) -> u32 {
    (first & second) | (third & (first | second))
}
