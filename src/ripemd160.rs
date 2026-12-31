// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! RIPEMD-160 (Dobbertin, Bosselaers, Preneel, "RIPEMD-160: A Strengthened Version of
//! RIPEMD", 1996), the second half of `HASH160` and the hash of `OP_RIPEMD160`.
//!
//! Every P2PKH, P2SH and P2WPKH spend goes through it, and a hostile block can hold nothing
//! else: it is written for speed.

use crate::hash::{BLOCK_SIZE_BYTES, FinalBlocks, length_in_bits};

/// The digest has 160 bits.
const DIGEST_SIZE_BYTES: usize = 20;
/// RIPEMD-160 works on 32-bit words, little-endian.
const WORD_SIZE_BYTES: usize = 4;
/// The chaining value is five words, `A` to `E` at each step.
const STATE_WORDS: usize = 5;
/// The words of a block.
const BLOCK_WORDS: usize = BLOCK_SIZE_BYTES / WORD_SIZE_BYTES;
/// Each of the five rounds of a line takes every word of the block once.
const STEPS_PER_ROUND: usize = BLOCK_WORDS;

/// The initial chaining value.
const INITIAL_STATE: [u32; STATE_WORDS] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// What a line does in one round: the word each step takes, by how much it rotates, and
/// the constant it adds.
struct LineRound {
    word_numbers: [u8; STEPS_PER_ROUND],
    rotations: [u8; STEPS_PER_ROUND],
    constant: u32,
}

const LEFT_ROUNDS: [LineRound; 5] = [
    LineRound {
        word_numbers: [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        rotations: [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8],
        constant: 0,
    },
    LineRound {
        word_numbers: [7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8],
        rotations: [7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12],
        constant: 0x5a82_7999,
    },
    LineRound {
        word_numbers: [3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12],
        rotations: [11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5],
        constant: 0x6ed9_eba1,
    },
    LineRound {
        word_numbers: [1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2],
        rotations: [11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12],
        constant: 0x8f1b_bcdc,
    },
    LineRound {
        word_numbers: [4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13],
        rotations: [9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6],
        constant: 0xa953_fd4e,
    },
];

const RIGHT_ROUNDS: [LineRound; 5] = [
    LineRound {
        word_numbers: [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12],
        rotations: [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6],
        constant: 0x50a2_8be6,
    },
    LineRound {
        word_numbers: [6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2],
        rotations: [9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11],
        constant: 0x5c4d_d124,
    },
    LineRound {
        word_numbers: [15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13],
        rotations: [9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5],
        constant: 0x6d70_3ef3,
    },
    LineRound {
        word_numbers: [8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14],
        rotations: [15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8],
        constant: 0x7a6d_76e9,
    },
    LineRound {
        word_numbers: [12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11],
        rotations: [8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11],
        constant: 0,
    },
];

/// The RIPEMD-160 digest of `message`.
#[must_use]
pub fn ripemd160(message: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
    let mut state = INITIAL_STATE;
    let (whole_blocks, tail) = message.as_chunks::<BLOCK_SIZE_BYTES>();
    for block in whole_blocks {
        compress(&mut state, block);
    }
    // Lossless: `usize` fits in 64 bits (asserted in `hash.rs`).
    let length_field = length_in_bits(message.len() as u64).to_le_bytes();
    let final_blocks = FinalBlocks::pad(tail, length_field);
    for block in final_blocks.as_blocks() {
        compress(&mut state, block);
    }
    let mut digest = [0; DIGEST_SIZE_BYTES];
    let (digest_words, _) = digest.as_chunks_mut::<WORD_SIZE_BYTES>();
    for (digest_word, state_word) in digest_words.iter_mut().zip(state) {
        *digest_word = state_word.to_le_bytes();
    }
    digest
}

/// Runs the sixteen steps of a round, written out: each step's word, rotation and constant
/// are then known to the compiler, which reads no table while hashing.
macro_rules! run_round {
    ($lines:ident, $words:ident, $round:literal, $left_mix:ident, $right_mix:ident) => {
        run_round!(@steps $lines, $words, $round, $left_mix, $right_mix,
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15)
    };
    (@steps $lines:ident, $words:ident, $round:literal, $left_mix:ident, $right_mix:ident,
        $($step:literal)*) => {
        $($lines.step::<$round, $step>($words, $left_mix, $right_mix);)*
    };
}

/// Two independent lines of 80 steps over the same block, whose results are added to the
/// chaining value, each one place further.
fn compress(state: &mut [u32; STATE_WORDS], block: &[u8; BLOCK_SIZE_BYTES]) {
    let mut words = [0; BLOCK_WORDS];
    let (block_words, _) = block.as_chunks::<WORD_SIZE_BYTES>();
    for (word, block_word) in words.iter_mut().zip(block_words) {
        *word = u32::from_le_bytes(*block_word);
    }
    let mut lines = Lines {
        left: *state,
        right: *state,
    };
    let words = &words;
    run_round!(lines, words, 0, exclusive_or, or_not_after);
    run_round!(lines, words, 1, choice, choice_by_last);
    run_round!(lines, words, 2, or_not_before, or_not_before);
    run_round!(lines, words, 3, choice_by_last, choice);
    run_round!(lines, words, 4, or_not_after, exclusive_or);
    lines.add_into(state);
}

/// The working variables of the two lines.
struct Lines {
    left: [u32; STATE_WORDS],
    right: [u32; STATE_WORDS],
}

impl Lines {
    /// Step `STEP` of round `ROUND`, of one line then of the other: neither waits for the
    /// other, so the processor runs them side by side.
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "constant tables read at compile time: a wrong index does not compile"
    )]
    fn step<const ROUND: usize, const STEP: usize>(
        &mut self,
        words: &[u32; BLOCK_WORDS],
        left_mix: impl Fn(u32, u32, u32) -> u32,
        right_mix: impl Fn(u32, u32, u32) -> u32,
    ) {
        let left_step = const { LEFT_ROUNDS[ROUND].step(STEP) };
        let right_step = const { RIGHT_ROUNDS[ROUND].step(STEP) };
        self.left = left_step.run(self.left, words, left_mix);
        self.right = right_step.run(self.right, words, right_mix);
    }

    /// The end of a block: each word of the chaining value takes the next one, a word of the
    /// left line and one of the right line, each a place further than the one before.
    fn add_into(&self, state: &mut [u32; STATE_WORDS]) {
        let sum =
            |first: u32, second: u32, third: u32| first.wrapping_add(second).wrapping_add(third);
        let [state_a, state_b, state_c, state_d, state_e] = *state;
        let [left_a, left_b, left_c, left_d, left_e] = self.left;
        let [right_a, right_b, right_c, right_d, right_e] = self.right;
        *state = [
            sum(state_b, left_c, right_d),
            sum(state_c, left_d, right_e),
            sum(state_d, left_e, right_a),
            sum(state_e, left_a, right_b),
            sum(state_a, left_b, right_c),
        ];
    }
}

/// What a line does in one step.
#[derive(Clone, Copy)]
struct LineStep {
    word_number: usize,
    rotation: u32,
    constant: u32,
}

impl LineRound {
    #[expect(
        clippy::indexing_slicing,
        reason = "called at compile time only: a wrong step does not compile"
    )]
    const fn step(&self, step: usize) -> LineStep {
        LineStep {
            word_number: self.word_numbers[step] as usize,
            rotation: self.rotations[step] as u32,
            constant: self.constant,
        }
    }
}

impl LineStep {
    /// The working variables of a line after the step.
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "the word number comes from the constant tables above, all below 16"
    )]
    fn run(
        self,
        working: [u32; STATE_WORDS],
        words: &[u32; BLOCK_WORDS],
        mix: impl Fn(u32, u32, u32) -> u32,
    ) -> [u32; STATE_WORDS] {
        let [word_a, word_b, word_c, word_d, word_e] = working;
        // `word_b` was made by the step before: used last, the rest does not wait for it.
        let mixed = word_a
            .wrapping_add(words[self.word_number].wrapping_add(self.constant))
            .wrapping_add(mix(word_b, word_c, word_d))
            .rotate_left(self.rotation)
            .wrapping_add(word_e);
        [word_e, mixed, word_b, word_c.rotate_left(10), word_d]
    }
}

/// `f1`: `x XOR y XOR z`.
#[inline]
fn exclusive_or(first: u32, second: u32, third: u32) -> u32 {
    first ^ (second ^ third)
}

/// `f2`: bits of `y` where `x` is set, of `z` elsewhere.
#[inline]
fn choice(first: u32, second: u32, third: u32) -> u32 {
    third ^ (first & (second ^ third))
}

/// `f3`: `(x OR NOT y) XOR z`.
#[inline]
fn or_not_before(first: u32, second: u32, third: u32) -> u32 {
    (first | !second) ^ third
}

/// `f4`: bits of `x` where `z` is set, of `y` elsewhere.
#[inline]
fn choice_by_last(first: u32, second: u32, third: u32) -> u32 {
    (first & third) | (second & !third)
}

/// `f5`: `x XOR (y OR NOT z)`.
#[inline]
fn or_not_after(first: u32, second: u32, third: u32) -> u32 {
    first ^ (second | !third)
}
