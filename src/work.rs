// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The work behind a block or a chain: how many hashes its difficulty asks for on average.
//!
//! A node follows the chain with the most work, not the one with the most blocks: many easy blocks are
//! worth less than a few hard ones.

/// Bits of a block hash.
const HASH_BITS: u32 = 256;
/// The compact form of a target (`bits` in the header): three bytes of value under one of size.
const VALUE_BITS: u32 = 24;
const VALUE_MASK: u32 = 0x007f_ffff;
/// Set on a negative target, which no block can reach.
const SIGN_MASK: u32 = 0x0080_0000;
/// The size at which the value stands as it is written: three bytes.
const VALUE_SIZE_BYTES: u32 = 3;

/// How many hashes a block or a chain costs on average, up to `u128::MAX`: the whole chain of Bitcoin is
/// under 2^100.
///
/// ```
/// use bitcoin2050_primitives::ChainWork;
///
/// let easy = ChainWork::of_target(0x1d00_ffff);
/// let hard = ChainWork::of_target(0x1703_4219);
/// // Ten thousand of the first blocks of the chain are worth less than one of 2024.
/// assert!((0..10_000).fold(ChainWork::ZERO, |sum, _| sum.plus(easy)) < hard);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct ChainWork(u128);

impl ChainWork {
    /// The work of no block.
    pub const ZERO: ChainWork = ChainWork(0);

    /// The work of a block whose header holds `bits`: 2^256 / (target + 1), rounded down, as every node
    /// counts it. A target that is zero, negative or above 2^256 is worth nothing.
    #[must_use]
    pub fn of_target(bits: u32) -> ChainWork {
        let size_bytes = bits >> VALUE_BITS;
        let written_value = bits & VALUE_MASK;
        if bits & SIGN_MASK != 0 {
            return ChainWork::ZERO;
        }
        if size_bytes <= VALUE_SIZE_BYTES {
            let target = written_value >> (8 * (VALUE_SIZE_BYTES - size_bytes));
            // The quotient passes 2^128, unless the target is zero.
            return if target == 0 {
                ChainWork::ZERO
            } else {
                ChainWork(u128::MAX)
            };
        }
        let shift_bits = 8 * (size_bytes - VALUE_SIZE_BYTES);
        let value_bits = u32::BITS - written_value.leading_zeros();
        if written_value == 0 || value_bits + shift_bits > HASH_BITS {
            return ChainWork::ZERO;
        }
        ChainWork(hashes_for(written_value, shift_bits))
    }

    /// The number of hashes.
    #[must_use]
    pub fn hashes(self) -> u128 {
        self.0
    }

    /// The work of two blocks, or of a block and what follows it.
    #[must_use]
    pub fn plus(self, other: ChainWork) -> ChainWork {
        ChainWork(self.0.saturating_add(other.0))
    }
}

/// 2^256 / (value * 2^shift + 1), rounded down.
///
/// The division by `value * 2^shift` alone is a long division of 2^(256 - shift) by `value`. The one that is
/// asked can only be one less, when what is left over does not cover the quotient once more.
fn hashes_for(value: u32, shift_bits: u32) -> u128 {
    let divisor = u128::from(value);
    let mut quotient: u128 = 0;
    let mut remainder: u128 = 1;
    for _ in 0..HASH_BITS - shift_bits {
        if quotient > u128::MAX >> 1 {
            return u128::MAX;
        }
        remainder <<= 1;
        quotient <<= 1;
        if remainder >= divisor {
            remainder -= divisor;
            quotient += 1;
        }
    }
    let left_over = remainder.checked_mul(1_u128.checked_shl(shift_bits).unwrap_or(u128::MAX));
    let covers_one_more = remainder != 0 && left_over.is_none_or(|left| left >= quotient);
    if covers_one_more {
        quotient
    } else {
        quotient - 1
    }
}

#[cfg(test)]
mod tests {
    use super::ChainWork;

    /// The definition, divided exactly by another program: the genesis block, the first block after a
    /// change of difficulty (height 32,256), and a block of 2024.
    #[test]
    fn passing_the_work_of_known_blocks() {
        assert_eq!(ChainWork::of_target(0x1d00_ffff), ChainWork(0x1_0001_0001));
        assert_eq!(ChainWork::of_target(0x1d00_d86a), ChainWork(0x1_2ed3_afd2));
        assert_eq!(
            ChainWork::of_target(0x1703_4219),
            ChainWork(0x4e92_35f0_4363_4662_e0cb)
        );
    }

    /// The smallest targets there are cost more hashes than 128 bits count: the largest number stands
    /// for them, and never a small one that a sum past the end would leave.
    #[test]
    fn breaking_a_target_too_small_to_count_costs_the_most_there_is() {
        for bits in [0x0101_0000, 0x0300_0001, 0x0400_0001, 0x1000_00ff] {
            let work = ChainWork::of_target(bits);
            assert_eq!(work.hashes(), u128::MAX, "{bits:#x}");
        }
        let just_countable = ChainWork::of_target(0x1200_ffff);
        assert_eq!(
            just_countable.hashes(),
            0x100_0100_0100_0100_0100_0100_0100_0100
        );
    }

    /// The definition adds one to the target. Only a small target feels it: by one hash less when the
    /// target divides 2^256, or when what is left over is less than the quotient. Both divided exactly
    /// by another program.
    #[test]
    fn derived_the_one_added_to_the_target_takes_one_hash_off() {
        assert_eq!(
            ChainWork::of_target(0x1120_0000).hashes(),
            0x07ff_ffff_ffff_ffff_ffff_ffff_ffff_ffff
        );
        assert_eq!(
            ChainWork::of_target(0x117f_ffff).hashes(),
            0x0200_0004_0000_0800_0010_0000_2000_003f
        );
    }

    #[test]
    fn neutral_the_easiest_target_of_the_tests_costs_two_hashes() {
        assert_eq!(ChainWork::of_target(0x207f_ffff), ChainWork(2));
    }

    /// A target fills 256 bits at most: one bit more, and it means nothing.
    #[test]
    fn neutral_the_greatest_target_costs_one_hash_and_none_is_greater() {
        for bits in [0x2100_ffff, 0x2200_00ff] {
            assert_eq!(ChainWork::of_target(bits), ChainWork(1), "{bits:#x}");
        }
        for bits in [0x2101_0000, 0x2200_0100] {
            assert_eq!(ChainWork::of_target(bits), ChainWork(0), "{bits:#x}");
        }
    }

    #[test]
    fn breaking_a_target_that_means_nothing_is_worth_nothing() {
        for bits in [0, 0x1d00_0000, 0x1d80_ffff, 0x2300_ffff, 0x0100_ffff] {
            assert_eq!(ChainWork::of_target(bits), ChainWork(0), "{bits:#x}");
        }
    }

    #[test]
    fn inverse_a_target_half_as_large_costs_twice_as_much() {
        let easy = ChainWork::of_target(0x1c10_0000);
        let hard = ChainWork::of_target(0x1c08_0000);
        assert!(easy.0 * 2 <= hard.0 && hard.0 <= easy.0 * 2 + 2);
    }

    #[test]
    fn derived_the_sum_stops_at_the_largest_number() {
        let largest = ChainWork::of_target(0x0300_0001);
        assert_eq!(largest, ChainWork(u128::MAX));
        assert_eq!(largest.plus(ChainWork(1)), largest);
    }
}
