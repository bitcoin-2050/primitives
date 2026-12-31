// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Reading a hash written the way Bitcoin software displays it: 64 hexadecimal digits, the last byte
//! first.

use core::fmt;
use core::str::FromStr;

use crate::hash::Hash256;

/// Bytes of a hash.
const HASH_SIZE_BYTES: usize = 32;
/// Digits of its displayed form.
const HASH_HEX_DIGITS: usize = 2 * HASH_SIZE_BYTES;

/// Why a text is not a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseHashError {
    /// Not 64 characters.
    WrongLength {
        /// The characters given.
        character_count: usize,
    },
    /// A character that is not a hexadecimal digit.
    NotHexadecimal {
        /// Its position in the text, in bytes, from 0.
        position: usize,
    },
}

impl fmt::Display for ParseHashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseHashError::WrongLength { character_count } => write!(
                formatter,
                "a hash has {HASH_HEX_DIGITS} hexadecimal digits, not {character_count}"
            ),
            // A person counts from one.
            ParseHashError::NotHexadecimal { position } => write!(
                formatter,
                "character {} is not a hexadecimal digit",
                position.saturating_add(1)
            ),
        }
    }
}

impl core::error::Error for ParseHashError {}

/// Reads back what [`Hash256`] displays.
impl FromStr for Hash256 {
    type Err = ParseHashError;

    fn from_str(display_hex: &str) -> Result<Hash256, ParseHashError> {
        let digits = display_hex.as_bytes();
        if digits.len() != HASH_HEX_DIGITS {
            return Err(refusal_of_another_length(display_hex));
        }
        let mut bytes = [0; HASH_SIZE_BYTES];
        let (digit_pairs, _) = digits.as_chunks::<2>();
        for (byte, (pair_index, pair)) in bytes.iter_mut().rev().zip(digit_pairs.iter().enumerate())
        {
            let [high_digit, low_digit] = *pair;
            let high = hex_digit_value(high_digit, 2 * pair_index)?;
            let low = hex_digit_value(low_digit, 2 * pair_index + 1)?;
            *byte = (high << 4) | low;
        }
        Ok(Hash256::from_bytes(bytes))
    }
}

/// Why a text that has not one byte for each digit is no hash. As many characters as digits, and more bytes: one of them
/// at least is no digit, and it is the one to tell.
fn refusal_of_another_length(text: &str) -> ParseHashError {
    let character_count = text.chars().count();
    let first_wide = text.chars().position(|character| !character.is_ascii());
    match first_wide {
        Some(position) if character_count == HASH_HEX_DIGITS => {
            ParseHashError::NotHexadecimal { position }
        }
        Some(_) | None => ParseHashError::WrongLength { character_count },
    }
}

/// The value of the hexadecimal digit at `position` of the text.
fn hex_digit_value(digit: u8, position: usize) -> Result<u8, ParseHashError> {
    let value = char::from(digit)
        .to_digit(16)
        .ok_or(ParseHashError::NotHexadecimal { position })?;
    u8::try_from(value).map_err(|_| ParseHashError::NotHexadecimal { position })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::BlockHash;

    const GENESIS_DISPLAY_HEX: &str =
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

    #[test]
    fn passing_a_displayed_hash_reads_back() {
        let block_hash: BlockHash = GENESIS_DISPLAY_HEX.parse().unwrap();

        assert_eq!(block_hash.to_string(), GENESIS_DISPLAY_HEX);
    }

    #[test]
    fn breaking_a_short_hash_is_refused_with_its_length() {
        assert_eq!(
            "00ff".parse::<Hash256>(),
            Err(ParseHashError::WrongLength { character_count: 4 })
        );
    }

    #[test]
    fn breaking_a_character_that_is_not_a_digit_is_refused_with_its_position() {
        let mut text = GENESIS_DISPLAY_HEX.to_owned();
        text.replace_range(9..10, "g");

        assert_eq!(
            text.parse::<Hash256>(),
            Err(ParseHashError::NotHexadecimal { position: 9 })
        );
    }

    /// Sixty-four characters are there, and one takes two bytes: "64 digits, not 64" would say nothing.
    #[test]
    fn breaking_a_wide_character_among_64_is_the_one_that_is_told() {
        for position in [0, 40, 63] {
            let mut text = GENESIS_DISPLAY_HEX.to_owned();
            text.replace_range(position..=position, "é");

            assert_eq!(
                text.parse::<Hash256>(),
                Err(ParseHashError::NotHexadecimal { position })
            );
        }
        let short = "é".repeat(10);
        let refusal = ParseHashError::WrongLength {
            character_count: 10,
        };
        assert_eq!(short.parse::<Hash256>(), Err(refusal));
    }

    #[test]
    fn neutral_capital_digits_give_the_same_hash() {
        let capitals = GENESIS_DISPLAY_HEX.to_uppercase();

        assert_eq!(
            capitals.parse::<Hash256>(),
            GENESIS_DISPLAY_HEX.parse::<Hash256>()
        );
    }

    /// The last pair displayed is the first byte.
    #[test]
    fn inverse_the_order_displayed_is_the_reverse_of_the_bytes() {
        let hash: Hash256 = GENESIS_DISPLAY_HEX.parse().unwrap();

        assert_eq!(hash.as_bytes().first(), Some(&0x6f));
        assert_eq!(hash.as_bytes().last(), Some(&0x00));
    }

    #[test]
    fn derived_a_text_of_64_bytes_that_is_not_ascii_is_refused_without_panicking() {
        let text = "é".repeat(HASH_SIZE_BYTES);

        assert_eq!(
            text.parse::<Hash256>(),
            Err(ParseHashError::NotHexadecimal { position: 0 })
        );
    }
}
