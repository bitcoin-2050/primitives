// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Hexadecimal text: how a node, its command line and the explorers give a block or a transaction.
//!
//! The digits are in the order of the bytes. A hash is shown the other way round: parse it with its own type
//! ([`Txid`](crate::Txid), [`BlockHash`](crate::BlockHash)), never with [`decode`].

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

const RADIX: u32 = 16;

/// Why a text is not bytes in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// A byte takes two digits, and one is missing.
    OddLength {
        /// How many characters the text has, without the spaces around it.
        character_count: usize,
    },
    /// A character is not a digit from `0` to `f`.
    NotHexadecimal {
        /// Its position, from 0, without the spaces before the text.
        position: usize,
    },
}

impl fmt::Display for HexError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HexError::OddLength { character_count } => write!(
                formatter,
                "{character_count} hexadecimal {}: two are needed for each byte",
                if *character_count == 1 {
                    "digit"
                } else {
                    "digits"
                }
            ),
            // A person counts from one.
            HexError::NotHexadecimal { position } => write!(
                formatter,
                "character {} is not a hexadecimal digit",
                position.saturating_add(1)
            ),
        }
    }
}

impl core::error::Error for HexError {}

/// The bytes that `text` writes in hexadecimal, in small or capital letters. Spaces and line ends around it
/// are left out: a command ends what it prints with one.
///
/// # Errors
///
/// [`HexError`].
pub fn decode(text: &str) -> Result<Vec<u8>, HexError> {
    let digits = text.trim();
    let mut values = Vec::with_capacity(digits.len());
    for (position, character) in digits.chars().enumerate() {
        let value = character.to_digit(RADIX);
        let value = value.and_then(|digit| u8::try_from(digit).ok());
        values.push(value.ok_or(HexError::NotHexadecimal { position })?);
    }
    let (pairs, last) = values.as_chunks::<2>();
    if !last.is_empty() {
        return Err(HexError::OddLength {
            character_count: values.len(),
        });
    }
    Ok(pairs.iter().map(|[high, low]| (high << 4) | low).collect())
}

/// `bytes` in hexadecimal, two small letters or digits for each.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    use fmt::Write as _;

    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing in a string never fails.
        let _written = write!(text, "{byte:02x}").is_ok();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{HexError, decode, encode};

    #[test]
    fn passing_the_text_of_a_command_is_read_in_any_letters() {
        assert_eq!(decode("00ffA5\n"), Ok(vec![0x00, 0xff, 0xa5]));
        assert_eq!(decode(""), Ok(vec![]));
    }

    #[test]
    fn breaking_a_text_that_is_not_bytes_says_where() {
        let not_a_digit = HexError::NotHexadecimal { position: 3 };
        assert_eq!(decode(" 00fg"), Err(not_a_digit));
        assert_eq!(
            decode("00é1"),
            Err(HexError::NotHexadecimal { position: 2 })
        );
        let odd = HexError::OddLength { character_count: 3 };
        assert_eq!(decode("0a1"), Err(odd));
        assert_eq!(
            not_a_digit.to_string(),
            "character 4 is not a hexadecimal digit"
        );
        assert_eq!(
            odd.to_string(),
            "3 hexadecimal digits: two are needed for each byte"
        );
        assert_eq!(
            HexError::OddLength { character_count: 1 }.to_string(),
            "1 hexadecimal digit: two are needed for each byte"
        );
    }

    #[test]
    fn inverse_every_byte_written_is_read_back() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(decode(&encode(&bytes)), Ok(bytes));
    }
}
