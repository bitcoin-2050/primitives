// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An amount as people write it, `0.015`: read to the satoshi, without going through a number that rounds.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use core::fmt;
use core::str::FromStr;

use crate::constants::{COIN_SATS, MAX_MONEY_SATS};
use crate::transaction::SerializedAmount;

/// Digits after the point: a satoshi is the last of them.
const DECIMALS: usize = 8;
const _: () = assert!(COIN_SATS == 100_000_000);
/// The unit that [`SerializedAmount`] shows, and that a text may carry.
const UNIT: &str = " BTC";

/// Why a text is not an amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseAmountError {
    /// It is not digits, with at most one point among them: a comma, a space, an exponent or nothing at all.
    /// ` BTC` alone may follow the digits.
    NotANumber,
    /// It has more than eight digits after the point: a part of a satoshi, which nobody can pay.
    SmallerThanASatoshi,
    /// It does not fit in the amount of a transaction, or, for a payment, is above the 21 million coins that will ever be.
    TooLarge,
    /// A payment of nothing, or of less.
    NothingToPay,
}

impl fmt::Display for ParseAmountError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ParseAmountError::NotANumber => {
                "not an amount: write digits and a point, such as 0.015"
            }
            ParseAmountError::SmallerThanASatoshi => {
                "an amount has eight digits after the point at most"
            }
            ParseAmountError::TooLarge => "an amount too large for a transaction",
            ParseAmountError::NothingToPay => "a payment is above zero",
        })
    }
}

impl core::error::Error for ParseAmountError {}

impl FromStr for SerializedAmount {
    type Err = ParseAmountError;

    /// Reads bitcoins, `0.015`, `.5`, `10` or what [`SerializedAmount`] shows, `0.01500000 BTC`, to the satoshi.
    ///
    /// The amount may be below zero, as one of a transaction may, or as a difference between two. For what somebody types to pay, take
    /// [`SerializedAmount::parse_payment`].
    fn from_str(text: &str) -> Result<SerializedAmount, ParseAmountError> {
        let number = text.strip_suffix(UNIT).unwrap_or(text);
        let (is_negative, digits) = match number.strip_prefix('-') {
            Some(digits) => (true, digits),
            None => (false, number),
        };
        let (whole, decimals) = digits.split_once('.').unwrap_or((digits, ""));
        // `.5` and `5.` are numbers, and links of BIP21 may hold them. A point alone is none.
        let has_digits = !whole.is_empty() || !decimals.is_empty();
        if !has_digits || !is_all_digits(whole) || !is_all_digits(decimals) {
            return Err(ParseAmountError::NotANumber);
        }
        if decimals.len() > DECIMALS {
            return Err(ParseAmountError::SmallerThanASatoshi);
        }
        // `15` after the point is 15,000,000 satoshis.
        let satoshis = format!("{whole}{decimals:0<DECIMALS$}");
        let sign = if is_negative { "-" } else { "" };
        let amount = format!("{sign}{satoshis}").parse();
        amount
            .map(SerializedAmount)
            .map_err(|_too_large| ParseAmountError::TooLarge)
    }
}

impl SerializedAmount {
    /// Reads an amount that somebody typed to pay it: as `parse` does, from one satoshi to 21 million coins.
    ///
    /// # Errors
    ///
    /// Those of `parse`, and [`ParseAmountError::NothingToPay`].
    pub fn parse_payment(text: &str) -> Result<SerializedAmount, ParseAmountError> {
        let amount: SerializedAmount = text.parse()?;
        if amount.0 <= 0 {
            return Err(ParseAmountError::NothingToPay);
        }
        if amount.0 > MAX_MONEY_SATS {
            return Err(ParseAmountError::TooLarge);
        }
        Ok(amount)
    }

    /// The amount in bitcoins, without the unit: `0.01500000`, for a link, a table or a form.
    #[must_use]
    pub fn to_decimal(self) -> String {
        let shown = self.to_string();
        shown.strip_suffix(UNIT).map(str::to_owned).unwrap_or(shown)
    }
}

fn is_all_digits(text: &str) -> bool {
    text.bytes().all(|character| character.is_ascii_digit())
}
