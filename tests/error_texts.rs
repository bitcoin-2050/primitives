// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Every error a caller may log says what went wrong and with which values, and is a standard
//! error, so that it goes through `Box<dyn Error>`.

use std::error::Error;

use bitcoin2050_primitives::address::{AddressError, Bech32Error};
use bitcoin2050_primitives::{DecodeError, DecodeErrorKind, ParseHashError};

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), *expected_text);
    }
}

#[test]
fn derived_a_refused_bech32_text_says_which_rule_it_breaks() {
    assert_texts(&[
        (&Bech32Error::TooLong, "longer than 90 characters"),
        (
            &Bech32Error::InvalidCharacterOrMixedCase,
            "an invalid character, or upper and lower case mixed",
        ),
        (&Bech32Error::MissingSeparator, "no separator \"1\""),
        (
            &Bech32Error::InvalidSeparatorPosition,
            "the separator comes first, or leaves no room for the checksum",
        ),
        (
            &Bech32Error::InvalidBase32Character,
            "a data character outside the Bech32 alphabet",
        ),
        (&Bech32Error::InvalidChecksum, "wrong checksum"),
        (
            &AddressError::Bech32(Bech32Error::InvalidChecksum),
            "the Bech32 does not decode: wrong checksum",
        ),
    ]);
}

#[test]
fn derived_the_text_of_a_decoding_error_is_its_position_then_its_kind() {
    let kind = DecodeErrorKind::TrailingBytes { unread_bytes: 3 };
    let error = DecodeError {
        kind,
        position_bytes: 9,
    };

    assert_texts(&[
        (&kind, "3 unexpected trailing bytes"),
        (&error, "byte 9: 3 unexpected trailing bytes"),
    ]);
}

#[test]
fn derived_a_refused_witness_address_says_why() {
    assert_texts(&[
        (&AddressError::EmptyBech32Data, "empty Bech32 data section"),
        (
            &AddressError::WrongPrefix {
                expected: "bc",
                found: "tb".to_owned(),
            },
            "prefix tb, expected bc",
        ),
        (
            &AddressError::Version0NeedsBech32,
            "a version 0 witness address must use the Bech32 checksum",
        ),
        (
            &AddressError::Version1NeedsBech32m,
            "a version 1+ witness address must use the Bech32m checksum",
        ),
        (
            &AddressError::InvalidPadding,
            "invalid padding in the Bech32 data",
        ),
        (
            &AddressError::Version0ProgramSize { program_bytes: 25 },
            "a version 0 program of 25 bytes (BIP141)",
        ),
        (
            &AddressError::InvalidWitnessVersion,
            "witness version above 16",
        ),
        (
            &AddressError::ProgramSize { program_bytes: 41 },
            "a witness program of 41 bytes",
        ),
    ]);
}

#[test]
fn derived_one_byte_is_said_in_the_singular() {
    assert_texts(&[
        (
            &DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
            "1 unexpected trailing byte",
        ),
        (
            &DecodeErrorKind::UnexpectedEnd {
                needed_bytes: 1,
                available_bytes: 0,
            },
            "input ends early, 1 byte needed, 0 available",
        ),
        (
            &AddressError::Version0ProgramSize { program_bytes: 1 },
            "a version 0 program of 1 byte (BIP141)",
        ),
        (
            &AddressError::ProgramSize { program_bytes: 1 },
            "a witness program of 1 byte",
        ),
    ]);
}

#[test]
fn derived_a_refused_base58_address_or_hash_says_why() {
    assert_texts(&[
        (&AddressError::NotBase58, "neither Bech32 nor Base58"),
        (
            &AddressError::Base58ChecksumOrLength,
            "invalid checksum or length of a Base58 address",
        ),
        (
            &AddressError::Base58HashLength,
            "invalid length of a Base58 address",
        ),
        (
            &AddressError::UnsupportedBase58Version,
            "a Base58 version byte this chain does not use",
        ),
        (
            &ParseHashError::WrongLength {
                character_count: 63,
            },
            "a hash has 64 hexadecimal digits, not 63",
        ),
        (
            &ParseHashError::NotHexadecimal { position: 5 },
            "character 6 is not a hexadecimal digit",
        ),
    ]);
}
