// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The addresses, the Base58 texts and the Bech32 strings that nodes check themselves against
//! (`tests/data/reference`): every row is played, and counted.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_primitives::address::{
    AddressError, AddressPrefixes, Bech32Error, Destination, bech32_polymod, decode_base58,
    decode_base58_check, decode_destination, encode_base58, encode_destination,
    expand_human_readable_part,
};
use serde_json::Value;

const BASE58_VECTOR_COUNT: usize = 21;
const VALID_ADDRESS_COUNT: usize = 54;
const VALID_PRIVATE_KEY_COUNT: usize = 16;
const INVALID_TEXT_COUNT: usize = 70;
const VALID_BECH32_COUNT: usize = 7;
const VALID_BECH32M_COUNT: usize = 7;
const INVALID_BECH32_COUNT: usize = 33;
/// Rows of `bech32.json` whose bytes are no UTF-8: a `&str` cannot hold them.
const INVALID_BECH32_NOT_UTF8_COUNT: usize = 3;

/// More bytes than any vector holds.
const LONGEST_BASE58_BYTES: usize = 256;
/// The alphabet of BIP173, each character at the place of its value.
const BECH32_ALPHABET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// What the checksum of a Bech32 string leaves (BIP173).
const BECH32_RESIDUE: u32 = 1;
/// What the checksum of a Bech32m string leaves (BIP350).
const BECH32M_RESIDUE: u32 = 0x2bc8_30a3;
/// Every text starts with it: whatever is given is read as Bech32.
const ANY_PREFIX: AddressPrefixes = AddressPrefixes {
    public_key_hash: 0,
    script_hash: 5,
    human_readable_part: "",
};

fn rows(json_text: &str) -> Vec<Value> {
    serde_json::from_str(json_text).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn bytes_of_hex(digits: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for pair in digits.as_bytes().chunks(2) {
        bytes.push(u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap());
    }
    bytes
}

fn prefixes_of_chain(chain: &str) -> AddressPrefixes {
    match chain {
        "main" => AddressPrefixes::MAINNET,
        "testnet4" | "signet" => AddressPrefixes::TEST_CHAINS,
        "regtest" => AddressPrefixes::REGTEST,
        other => panic!("a chain without its prefixes: {other}"),
    }
}

/// One row of `key_io_valid.json`.
struct KnownText {
    text: String,
    /// The script of an address, the secret of a private key.
    payload: Vec<u8>,
    prefixes: AddressPrefixes,
    is_private_key: bool,
    /// Whether the same letters in the other case are the same address.
    is_valid_in_other_case: bool,
}

fn known_texts() -> Vec<KnownText> {
    let mut known = Vec::new();
    for row in rows(include_str!("data/reference/key_io_valid.json")) {
        let about = &row[2];
        known.push(KnownText {
            text: text(&row[0]).to_owned(),
            payload: bytes_of_hex(text(&row[1])),
            prefixes: prefixes_of_chain(text(&about["chain"])),
            is_private_key: about["isPrivkey"].as_bool().unwrap(),
            is_valid_in_other_case: about["tryCaseFlip"].as_bool().unwrap_or(false),
        });
    }
    known
}

fn in_the_other_case(address: &str) -> String {
    let mut flipped = String::new();
    for character in address.chars() {
        if character.is_ascii_lowercase() {
            flipped.push(character.to_ascii_uppercase());
        } else {
            flipped.push(character.to_ascii_lowercase());
        }
    }
    flipped
}

#[test]
fn inverse_every_known_base58_text_decodes_to_its_bytes_and_is_written_from_them() {
    let known = rows(include_str!("data/reference/base58_encode_decode.json"));
    assert_eq!(known.len(), BASE58_VECTOR_COUNT);
    for row in known {
        let bytes = bytes_of_hex(text(&row[0]));
        let base58 = text(&row[1]);
        assert_eq!(encode_base58(&bytes), base58);
        assert_eq!(
            decode_base58(base58, LONGEST_BASE58_BYTES),
            Some(bytes),
            "{base58}"
        );
    }
}

#[test]
fn breaking_a_text_that_is_not_base58_to_its_end_is_not_decoded() {
    let longest_bytes = 100;
    for refused in [
        "invalid",
        "invalid\0",
        "\0invalid",
        "bad0IOl",
        "goodbad0IOl",
        "good\0bad0IOl",
    ] {
        assert_eq!(decode_base58(refused, longest_bytes), None, "{refused:?}");
    }
    assert!(decode_base58("good", longest_bytes).is_some());
    for refused in [
        "3vQB7B6MrGQZaxCuFg4oi",
        "3vQB7B6MrGQZaxCuFg4oh0IOl",
        "3vQB7B6MrGQZaxCuFg4oh\x000IOl",
    ] {
        assert_eq!(
            decode_base58_check(refused, longest_bytes),
            None,
            "{refused:?}"
        );
    }
    assert!(decode_base58_check("3vQB7B6MrGQZaxCuFg4oh", longest_bytes).is_some());
}

#[test]
fn neutral_the_spaces_around_a_base58_text_change_nothing_and_a_letter_after_them_does() {
    let skipped = decode_base58(" \t\n\u{b}\u{c}\r skip \r\u{c}\u{b}\n\t ", 3);
    assert_eq!(skipped, Some(vec![0x97, 0x1a, 0x55]));
    let followed = decode_base58(" \t\n\u{b}\u{c}\r skip \r\u{c}\u{b}\n\t a", 3);
    assert_eq!(followed, None);
}

#[test]
fn inverse_every_known_address_gives_its_script_and_every_script_its_address() {
    let mut played = 0;
    for known in known_texts() {
        if known.is_private_key {
            continue;
        }
        let destination = decode_destination(&known.text, &known.prefixes).unwrap();
        assert_eq!(destination.script_pubkey(), known.payload, "{}", known.text);
        let of_script = Destination::of_script(&known.payload).unwrap();
        assert_eq!(encode_destination(&of_script, &known.prefixes), known.text);
        played += 1;
    }
    assert_eq!(played, VALID_ADDRESS_COUNT);
}

#[test]
fn neutral_the_other_case_is_the_same_address_in_bech32_and_none_in_base58() {
    let mut played = 0;
    for known in known_texts() {
        if known.is_private_key {
            continue;
        }
        let flipped = decode_destination(&in_the_other_case(&known.text), &known.prefixes);
        if known.is_valid_in_other_case {
            assert_eq!(flipped.unwrap().script_pubkey(), known.payload);
        } else {
            assert!(
                matches!(
                    flipped,
                    Err(AddressError::NotBase58 | AddressError::Base58ChecksumOrLength)
                ),
                "{}: {flipped:?}",
                known.text
            );
        }
        played += 1;
    }
    assert_eq!(played, VALID_ADDRESS_COUNT);
}

#[test]
fn breaking_a_private_key_is_the_address_of_nobody() {
    let mut played = 0;
    for known in known_texts() {
        if !known.is_private_key {
            continue;
        }
        let refusal = decode_destination(&known.text, &known.prefixes).unwrap_err();
        assert_eq!(refusal, AddressError::Base58ChecksumOrLength);
        assert_eq!(AddressPrefixes::of_address(&known.text), None);
        played += 1;
    }
    assert_eq!(played, VALID_PRIVATE_KEY_COUNT);
}

#[test]
fn breaking_every_known_wrong_text_is_an_address_of_no_chain() {
    let wrong = rows(include_str!("data/reference/key_io_invalid.json"));
    assert_eq!(wrong.len(), INVALID_TEXT_COUNT);
    for row in wrong {
        let refused = text(&row[0]);
        for prefixes in [
            AddressPrefixes::MAINNET,
            AddressPrefixes::TEST_CHAINS,
            AddressPrefixes::REGTEST,
        ] {
            let refusal = decode_destination(refused, &prefixes).unwrap_err();
            let has_its_prefix = refused
                .to_lowercase()
                .starts_with(prefixes.human_readable_part);
            let is_about_base58 = matches!(
                refusal,
                AddressError::NotBase58
                    | AddressError::Base58ChecksumOrLength
                    | AddressError::Base58HashLength
                    | AddressError::UnsupportedBase58Version
            );
            assert_ne!(is_about_base58, has_its_prefix, "{refused}: {refusal:?}");
        }
    }
}

fn bech32_vectors() -> Value {
    serde_json::from_str(include_str!("data/reference/bech32.json")).unwrap()
}

/// What the checksum of `bech32` leaves, computed over its human-readable part and its data.
fn residue(bech32: &str) -> u32 {
    let lowered = bech32.to_lowercase();
    let (part, symbols) = lowered.rsplit_once('1').unwrap();
    let mut values = expand_human_readable_part(part);
    for symbol in symbols.chars() {
        let value = BECH32_ALPHABET.find(symbol).unwrap();
        values.push(u8::try_from(value).unwrap());
    }
    bech32_polymod(&values)
}

#[test]
fn passing_every_known_bech32_string_decodes_under_its_own_checksum() {
    let vectors = bech32_vectors();
    for (table, expected_count, expected_residue) in [
        ("valid_bech32", VALID_BECH32_COUNT, BECH32_RESIDUE),
        ("valid_bech32m", VALID_BECH32M_COUNT, BECH32M_RESIDUE),
    ] {
        let strings = vectors[table].as_array().unwrap();
        assert_eq!(strings.len(), expected_count);
        for string in strings {
            let bech32 = text(string);
            assert_eq!(residue(bech32), expected_residue, "{bech32}");
            let (part, symbols) = bech32.rsplit_once('1').unwrap();
            let expected = if symbols.len() == "checks".len() {
                AddressError::EmptyBech32Data
            } else {
                AddressError::WrongPrefix {
                    expected: "",
                    found: part.to_lowercase(),
                }
            };
            assert_eq!(decode_destination(bech32, &ANY_PREFIX), Err(expected));
        }
    }
}

fn refusal_said_by(message: &str) -> Bech32Error {
    match message {
        "Bech32 string too long" => Bech32Error::TooLong,
        "Invalid character or mixed case" => Bech32Error::InvalidCharacterOrMixedCase,
        "Missing separator" => Bech32Error::MissingSeparator,
        "Invalid separator position" => Bech32Error::InvalidSeparatorPosition,
        "Invalid Base 32 character" => Bech32Error::InvalidBase32Character,
        "Invalid checksum" | "Invalid Bech32 checksum" | "Invalid Bech32m checksum" => {
            Bech32Error::InvalidChecksum
        }
        other => panic!("a refusal without its variant: {other}"),
    }
}

#[test]
fn breaking_every_known_wrong_bech32_string_is_refused_for_its_reason() {
    let vectors = bech32_vectors();
    let refused = vectors["invalid"].as_array().unwrap();
    assert_eq!(refused.len(), INVALID_BECH32_COUNT);
    let mut not_utf8_count = 0;
    for row in refused {
        let Some(bech32) = row["text"].as_str() else {
            let bytes = bytes_of_hex(text(&row["text"]["bytes"]));
            let is_utf8 = str::from_utf8(&bytes).is_ok();
            assert!(!is_utf8);
            not_utf8_count += 1;
            continue;
        };
        let expected = refusal_said_by(text(&row["message"]));
        assert_eq!(
            decode_destination(bech32, &ANY_PREFIX),
            Err(AddressError::Bech32(expected)),
            "{bech32}"
        );
    }
    assert_eq!(not_utf8_count, INVALID_BECH32_NOT_UTF8_COUNT);
}

#[test]
fn derived_every_known_text_is_either_an_address_or_a_private_key() {
    let known = known_texts();
    assert_eq!(known.len(), VALID_ADDRESS_COUNT + VALID_PRIVATE_KEY_COUNT);
}
