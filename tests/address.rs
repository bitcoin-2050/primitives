// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The address codec (`src/address.rs`): BIP173's example, typed refusals one per message of
//! nodes, round trips through the address and through the output script, and the same scripts
//! as rust-bitcoin, the differential reference, for every destination shape.
#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::str::FromStr;

use bitcoin2050_primitives::address::{
    AddressError, AddressPrefixes, Bech32Error, Destination, SPACES_AROUND_BASE58, decode_base58,
    decode_destination, encode_destination,
};
use proptest::prelude::{any, prop_assert_eq, proptest};

/// BIP173's P2WPKH example and its output script.
const BIP173_EXAMPLE: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const BIP173_SCRIPT_HEX: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";

fn hex(bytes: &[u8]) -> String {
    let mut digits = Vec::new();
    for byte in bytes {
        digits.push(format!("{byte:02x}"));
    }
    digits.concat()
}

#[test]
fn passing_bip173_example_decodes_to_its_script_in_either_case() {
    let lower = decode_destination(BIP173_EXAMPLE, &AddressPrefixes::MAINNET).unwrap();
    assert_eq!(hex(&lower.script_pubkey()), BIP173_SCRIPT_HEX);
    let upper = decode_destination(&BIP173_EXAMPLE.to_uppercase(), &AddressPrefixes::MAINNET);
    assert_eq!(upper, Ok(lower));
}

#[test]
fn breaking_each_malformed_address_is_refused_with_its_own_variant() {
    let mainnet = AddressPrefixes::MAINNET;
    let regtest_address = encode_destination(
        &Destination::WitnessV0KeyHash([7; 20]),
        &AddressPrefixes::REGTEST,
    );
    assert_eq!(
        decode_destination(&regtest_address, &mainnet),
        Err(AddressError::WrongPrefix {
            expected: "bc",
            found: "bcrt".to_owned()
        })
    );
    let mixed = "bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    assert_eq!(
        decode_destination(mixed, &mainnet),
        Err(AddressError::Bech32(
            Bech32Error::InvalidCharacterOrMixedCase
        ))
    );
    let flipped = BIP173_EXAMPLE.replace("v8f3t4", "v8f3t5");
    assert_eq!(
        decode_destination(&flipped, &mainnet),
        Err(AddressError::Bech32(Bech32Error::InvalidChecksum))
    );
    // Version 0 and 25 bytes of ones.
    let long_program = "bc1qqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpenffa3";
    assert_eq!(
        decode_destination(long_program, &mainnet),
        Err(AddressError::Version0ProgramSize { program_bytes: 25 })
    );
    let p2pkh = encode_destination(&Destination::PublicKeyHash([3; 20]), &mainnet);
    let mut damaged = p2pkh.clone();
    damaged.pop();
    damaged.push(if p2pkh.ends_with('z') { 'y' } else { 'z' });
    assert_eq!(
        decode_destination(&damaged, &mainnet),
        Err(AddressError::Base58ChecksumOrLength)
    );
    assert_eq!(
        decode_destination("10OIl", &mainnet),
        Err(AddressError::NotBase58)
    );
    let testnet_p2pkh = encode_destination(
        &Destination::PublicKeyHash([3; 20]),
        &AddressPrefixes::TEST_CHAINS,
    );
    assert_eq!(
        decode_destination(&testnet_p2pkh, &mainnet),
        Err(AddressError::UnsupportedBase58Version)
    );
}

/// The addresses that BIP350 gives as right, with their scripts, and the anchor of BIP433: of all these shapes, the versions
/// from 2 on are written by nobody else in these tests.
#[test]
fn passing_the_right_addresses_of_bip350_give_their_scripts() {
    let cases = [
        (
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
            "0014751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        (
            "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
            "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
        ),
        (
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
            "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
        ),
        ("BC1SW50QGDZ25J", "6002751e"),
        (
            "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
            "5210751e76e8199196d454941c45d1b3a323",
        ),
        (
            "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
            "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        ),
        (
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
            "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        ),
        ("bc1pfeessrawgf", "51024e73"),
    ];
    for (address, script_hex) in cases {
        let prefixes = AddressPrefixes::of_address(address).unwrap();
        let destination = decode_destination(address, &prefixes).unwrap();
        let script = destination.script_pubkey();
        assert_eq!(hex(&script), script_hex, "{address}");
        assert_eq!(
            Destination::of_script(&script).as_ref(),
            Some(&destination),
            "{address}"
        );
        let written = encode_destination(&destination, &prefixes);
        assert_eq!(written, address.to_lowercase());
    }
}

/// The addresses that BIP350 gives as wrong. The checksum of the other version is the one that matters
/// most: Bech32 lets some lengthened addresses through, which is why version 1 has a checksum of its own.
#[test]
fn breaking_the_wrong_addresses_of_bip350_are_refused_for_their_reason() {
    let program = |program_bytes| AddressError::ProgramSize { program_bytes };
    let cases = [
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
            AddressError::Version1NeedsBech32m,
        ),
        (
            "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
            AddressError::Version1NeedsBech32m,
        ),
        (
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
            AddressError::Version0NeedsBech32,
        ),
        (
            "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
            AddressError::Bech32(Bech32Error::InvalidBase32Character),
        ),
        (
            "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
            AddressError::InvalidWitnessVersion,
        ),
        ("bc1pw5dgrnzv", program(1)),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
            program(41),
        ),
        (
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
            AddressError::InvalidPadding,
        ),
        ("bc1gmk9yu", AddressError::EmptyBech32Data),
    ];
    for (address, refusal) in cases {
        assert_eq!(
            decode_destination(address, &AddressPrefixes::MAINNET),
            Err(refusal),
            "{address}"
        );
    }
}

#[test]
fn breaking_a_bech32_text_of_an_impossible_length_is_refused_before_its_checksum() {
    let refusal_of = |text: &str| decode_destination(text, &AddressPrefixes::MAINNET);
    let ninety_one_characters = format!("bc1{}", "q".repeat(88));

    assert_eq!(
        refusal_of(&ninety_one_characters),
        Err(AddressError::Bech32(Bech32Error::TooLong))
    );
    for without_room_for_the_checksum in ["bc1", "bc1qqqqq"] {
        assert_eq!(
            refusal_of(without_room_for_the_checksum),
            Err(AddressError::Bech32(Bech32Error::InvalidSeparatorPosition))
        );
    }
}

/// The longest text that BIP173 allows is read to its checksum.
#[test]
fn neutral_a_bech32_text_of_the_greatest_length_is_judged_by_its_checksum() {
    let ninety_characters = format!("bc1{}", "q".repeat(87));
    assert_eq!(
        decode_destination(&ninety_characters, &AddressPrefixes::MAINNET),
        Err(AddressError::Bech32(Bech32Error::InvalidChecksum))
    );
}

/// The bits that fill the last symbol must be zeros. Both addresses are of BIP173 and BIP350.
#[test]
fn breaking_an_address_whose_last_symbol_is_filled_with_ones_is_refused() {
    for address in [
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
        "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
    ] {
        assert_eq!(
            decode_destination(address, &AddressPrefixes::TEST_CHAINS),
            Err(AddressError::InvalidPadding),
            "{address}"
        );
    }
}

/// The prefix and the checksum are right, the hash is not one.
#[test]
fn breaking_a_base58_address_around_a_hash_of_another_length_is_refused() {
    for hash_bytes in [0, 19] {
        let payload = [vec![0], vec![5; hash_bytes]].concat();
        let address = bitcoin::base58::encode_check(&payload);
        assert_eq!(
            decode_destination(&address, &AddressPrefixes::MAINNET),
            Err(AddressError::Base58HashLength)
        );
    }
}

/// A version byte of another chain, whatever the length of the hash after it.
#[test]
fn breaking_a_base58_address_of_another_chain_is_refused_for_its_version() {
    for hash_bytes in [19, 20] {
        let payload = [vec![0x6f], vec![5; hash_bytes]].concat();
        let address = bitcoin::base58::encode_check(&payload);
        assert_eq!(
            decode_destination(&address, &AddressPrefixes::MAINNET),
            Err(AddressError::UnsupportedBase58Version)
        );
    }
}

/// The limit is on the bytes, those of the leading ones included: at the limit, then one past it.
#[test]
fn breaking_a_base58_text_longer_than_asked_is_not_decoded() {
    let eight_bytes = bitcoin::base58::encode(&[0xff; 8]);
    let three_zeros_and_five_bytes = bitcoin::base58::encode(&[0, 0, 0, 1, 2, 3, 4, 5]);
    let zeros_alone = "1".repeat(8);

    for text in [&eight_bytes, &three_zeros_and_five_bytes, &zeros_alone] {
        let decoded = decode_base58(text, 8);
        assert_eq!(decoded, bitcoin::base58::decode(text).ok(), "{text}");
        assert_eq!(decode_base58(text, 7), None, "{text}");
    }
}

/// What a wallet shows of a destination of witness; an older one has neither version nor program.
#[test]
fn derived_a_destination_of_witness_tells_its_version_and_its_program() {
    let to_come = Destination::of_witness(16, vec![7; 40]).unwrap();
    let Destination::WitnessUnknown(future) = &to_come else {
        panic!("{to_come:?}");
    };
    assert_eq!((future.version(), future.program()), (16, &[7; 40][..]));

    let expected = [
        (Destination::PublicKeyHash([1; 20]), None),
        (Destination::ScriptHash([2; 20]), None),
        (
            Destination::WitnessV0KeyHash([3; 20]),
            Some((0, vec![3; 20])),
        ),
        (
            Destination::WitnessV0ScriptHash([4; 32]),
            Some((0, vec![4; 32])),
        ),
        (
            Destination::WitnessV1Taproot([5; 32]),
            Some((1, vec![5; 32])),
        ),
        (Destination::Anchor, Some((1, vec![0x4e, 0x73]))),
        (to_come, Some((16, vec![7; 40]))),
    ];
    for (destination, witness) in expected {
        assert_eq!(destination.witness(), witness, "{destination:?}");
    }
}

/// A version that does not exist would give a script anyone can spend, a program too long one that
/// burns the coins: neither is a destination.
#[test]
fn breaking_an_impossible_witness_program_is_no_destination() {
    let of_witness = |version, size_bytes| Destination::of_witness(version, vec![7; size_bytes]);

    for version in [17, 31, 32, 255] {
        assert_eq!(
            of_witness(version, 32),
            Err(AddressError::InvalidWitnessVersion)
        );
    }
    for program_bytes in [0, 1, 41, 255, 256, 300] {
        for version in [1, 16] {
            let refusal = of_witness(version, program_bytes);
            assert_eq!(refusal, Err(AddressError::ProgramSize { program_bytes }));
        }
    }
    for program_bytes in [0, 2, 19, 21, 31, 33, 40] {
        let refusal = of_witness(0, program_bytes);
        assert_eq!(
            refusal,
            Err(AddressError::Version0ProgramSize { program_bytes })
        );
    }
}

/// One program, one destination: the known ones are never told as future ones.
#[test]
fn neutral_a_known_program_is_given_as_what_it_is() {
    let of_witness = |version, program: &[u8]| Destination::of_witness(version, program.to_vec());

    assert_eq!(
        of_witness(0, &[1; 20]),
        Ok(Destination::WitnessV0KeyHash([1; 20]))
    );
    assert_eq!(
        of_witness(0, &[2; 32]),
        Ok(Destination::WitnessV0ScriptHash([2; 32]))
    );
    assert_eq!(
        of_witness(1, &[3; 32]),
        Ok(Destination::WitnessV1Taproot([3; 32]))
    );
    assert_eq!(of_witness(1, &[0x4e, 0x73]), Ok(Destination::Anchor));
}

/// Whatever destination can be made, its script and its address lead back to it.
#[test]
fn inverse_every_witness_program_there_can_be_reads_back() {
    let mainnet = AddressPrefixes::MAINNET;
    let mut destination_count = 0;
    for version in 0..=u8::MAX {
        for size_bytes in 0..=60 {
            let Ok(destination) = Destination::of_witness(version, vec![7; size_bytes]) else {
                continue;
            };
            let address = encode_destination(&destination, &mainnet);
            let script = destination.script_pubkey();
            assert_eq!(script.len(), 2 + size_bytes);
            assert_eq!(Destination::of_script(&script).as_ref(), Some(&destination));
            assert_eq!(decode_destination(&address, &mainnet), Ok(destination));
            destination_count += 1;
        }
    }
    assert_eq!(destination_count, 2 + 16 * 39);
}

#[test]
fn neutral_a_script_no_address_stands_for_has_no_destination() {
    let op_return = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    assert_eq!(Destination::of_script(&op_return), None);
    assert_eq!(Destination::of_script(&[]), None);
    let bare_push = [0x00, 0x01, 0x07];
    assert_eq!(Destination::of_script(&bare_push), None);
}

/// A script that has the length and the hash of a payment is none when one of its other bytes is off.
#[test]
fn breaking_a_payment_script_with_one_byte_off_has_no_destination() {
    const BYTES_AROUND_A_KEY_HASH: [usize; 5] = [0, 1, 2, 23, 24];
    const BYTES_AROUND_A_SCRIPT_HASH: [usize; 3] = [0, 1, 22];
    const VERSION_AND_LENGTH: [usize; 2] = [0, 1];
    // Just under OP_1, and just past OP_16.
    const OPCODES_THAT_NUMBER_NOTHING: [u8; 2] = [0x50, 0x61];
    let payments = [
        (
            Destination::PublicKeyHash([0x11; 20]),
            &BYTES_AROUND_A_KEY_HASH[..],
        ),
        (
            Destination::ScriptHash([0x22; 20]),
            &BYTES_AROUND_A_SCRIPT_HASH,
        ),
        (
            Destination::WitnessV0KeyHash([0x33; 20]),
            &VERSION_AND_LENGTH,
        ),
        (
            Destination::WitnessV1Taproot([0x55; 32]),
            &VERSION_AND_LENGTH,
        ),
    ];
    for (payment, bytes_around) in payments {
        let script = payment.script_pubkey();
        for position in bytes_around {
            for opcode in OPCODES_THAT_NUMBER_NOTHING {
                let mut altered = script.clone();
                altered[*position] = opcode;
                assert_eq!(
                    Destination::of_script(&altered),
                    None,
                    "{payment:?}, byte {position}"
                );
            }
        }
    }
}

fn every_shape() -> Vec<Destination> {
    vec![
        Destination::PublicKeyHash([0x11; 20]),
        Destination::ScriptHash([0x22; 20]),
        Destination::WitnessV0KeyHash([0x33; 20]),
        Destination::WitnessV0ScriptHash([0x44; 32]),
        Destination::WitnessV1Taproot([0x55; 32]),
        Destination::Anchor,
        Destination::of_witness(16, vec![0x66; 40]).unwrap(),
    ]
}

#[test]
fn inverse_every_destination_round_trips_through_its_address_and_its_script() {
    for prefixes in [
        AddressPrefixes::MAINNET,
        AddressPrefixes::TEST_CHAINS,
        AddressPrefixes::REGTEST,
    ] {
        for destination in every_shape() {
            let address = encode_destination(&destination, &prefixes);
            assert_eq!(
                decode_destination(&address, &prefixes),
                Ok(destination.clone()),
                "{address}"
            );
            let script = destination.script_pubkey();
            assert_eq!(Destination::of_script(&script), Some(destination.clone()));
        }
    }
}

fn reference_address(destination: &Destination) -> String {
    let script = bitcoin::ScriptBuf::from_bytes(destination.script_pubkey());
    bitcoin::Address::from_script(&script, bitcoin::Network::Bitcoin)
        .unwrap()
        .to_string()
}

proptest! {
    #[test]
    fn derived_our_addresses_are_rust_bitcoins_for_every_shape(
        hash in any::<[u8; 20]>(),
        key in any::<[u8; 32]>(),
    ) {
        let destinations = [
            Destination::PublicKeyHash(hash),
            Destination::ScriptHash(hash),
            Destination::WitnessV0KeyHash(hash),
            Destination::WitnessV0ScriptHash(key),
            Destination::WitnessV1Taproot(key),
        ];
        for destination in destinations {
            let ours = encode_destination(&destination, &AddressPrefixes::MAINNET);
            prop_assert_eq!(&ours, &reference_address(&destination));
            let parsed = bitcoin::Address::from_str(&ours)
                .unwrap()
                .require_network(bitcoin::Network::Bitcoin)
                .unwrap();
            prop_assert_eq!(parsed.script_pubkey().to_bytes(), destination.script_pubkey());
        }
    }
}

/// Each of the six spaces, and them alone: a space of another alphabet is no digit.
#[test]
fn neutral_only_the_six_spaces_of_nodes_are_skipped_around_base58() {
    let mainnet = AddressPrefixes::MAINNET;
    let destination = Destination::ScriptHash([9; 20]);
    let address = encode_destination(&destination, &mainnet);

    for space in SPACES_AROUND_BASE58 {
        let text = format!("{space}{space}{address}{space}");
        assert_eq!(
            decode_destination(&text, &mainnet),
            Ok(destination.clone()),
            "{space:?}"
        );
    }
    for other in ['\u{a0}', '\u{2003}', '\u{85}', '\0'] {
        let text = format!("{address}{other}");
        let refusal = decode_destination(&text, &mainnet);
        assert_eq!(refusal, Err(AddressError::NotBase58), "{other:?}");
    }
}

/// A Bech32 address with a space before it, after it or inside it is refused.
#[test]
fn breaking_a_space_around_or_inside_a_bech32_address_is_refused() {
    let mainnet = AddressPrefixes::MAINNET;
    let invalid_character = AddressError::Bech32(Bech32Error::InvalidCharacterOrMixedCase);
    let cut = format!("{} {}", &BIP173_EXAMPLE[..9], &BIP173_EXAMPLE[9..]);

    for space in SPACES_AROUND_BASE58 {
        let before = decode_destination(&format!("{space}{BIP173_EXAMPLE}"), &mainnet);
        let after = decode_destination(&format!("{BIP173_EXAMPLE}{space}"), &mainnet);
        assert_eq!(before, Err(AddressError::NotBase58), "{space:?}");
        assert_eq!(after, Err(invalid_character.clone()), "{space:?}");
    }
    assert_eq!(decode_destination(&cut, &mainnet), Err(invalid_character));
}

/// Spaces around a Base58 address are skipped, as nodes do; one inside is no digit, and a
/// Bech32 address takes none.
#[test]
fn inverse_spaces_around_a_base58_address_are_skipped_and_no_other() {
    let mainnet = AddressPrefixes::MAINNET;
    let destination = Destination::PublicKeyHash([3; 20]);
    let address = encode_destination(&destination, &mainnet);

    let read = |text: &str| decode_destination(text, &mainnet);

    assert_eq!(read(&format!(" \t{address}\r\n")), Ok(destination));
    assert_eq!(read(" "), Err(AddressError::Base58ChecksumOrLength));
    let cut = format!("{} {}", &address[..5], &address[5..]);
    assert_eq!(read(&cut), Err(AddressError::NotBase58));
    assert_eq!(
        read(&format!(" {BIP173_EXAMPLE}")),
        Err(AddressError::NotBase58)
    );
}
