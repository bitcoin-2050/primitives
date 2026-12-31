// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Amounts as people write them, the proof that one item is under a root, and the chain an address is for.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::address::AddressPrefixes;
use bitcoin2050_primitives::{
    Hash256, MerkleProof, ParseAmountError, SerializedAmount, Txid, compute_merkle_root,
};

#[test]
fn passing_amounts_are_read_to_the_satoshi() {
    let cases = [
        ("0.015", 1_500_000),
        ("10", 1_000_000_000),
        ("0.00000001", 1),
        ("0", 0),
        ("007.5", 750_000_000),
        ("0.01500000 BTC", 1_500_000),
        ("21000000", 2_100_000_000_000_000),
        ("-0.5", -50_000_000),
        (".5", 50_000_000),
        ("5.", 500_000_000),
        // Once through a number that rounds, this one loses a satoshi.
        ("0.29", 29_000_000),
        ("92233720368.54775807", i64::MAX),
        ("-92233720368.54775808", i64::MIN),
    ];
    for (text, satoshis) in cases {
        assert_eq!(text.parse(), Ok(SerializedAmount(satoshis)), "{text}");
    }
}

#[test]
fn breaking_what_is_no_amount_is_refused_for_what_it_is() {
    let not_numbers = [
        "", ".", "-.", ". BTC", "1,5", " 1", "1 ", "1e3", "+1", "--1", "-", "1.2.3", "0x10",
        "1BTC", "1.-5", "\u{661}", "BTC", "NaN",
    ];
    for text in not_numbers {
        assert_eq!(
            text.parse::<SerializedAmount>(),
            Err(ParseAmountError::NotANumber),
            "{text:?}"
        );
    }
    for text in ["0.000000001", "1.000000000"] {
        assert_eq!(
            text.parse::<SerializedAmount>(),
            Err(ParseAmountError::SmallerThanASatoshi)
        );
    }
    for text in ["92233720368.54775808", "99999999999999999999999"] {
        assert_eq!(
            text.parse::<SerializedAmount>(),
            Err(ParseAmountError::TooLarge)
        );
    }
}

/// The form of a withdrawal: `-5` would add five coins to the account.
#[test]
fn breaking_a_payment_is_above_zero_and_below_all_the_coins() {
    for (text, refusal) in [
        ("-5", ParseAmountError::NothingToPay),
        ("-0.00000001", ParseAmountError::NothingToPay),
        ("0", ParseAmountError::NothingToPay),
        ("-0", ParseAmountError::NothingToPay),
        ("21000000.00000001", ParseAmountError::TooLarge),
        ("five", ParseAmountError::NotANumber),
        ("0.000000001", ParseAmountError::SmallerThanASatoshi),
    ] {
        assert_eq!(
            SerializedAmount::parse_payment(text),
            Err(refusal),
            "{text}"
        );
    }
    for (text, satoshis) in [("0.00000001", 1), ("21000000", 2_100_000_000_000_000)] {
        assert_eq!(
            SerializedAmount::parse_payment(text),
            Ok(SerializedAmount(satoshis)),
            "{text}"
        );
    }
}

#[test]
fn inverse_an_amount_shown_is_read_back() {
    let mut amounts = vec![0, 1, -1, i64::MAX, i64::MIN];
    for power in 0..63 {
        let amount = 1_i64 << power;
        amounts.extend([amount, amount - 1, -amount, amount ^ 0x5555]);
    }
    for satoshis in amounts {
        let amount = SerializedAmount(satoshis);
        assert_eq!(amount.to_string().parse(), Ok(amount));
        assert_eq!(amount.to_decimal().parse(), Ok(amount));
    }
}

#[test]
fn derived_each_refusal_of_an_amount_can_be_shown_to_a_customer() {
    let texts = ["1,5", "0.123456789", "99999999999999999999999", "-5"];
    let shown = texts.map(|text| {
        SerializedAmount::parse_payment(text)
            .unwrap_err()
            .to_string()
    });
    assert_eq!(
        shown,
        [
            "not an amount: write digits and a point, such as 0.015",
            "an amount has eight digits after the point at most",
            "an amount too large for a transaction",
            "a payment is above zero",
        ]
    );
}

fn items(count: u8) -> Vec<Txid> {
    (0..count)
        .map(|number| Txid::from_hash(Hash256::double_sha256(&[number])))
        .collect()
}

/// Every item of every small tree, odd levels included, has a proof that gives the root, and no other item has it.
#[test]
fn passing_every_item_proves_that_it_is_under_the_root() {
    for count in 1..=33 {
        let items = items(count);
        let root = compute_merkle_root(&items).root();
        let every_proof = MerkleProof::for_every_item(&items);
        assert_eq!(every_proof.len(), items.len());
        for position in 0..items.len() {
            let proof = MerkleProof::for_item(&items, position).unwrap();
            assert_eq!(proof, every_proof[position]);
            assert_eq!(
                proof.root_from(&items[position]),
                root,
                "{position} of {count}"
            );
            for (other, item) in items.iter().enumerate() {
                assert_eq!(proof.root_from(item) == root, other == position);
            }
        }
        assert_eq!(MerkleProof::for_item(&items, items.len()), None);
    }
    assert_eq!(MerkleProof::for_item(&[], 0), None);
    assert_eq!(MerkleProof::for_every_item(&[]), []);
}

#[test]
fn inverse_a_proof_sent_in_parts_is_the_same_proof() {
    let items = items(21);
    let proof = MerkleProof::for_item(&items, 20).unwrap();
    let received = MerkleProof::from_parts(proof.position(), proof.siblings().to_vec());
    assert_eq!(received, Some(proof));
}

/// A place beyond the tree would read as another place inside it: two proofs for one item.
#[test]
fn breaking_a_place_that_the_tree_does_not_have_makes_no_proof() {
    let sibling = Hash256::double_sha256(b"beside");
    assert!(MerkleProof::from_parts(1, vec![sibling]).is_some());
    assert_eq!(MerkleProof::from_parts(2, vec![sibling]), None);
    assert_eq!(MerkleProof::from_parts(1, Vec::new()), None);
    assert!(MerkleProof::from_parts(u32::MAX, vec![sibling; 32]).is_some());
    assert_eq!(MerkleProof::from_parts(0, vec![sibling; 33]), None);
}

/// A bit changed in any hash of a proof gives another root.
#[test]
fn breaking_a_changed_proof_gives_another_root() {
    let items = items(9);
    let root = compute_merkle_root(&items).root();
    let proof = MerkleProof::for_item(&items, 5).unwrap();
    for level in 0..proof.siblings().len() {
        let mut siblings = proof.siblings().to_vec();
        let mut bytes = *siblings[level].as_bytes();
        bytes[7] ^= 0x10;
        siblings[level] = Hash256::from_bytes(bytes);
        let changed = MerkleProof::from_parts(proof.position(), siblings).unwrap();
        assert_ne!(changed.root_from(&items[5]), root, "level {level}");
    }
}

#[test]
fn neutral_an_address_says_its_chain() {
    let cases = [
        (
            "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
            Some(AddressPrefixes::MAINNET),
        ),
        (
            "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ",
            Some(AddressPrefixes::MAINNET),
        ),
        (
            "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2",
            Some(AddressPrefixes::MAINNET),
        ),
        (
            "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
            Some(AddressPrefixes::TEST_CHAINS),
        ),
        (
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            Some(AddressPrefixes::TEST_CHAINS),
        ),
        (
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            Some(AddressPrefixes::REGTEST),
        ),
        ("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdd", None),
        ("", None),
    ];
    for (address, prefixes) in cases {
        assert_eq!(AddressPrefixes::of_address(address), prefixes, "{address}");
    }
}
