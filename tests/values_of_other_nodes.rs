// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The values that nodes write in the code of their own tests: hashes read and shown, their order, and the trees of blocks whose last
//! transactions are repeated. Where they come from is in the `NOTICE` file at the root.

use bitcoin2050_primitives::{
    Hash256, MerkleProof, ParseHashError, Transaction, Txid, Wtxid, compute_merkle_root,
    compute_witness_merkle_root,
};

const HASH_BYTES: usize = 32;
/// Thirty-two bytes, and the same as a hash is shown: the last byte first, in letters of any case.
const FIRST: [u8; HASH_BYTES] = [
    0x9c, 0x52, 0x4a, 0xdb, 0xcf, 0x56, 0x11, 0x12, 0x2b, 0x29, 0x12, 0x5e, 0x5d, 0x35, 0xd2, 0xd2,
    0x22, 0x81, 0xaa, 0xb5, 0x33, 0xf0, 0x08, 0x32, 0xd5, 0x56, 0xb1, 0xf9, 0xea, 0xe5, 0x1d, 0x7d,
];
const FIRST_SHOWN: &str = "7D1DE5EAF9B156D53208F033B5AA8122D2d2355d5e12292b121156cfdb4a529c";
const SECOND: [u8; HASH_BYTES] = [
    0x70, 0x32, 0x1d, 0x7c, 0x47, 0xa5, 0x6b, 0x40, 0x26, 0x7e, 0x0a, 0xc3, 0xa6, 0x9c, 0xb6, 0xbf,
    0x13, 0x30, 0x47, 0xa3, 0x19, 0x2d, 0xda, 0x71, 0x49, 0x13, 0x72, 0xf0, 0xb4, 0xca, 0x81, 0xd7,
];
const EVERY_DIGIT: &str = "0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789ABCDEF";
const NO_DIGITS: &str =
    " !\"#$%&'()*+,-./:;<=>?@GHIJKLMNOPQRSTUVWXYZ[\\]^_`ghijklmnopqrstuvwxyz{|}~";
/// The sizes of blocks tried whole, then some of the larger ones.
const EVERY_SIZE_TO: usize = 16;
const LARGER_SIZES: [usize; 15] = [
    17, 31, 33, 100, 127, 128, 129, 255, 511, 1_000, 1_025, 2_048, 3_000, 4_000, 4_016,
];
const MOST_REPETITIONS: usize = 3;
const PROVED_TRANSACTIONS: usize = 16;

#[test]
fn inverse_every_known_hash_is_shown_last_byte_first_and_read_back() {
    let mut one = [0; HASH_BYTES];
    one[0] = 1;
    for bytes in [FIRST, SECOND, [0; HASH_BYTES], one, [0xff; HASH_BYTES]] {
        let hash = Hash256::from_bytes(bytes);
        let reversed: Vec<String> = bytes
            .iter()
            .rev()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(hash.to_string(), reversed.concat());
        assert_eq!(hash.to_string().parse(), Ok(hash));
        assert_eq!(hash.as_bytes(), &bytes);
    }
    assert_eq!(FIRST_SHOWN.parse(), Ok(Hash256::from_bytes(FIRST)));
    let read: Hash256 = EVERY_DIGIT.parse().unwrap();
    assert_eq!(read.to_string(), EVERY_DIGIT.to_lowercase());
}

#[test]
fn breaking_a_text_of_another_length_or_with_another_character_is_no_hash() {
    let one_more = format!("{EVERY_DIGIT}0");
    for text in ["", "0", &EVERY_DIGIT[..32], &EVERY_DIGIT[..63], &one_more] {
        let character_count = text.len();
        let refused = Err(ParseHashError::WrongLength { character_count });
        assert_eq!(text.parse::<Hash256>(), refused);
    }
    for character in NO_DIGITS.chars() {
        let text = format!("{}{character}", &EVERY_DIGIT[..63]);
        let refused = Err(ParseHashError::NotHexadecimal { position: 63 });
        assert_eq!(text.parse::<Hash256>(), refused, "{character}");
    }
    let prefixed = format!("0x{}", &EVERY_DIGIT[..62]);
    let refused = Err(ParseHashError::NotHexadecimal { position: 1 });
    assert_eq!(prefixed.parse::<Hash256>(), refused);
}

/// Hashes are ordered by their bytes, the first one before the others: not as the numbers that they show.
#[test]
fn derived_the_order_of_hashes_is_that_of_their_bytes() {
    let mut before = Hash256::ZERO;
    for bit in (0..8 * HASH_BYTES).rev() {
        let mut bytes = [0; HASH_BYTES];
        bytes[bit / 8] = 0x80 >> (bit % 8);
        let hash = Hash256::from_bytes(bytes);
        assert!(before < hash, "{bit}");
        before = hash;
    }
    let [first, second, last] = [FIRST, SECOND, [0xff; HASH_BYTES]].map(Hash256::from_bytes);
    assert!(Hash256::ZERO < second && second < first && first < last);
    let ends_with_one = format!("1{}", "0".repeat(63)).parse::<Hash256>().unwrap();
    let starts_with_one = format!("{}1", "0".repeat(63)).parse::<Hash256>().unwrap();
    assert!(ends_with_one < starts_with_one);
}

/// Transactions that differ by their lock time alone.
fn transactions(count: usize) -> Vec<Transaction> {
    let lock_times = 0..u32::try_from(count).unwrap();
    lock_times
        .map(|lock_time| Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs: Vec::new(),
            lock_time,
        })
        .collect()
}

fn txids(count: usize) -> Vec<Txid> {
    transactions(count).iter().map(Transaction::txid).collect()
}

/// The last transactions are repeated, as many as the lowest bit of their number says: the root stays, and the list is another
/// (CVE-2012-2459).
#[test]
fn breaking_transactions_repeated_at_the_end_keep_the_root_and_are_told() {
    let mut repeated_count = 0;
    for size in (0..=EVERY_SIZE_TO).chain(LARGER_SIZES) {
        let mut repeated = txids(size);
        let own = compute_merkle_root(&repeated);
        assert!(!own.is_mutated(), "{size}");
        assert_eq!(*own.root().as_hash() == Hash256::ZERO, size == 0);
        for _ in 0..MOST_REPETITIONS {
            let last_count = repeated.len() & repeated.len().wrapping_neg();
            if last_count >= repeated.len() {
                // Repeating the whole tree adds a level.
                break;
            }
            repeated.extend_from_within(repeated.len() - last_count..);
            let mutated = compute_merkle_root(&repeated);
            assert_eq!(mutated.root(), own.root(), "{size}");
            assert!(mutated.is_mutated(), "{size}");
            repeated_count += 1;
        }
    }
    assert_eq!(repeated_count, 45);

    let numbered = |numbers: &[u8]| -> Vec<Txid> {
        let hashes = numbers.iter().map(|number| {
            let mut bytes = [0; HASH_BYTES];
            bytes[0] = *number;
            Txid::from_hash(Hash256::from_bytes(bytes))
        });
        hashes.collect()
    };
    let six = compute_merkle_root(&numbered(&[1, 2, 3, 4, 5, 6]));
    let eight = compute_merkle_root(&numbered(&[1, 2, 3, 4, 5, 6, 5, 6]));
    assert_eq!((six.is_mutated(), eight.is_mutated()), (false, true));
    assert_eq!(six.root(), eight.root());
    assert!(compute_merkle_root(&numbered(&[1, 1, 3, 4])).is_mutated());
}

#[test]
fn passing_each_transaction_is_proved_by_the_branch_beside_it() {
    assert_eq!(MerkleProof::for_item(&[], 0), None);
    for size in (1..=EVERY_SIZE_TO).chain(LARGER_SIZES) {
        let txids = txids(size);
        let root = compute_merkle_root(&txids).root();
        let step = size.div_ceil(PROVED_TRANSACTIONS);
        for position in (0..size).step_by(step) {
            let proof = MerkleProof::for_item(&txids, position).unwrap();
            assert_eq!(
                proof.root_from(&txids[position]),
                root,
                "{position} of {size}"
            );
        }
    }
}

/// The two halves of a tree joined are the tree, and the tree of the witnesses counts the first transaction for zero.
#[test]
fn neutral_a_tree_is_the_same_made_by_halves_and_with_the_first_witness_left_out() {
    let four = txids(4);
    let halves = [&four[..2], &four[2..]].map(|half| compute_merkle_root(half).root());
    let joined = halves.map(|root| Txid::from_hash(*root.as_hash()));
    assert_eq!(
        compute_merkle_root(&joined).root(),
        compute_merkle_root(&four).root()
    );

    let wtxids: Vec<Wtxid> = transactions(3).iter().map(Transaction::wtxid).collect();
    let mut as_txids: Vec<Txid> = wtxids
        .iter()
        .map(|wtxid| Txid::from_hash(*wtxid.as_hash()))
        .collect();
    as_txids[0] = Txid::from_hash(Hash256::ZERO);
    let expected = *compute_merkle_root(&as_txids).root().as_hash();
    assert_eq!(*compute_witness_merkle_root(&wtxids).as_hash(), expected);
}
