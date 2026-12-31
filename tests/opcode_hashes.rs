// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-1 and RIPEMD-160: the vectors of their specifications, then another implementation's
//! digests.

use bitcoin::hashes::{Hash, ripemd160 as reference_ripemd160, sha1 as reference_sha1};
use bitcoin::hex::DisplayHex;
use bitcoin2050_primitives::{ripemd160, sha1};
use proptest::prelude::*;

/// Past the largest element a script holds (520 bytes), and every way a message can end.
const LONGEST_MESSAGE_BYTES: usize = 600;
const ONE_MILLION: usize = 1_000_000;
/// Far past it: around the edges of a page and of a 16-bit length, then a length of no
/// particular shape.
const LONG_MESSAGE_BYTES: [usize; 5] = [4_095, 4_096, 65_535, 65_536, 1_000_003];

fn assert_same_as_the_other_implementation(message: &[u8]) {
    let length = message.len();
    let expected_sha1 = reference_sha1::Hash::hash(message).to_byte_array();
    let expected_ripemd160 = reference_ripemd160::Hash::hash(message).to_byte_array();
    assert_eq!(sha1(message), expected_sha1, "{length} bytes");
    assert_eq!(ripemd160(message), expected_ripemd160, "{length} bytes");
}

/// The examples NIST publishes for FIPS 180-4, and the million letters of FIPS 180-2.
#[test]
fn passing_sha1_gives_the_digests_of_its_standard() {
    let two_blocks = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let million_letters = vec![b'a'; ONE_MILLION];
    let vectors: [(&[u8], &str); 4] = [
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (two_blocks, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"),
        (&million_letters, "34aa973cd4c4daa4f61eeb2bdbad27316534016f"),
    ];
    for (message, expected) in vectors {
        assert_eq!(sha1(message).to_lower_hex_string(), expected);
    }
}

/// The test values of the RIPEMD-160 paper, appendix B.
#[test]
fn passing_ripemd160_gives_the_digests_of_its_paper() {
    let million_letters = vec![b'a'; ONE_MILLION];
    let vectors: [(&[u8], &str); 6] = [
        (b"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        (b"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        (b"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        (
            b"message digest",
            "5d0689ef49d2fae572b881b123a85ffa21595f36",
        ),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        ),
        (&million_letters, "52783243c1697bdbe16d37f97f68f08325dc1528"),
    ];
    for (message, expected) in vectors {
        assert_eq!(ripemd160(message).to_lower_hex_string(), expected);
    }
}

/// The length closes the message: a zero more is another message, whatever the block it
/// falls in.
#[test]
fn breaking_one_more_zero_byte_changes_both_digests() {
    let zeros = [0; LONGEST_MESSAGE_BYTES + 1];
    for length in 0..LONGEST_MESSAGE_BYTES {
        assert_ne!(sha1(&zeros[..length]), sha1(&zeros[..=length]));
        assert_ne!(ripemd160(&zeros[..length]), ripemd160(&zeros[..=length]));
    }
}

#[test]
fn breaking_one_bit_changed_anywhere_changes_both_digests() {
    let message = [0x37; 130];
    let (sha1_before, ripemd160_before) = (sha1(&message), ripemd160(&message));
    for bit in 0..message.len() * 8 {
        let mut changed = message;
        changed[bit / 8] ^= 1 << (bit % 8);
        assert_ne!(sha1(&changed), sha1_before, "bit {bit}");
        assert_ne!(ripemd160(&changed), ripemd160_before, "bit {bit}");
    }
}

/// Where the message sits in memory changes nothing.
#[test]
fn neutral_the_place_of_the_message_in_memory_changes_no_digest() {
    let message = [0xa5; 130];
    for offset in 0..8 {
        let mut buffer = vec![0x3c; offset];
        buffer.extend_from_slice(&message);
        assert_eq!(sha1(&buffer[offset..]), sha1(&message));
        assert_eq!(ripemd160(&buffer[offset..]), ripemd160(&message));
    }
}

/// The two read a block's words in opposite byte orders: neither passes for the other.
#[test]
fn inverse_the_two_functions_never_agree() {
    for length in 0..LONGEST_MESSAGE_BYTES {
        let message = vec![0x11; length];
        assert_ne!(sha1(&message), ripemd160(&message));
    }
}

#[test]
fn derived_every_length_gives_the_digests_of_another_implementation() {
    let mut message = Vec::new();
    for length in 0..=LONGEST_MESSAGE_BYTES {
        assert_eq!(message.len(), length);
        assert_same_as_the_other_implementation(&message);
        message.push(length.to_le_bytes()[0] ^ 0x5b);
    }
}

/// Every bit clear, every bit set, only the highest set: what a carry or a sign would spoil.
#[test]
fn derived_extreme_contents_give_the_digests_of_another_implementation() {
    for length in 0..=LONGEST_MESSAGE_BYTES {
        for byte in [0x00, 0xff, 0x80] {
            assert_same_as_the_other_implementation(&vec![byte; length]);
        }
    }
}

#[test]
fn derived_long_messages_give_the_digests_of_another_implementation() {
    for length in LONG_MESSAGE_BYTES {
        assert_same_as_the_other_implementation(&vec![0x5a; length]);
    }
}

proptest! {
    #[test]
    fn derived_any_message_gives_the_digests_of_another_implementation(
        message in proptest::collection::vec(any::<u8>(), 0..LONGEST_MESSAGE_BYTES),
    ) {
        let expected_sha1 = reference_sha1::Hash::hash(&message).to_byte_array();
        let expected_ripemd160 = reference_ripemd160::Hash::hash(&message).to_byte_array();
        prop_assert_eq!(sha1(&message), expected_sha1);
        prop_assert_eq!(ripemd160(&message), expected_ripemd160);
    }
}
