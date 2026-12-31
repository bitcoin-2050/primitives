// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A private key written and read in Base58 in a room that its owner wipes: the same as without a room, whatever the room held.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_primitives::address::{
    decode_base58_check, decode_base58_check_in, encode_base58_check_bytes, encode_base58_check_in,
};

/// The bytes of an extended private key, its version among them: the longest secret that is written so.
const EXTENDED_KEY_BYTES: usize = 78;

fn extended_key() -> [u8; EXTENDED_KEY_BYTES] {
    let mut key = [0; EXTENDED_KEY_BYTES];
    for (byte, value) in key.iter_mut().zip(0x80..) {
        *byte = value;
    }
    key
}

#[test]
fn passing_a_room_gives_what_the_other_functions_give() {
    let mut room = Vec::new();
    for length in [0, 1, 20, 34, EXTENDED_KEY_BYTES] {
        for first_zeros in [0, 1, 3] {
            let mut bytes = vec![0; first_zeros];
            bytes.extend_from_slice(extended_key().get(..length).unwrap());

            let text = encode_base58_check_in(&mut room, &bytes);

            assert_eq!(text, encode_base58_check_bytes(&bytes));
            assert_eq!(text, bitcoin::base58::encode_check(&bytes));
        }
    }
}

/// A letter changed, a key longer than asked, a letter that Base58 does not have.
#[test]
fn breaking_a_text_that_is_no_key_gives_nothing() {
    let text = encode_base58_check_bytes(&extended_key());
    let changed = text.replacen(
        &text[50..51],
        if &text[50..51] == "z" { "y" } else { "z" },
        1,
    );
    let mut room = Vec::new();

    for wrong in [&changed, &format!("{text}0"), ""] {
        assert_eq!(
            decode_base58_check_in(&mut room, wrong, EXTENDED_KEY_BYTES),
            None
        );
    }
    let too_short = decode_base58_check_in(&mut room, &text, EXTENDED_KEY_BYTES - 1);
    assert_eq!(too_short, None);
}

#[test]
fn neutral_what_the_room_held_before_changes_nothing() {
    let text = encode_base58_check_bytes(&[7; 34]);
    let mut room = vec![0xff; 200];

    decode_base58_check_in(&mut room, &text, EXTENDED_KEY_BYTES).unwrap();

    assert_eq!(room, [7; 34]);
    assert_eq!(decode_base58_check(&text, EXTENDED_KEY_BYTES), Some(room));
}

#[test]
fn inverse_a_key_written_in_a_room_is_read_back_from_it() {
    let mut room = Vec::new();
    for first_byte in [0, 1, 0xff] {
        let mut key = extended_key();
        key[0] = first_byte;

        let text = encode_base58_check_in(&mut room, &key);
        decode_base58_check_in(&mut room, &text, EXTENDED_KEY_BYTES).unwrap();

        assert_eq!(room, key);
    }
}
