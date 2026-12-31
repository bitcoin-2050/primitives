// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Address decoding on arbitrary text (`src/address.rs`):
//!
//! - it never panics, on any chain's prefixes;
//! - what decodes encodes back to the same text: lower-cased for Bech32 (BIP173 allows either
//!   case, never both), without the spaces a decoder skips around it for Base58;
//! - no other space is accepted: none inside an address, none around a Bech32 one;
//! - its output script maps back to the same destination;
//! - rust-bitcoin, the reference, gives the same output script for a main-chain address
//!   it accepts.

#![no_main]

use std::str::FromStr;

use bitcoin2050_primitives::address::{
    AddressPrefixes, Destination, SPACES_AROUND_BASE58, decode_destination, encode_destination,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return;
    };
    for prefixes in [
        AddressPrefixes::MAINNET,
        AddressPrefixes::TEST_CHAINS,
        AddressPrefixes::REGTEST,
    ] {
        let Ok(destination) = decode_destination(text, &prefixes) else {
            continue;
        };
        let encoded = encode_destination(&destination, &prefixes);
        let is_bech32 = destination.witness().is_some();
        let address = if is_bech32 {
            text
        } else {
            text.trim_matches(SPACES_AROUND_BASE58)
        };
        assert!(!address.contains(char::is_whitespace), "a space accepted");
        if is_bech32 {
            assert_eq!(encoded, address.to_ascii_lowercase(), "Bech32 round trip");
        } else {
            assert_eq!(encoded, address, "Base58 round trip");
        }
        let script = destination.script_pubkey();
        assert_eq!(Destination::of_script(&script), Some(destination.clone()));
        if prefixes == AddressPrefixes::MAINNET {
            check_against_reference(text, &script);
        }
    }
});

fn check_against_reference(text: &str, script: &[u8]) {
    let Ok(unchecked) = bitcoin::Address::from_str(text) else {
        return;
    };
    let Ok(reference) = unchecked.require_network(bitcoin::Network::Bitcoin) else {
        return;
    };
    assert_eq!(
        reference.script_pubkey().to_bytes(),
        script,
        "rust-bitcoin's script"
    );
}
