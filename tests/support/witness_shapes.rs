// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A typical P2WPKH witness stack, used to give real-looking witnesses to the
//! transactions of the pre-segwit block 413 567.

use bitcoin2050_primitives::Witness;

/// A DER signature with its sighash byte: at most 72 bytes (BIP66), 71 in the common
/// case where the `r` value needs no padding byte.
const TYPICAL_SIGNATURE_SIZE_BYTES: usize = 71;

/// A compressed public key: one parity byte and the 32-byte x coordinate (SEC 1, section 2.3.3).
const COMPRESSED_PUBLIC_KEY_SIZE_BYTES: usize = 33;

/// Fill byte of the signature: `0x30`, the DER sequence tag that starts every signature.
const DER_SEQUENCE_TAG: u8 = 0x30;

/// Fill byte of the public key: `0x02`, the prefix of a compressed key with even y.
const COMPRESSED_EVEN_KEY_PREFIX: u8 = 0x02;

/// Signature then public key: the witness of a P2WPKH spend (BIP141).
pub(crate) fn p2wpkh_shaped_witness() -> Witness {
    Witness::from_items([
        vec![DER_SEQUENCE_TAG; TYPICAL_SIGNATURE_SIZE_BYTES],
        vec![COMPRESSED_EVEN_KEY_PREFIX; COMPRESSED_PUBLIC_KEY_SIZE_BYTES],
    ])
}
