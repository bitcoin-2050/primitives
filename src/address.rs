// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Bitcoin addresses: `Base58Check` for P2PKH and P2SH, Bech32 (BIP173) for witness
//! version 0 and Bech32m (BIP350) for the later versions; the output script each pays to,
//! and the destination an output script pays to.
//!
//! Written from the BIPs. An address is untrusted text: lengths are bounded before anything is
//! decoded, and every refusal is a typed error.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::hash::Hash256;
use crate::reader::bytes_word;

/// The Base58 alphabet, Satoshi's.
const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/// The longest Base58 text nodes decode before checking a checksum: more is refused at once.
pub(crate) const MAX_BASE58_BYTES: usize = 100;
/// Bytes of a `Base58Check` checksum.
pub(crate) const BASE58_CHECKSUM_BYTES: usize = 4;
/// The payload of a P2PKH or P2SH address: a version byte and a 20-byte hash.
const BASE58_ADDRESS_PAYLOAD_BYTES: usize = 21;
/// The Bech32 alphabet (BIP173).
pub const BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// The generator of the Bech32 checksum (BIP173, `bech32_polymod`).
const BECH32_GENERATORS: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];
/// The constant a Bech32 checksum leaves (BIP173).
pub const BECH32_CONSTANT: u32 = 1;
/// The constant a Bech32m checksum leaves (BIP350).
pub const BECH32M_CONSTANT: u32 = 0x2bc8_30a3;
/// The longest Bech32 string (BIP173).
pub const MAX_BECH32_LENGTH: usize = 90;
/// Symbols of a Bech32 checksum.
pub const BECH32_CHECKSUM_SYMBOLS: usize = 6;
/// The longest witness program (BIP141, `BECH32_WITNESS_PROG_MAX_LEN`).
const MAX_WITNESS_PROGRAM_BYTES: usize = 40;
/// The shortest witness program (BIP141).
const MIN_WITNESS_PROGRAM_BYTES: usize = 2;
/// The highest witness version (BIP141).
const MAX_WITNESS_VERSION: u8 = 16;
/// The anchor's witness program (`PayToAnchor`).
const ANCHOR_PROGRAM: [u8; 2] = [0x4e, 0x73];
/// Bits of a byte, and of a Bech32 symbol.
const BITS_PER_BYTE: u32 = 8;
const BITS_PER_SYMBOL: u32 = 5;
/// The opcodes of the standard output scripts (`src/script/script.h`).
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_DUP: u8 = 0x76;
const OP_HASH160: u8 = 0xa9;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_CHECKSIG: u8 = 0xac;
/// A push of 20 bytes.
const PUSH_20: u8 = 0x14;
/// The bytes of a P2PKH script (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`).
const P2PKH_SCRIPT_BYTES: usize = 25;
/// The bytes of a P2SH script (`OP_HASH160 <20> OP_EQUAL`).
const P2SH_SCRIPT_BYTES: usize = 23;

/// What an address pays to. A bare public key is not here: it has no address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// P2PKH.
    PublicKeyHash([u8; 20]),
    /// P2SH.
    ScriptHash([u8; 20]),
    /// P2WPKH.
    WitnessV0KeyHash([u8; 20]),
    /// P2WSH.
    WitnessV0ScriptHash([u8; 32]),
    /// P2TR.
    WitnessV1Taproot([u8; 32]),
    /// P2A, the anchor.
    Anchor,
    /// A witness program that no rule reads yet. Made by [`Destination::of_witness`] alone.
    WitnessUnknown(FutureWitnessProgram),
}

/// A witness program that no rule reads yet: of version 1 to 16, of 2 to 40 bytes, and none of the
/// known ones. It exists only when valid, for coins paid to an impossible one would be lost, or anyone's.
///
/// ```compile_fail,E0451
/// use bitcoin2050_primitives::address::FutureWitnessProgram;
///
/// let of_no_version = FutureWitnessProgram { version: 17, program: vec![7; 32] };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FutureWitnessProgram {
    version: u8,
    program: Vec<u8>,
}

impl FutureWitnessProgram {
    /// Its version, 1 to 16.
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Its bytes, 2 to 40 of them.
    #[must_use]
    pub fn program(&self) -> &[u8] {
        &self.program
    }
}

/// The prefixes a chain's addresses carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressPrefixes {
    /// The version byte of a P2PKH address.
    pub public_key_hash: u8,
    /// The version byte of a P2SH address.
    pub script_hash: u8,
    /// The human-readable part of a segwit address.
    pub human_readable_part: &'static str,
}

impl AddressPrefixes {
    /// The main chain's: `1…`, `3…`, `bc1…`.
    pub const MAINNET: AddressPrefixes = AddressPrefixes {
        public_key_hash: 0,
        script_hash: 5,
        human_readable_part: "bc",
    };
    /// Testnet4's and signet's: `m…` or `n…`, `2…`, `tb1…`.
    pub const TEST_CHAINS: AddressPrefixes = AddressPrefixes {
        public_key_hash: 111,
        script_hash: 196,
        human_readable_part: "tb",
    };
    /// Regtest's: the test chains' Base58 bytes, `bcrt1…`.
    pub const REGTEST: AddressPrefixes = AddressPrefixes {
        public_key_hash: 111,
        script_hash: 196,
        human_readable_part: "bcrt",
    };

    /// The prefixes of the chain that `address` is for; `None` when it is an address of none.
    ///
    /// Regtest has the Base58 prefixes of the test chains: such an address is said to be of [`Self::TEST_CHAINS`].
    #[must_use]
    pub fn of_address(address: &str) -> Option<AddressPrefixes> {
        let known = [Self::MAINNET, Self::TEST_CHAINS, Self::REGTEST];
        known
            .into_iter()
            .find(|prefixes| decode_destination(address, prefixes).is_ok())
    }
}

impl Destination {
    /// The output script paying to it.
    #[must_use]
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            Destination::PublicKeyHash(hash) => {
                let mut script = vec![OP_DUP, OP_HASH160, PUSH_20];
                script.extend_from_slice(hash);
                script.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIG]);
                script
            }
            Destination::ScriptHash(hash) => {
                let mut script = vec![OP_HASH160, PUSH_20];
                script.extend_from_slice(hash);
                script.push(OP_EQUAL);
                script
            }
            Destination::WitnessV0KeyHash(hash) => witness_script(0, hash),
            Destination::WitnessV0ScriptHash(hash) => witness_script(0, hash),
            Destination::WitnessV1Taproot(key) => witness_script(1, key),
            Destination::Anchor => witness_script(1, &ANCHOR_PROGRAM),
            Destination::WitnessUnknown(future) => witness_script(future.version, &future.program),
        }
    }

    /// Its witness version and program, for a witness destination.
    #[must_use]
    pub fn witness(&self) -> Option<(u8, Vec<u8>)> {
        match self {
            Destination::PublicKeyHash(_) | Destination::ScriptHash(_) => None,
            Destination::WitnessV0KeyHash(hash) => Some((0, hash.to_vec())),
            Destination::WitnessV0ScriptHash(hash) => Some((0, hash.to_vec())),
            Destination::WitnessV1Taproot(key) => Some((1, key.to_vec())),
            Destination::Anchor => Some((1, ANCHOR_PROGRAM.to_vec())),
            Destination::WitnessUnknown(future) => Some((future.version, future.program.clone())),
        }
    }

    /// The destination an output script pays to, `None` for a
    /// script no address stands for (bare multisig, `OP_RETURN`, anything else).
    #[must_use]
    pub fn of_script(script: &[u8]) -> Option<Destination> {
        if let Some(hash) = p2pkh_hash(script) {
            return Some(Destination::PublicKeyHash(hash));
        }
        if let Some(hash) = p2sh_hash(script) {
            return Some(Destination::ScriptHash(hash));
        }
        let (version, program) = witness_program_of(script)?;
        Destination::of_witness(version, program.to_vec()).ok()
    }

    /// The destination of a witness program: P2WPKH, P2WSH, P2TR or the anchor when it is one of
    /// them, a future one otherwise.
    ///
    /// # Errors
    ///
    /// [`AddressError::Version0ProgramSize`], [`AddressError::InvalidWitnessVersion`] or
    /// [`AddressError::ProgramSize`]: no output can pay it, so no script is made of it.
    pub fn of_witness(version: u8, program: Vec<u8>) -> Result<Destination, AddressError> {
        if version == 0 {
            return version_0_destination(&program);
        }
        if version > MAX_WITNESS_VERSION {
            return Err(AddressError::InvalidWitnessVersion);
        }
        if !(MIN_WITNESS_PROGRAM_BYTES..=MAX_WITNESS_PROGRAM_BYTES).contains(&program.len()) {
            return Err(AddressError::ProgramSize {
                program_bytes: program.len(),
            });
        }
        if version == 1
            && let Ok(key) = <[u8; 32]>::try_from(program.as_slice())
        {
            return Ok(Destination::WitnessV1Taproot(key));
        }
        if version == 1 && program == ANCHOR_PROGRAM {
            return Ok(Destination::Anchor);
        }
        let future = FutureWitnessProgram { version, program };
        Ok(Destination::WitnessUnknown(future))
    }
}

/// Version 0 has two programs only: a key hash of 20 bytes and a script hash of 32.
fn version_0_destination(program: &[u8]) -> Result<Destination, AddressError> {
    if let Ok(hash) = <[u8; 20]>::try_from(program) {
        return Ok(Destination::WitnessV0KeyHash(hash));
    }
    if let Ok(hash) = <[u8; 32]>::try_from(program) {
        return Ok(Destination::WitnessV0ScriptHash(hash));
    }
    Err(AddressError::Version0ProgramSize {
        program_bytes: program.len(),
    })
}

fn p2pkh_hash(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() != P2PKH_SCRIPT_BYTES {
        return None;
    }
    let (head, rest) = script.split_at_checked(3)?;
    let (hash, tail) = rest.split_at_checked(20)?;
    let is_p2pkh = head == [OP_DUP, OP_HASH160, PUSH_20] && tail == [OP_EQUALVERIFY, OP_CHECKSIG];
    if !is_p2pkh {
        return None;
    }
    <[u8; 20]>::try_from(hash).ok()
}

fn p2sh_hash(script: &[u8]) -> Option<[u8; 20]> {
    if script.len() != P2SH_SCRIPT_BYTES {
        return None;
    }
    let (head, rest) = script.split_at_checked(2)?;
    let (hash, tail) = rest.split_at_checked(20)?;
    if head != [OP_HASH160, PUSH_20] || tail != [OP_EQUAL] {
        return None;
    }
    <[u8; 20]>::try_from(hash).ok()
}

/// `OP_n <program>` with a program of 2 to 40 bytes.
fn witness_program_of(script: &[u8]) -> Option<(u8, &[u8])> {
    let (version_opcode, rest) = script.split_first()?;
    let (push_length, program) = rest.split_first()?;
    let version = match *version_opcode {
        OP_0 => 0,
        opcode if (OP_1..=OP_1 + MAX_WITNESS_VERSION - 1).contains(&opcode) => opcode - OP_1 + 1,
        _ => return None,
    };
    let is_program = usize::from(*push_length) == program.len()
        && (MIN_WITNESS_PROGRAM_BYTES..=MAX_WITNESS_PROGRAM_BYTES).contains(&program.len());
    if !is_program {
        return None;
    }
    Some((version, program))
}

/// `OP_n <program>`.
fn witness_script(version: u8, program: &[u8]) -> Vec<u8> {
    let version_opcode = if version == 0 {
        OP_0
    } else {
        (OP_1 - 1).saturating_add(version)
    };
    let mut script = vec![version_opcode, u8::try_from(program.len()).unwrap_or(0)];
    script.extend_from_slice(program);
    script
}

/// The address of `destination` with `prefixes`.
#[must_use]
pub fn encode_destination(destination: &Destination, prefixes: &AddressPrefixes) -> String {
    match destination {
        Destination::PublicKeyHash(hash) => encode_base58_check(prefixes.public_key_hash, hash),
        Destination::ScriptHash(hash) => encode_base58_check(prefixes.script_hash, hash),
        Destination::WitnessV0KeyHash(_)
        | Destination::WitnessV0ScriptHash(_)
        | Destination::WitnessV1Taproot(_)
        | Destination::Anchor
        | Destination::WitnessUnknown(_) => {
            let (version, program) = destination.witness().unwrap_or_default();
            encode_segwit(prefixes.human_readable_part, version, &program)
        }
    }
}

fn encode_base58_check(prefix: u8, payload: &[u8]) -> String {
    let mut bytes = vec![prefix];
    bytes.extend_from_slice(payload);
    encode_base58_check_bytes(&bytes)
}

/// `Base58Check`: `bytes` and the first four bytes of their double SHA-256, in Base58
/// (extended keys and private keys use it too: [`encode_base58_check_in`]).
#[must_use]
pub fn encode_base58_check_bytes(bytes: &[u8]) -> String {
    encode_base58_check_in(&mut Vec::new(), bytes)
}

/// [`encode_base58_check_bytes`], which leaves in `room` alone the bytes that it worked on: whoever encodes a private key wipes that room, and the text.
#[must_use]
pub fn encode_base58_check_in(room: &mut Vec<u8>, bytes: &[u8]) -> String {
    let checked_length = bytes.len().saturating_add(BASE58_CHECKSUM_BYTES);
    // All that it needs at once: a room that grows leaves what it held where it was.
    room.clear();
    room.reserve_exact(checked_length.saturating_add(most_base58_digits(checked_length)));
    room.extend_from_slice(bytes);
    let checksum = Hash256::double_sha256(bytes);
    room.extend_from_slice(
        checksum
            .as_bytes()
            .get(..BASE58_CHECKSUM_BYTES)
            .unwrap_or_default(),
    );
    text_in_base58(room, checked_length)
}

/// `bytes` in Base58, without a checksum: each leading zero byte is a `1`.
#[must_use]
pub fn encode_base58(bytes: &[u8]) -> String {
    text_in_base58(&mut bytes.to_vec(), bytes.len())
}

/// The most digits that `byte_count` bytes take: log(256) / log(58), rounded up.
fn most_base58_digits(byte_count: usize) -> usize {
    byte_count.saturating_mul(138) / 100 + 1
}

/// The first `byte_count` bytes of `room` in Base58. Its digits are worked out after them, the lowest first.
fn text_in_base58(room: &mut Vec<u8>, byte_count: usize) -> String {
    room.reserve_exact(most_base58_digits(byte_count));
    let mut leading_zeros = 0_usize;
    let mut is_leading = true;
    for position in 0..byte_count {
        let byte = room.get(position).copied().unwrap_or_default();
        is_leading &= byte == 0;
        leading_zeros += usize::from(is_leading);
        let mut carry = u32::from(byte);
        for digit in room.get_mut(byte_count..).unwrap_or_default() {
            carry += u32::from(*digit) << BITS_PER_BYTE;
            *digit = u8::try_from(carry % 58).unwrap_or(0);
            carry /= 58;
        }
        while carry > 0 {
            room.push(u8::try_from(carry % 58).unwrap_or(0));
            carry /= 58;
        }
    }
    let digits = room.get(byte_count..).unwrap_or_default();
    let mut text = String::with_capacity(leading_zeros.saturating_add(digits.len()));
    for _ in 0..leading_zeros {
        text.push('1');
    }
    for digit in digits.iter().rev() {
        let character = BASE58_ALPHABET
            .get(usize::from(*digit))
            .copied()
            .unwrap_or(b'1');
        text.push(char::from(character));
    }
    text
}

/// The spaces skipped around a Base58 text, as nodes skip them: those of the C locale, and no other.
pub const SPACES_AROUND_BASE58: [char; 6] = [' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];

/// The bytes of a Base58 text, at most `max_bytes` of them, [`SPACES_AROUND_BASE58`] skipped; `None` for a character outside the alphabet or a longer value.
#[must_use]
pub fn decode_base58(text: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes_of_base58(&mut bytes, text, max_bytes)?;
    Some(bytes)
}

/// Puts in `room` the bytes of a Base58 text, at most `max_bytes` of them.
fn bytes_of_base58(room: &mut Vec<u8>, text: &str, max_bytes: usize) -> Option<()> {
    let text = text.trim_matches(SPACES_AROUND_BASE58);
    let leading_ones = text
        .bytes()
        .take_while(|character| *character == b'1')
        .count();
    room.clear();
    if leading_ones > max_bytes {
        return None;
    }
    // No byte takes less than a character: the room never grows, and never leaves what it held where it was.
    room.reserve_exact(text.len().min(max_bytes.saturating_add(1)));
    for character in text.bytes().skip(leading_ones) {
        let digit = BASE58_ALPHABET
            .iter()
            .position(|alphabet_byte| *alphabet_byte == character)?;
        let mut carry = u32::try_from(digit).ok()?;
        for byte in room.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = u8::try_from(carry & 0xff).ok()?;
            carry >>= BITS_PER_BYTE;
        }
        while carry > 0 {
            room.push(u8::try_from(carry & 0xff).ok()?);
            carry >>= BITS_PER_BYTE;
        }
        if leading_ones.saturating_add(room.len()) > max_bytes {
            return None;
        }
    }
    // The lowest byte came first.
    room.extend(core::iter::repeat_n(0, leading_ones));
    room.reverse();
    Some(())
}

/// The payload of `text`, at most `max_payload_bytes` of it, its checksum checked; `None` for
/// anything else.
#[must_use]
pub fn decode_base58_check(text: &str, max_payload_bytes: usize) -> Option<Vec<u8>> {
    let mut payload = Vec::new();
    decode_base58_check_in(&mut payload, text, max_payload_bytes)?;
    Some(payload)
}

/// [`decode_base58_check`], with the payload in `room`, and nowhere else: whoever reads a private key wipes that room, whatever this gives.
#[must_use]
pub fn decode_base58_check_in(
    room: &mut Vec<u8>,
    text: &str,
    max_payload_bytes: usize,
) -> Option<()> {
    let max_bytes = max_payload_bytes.saturating_add(BASE58_CHECKSUM_BYTES);
    bytes_of_base58(room, text, max_bytes)?;
    let payload_length = room.len().checked_sub(BASE58_CHECKSUM_BYTES)?;
    let (payload, checksum) = room.split_at_checked(payload_length)?;
    let expected = Hash256::double_sha256(payload);
    if expected.as_bytes().get(..BASE58_CHECKSUM_BYTES)? != checksum {
        return None;
    }
    room.truncate(payload_length);
    Some(())
}

/// The Bech32 checksum polynomial (BIP173, `bech32_polymod`).
#[must_use]
pub fn bech32_polymod(values: &[u8]) -> u32 {
    let mut checksum: u32 = 1;
    for value in values {
        let top = checksum >> 25;
        checksum = ((checksum & 0x01ff_ffff) << 5) ^ u32::from(*value);
        for (bit, generator) in BECH32_GENERATORS.iter().enumerate() {
            if top >> bit & 1 == 1 {
                checksum ^= generator;
            }
        }
    }
    checksum
}

/// The human-readable part as the checksum reads it (BIP173, `bech32_hrp_expand`).
#[must_use]
pub fn expand_human_readable_part(part: &str) -> Vec<u8> {
    let mut expanded = Vec::with_capacity(part.len().saturating_mul(2).saturating_add(1));
    for byte in part.bytes() {
        expanded.push(byte >> 5);
    }
    expanded.push(0);
    for byte in part.bytes() {
        expanded.push(byte & 31);
    }
    expanded
}

/// Whether [`convert_bits`] fills the last group with zeros.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BitPadding {
    /// The last group is filled with zeros (encoding).
    Padded,
    /// The leftover must be fewer than `from_bits` zero bits (decoding).
    Exact,
}

/// Regroups bits: `from_bits` per input value to `to_bits` per output
/// value; `None` for a leftover [`BitPadding::Exact`] refuses.
#[must_use]
pub(crate) fn convert_bits(
    values: &[u8],
    from_bits: u32,
    to_bits: u32,
    padding: BitPadding,
) -> Option<Vec<u8>> {
    let mut accumulator: u32 = 0;
    let mut bit_count: u32 = 0;
    let maximum = (1_u32 << to_bits) - 1;
    let mut converted = Vec::with_capacity(values.len().saturating_mul(8) / 5 + 1);
    for value in values {
        accumulator = (accumulator << from_bits) | u32::from(*value);
        bit_count += from_bits;
        while bit_count >= to_bits {
            bit_count -= to_bits;
            converted.push(u8::try_from((accumulator >> bit_count) & maximum).ok()?);
        }
        accumulator &= (1_u32 << bit_count) - 1;
    }
    match padding {
        BitPadding::Padded => {
            if bit_count > 0 {
                converted
                    .push(u8::try_from((accumulator << (to_bits - bit_count)) & maximum).ok()?);
            }
        }
        BitPadding::Exact => {
            let has_leftover =
                bit_count >= from_bits || (accumulator << (to_bits - bit_count)) & maximum != 0;
            if has_leftover {
                return None;
            }
        }
    }
    Some(converted)
}

/// A segwit address: Bech32 for version 0, Bech32m after (BIP350).
fn encode_segwit(human_readable_part: &str, version: u8, program: &[u8]) -> String {
    let mut data = vec![version];
    let program_symbols = convert_bits(program, BITS_PER_BYTE, BITS_PER_SYMBOL, BitPadding::Padded);
    data.extend(program_symbols.unwrap_or_default());
    let constant = if version == 0 {
        BECH32_CONSTANT
    } else {
        BECH32M_CONSTANT
    };
    let mut values = expand_human_readable_part(human_readable_part);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; BECH32_CHECKSUM_SYMBOLS]);
    let checksum = bech32_polymod(&values) ^ constant;
    let mut text = format!("{human_readable_part}1");
    for value in &data {
        text.push(bech32_character(*value));
    }
    for index in 0..BECH32_CHECKSUM_SYMBOLS {
        let shift = u32::try_from(5 * (BECH32_CHECKSUM_SYMBOLS - 1 - index)).unwrap_or(0);
        let symbol = u8::try_from((checksum >> shift) & 31).unwrap_or(0);
        text.push(bech32_character(symbol));
    }
    text
}

fn bech32_character(value: u8) -> char {
    char::from(
        BECH32_ALPHABET
            .get(usize::from(value))
            .copied()
            .unwrap_or(b'q'),
    )
}

/// Which checksum a Bech32 string carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bech32Encoding {
    /// BIP173.
    Bech32,
    /// BIP350.
    Bech32m,
}

/// Why a Bech32 string does not decode (BIP173's rules, in the network's order).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bech32Error {
    /// Longer than [`MAX_BECH32_LENGTH`].
    TooLong,
    /// Upper and lower case mixed, or a character outside 33 to 126.
    InvalidCharacterOrMixedCase,
    /// No `1`.
    MissingSeparator,
    /// The separator first, or too close to the end for a checksum.
    InvalidSeparatorPosition,
    /// A data character outside the Bech32 alphabet.
    InvalidBase32Character,
    /// Neither a Bech32 nor a Bech32m checksum.
    InvalidChecksum,
}

impl fmt::Display for Bech32Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Bech32Error::TooLong => write!(formatter, "longer than {MAX_BECH32_LENGTH} characters"),
            Bech32Error::InvalidCharacterOrMixedCase => {
                write!(
                    formatter,
                    "an invalid character, or upper and lower case mixed"
                )
            }
            Bech32Error::MissingSeparator => write!(formatter, "no separator \"1\""),
            Bech32Error::InvalidSeparatorPosition => write!(
                formatter,
                "the separator comes first, or leaves no room for the checksum"
            ),
            Bech32Error::InvalidBase32Character => {
                write!(formatter, "a data character outside the Bech32 alphabet")
            }
            Bech32Error::InvalidChecksum => write!(formatter, "wrong checksum"),
        }
    }
}

impl core::error::Error for Bech32Error {}

/// The human-readable part (lower case) and the data symbols of a Bech32 string, its
/// checksum checked, and which checksum it is.
///
/// # Errors
/// [`Bech32Error`].
pub(crate) fn decode_bech32(text: &str) -> Result<(String, Vec<u8>, Bech32Encoding), Bech32Error> {
    if text.len() > MAX_BECH32_LENGTH {
        return Err(Bech32Error::TooLong);
    }
    let has_lower = text.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_upper = text.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_bad_character = text.bytes().any(|byte| !(33..=126).contains(&byte));
    if (has_lower && has_upper) || has_bad_character {
        return Err(Bech32Error::InvalidCharacterOrMixedCase);
    }
    let lowered = text.to_ascii_lowercase();
    let separator = lowered.rfind('1').ok_or(Bech32Error::MissingSeparator)?;
    let checksum_end = separator
        .saturating_add(BECH32_CHECKSUM_SYMBOLS)
        .saturating_add(1);
    if separator == 0 || checksum_end > lowered.len() {
        return Err(Bech32Error::InvalidSeparatorPosition);
    }
    let (part, rest) = lowered
        .split_at_checked(separator)
        .ok_or(Bech32Error::InvalidSeparatorPosition)?;
    let mut symbols = Vec::with_capacity(rest.len());
    for character in rest.bytes().skip(1) {
        let position = BECH32_ALPHABET
            .iter()
            .position(|alphabet_byte| *alphabet_byte == character)
            .ok_or(Bech32Error::InvalidBase32Character)?;
        symbols.push(u8::try_from(position).unwrap_or(0));
    }
    let mut values = expand_human_readable_part(part);
    values.extend_from_slice(&symbols);
    let encoding = match bech32_polymod(&values) {
        BECH32_CONSTANT => Bech32Encoding::Bech32,
        BECH32M_CONSTANT => Bech32Encoding::Bech32m,
        _ => return Err(Bech32Error::InvalidChecksum),
    };
    symbols.truncate(symbols.len().saturating_sub(BECH32_CHECKSUM_SYMBOLS));
    Ok((part.to_owned(), symbols, encoding))
}

/// Why an address does not decode, one variant per message a node gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressError {
    /// A string with the chain's segwit prefix whose Bech32 does not decode.
    Bech32(Bech32Error),
    /// A Bech32 string with no data.
    EmptyBech32Data,
    /// Another chain's segwit prefix.
    WrongPrefix {
        /// The chain's.
        expected: &'static str,
        /// The string's.
        found: String,
    },
    /// Witness version 0 with a Bech32m checksum.
    Version0NeedsBech32,
    /// Witness version 1 or more with a Bech32 checksum.
    Version1NeedsBech32m,
    /// Leftover bits in the data.
    InvalidPadding,
    /// A version 0 program of neither 20 nor 32 bytes.
    Version0ProgramSize {
        /// Its length.
        program_bytes: usize,
    },
    /// A witness version above 16.
    InvalidWitnessVersion,
    /// A program of fewer than 2 or more than 40 bytes.
    ProgramSize {
        /// Its length.
        program_bytes: usize,
    },
    /// Neither Bech32 nor Base58.
    NotBase58,
    /// Base58, but its checksum or length is wrong.
    Base58ChecksumOrLength,
    /// A P2PKH or P2SH version byte with a hash of another length.
    Base58HashLength,
    /// A version byte of neither P2PKH nor P2SH on this chain.
    UnsupportedBase58Version,
}

impl fmt::Display for AddressError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressError::Bech32(error) => {
                write!(formatter, "the Bech32 does not decode: {error}")
            }
            AddressError::EmptyBech32Data => write!(formatter, "empty Bech32 data section"),
            AddressError::WrongPrefix { expected, found } => {
                write!(formatter, "prefix {found}, expected {expected}")
            }
            AddressError::Version0NeedsBech32 => {
                write!(
                    formatter,
                    "a version 0 witness address must use the Bech32 checksum"
                )
            }
            AddressError::Version1NeedsBech32m => {
                write!(
                    formatter,
                    "a version 1+ witness address must use the Bech32m checksum"
                )
            }
            AddressError::InvalidPadding => write!(formatter, "invalid padding in the Bech32 data"),
            AddressError::Version0ProgramSize { program_bytes } => {
                write!(
                    formatter,
                    "a version 0 program of {program_bytes} {} (BIP141)",
                    bytes_word(*program_bytes)
                )
            }
            AddressError::InvalidWitnessVersion => write!(formatter, "witness version above 16"),
            AddressError::ProgramSize { program_bytes } => {
                write!(
                    formatter,
                    "a witness program of {program_bytes} {}",
                    bytes_word(*program_bytes)
                )
            }
            AddressError::NotBase58 => write!(formatter, "neither Bech32 nor Base58"),
            AddressError::Base58ChecksumOrLength => {
                write!(formatter, "invalid checksum or length of a Base58 address")
            }
            AddressError::Base58HashLength => {
                write!(formatter, "invalid length of a Base58 address")
            }
            AddressError::UnsupportedBase58Version => {
                write!(formatter, "a Base58 version byte this chain does not use")
            }
        }
    }
}

impl core::error::Error for AddressError {}

/// The destination of `text` with `prefixes`.
///
/// A Base58 address is accepted with spaces around it ([`SPACES_AROUND_BASE58`]), as nodes accept it: two
/// texts may then give the same destination. A Bech32 address is not. To keep an address, or to compare
/// two, write it again with [`encode_destination`].
///
/// # Errors
/// [`AddressError`], one variant per message a node gives.
pub fn decode_destination(
    text: &str,
    prefixes: &AddressPrefixes,
) -> Result<Destination, AddressError> {
    let part_length = prefixes.human_readable_part.len();
    let is_bech32 = text
        .get(..part_length)
        .is_some_and(|start| start.eq_ignore_ascii_case(prefixes.human_readable_part));
    if is_bech32 {
        return decode_segwit(text, prefixes.human_readable_part);
    }
    if let Some(payload) = decode_base58_check(text, BASE58_ADDRESS_PAYLOAD_BYTES) {
        return destination_of_base58(&payload, prefixes);
    }
    if decode_base58(text, MAX_BASE58_BYTES).is_none() {
        return Err(AddressError::NotBase58);
    }
    Err(AddressError::Base58ChecksumOrLength)
}

fn destination_of_base58(
    payload: &[u8],
    prefixes: &AddressPrefixes,
) -> Result<Destination, AddressError> {
    let (prefix, hash) = payload
        .split_first()
        .ok_or(AddressError::UnsupportedBase58Version)?;
    let is_known_prefix = *prefix == prefixes.public_key_hash || *prefix == prefixes.script_hash;
    let Ok(hash) = <[u8; 20]>::try_from(hash) else {
        if is_known_prefix {
            return Err(AddressError::Base58HashLength);
        }
        return Err(AddressError::UnsupportedBase58Version);
    };
    if *prefix == prefixes.public_key_hash {
        return Ok(Destination::PublicKeyHash(hash));
    }
    if *prefix == prefixes.script_hash {
        return Ok(Destination::ScriptHash(hash));
    }
    Err(AddressError::UnsupportedBase58Version)
}

fn decode_segwit(text: &str, expected_part: &'static str) -> Result<Destination, AddressError> {
    let (part, symbols, encoding) = decode_bech32(text).map_err(AddressError::Bech32)?;
    let (version, program_symbols) = symbols.split_first().ok_or(AddressError::EmptyBech32Data)?;
    if part != expected_part {
        return Err(AddressError::WrongPrefix {
            expected: expected_part,
            found: part,
        });
    }
    let version = *version;
    if version == 0 && encoding != Bech32Encoding::Bech32 {
        return Err(AddressError::Version0NeedsBech32);
    }
    if version != 0 && encoding != Bech32Encoding::Bech32m {
        return Err(AddressError::Version1NeedsBech32m);
    }
    let program = convert_bits(
        program_symbols,
        BITS_PER_SYMBOL,
        BITS_PER_BYTE,
        BitPadding::Exact,
    )
    .ok_or(AddressError::InvalidPadding)?;
    Destination::of_witness(version, program)
}
