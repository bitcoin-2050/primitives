// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Tests of the portable SHA-256, of the choice of backend, and of the identifiers.
//! The hardware modules have their own tests, which share the backend expectation below.

use core::fmt::Write as _;
use std::path::{Path, PathBuf};

use proptest::prelude::{ProptestConfig, any, prop, proptest};

use super::{
    BLOCK_SIZE_BYTES, CompressionBackend, DIGEST_SIZE_BYTES, ENGINE_CALL_COUNT, FinalBlockCount,
    FinalBlocks, Hash256, LENGTH_FIELD_SIZE_BYTES, MAX_PENDING_LEN_FOR_ONE_FINAL_BLOCK_BYTES,
    PADDING_START_BYTE, PendingBlock, STATE_WORDS, Sha256, Sha256Backend, digest_from,
    length_field, slot,
};

/// Set to the backend a machine must use: a differential test then fails instead of silently
/// comparing the portable code with itself.
const EXPECTED_BACKEND_VARIABLE: &str = "EXPECTED_SHA256_BACKEND";

/// Why the backend that ran is not the one the runner promised.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BackendExpectationError {
    UnknownBackendName(String),
    BackendMismatch {
        expected: Sha256Backend,
        actual: Sha256Backend,
    },
}

/// The backend named by the variable; an unset or empty variable expects nothing.
fn parse_expected_backend(
    variable_value: Option<&str>,
) -> Result<Option<Sha256Backend>, BackendExpectationError> {
    let Some(backend_name) = variable_value else {
        return Ok(None);
    };
    if backend_name.is_empty() {
        return Ok(None);
    }
    for backend in Sha256Backend::ALL {
        if backend.name() == backend_name {
            return Ok(Some(backend));
        }
    }
    Err(BackendExpectationError::UnknownBackendName(
        backend_name.to_owned(),
    ))
}

fn check_backend(
    expected: Option<Sha256Backend>,
    actual: Sha256Backend,
) -> Result<(), BackendExpectationError> {
    match expected {
        Some(expected_backend) if expected_backend != actual => {
            Err(BackendExpectationError::BackendMismatch {
                expected: expected_backend,
                actual,
            })
        }
        _ => Ok(()),
    }
}

/// Fails the calling test when the runner promised a backend that `Sha256::new` does
/// not use. Also called by the hardware modules' tests when their
/// instructions are absent.
pub(crate) fn assert_fastest_backend_is_the_expected_one() {
    let variable_value = std::env::var(EXPECTED_BACKEND_VARIABLE).ok();
    let expected = parse_expected_backend(variable_value.as_deref()).unwrap();
    check_backend(expected, Sha256::new().backend()).unwrap();
}

/// The backend `Sha256::new` must pick, from the detection of each hardware module.
fn detected_backend() -> Sha256Backend {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if crate::sha256_arm::ArmSha2::detect().is_some() {
        return Sha256Backend::ArmSha2;
    }
    #[cfg(target_arch = "x86_64")]
    if crate::sha256_x86::X86ShaNi::detect().is_some() {
        return Sha256Backend::X86ShaNi;
    }
    #[cfg(target_arch = "x86_64")]
    if crate::sha256_avx2::X86Avx2::detect().is_some() {
        return Sha256Backend::X86Avx2;
    }
    Sha256Backend::Portable
}

fn hex(bytes: &[u8]) -> String {
    let mut hex_text = String::new();
    for byte in bytes {
        write!(hex_text, "{byte:02x}").unwrap();
    }
    hex_text
}

/// The digest of `message`, with the portable code and with the fastest backend.
fn digests_of_both_backends(message: &[u8]) -> [[u8; DIGEST_SIZE_BYTES]; 2] {
    let mut portable = Sha256::new_portable();
    portable.update(message);
    [portable.finalize(), Sha256::digest(message)]
}

fn cycling_bytes(len_bytes: usize) -> Vec<u8> {
    (0..=255_u8).cycle().take(len_bytes).collect()
}

/// FIPS 180-4 examples (NIST CSRC "SHA256.pdf") and the empty message, on both backends.
#[test]
fn passing_official_vectors_match() {
    let vectors = [
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (message, expected_digest) in vectors {
        for digest in digests_of_both_backends(message.as_bytes()) {
            assert_eq!(hex(&digest), expected_digest, "message {message:?}");
        }
    }
}

/// The 896-bit FIPS example: its padding spills into a second block.
#[test]
fn passing_two_block_fips_vector_matches() {
    let message = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let expected_digest = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1";
    for digest in digests_of_both_backends(message.as_bytes()) {
        assert_eq!(hex(&digest), expected_digest);
    }
}

#[test]
fn passing_one_million_a_matches_the_official_vector() {
    let message = vec![b'a'; 1_000_000];
    let expected_digest = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(hex(&Sha256::digest(&message)), expected_digest);
}

/// Last length of the differential test below: every way a message can end, several times.
const LAST_DIFFERENTIAL_LENGTH_BYTES: usize = 300;

/// The fastest backend and the portable reference agree on every length that
/// exercises the padding and block boundaries. The test first fails if the runner
/// promised a hardware backend that did not run.
#[test]
fn derived_fastest_backend_matches_the_portable_reference() {
    assert_fastest_backend_is_the_expected_one();
    let message = cycling_bytes(LAST_DIFFERENTIAL_LENGTH_BYTES);
    for message_len in 0..=LAST_DIFFERENTIAL_LENGTH_BYTES {
        let [portable_digest, fastest_digest] = digests_of_both_backends(&message[..message_len]);
        assert_eq!(fastest_digest, portable_digest, "length {message_len}");
    }
}

#[test]
fn derived_fastest_backend_matches_the_portable_reference_on_a_one_megabyte_message() {
    assert_fastest_backend_is_the_expected_one();
    let message = cycling_bytes(1_000_000);
    let [portable_digest, fastest_digest] = digests_of_both_backends(&message);
    assert_eq!(fastest_digest, portable_digest);
}

#[test]
fn passing_fastest_backend_is_the_detected_hardware_one() {
    assert_eq!(Sha256::new().backend(), detected_backend());
}

#[test]
fn derived_portable_constructor_never_uses_hardware() {
    assert_eq!(Sha256::new_portable().backend(), Sha256Backend::Portable);
}

#[test]
fn passing_promised_backend_that_ran_is_accepted() {
    for backend in Sha256Backend::ALL {
        assert_eq!(check_backend(Some(backend), backend), Ok(()));
        assert_eq!(check_backend(None, backend), Ok(()));
    }
}

#[test]
fn breaking_required_hardware_backend_that_did_not_run_is_reported() {
    let verdict = check_backend(Some(Sha256Backend::X86ShaNi), Sha256Backend::Portable);
    assert_eq!(
        verdict,
        Err(BackendExpectationError::BackendMismatch {
            expected: Sha256Backend::X86ShaNi,
            actual: Sha256Backend::Portable,
        })
    );
}

#[test]
fn breaking_unknown_expected_backend_name_is_refused() {
    assert_eq!(
        parse_expected_backend(Some("sha-ni")),
        Err(BackendExpectationError::UnknownBackendName(
            "sha-ni".to_owned()
        ))
    );
}

#[test]
fn neutral_unset_or_empty_expectation_accepts_any_backend() {
    assert_eq!(parse_expected_backend(None), Ok(None));
    assert_eq!(parse_expected_backend(Some("")), Ok(None));
}

#[test]
fn inverse_every_backend_name_parses_back_to_its_backend() {
    for backend in Sha256Backend::ALL {
        let displayed_name = backend.to_string();
        assert_eq!(
            parse_expected_backend(Some(&displayed_name)),
            Ok(Some(backend))
        );
    }
}

/// How many times `operation` calls a compression engine: what it hashes, whatever the time that it takes.
pub(crate) fn engine_calls_of<Output>(operation: impl FnOnce() -> Output) -> usize {
    ENGINE_CALL_COUNT.set(0);
    let _output = operation();
    ENGINE_CALL_COUNT.get()
}

/// Why `digest_after` is no signature: from the digest of one message alone, and the length of the secret, anybody makes
/// that of a longer one. [`HmacSha256`](crate::HmacSha256) stops it, and the documentation sends there.
#[test]
fn derived_the_digest_of_a_message_after_a_secret_gives_that_of_a_longer_one() {
    let secret = [0x5a; BLOCK_SIZE_BYTES];
    let mut after_the_secret = Sha256::new();
    after_the_secret.update(&secret);
    let seen = after_the_secret.digest_after(b"user=bob");

    let mut state = [0; STATE_WORDS];
    for (word, bytes) in state.iter_mut().zip(seen.as_chunks().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    let seen_len_bytes = (BLOCK_SIZE_BYTES + b"user=bob".len()) as u64;
    let padded = FinalBlocks::pad(b"user=bob", length_field(seen_len_bytes));
    let longer = [padded.as_blocks().as_flattened(), b"&admin=1"].concat();
    let longer_len_bytes = (BLOCK_SIZE_BYTES + longer.len()) as u64;
    let portable = CompressionBackend::Portable;
    let forged = digest_from(portable, state, b"&admin=1", longer_len_bytes);

    assert_eq!(forged, after_the_secret.digest_after(&longer));
    let signature = crate::HmacSha256::digest(&secret, &longer);
    assert_ne!(forged, signature);
}

/// Each place that offers to hash a secret before a message names what signs one.
#[test]
fn derived_what_offers_a_secret_before_a_message_names_the_hmac() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let documentation_before = |file: &str, function: &str| {
        let source = std::fs::read_to_string(root.join(file)).unwrap();
        let (before, _) = source.split_once(function).unwrap();
        before[before.rfind("\n\n").unwrap()..].to_owned()
    };
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    let mut paragraphs = readme.split("\n\n");
    let places = [
        documentation_before("src/hash.rs", "pub fn digest_after("),
        documentation_before("src/hash/many.rs", "pub fn digest_many_after("),
        paragraphs
            .find(|paragraph| paragraph.contains("`digest_many_after`"))
            .unwrap()
            .to_owned(),
    ];
    for place in places {
        assert!(place.contains("secret") && place.contains("no signature"));
        assert!(place.contains("HmacSha256"), "{place}");
    }
}

/// Splitting the message into `update` calls changes nothing, on both backends.
#[test]
fn neutral_splitting_the_input_does_not_change_the_digest() {
    let message = cycling_bytes(1_000);
    let one_shot = Sha256::digest(&message);
    for chunk_len in [1, 3, 63, 64, 65, 200] {
        for mut hasher in [Sha256::new(), Sha256::new_portable()] {
            for chunk in message.chunks(chunk_len) {
                hasher.update(chunk);
            }
            assert_eq!(hasher.finalize(), one_shot, "chunk length {chunk_len}");
        }
    }
}

/// Beginnings and ends on both sides of a block, for each backend of this machine.
#[test]
fn derived_a_digest_after_a_beginning_is_that_of_the_whole_message() {
    let message = cycling_bytes(4 * BLOCK_SIZE_BYTES);
    for mut hasher in [Sha256::new(), Sha256::new_portable()] {
        hasher.update(&message[..0]);
        for beginning_len in [0, 1, 55, 63, 64, 65, 128] {
            let (beginning, rest) = message.split_at(beginning_len);
            let mut after_beginning = hasher.clone();
            after_beginning.update(beginning);
            for end_len in 0..=2 * BLOCK_SIZE_BYTES {
                assert_eq!(
                    after_beginning.digest_after(&rest[..end_len]),
                    Sha256::digest(&message[..beginning_len + end_len]),
                    "{beginning_len} bytes, then {end_len}"
                );
            }
        }
    }
}

#[test]
fn neutral_a_digest_after_a_beginning_leaves_the_hasher_as_it_was() {
    for beginning in [&b""[..], b"abc", &[7; BLOCK_SIZE_BYTES]] {
        let mut hasher = Sha256::new();
        hasher.update(beginning);
        let first = hasher.digest_after(b"apples");
        assert_ne!(first, hasher.digest_after(b"pears"));
        assert_eq!(first, hasher.digest_after(b"apples"));
        assert_eq!(hasher.finalize(), Sha256::digest(beginning));
    }
}

/// A hasher that has received the first `blocks` blocks of `message`.
fn hasher_after(message: &[u8], blocks: usize) -> Sha256 {
    let mut hasher = Sha256::new();
    hasher.update(&message[..blocks * BLOCK_SIZE_BYTES]);
    hasher
}

#[test]
fn passing_a_hasher_resumed_between_two_blocks_gives_the_digest_of_the_whole_message() {
    let message = cycling_bytes(5 * BLOCK_SIZE_BYTES);
    for blocks in 0..=3 {
        let state = hasher_after(&message, blocks)
            .state_between_blocks()
            .unwrap();
        for end in [0, 1, 55, 56, 63, 64, 65, 128] {
            let message_len = blocks * BLOCK_SIZE_BYTES + end;
            let mut resumed = Sha256::resume(state, blocks as u64);
            resumed.update(&message[blocks * BLOCK_SIZE_BYTES..message_len]);
            let digest = resumed.finalize();
            assert_eq!(digest, Sha256::digest(&message[..message_len]));
        }
    }
}

/// The bytes that wait for the end of their block are in no state.
#[test]
fn breaking_there_is_no_state_in_the_middle_of_a_block() {
    for received in [1, 63, 65, 127] {
        let mut hasher = Sha256::new();
        hasher.update(&cycling_bytes(received));
        assert_eq!(hasher.state_between_blocks(), None, "{received} bytes");
    }
}

/// The count of the blocks is a part of the message: with a false one, the digest is another.
#[test]
fn breaking_a_false_count_of_blocks_gives_another_digest() {
    let hasher = hasher_after(&cycling_bytes(BLOCK_SIZE_BYTES), 1);
    let state = hasher.state_between_blocks().unwrap();
    let digest_with_count = |blocks| Sha256::resume(state, blocks).digest_after(b"apples");
    assert_eq!(digest_with_count(1), hasher.digest_after(b"apples"));
    assert_ne!(digest_with_count(2), hasher.digest_after(b"apples"));
}

#[test]
fn neutral_the_state_is_the_same_with_every_backend_and_reading_it_changes_nothing() {
    let message = cycling_bytes(2 * BLOCK_SIZE_BYTES);
    let hasher = hasher_after(&message, 2);
    let mut portable = Sha256::new_portable();
    portable.update(&message);
    assert_eq!(
        hasher.state_between_blocks(),
        portable.state_between_blocks()
    );
    assert_eq!(hasher.finalize(), Sha256::digest(&message));
}

#[test]
fn inverse_the_state_given_to_a_hasher_is_the_one_that_it_tells() {
    let state = [1, 2, 3, 4, 5, 6, 7, 8];
    let resumed = Sha256::resume(state, 9);
    assert_eq!(resumed.state_between_blocks(), Some(state));
    assert_eq!(resumed.backend(), Sha256::new().backend());
}

/// What was hashed is not hashed again: it is the use of it.
#[test]
fn derived_a_resumed_hasher_compresses_only_what_comes_next() {
    let resume = || Sha256::resume([0; STATE_WORDS], 1);
    assert_eq!(engine_calls_of(resume), 0);
    assert_eq!(engine_calls_of(|| resume().digest_after(b"apples")), 1);
}

/// A clone taken in the middle of a message continues on its own.
#[test]
fn neutral_cloned_hasher_continues_independently() {
    let mut original = Sha256::new();
    original.update(b"abc");
    let mut clone = original.clone();
    clone.update(b"def");
    original.update(b"xyz");
    assert_eq!(clone.finalize(), Sha256::digest(b"abcdef"));
    assert_eq!(original.finalize(), Sha256::digest(b"abcxyz"));
}

/// A secret goes into a hasher before each message (`Sha256::digest_after`): neither its bytes nor the state that they give,
/// which is enough to hash after it, reach a log.
#[test]
fn breaking_a_hasher_that_holds_a_secret_does_not_print_it() {
    let secrets = [[0x5a_u8; BLOCK_SIZE_BYTES], [0xc3; BLOCK_SIZE_BYTES]];
    for new_hasher in [Sha256::new, Sha256::new_portable] {
        for split in [0, 10, BLOCK_SIZE_BYTES] {
            for received in [10, BLOCK_SIZE_BYTES] {
                let printed = secrets.map(|secret| {
                    let (first, second) = secret[..received].split_at(split.min(received));
                    let mut hasher = new_hasher();
                    hasher.update(first);
                    hasher.update(second);
                    format!("{hasher:?}")
                });
                let backend = new_hasher().backend();
                let expected =
                    format!("Sha256 {{ backend: {backend:?}, message_len_bytes: {received}, .. }}");
                assert_eq!(printed, [expected.clone(), expected]);
            }
        }
    }
}

/// Once compressed, a block that came in pieces is not kept beside the state.
#[test]
fn derived_a_block_that_is_compressed_leaves_no_byte_in_the_hasher() {
    let secret = [0x5a; BLOCK_SIZE_BYTES];
    let (first, second) = secret.split_at(10);
    let mut hasher = Sha256::new();
    hasher.update(first);
    assert_eq!(hasher.pending.filled(), first);
    hasher.update(second);
    assert_eq!(hasher.pending.bytes, [0; BLOCK_SIZE_BYTES]);
}

/// Encoding a transaction feeds the hasher one small field at a time: such updates
/// must not reach the engine until a block is complete.
#[test]
fn derived_small_updates_never_call_the_compression_engine() {
    let mut hasher = Sha256::new();
    ENGINE_CALL_COUNT.set(0);
    for _ in 1..BLOCK_SIZE_BYTES {
        hasher.update(b"a");
    }
    assert_eq!(ENGINE_CALL_COUNT.get(), 0);
    hasher.update(b"a");
    assert_eq!(ENGINE_CALL_COUNT.get(), 1);
}

/// An update that starts on a block boundary compresses its whole blocks in one engine
/// call, straight from the input, without first copying a block into the pending buffer
/// (a wrong answer of `PendingBlock::is_empty` would only cost a copy and a call).
#[test]
fn derived_aligned_update_compresses_its_whole_blocks_in_one_call() {
    let mut hasher = Sha256::new();
    ENGINE_CALL_COUNT.set(0);
    hasher.update(&cycling_bytes(2 * BLOCK_SIZE_BYTES));
    assert_eq!(ENGINE_CALL_COUNT.get(), 1);
}

/// `sha2` belongs to the baseline of the `aarch64-apple-darwin` target (`rustc --print
/// cfg` lists it), so every Apple silicon processor has the instructions: hashing there
/// must never fall back to the portable code, which is several times slower, and
/// gives the same digests.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn passing_apple_silicon_hashes_with_the_sha2_instructions() {
    assert_eq!(Sha256::new().backend(), Sha256Backend::ArmSha2);
}

#[test]
fn inverse_pending_block_append_returns_what_does_not_fit() {
    let message = cycling_bytes(70);
    let (first_part, second_part) = message.split_at(60);
    let mut pending = PendingBlock::EMPTY;
    assert_eq!(pending.append(first_part), b"");
    assert!(pending.full_block().is_none());
    let rest = pending.append(second_part);
    assert_eq!(rest, &message[BLOCK_SIZE_BYTES..]);
    assert_eq!(pending.filled(), &message[..BLOCK_SIZE_BYTES]);
    assert!(pending.full_block().is_some());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Whatever the sizes appended, the pending block never holds more than a block,
    /// and what it holds followed by what it returned is the input, in order.
    #[test]
    fn derived_pending_block_never_exceeds_one_block(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..100), 0..8)
    ) {
        let mut pending = PendingBlock::EMPTY;
        let mut accepted = Vec::new();
        for chunk in &chunks {
            let before = pending.filled().to_vec();
            let rest = pending.append(chunk);
            assert!(pending.len_bytes <= BLOCK_SIZE_BYTES, "{} bytes held", pending.len_bytes);
            let newly_held = &pending.filled()[before.len()..];
            assert_eq!([newly_held, rest].concat(), chunk.clone());
            accepted.extend_from_slice(newly_held);
        }
        assert_eq!(pending.filled(), accepted.as_slice());
    }
}

/// For every pending length, the final blocks hold the pending bytes, `0x80`, zeros and
/// the length field, and end on a block boundary (section 5.1.1).
#[test]
fn derived_padding_always_completes_a_block() {
    let message = cycling_bytes(BLOCK_SIZE_BYTES);
    for pending_len_bytes in 0..BLOCK_SIZE_BYTES {
        let pending_bytes = &message[..pending_len_bytes];
        let message_len_bytes = 1000 + pending_len_bytes as u64;
        let final_blocks = FinalBlocks::pad(pending_bytes, length_field(message_len_bytes));
        let padded = final_blocks.as_blocks().as_flattened();
        let expected_count = if pending_len_bytes <= MAX_PENDING_LEN_FOR_ONE_FINAL_BLOCK_BYTES {
            FinalBlockCount::One
        } else {
            FinalBlockCount::Two
        };
        assert_eq!(
            final_blocks.count, expected_count,
            "pending {pending_len_bytes}"
        );
        let length_position = padded.len() - LENGTH_FIELD_SIZE_BYTES;
        assert_eq!(&padded[..pending_len_bytes], pending_bytes);
        assert_eq!(padded[pending_len_bytes], PADDING_START_BYTE);
        let zeros = &padded[pending_len_bytes + 1..length_position];
        assert!(
            zeros.iter().all(|byte| *byte == 0),
            "pending {pending_len_bytes}"
        );
        assert_eq!(&padded[length_position..], length_field(message_len_bytes));
    }
}

/// The high bits of the length field matter beyond 512 MiB: a field truncated to 32
/// bits would only show there.
#[test]
fn derived_length_field_is_the_bit_count_modulo_two_to_the_64() {
    let bit_32_set = 1_u64 << 29;
    assert_eq!(length_field(bit_32_set), (1_u64 << 32).to_be_bytes());
    let largest_fips_length = (1_u64 << 61) - 1;
    assert_eq!(
        length_field(largest_fips_length),
        (u64::MAX - 7).to_be_bytes()
    );
    assert_eq!(length_field(1_u64 << 61), [0; LENGTH_FIELD_SIZE_BYTES]);
    assert_eq!(length_field(u64::MAX), (u64::MAX - 7).to_be_bytes());
}

#[test]
fn inverse_display_hex_reverses_the_serialized_bytes() {
    let mut bytes = [0_u8; DIGEST_SIZE_BYTES];
    bytes[0] = 0xab;
    bytes[DIGEST_SIZE_BYTES - 1] = 0x01;
    let display = Hash256::from_bytes(bytes).to_display_hex();
    assert!(display.starts_with("01"));
    assert!(display.ends_with("ab"));
    assert_eq!(display.len(), 2 * DIGEST_SIZE_BYTES);
}

#[test]
fn inverse_debug_and_display_show_the_same_reversed_hex() {
    let hash = Hash256::double_sha256(b"");
    assert_eq!(format!("{hash:?}"), hash.to_display_hex());
    assert_eq!(format!("{hash}"), hash.to_display_hex());
}

/// `Ord` is the serialized byte order: a hash whose first byte is 1 (numeric value 1)
/// sorts after a hash whose last byte is 1 (numeric value 2^248).
#[test]
fn derived_hash_order_is_serialized_byte_order_not_numeric_value() {
    let mut numerically_one = [0_u8; DIGEST_SIZE_BYTES];
    numerically_one[0] = 1;
    let mut numerically_huge = [0_u8; DIGEST_SIZE_BYTES];
    numerically_huge[DIGEST_SIZE_BYTES - 1] = 1;
    assert!(Hash256::from_bytes(numerically_one) > Hash256::from_bytes(numerically_huge));
}

/// After eight rounds every role is back in its starting slot.
#[test]
fn derived_roles_return_to_their_slots_after_a_group() {
    for role in 0..8 {
        assert_eq!(slot(role, 0), role);
        assert_eq!(slot(role, 8), role);
    }
    assert_eq!(slot(0, 1), 7);
}

#[test]
fn derived_double_sha256_of_empty_input_is_the_known_value() {
    let expected = "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456";
    assert_eq!(hex(Hash256::double_sha256(b"").as_bytes()), expected);
}

/// `Ch` and `Maj` give the same bits written with `|` or with `^`: a mutation tool that
/// swaps them reports a change no test can see. The functions work bit by bit, so the eight
/// combinations of one bit cover every 32-bit word. Rust gives `^` precedence over `|`.
#[test]
fn derived_choice_and_majority_are_the_same_with_or_as_with_xor() {
    for bits in 0_u32..8 {
        let (bit_x, bit_y, bit_z) = (bits & 1, (bits >> 1) & 1, (bits >> 2) & 1);
        let not_x = !bit_x & 1;
        assert_eq!(
            (bit_x & bit_y) ^ (not_x & bit_z),
            (bit_x & bit_y) | (not_x & bit_z)
        );
        let majority_xor = (bit_x & bit_y) ^ (bit_x & bit_z) ^ (bit_y & bit_z);
        let majority_or_first = (bit_x & bit_y) | (bit_x & bit_z) ^ (bit_y & bit_z);
        let majority_or_second = (bit_x & bit_y) ^ (bit_x & bit_z) | (bit_y & bit_z);
        assert_eq!(majority_xor, majority_or_first, "bits {bits:03b}");
        assert_eq!(majority_xor, majority_or_second, "bits {bits:03b}");
    }
}

/// Every source file of the crate, with its text.
fn sources_under(directory: &Path) -> Vec<(PathBuf, String)> {
    let mut sources = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources.extend(sources_under(&path));
        } else {
            let source = std::fs::read_to_string(&path).unwrap();
            sources.push((path, source));
        }
    }
    sources
}

/// The ARM module reinterprets byte lanes as little-endian words: it must never be
/// compiled for big-endian aarch64, nor what calls it, wherever it is.
#[test]
fn derived_arm_module_is_compiled_only_for_little_endian_targets() {
    // In two pieces, for this file is read too.
    let names_the_processor = concat!("target_arch = \"", "aarch64\"");
    let mut files_that_name_it = Vec::new();
    for (path, source) in sources_under(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src")) {
        for (line_index, line) in source.lines().enumerate() {
            if !line.contains(names_the_processor) || is_for_macos_alone(line) {
                continue;
            }
            assert!(
                line.contains("target_endian = \"little\""),
                "{}:{}: aarch64 without target_endian = \"little\"",
                path.display(),
                line_index + 1
            );
            files_that_name_it.push(path.file_name().unwrap().to_owned());
        }
    }
    for expected in ["lib.rs", "hash.rs", "many.rs"] {
        assert!(files_that_name_it.iter().any(|name| name == expected));
    }
}

/// macOS has no big-endian ARM processor.
fn is_for_macos_alone(line: &str) -> bool {
    line.contains("target_os = \"macos\"")
}

/// `Hash256` has one way to say "zero" (`ZERO`), each identifier one (`Default`), and
/// both give the same bytes.
#[test]
fn neutral_identifier_default_is_the_zero_hash() {
    assert_eq!(super::BlockHash::default().as_hash(), &Hash256::ZERO);
    assert_eq!(super::Txid::default().as_hash(), &Hash256::ZERO);
}

/// Lengths around every place where the padding or the count of blocks changes.
const LENGTHS_OF_PAIRS: [usize; 14] = [0, 1, 32, 55, 56, 63, 64, 65, 119, 120, 128, 183, 184, 500];

/// Two messages of any two lengths, one of them possibly much longer: the same hashes as one by one,
/// with the portable code and with the fastest.
#[test]
fn derived_a_pair_of_messages_has_the_hashes_of_each_alone() {
    let bytes = cycling_bytes(1_000);
    for first_len_bytes in LENGTHS_OF_PAIRS {
        for second_len_bytes in LENGTHS_OF_PAIRS {
            let first = &bytes[..first_len_bytes];
            let second = &bytes[7..7 + second_len_bytes];
            let expected = [first, second].map(|message| {
                let mut first_pass = Sha256::new_portable();
                first_pass.update(message);
                let mut second_pass = Sha256::new_portable();
                second_pass.update(&first_pass.finalize());
                Hash256(second_pass.finalize())
            });
            let lengths = (first_len_bytes, second_len_bytes);
            assert_eq!(
                Hash256::double_sha256_pair([first, second]),
                expected,
                "{lengths:?}"
            );
            let portable = CompressionBackend::Portable;
            assert_eq!(
                super::batch::double_sha256_pair_with(portable, [first, second]),
                expected,
                "{lengths:?}, portable"
            );
        }
    }
}

/// The order of the two messages is that of the two hashes.
#[test]
fn inverse_a_pair_given_the_other_way_round_gives_its_hashes_the_other_way_round() {
    let (short, long) = (cycling_bytes(40), cycling_bytes(400));
    let [of_short, of_long] = Hash256::double_sha256_pair([&short, &long]);
    assert_eq!(
        Hash256::double_sha256_pair([&long, &short]),
        [of_long, of_short]
    );
}
