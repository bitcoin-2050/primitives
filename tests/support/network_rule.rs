// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The network's verdict on a whole transaction encoding, taken from rust-bitcoin 0.32 except
//! where rust-bitcoin departs from nodes: transactions without inputs.
//!
//! The rule is written once here and shared, through `#[path]`, by the generated tests
//! (`tests/generated.rs`), the divergence tests (`tests/reference_divergences.rs`) and
//! both fuzz targets (`fuzz/fuzz_targets/*.rs`).
//!
//! The network's rule: an empty input list is followed by the flags byte. With zero flags, no
//! output list is read, so the only transaction without inputs that nodes decode is `version,
//! 0x00, 0x00, lock_time`. With the witness flag, inputs, outputs and witnesses are read; no
//! input means no witness, hence "Superfluous witness record". Any other flag is "Unknown
//! transaction optional data".
//!
//! Known limit of the oracle: rust-bitcoin also refuses a witness larger than its
//! `MAX_VEC_SIZE` (4 000 000 bytes), which nodes read. The inputs given to this oracle stay far
//! below that size.

/// Whether a decoder accepts an encoding. A named type rather than a `bool`, so that a
/// comparison reads as a comparison of verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accepted,
    Refused,
}

impl Verdict {
    /// The verdict a decoding result carries, whatever the error.
    pub(crate) fn of_decoding<Decoded, Error>(result: &Result<Decoded, Error>) -> Verdict {
        match result {
            Ok(_) => Verdict::Accepted,
            Err(_) => Verdict::Refused,
        }
    }
}

/// Size of the version field (`int32_t`).
const VERSION_SIZE_BYTES: usize = 4;

/// Size of the lock time field (`uint32_t`).
const LOCK_TIME_SIZE_BYTES: usize = 4;

/// An empty input list, then zero flags: one byte each.
const EMPTY_INPUT_COUNT_AND_ZERO_FLAGS: [u8; 2] = [0x00, 0x00];

/// The size of the only transaction without inputs that nodes decode.
pub(crate) const EMPTY_TRANSACTION_SIZE_BYTES: usize =
    VERSION_SIZE_BYTES + EMPTY_INPUT_COUNT_AND_ZERO_FLAGS.len() + LOCK_TIME_SIZE_BYTES;

/// The network's verdict on the encoding of a transaction read without inputs.
pub(crate) fn network_verdict_without_inputs(encoding: &[u8]) -> Verdict {
    let Some((_version, after_version)) = encoding.split_at_checked(VERSION_SIZE_BYTES) else {
        return Verdict::Refused;
    };
    let has_empty_transaction_size = encoding.len() == EMPTY_TRANSACTION_SIZE_BYTES;
    let has_empty_input_list_and_zero_flags =
        after_version.starts_with(&EMPTY_INPUT_COUNT_AND_ZERO_FLAGS);
    if has_empty_transaction_size && has_empty_input_list_and_zero_flags {
        return Verdict::Accepted;
    }
    Verdict::Refused
}

/// The network's verdict on `encoding`, one whole transaction.
///
/// `this_crate_reads_no_inputs` says whether this crate decoded it as a transaction without
/// inputs; `reference` is rust-bitcoin's decoding, if it accepted. When either decoder reads no
/// inputs, rust-bitcoin may depart from nodes, and the network's rule decides. Everywhere else
/// rust-bitcoin's verdict is the network's.
pub(crate) fn network_verdict(
    encoding: &[u8],
    this_crate_reads_no_inputs: bool,
    reference: Option<&bitcoin::Transaction>,
) -> Verdict {
    let reference_reads_no_inputs =
        reference.is_some_and(|transaction| transaction.input.is_empty());
    if this_crate_reads_no_inputs || reference_reads_no_inputs {
        return network_verdict_without_inputs(encoding);
    }
    match reference {
        Some(_) => Verdict::Accepted,
        None => Verdict::Refused,
    }
}
