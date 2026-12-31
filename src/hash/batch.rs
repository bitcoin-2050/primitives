// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The double SHA-256 of two messages at a time.
//!
//! One message is a chain: each group of rounds waits for the one before. The rounds of a second
//! message, side by side, fill that waiting.

use super::{
    BLOCK_SIZE_BYTES, CompressionBackend, FinalBlocks, Hash256, INITIAL_STATE, Sha256State,
    length_field,
};

type MessageBlock = [u8; BLOCK_SIZE_BYTES];

impl Hash256 {
    /// [`Hash256::double_sha256`] of two messages. On the processors whose instructions gain from it,
    /// they are hashed side by side: two messages of the same length take a quarter less time.
    ///
    /// ```
    /// use bitcoin2050_primitives::Hash256;
    ///
    /// let [first, second] = Hash256::double_sha256_pair([b"one", b"two"]);
    /// assert_eq!(first, Hash256::double_sha256(b"one"));
    /// assert_eq!(second, Hash256::double_sha256(b"two"));
    /// ```
    #[must_use]
    pub fn double_sha256_pair(messages: [&[u8]; 2]) -> [Hash256; 2] {
        double_sha256_pair_with(CompressionBackend::fastest_available(), messages)
    }
}

pub(super) fn double_sha256_pair_with(
    backend: CompressionBackend,
    [first, second]: [&[u8]; 2],
) -> [Hash256; 2] {
    let (first_blocks, first_tail) = first.as_chunks::<BLOCK_SIZE_BYTES>();
    let (second_blocks, second_tail) = second.as_chunks::<BLOCK_SIZE_BYTES>();
    let mut first_state = INITIAL_STATE;
    let mut second_state = INITIAL_STATE;
    let states = [&mut first_state, &mut second_state];
    compress_both(backend, states, [first_blocks, second_blocks]);

    let first_end = padded_end(first_tail, first);
    let second_end = padded_end(second_tail, second);
    let (first_end, second_end) = (first_end.as_blocks(), second_end.as_blocks());
    // One end may take a block more than the other: that block goes alone, and the last ones together.
    let shared_count = first_end.len().min(second_end.len());
    let (first_alone, first_last) = first_end.split_at(first_end.len() - shared_count);
    let (second_alone, second_last) = second_end.split_at(second_end.len() - shared_count);
    backend.compress_blocks(&mut first_state, first_alone);
    backend.compress_blocks(&mut second_state, second_alone);
    backend.finish_two_double_hashes(
        [&mut first_state, &mut second_state],
        [first_last, second_last],
    );
    [
        Hash256::from_state_words(&first_state),
        Hash256::from_state_words(&second_state),
    ]
}

/// Compresses the blocks of two messages: side by side as long as both have some, then what one of
/// them has left.
#[inline]
pub(super) fn compress_both(
    backend: CompressionBackend,
    [first_state, second_state]: [&mut Sha256State; 2],
    [first_blocks, second_blocks]: [&[MessageBlock]; 2],
) {
    let shared_count = first_blocks.len().min(second_blocks.len());
    // Both splits are within bounds: the count is at most either length.
    let (first_shared, first_rest) = first_blocks.split_at(shared_count);
    let (second_shared, second_rest) = second_blocks.split_at(shared_count);
    if shared_count > 0 {
        backend.compress_two_messages([first_state, second_state], [first_shared, second_shared]);
    }
    backend.compress_blocks(first_state, first_rest);
    backend.compress_blocks(second_state, second_rest);
}

/// The last bytes of `message` and their padding (section 5.1.1), in one block or two.
#[inline]
fn padded_end(tail: &[u8], message: &[u8]) -> FinalBlocks {
    // Lossless: `usize` is never wider than `u64` here (asserted in `hash.rs`).
    FinalBlocks::pad(tail, length_field(message.len() as u64))
}
