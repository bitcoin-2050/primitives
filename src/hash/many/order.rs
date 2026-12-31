// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The order in which messages take the lanes.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use super::Message;

/// A kind for each number of blocks up to this one, the last of them for any greater number: such messages are few, and
/// sorted among themselves.
const KIND_COUNT: usize = 64;

/// The positions of the messages by number of blocks, the longest first.
///
/// Counts the messages of each kind, which gives the place of the first, then puts each in its place: two passes, where a sort
/// by comparison takes a dozen.
#[expect(
    clippy::indexing_slicing,
    reason = "a kind is below their number, a place below the number of messages, and a position comes from the list"
)]
pub(super) fn longest_first(messages: &[Message<'_>]) -> Vec<usize> {
    let mut places = [0; KIND_COUNT];
    for message in messages {
        places[kind_of(message)] += 1;
    }
    let [longest_count, ..] = places;
    let mut count_before = 0;
    for place in &mut places {
        let count = *place;
        *place = count_before;
        count_before += count;
    }
    let mut positions = vec![0; messages.len()];
    for (position, message) in messages.iter().enumerate() {
        let place = &mut places[kind_of(message)];
        positions[*place] = position;
        *place += 1;
    }
    positions[..longest_count]
        .sort_unstable_by_key(|position| Reverse(messages[*position].block_count()));
    positions
}

/// 0 for the longest messages, then one more for each block less.
#[inline]
fn kind_of(message: &Message<'_>) -> usize {
    let block_count = usize::try_from(message.block_count()).unwrap_or(usize::MAX);
    KIND_COUNT - block_count.clamp(1, KIND_COUNT)
}
