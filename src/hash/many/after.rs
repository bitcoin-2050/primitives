// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Many short messages that begin alike, a secret for instance: the beginning is hashed once, and what is left of each
//! message goes in a lane beside others of the same shape.
//!
//! Nothing is put in order here, as `many/group.rs` does: rows of a table and coins have a few shapes only. A message waits
//! for others of its shape, and leaves with them once there is one for each lane.

use alloc::vec;
use alloc::vec::Vec;

use super::super::{
    CompressionBackend, FinalBlocks, Hash256, MessageBlock, Sha256State, digest_from, length_field,
};
use super::{Lanes, Passes};

/// The whole blocks of a message that takes a lane, at most: a longer one gains little, and goes alone.
const MOST_WHOLE_BLOCKS: usize = 2;
/// One shape for each count of whole blocks, from none on, and for one or two blocks at the end.
const SHAPE_COUNT: usize = (MOST_WHOLE_BLOCKS + 1) * 2;
/// Fewer messages than this take less time one after the other: a block in each of eight lanes takes twice the time of one
/// block alone.
const FEWEST_MESSAGES_IN_LANES: usize = 3;

/// What every message begins with: whole blocks, and the state that they gave.
///
/// No `Debug`: the state of a secret is enough to hash after it.
#[derive(Clone, Copy)]
pub(crate) struct Beginning {
    pub(crate) state: Sha256State,
    pub(crate) len_bytes: u64,
}

impl Beginning {
    /// The length that the padding of `message` says, the beginning included; modulo 2^64, as for any message.
    fn whole_len_bytes(&self, message: &[u8]) -> u64 {
        // Lossless: `usize` is never wider than `u64` here (asserted in `hash.rs`).
        self.len_bytes.wrapping_add(message.len() as u64)
    }

    fn hash_alone(&self, message: &[u8]) -> Hash256 {
        let backend = CompressionBackend::fastest_available();
        Hash256(digest_from(
            backend,
            self.state,
            message,
            self.whole_len_bytes(message),
        ))
    }
}

/// Messages of one shape that wait for enough others.
struct Waiting<'bytes, const LANES: usize> {
    count: usize,
    /// The place of each message among all.
    positions: [usize; LANES],
    messages: [&'bytes [u8]; LANES],
    whole_blocks: [&'bytes [MessageBlock]; LANES],
    last_blocks: [FinalBlocks; LANES],
}

impl<'bytes, const LANES: usize> Waiting<'bytes, LANES> {
    const NONE: Self = Waiting {
        count: 0,
        positions: [0; LANES],
        messages: [&[]; LANES],
        whole_blocks: [&[]; LANES],
        last_blocks: [const { FinalBlocks::ZEROS }; LANES],
    };

    /// Takes a message, and says whether every lane has one now.
    #[inline]
    fn take(
        &mut self,
        position: usize,
        message: &'bytes [u8],
        ending: &SplitEnding<'bytes>,
    ) -> bool {
        let places = self.positions.iter_mut().zip(&mut self.messages);
        let blocks = self.whole_blocks.iter_mut().zip(&mut self.last_blocks);
        if let Some(((its_position, its_message), (whole_blocks, last_blocks))) =
            places.zip(blocks).nth(self.count)
        {
            *its_position = position;
            *its_message = message;
            *whole_blocks = ending.whole_blocks;
            last_blocks.write([ending.tail, &[], &[]], ending.length_field);
            self.count += 1;
        }
        self.count == LANES
    }

    /// Puts the hash of each at its place, and waits for others.
    fn leave(&mut self, lanes: impl Lanes<LANES>, beginning: &Beginning, hashes: &mut [Hash256]) {
        let mut states = [beginning.state; LANES];
        let has_whole_blocks = self
            .whole_blocks
            .first()
            .is_some_and(|blocks| !blocks.is_empty());
        if has_whole_blocks {
            lanes.compress(&mut states, &self.whole_blocks);
        }
        let last_blocks = self.last_blocks.each_ref().map(FinalBlocks::as_blocks);
        let hashes_of_lanes = lanes.finish(&mut states, &last_blocks, Passes::One);
        let given = self.positions.iter().zip(hashes_of_lanes).take(self.count);
        for (position, hash) in given {
            put(hashes, *position, hash);
        }
        self.count = 0;
    }

    /// The last ones, that no other message joins.
    fn leave_the_rest(
        mut self,
        lanes: impl Lanes<LANES>,
        beginning: &Beginning,
        hashes: &mut [Hash256],
    ) {
        if self.count < FEWEST_MESSAGES_IN_LANES {
            let left = self.positions.iter().zip(self.messages).take(self.count);
            for (position, message) in left {
                put(hashes, *position, beginning.hash_alone(message));
            }
            return;
        }
        // The empty lanes work on the first message again.
        let [first_whole_blocks, ..] = self.whole_blocks.as_slice() else {
            return;
        };
        let (first_whole_blocks, first_last_blocks) =
            (*first_whole_blocks, self.last_blocks.first().cloned());
        for whole_blocks in self.whole_blocks.iter_mut().skip(self.count) {
            *whole_blocks = first_whole_blocks;
        }
        if let Some(first_last_blocks) = first_last_blocks {
            for last_blocks in self.last_blocks.iter_mut().skip(self.count) {
                *last_blocks = first_last_blocks.clone();
            }
        }
        self.leave(lanes, beginning, hashes);
    }
}

/// A message by where its blocks stand.
struct SplitEnding<'bytes> {
    whole_blocks: &'bytes [MessageBlock],
    tail: &'bytes [u8],
    length_field: [u8; size_of::<u64>()],
}

impl SplitEnding<'_> {
    /// The place of its shape among all; `None` for a message that goes alone.
    #[inline]
    fn shape(&self) -> Option<usize> {
        if self.whole_blocks.len() > MOST_WHOLE_BLOCKS {
            return None;
        }
        let has_two_last_blocks = FinalBlocks::takes_two_blocks(self.tail.len());
        Some(self.whole_blocks.len() * 2 + usize::from(has_two_last_blocks))
    }
}

#[inline]
fn put(hashes: &mut [Hash256], position: usize, hash: Hash256) {
    if let Some(place) = hashes.get_mut(position) {
        *place = hash;
    }
}

/// The SHA-256 of `beginning` followed by each message, in their order.
pub(super) fn hash_after<'bytes, const LANES: usize>(
    lanes: impl Lanes<LANES>,
    beginning: &Beginning,
    messages: impl ExactSizeIterator<Item = &'bytes [u8]>,
) -> Vec<Hash256> {
    let mut hashes = vec![Hash256::ZERO; messages.len()];
    let mut waiting = [const { Waiting::<LANES>::NONE }; SHAPE_COUNT];
    for (position, message) in messages.enumerate() {
        let (whole_blocks, tail) = message.as_chunks();
        let ending = SplitEnding {
            whole_blocks,
            tail,
            length_field: length_field(beginning.whole_len_bytes(message)),
        };
        let Some(alike) = ending.shape().and_then(|shape| waiting.get_mut(shape)) else {
            put(&mut hashes, position, beginning.hash_alone(message));
            continue;
        };
        if alike.take(position, message, &ending) {
            alike.leave(lanes, beginning, &mut hashes);
        }
    }
    for left in waiting {
        left.leave_the_rest(lanes, beginning, &mut hashes);
    }
    hashes
}
