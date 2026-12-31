// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The messages far longer than the others. In a group, every other lane would wait for them: here a message that ends leaves
//! its lane to the next, and shorter ones keep the lanes busy until the last long one is over.

use alloc::vec::Vec;

use super::super::{CompressionBackend, INITIAL_STATE, MessageBlock, Sha256State};
use super::group::MessageEnd;
use super::split::SplitMessage;
use super::{Lanes, Message};

/// A message with this many blocks to read where they stand, about 4 KiB, or more is long.
const FEWEST_BLOCKS_OF_A_LONG_MESSAGE: usize = 61;

/// Alone, a message goes as fast without lanes.
const FEWEST_BUSY_LANES: usize = 2;

/// Compresses the long messages but their last blocks, and the next ones of `positions` in the lanes that they leave.
/// `positions` starts with the longest messages. Gives the ends to finish, and the positions of the messages not begun.
pub(super) fn compress_long_messages<'bytes, 'order, const LANES: usize>(
    lanes: impl Lanes<LANES>,
    messages: &[Message<'bytes>],
    positions: &'order [usize],
) -> (Vec<MessageEnd<'bytes>>, &'order [usize]) {
    let mut turns = Turns {
        messages,
        waiting: positions,
        places: [None; LANES],
        states: [INITIAL_STATE; LANES],
        ends: Vec::new(),
    };
    while turns.has_a_long_message() {
        turns.fill_the_places();
        turns.compress_what_all_have(lanes);
    }
    while turns.busy_count() > 0 {
        turns.compress_what_all_have(lanes);
    }
    (turns.ends, turns.waiting)
}

/// A message that has a lane.
#[derive(Clone, Copy)]
struct Compressing<'bytes> {
    /// Its place among all.
    position: usize,
    message: SplitMessage<'bytes>,
    /// Without the last ones, which need a padding. Never empty.
    blocks_left: &'bytes [MessageBlock],
}

struct Turns<'messages, 'bytes, 'order, const LANES: usize> {
    messages: &'messages [Message<'bytes>],
    waiting: &'order [usize],
    /// One for each lane.
    places: [Option<Compressing<'bytes>>; LANES],
    states: [Sha256State; LANES],
    ends: Vec<MessageEnd<'bytes>>,
}

impl<'bytes, const LANES: usize> Turns<'_, 'bytes, '_, LANES> {
    /// In a lane, or the next to have one.
    fn has_a_long_message(&self) -> bool {
        let in_lanes = self.places.iter().flatten().map(|place| place.message);
        in_lanes
            .chain(self.next_message())
            .any(|message| message.whole_blocks.len() >= FEWEST_BLOCKS_OF_A_LONG_MESSAGE)
    }

    fn next_message(&self) -> Option<SplitMessage<'bytes>> {
        let position = self.waiting.first()?;
        self.messages.get(*position).map(SplitMessage::new)
    }

    fn busy_count(&self) -> usize {
        self.places.iter().flatten().count()
    }

    fn fill_the_places(&mut self) {
        let backend = CompressionBackend::fastest_available();
        for lane in 0..LANES {
            let (Some(None), Some(message)) = (self.places.get(lane), self.next_message()) else {
                continue;
            };
            // Those that follow are not longer: a group takes them.
            if message.whole_blocks.is_empty() {
                return;
            }
            if let (Some(place), Some(state), [position, waiting @ ..]) = (
                self.places.get_mut(lane),
                self.states.get_mut(lane),
                self.waiting,
            ) {
                *state = INITIAL_STATE;
                backend.compress_blocks(state, message.first_block().as_slice());
                *place = Some(Compressing {
                    position: *position,
                    message,
                    blocks_left: message.whole_blocks,
                });
                self.waiting = waiting;
            }
        }
    }

    /// Compresses in every lane as many blocks as the shortest message has left.
    fn compress_what_all_have(&mut self, lanes: impl Lanes<LANES>) {
        let runs = self.places.iter().flatten().map(|place| place.blocks_left);
        let fewest_blocks = runs.min_by_key(|run| run.len()).unwrap_or_default();
        let steps = fewest_blocks.len();
        if self.busy_count() < FEWEST_BUSY_LANES {
            let backend = CompressionBackend::fastest_available();
            for (place, state) in self.places.iter().zip(&mut self.states) {
                if place.is_some() {
                    backend.compress_blocks(state, fewest_blocks);
                }
            }
        } else {
            // A lane without a message works for nothing, on the blocks of another.
            let blocks = self.places.each_ref().map(|place| {
                let run = place.map_or(fewest_blocks, |place| place.blocks_left);
                run.get(..steps).unwrap_or(fewest_blocks)
            });
            lanes.compress(&mut self.states, &blocks);
        }
        self.advance(steps);
    }

    /// Goes on after `steps` blocks of each message. One that has no other leaves its place.
    fn advance(&mut self, steps: usize) {
        for (place, state) in self.places.iter_mut().zip(&self.states) {
            let Some(compressing) = place else {
                continue;
            };
            compressing.blocks_left = compressing.blocks_left.get(steps..).unwrap_or_default();
            if compressing.blocks_left.is_empty() {
                self.ends.push(MessageEnd {
                    position: compressing.position,
                    message: compressing.message,
                    state: *state,
                });
                *place = None;
            }
        }
    }
}
