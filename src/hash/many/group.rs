// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Messages that go together, one in each lane.

use super::super::{FinalBlocks, Hash256, INITIAL_STATE, MessageBlock, Sha256State};
use super::split::{Shape, SplitMessage};
use super::{Lanes, Message, Passes};

/// The end of a message, and the state that its other blocks gave.
#[derive(Clone, Copy)]
pub(super) struct MessageEnd<'bytes> {
    /// The place of the message among all.
    pub(super) position: usize,
    pub(super) message: SplitMessage<'bytes>,
    pub(super) state: Sha256State,
}

/// Puts at its place in `hashes` the hash of each message that has its position in `positions`, by groups.
pub(super) fn hash_messages<const LANES: usize>(
    lanes: impl Lanes<LANES>,
    messages: &[Message<'_>],
    positions: &[usize],
    passes: Passes,
    hashes: &mut [Hash256],
) {
    let mut waiting = groups_of::<_, LANES>(positions);
    hash_by_groups(lanes, passes, hashes, |group| {
        let group_positions = waiting.next()?;
        group.prepare(messages, &group_positions);
        Some(())
    });
}

/// Puts at its place in `hashes` the hash of the message that each end finishes, by groups.
pub(super) fn hash_ends<const LANES: usize>(
    lanes: impl Lanes<LANES>,
    ends: &[MessageEnd<'_>],
    passes: Passes,
    hashes: &mut [Hash256],
) {
    let mut waiting = groups_of::<_, LANES>(ends);
    hash_by_groups(lanes, passes, hashes, |group| {
        let group_ends = waiting.next()?;
        group.prepare_ends(&group_ends);
        Some(())
    });
}

/// Hashes the groups that `prepare_next` gives, until it has no other.
///
/// Each group is prepared while the one before is compressed. A processor reads ahead of the instructions that wait: given
/// the preparation of the next group right after the compression of this one, it does both at once; given it later, the lanes
/// stand still meanwhile, a tenth of the time on ARM.
fn hash_by_groups<'bytes, const LANES: usize>(
    lanes: impl Lanes<LANES>,
    passes: Passes,
    hashes: &mut [Hash256],
    mut prepare_next: impl FnMut(&mut Group<'bytes, LANES>) -> Option<()>,
) {
    let [first_group, second_group] = &mut [Group::EMPTY, Group::EMPTY];
    let (mut current, mut next) = (first_group, second_group);
    let mut prepared = prepare_next(current);
    while prepared.is_some() {
        let group_hashes = current.hash(lanes, passes, || prepared = prepare_next(next));
        for (position, hash) in current.positions.iter().zip(group_hashes) {
            if let Some(place) = hashes.get_mut(*position) {
                *place = hash;
            }
        }
        (current, next) = (next, current);
    }
}

/// The elements by groups of as many as the lanes. When the last ones are fewer, the first of them takes the other lanes too.
fn groups_of<Element: Copy, const LANES: usize>(
    elements: &[Element],
) -> impl Iterator<Item = [Element; LANES]> {
    let (groups, rest) = elements.as_chunks::<LANES>();
    let last_group = rest.first().map(|first| {
        let mut last_group = [*first; LANES];
        for (place, element) in last_group.iter_mut().zip(rest) {
            *place = *element;
        }
        last_group
    });
    groups.iter().copied().chain(last_group)
}

struct Group<'bytes, const LANES: usize> {
    /// The place of each message among all.
    positions: [usize; LANES],
    messages: [SplitMessage<'bytes>; LANES],
    /// The end of each with its padding.
    last_blocks: [FinalBlocks; LANES],
    /// What the blocks already compressed gave; `None` when none was.
    states: Option<[Sha256State; LANES]>,
    /// `None` when they have not the same.
    common_shape: Option<Shape>,
}

impl<'bytes, const LANES: usize> Group<'bytes, LANES> {
    const EMPTY: Self = Group {
        positions: [0; LANES],
        messages: [SplitMessage::EMPTY; LANES],
        last_blocks: [const { FinalBlocks::ZEROS }; LANES],
        states: None,
        common_shape: None,
    };

    #[inline]
    fn prepare(&mut self, messages: &[Message<'bytes>], positions: &[usize; LANES]) {
        self.positions = *positions;
        for (place, position) in self.messages.iter_mut().zip(positions) {
            if let Some(message) = messages.get(*position) {
                *place = SplitMessage::new(message);
            }
        }
        self.prepare_last_blocks();
    }

    fn prepare_ends(&mut self, ends: &[MessageEnd<'bytes>; LANES]) {
        self.positions = ends.map(|end| end.position);
        self.messages = ends.map(|end| end.message.end_alone());
        self.states = Some(ends.map(|end| end.state));
        self.prepare_last_blocks();
    }

    #[inline]
    fn prepare_last_blocks(&mut self) {
        for (last_blocks, message) in self.last_blocks.iter_mut().zip(&self.messages) {
            message.write_last_blocks(last_blocks);
        }
        self.common_shape = common_shape(&self.messages);
    }

    /// The hashes of the messages. `meanwhile` is called as soon as the blocks before the last are given to the processor.
    #[inline]
    fn hash(
        &self,
        lanes: impl Lanes<LANES>,
        passes: Passes,
        meanwhile: impl FnOnce(),
    ) -> [Hash256; LANES] {
        let start_states = self.states.unwrap_or([INITIAL_STATE; LANES]);
        let Some(shape) = self.common_shape else {
            meanwhile();
            return self.hash_unlike(lanes, passes, start_states);
        };
        let mut states = start_states;
        if shape.has_first_block {
            let first_blocks = self.messages.each_ref().map(SplitMessage::first_block);
            lanes.compress(&mut states, &first_blocks.each_ref().map(Option::as_slice));
        }
        if shape.whole_block_count > 0 {
            let whole_blocks = self.messages.each_ref().map(|message| message.whole_blocks);
            lanes.compress(&mut states, &whole_blocks);
        }
        meanwhile();
        let last_blocks = self.last_blocks.each_ref().map(FinalBlocks::as_blocks);
        lanes.finish(&mut states, &last_blocks, passes)
    }

    /// Messages of several shapes end together: one that has fewer blocks than another starts later.
    fn hash_unlike(
        &self,
        lanes: impl Lanes<LANES>,
        passes: Passes,
        start_states: [Sha256State; LANES],
    ) -> [Hash256; LANES] {
        let first_blocks = self.messages.each_ref().map(SplitMessage::first_block);
        let mut cursors = self.cursors(&first_blocks);
        let most_steps = cursors.iter().map(Cursor::block_count).max().unwrap_or(0);
        for cursor in &mut cursors {
            cursor.steps_to_wait = most_steps - cursor.block_count();
        }
        let end_steps = cursors
            .iter()
            .map(Cursor::end_block_count)
            .min()
            .unwrap_or(0);
        let mut steps_left = most_steps - end_steps;
        let mut states = start_states;
        while steps_left > 0 {
            let steps = steady_steps(&cursors, steps_left);
            lanes.compress(&mut states, &next_blocks(&cursors, steps));
            for ((cursor, state), start_state) in
                cursors.iter_mut().zip(&mut states).zip(start_states)
            {
                if cursor.steps_to_wait > 0 {
                    *state = start_state;
                }
                cursor.advance(steps);
            }
            steps_left -= steps;
        }
        let last_blocks = cursors.each_ref().map(Cursor::next_run);
        lanes.finish(&mut states, &last_blocks, passes)
    }

    fn cursors<'blocks>(
        &'blocks self,
        first_blocks: &'blocks [Option<MessageBlock>; LANES],
    ) -> [Cursor<'blocks>; LANES] {
        let mut cursors = [Cursor::EMPTY; LANES];
        let made_blocks = first_blocks.iter().zip(&self.last_blocks);
        let blocks = self.messages.iter().zip(made_blocks);
        for (cursor, (message, (first_block, last_blocks))) in cursors.iter_mut().zip(blocks) {
            cursor.runs = [
                first_block.as_slice(),
                message.whole_blocks,
                last_blocks.as_blocks(),
            ];
        }
        cursors
    }
}

#[inline]
fn common_shape(messages: &[SplitMessage<'_>]) -> Option<Shape> {
    let mut shapes = messages.iter().map(SplitMessage::shape);
    let first_shape = shapes.next()?;
    shapes
        .all(|shape| shape == first_shape)
        .then_some(first_shape)
}

/// For how many steps no lane starts, ends, or goes on in another place: `most_steps` at most.
fn steady_steps(cursors: &[Cursor<'_>], most_steps: usize) -> usize {
    let steady_steps = cursors.iter().map(Cursor::steady_steps).min();
    steady_steps.unwrap_or(0).clamp(1, most_steps)
}

/// The next `count` blocks of each lane. One that waits works for nothing, on the blocks of another: the longest message
/// never waits.
fn next_blocks<'blocks, const LANES: usize>(
    cursors: &[Cursor<'blocks>; LANES],
    count: usize,
) -> [&'blocks [MessageBlock]; LANES] {
    let mut runs = cursors.iter().map(Cursor::next_run);
    let some_run = runs.find(|run| !run.is_empty()).unwrap_or_default();
    let some_blocks = some_run.get(..count).unwrap_or_default();
    cursors
        .each_ref()
        .map(|cursor| cursor.next_run().get(..count).unwrap_or(some_blocks))
}

/// How far a lane is in the blocks of its message.
#[derive(Clone, Copy)]
struct Cursor<'blocks> {
    /// Before its first block.
    steps_to_wait: usize,
    /// The blocks left, those of a run in one place.
    runs: [&'blocks [MessageBlock]; 3],
}

impl<'blocks> Cursor<'blocks> {
    const EMPTY: Cursor<'static> = Cursor {
        steps_to_wait: 0,
        runs: [&[]; 3],
    };

    fn block_count(&self) -> usize {
        let [first, whole, last] = self.runs;
        first.len() + whole.len() + last.len()
    }

    fn end_block_count(&self) -> usize {
        let [_first, _whole, last] = self.runs;
        last.len()
    }

    /// The blocks that come next, in one place; none while it waits.
    fn next_run(&self) -> &'blocks [MessageBlock] {
        if self.steps_to_wait > 0 {
            return &[];
        }
        let mut runs = self.runs.into_iter();
        runs.find(|run| !run.is_empty()).unwrap_or_default()
    }

    /// How many steps go on in the same way.
    fn steady_steps(&self) -> usize {
        if self.steps_to_wait > 0 {
            return self.steps_to_wait;
        }
        self.next_run().len()
    }

    fn advance(&mut self, steps: usize) {
        if self.steps_to_wait > 0 {
            self.steps_to_wait -= steps;
            return;
        }
        if let Some(run) = self.runs.iter_mut().find(|run| !run.is_empty()) {
            *run = run.get(steps..).unwrap_or_default();
        }
    }
}
