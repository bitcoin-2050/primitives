// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! For the tests: lanes of the portable code, one after the other, on every processor. What the lanes of a processor are
//! compared with, and what shows the groups and their order right without them.

use super::super::{
    BLOCK_SIZE_BYTES, FinalBlocks, INITIAL_STATE, compress_blocks_portably, length_field,
};
use super::{
    Hash256, LaneEngine, Lanes, Message, MessageBlock, Passes, Sha256State, hash_in_lanes,
    hash_level_in_lanes,
};

/// As many lanes as asked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ReferenceLanes;

impl<const LANES: usize> Lanes<LANES> for ReferenceLanes {
    fn compress(self, states: &mut [Sha256State; LANES], blocks: &[&[MessageBlock]; LANES]) {
        let [first_blocks, ..] = blocks.as_slice() else {
            return;
        };
        for (state, blocks_of_lane) in states.iter_mut().zip(blocks) {
            assert_eq!(
                blocks_of_lane.len(),
                first_blocks.len(),
                "every lane has as many blocks"
            );
            compress_blocks_portably(state, blocks_of_lane);
        }
    }

    fn finish(
        self,
        states: &mut [Sha256State; LANES],
        last_blocks: &[&[MessageBlock]; LANES],
        passes: Passes,
    ) -> [Hash256; LANES] {
        self.compress(states, last_blocks);
        states.each_ref().map(|state| {
            let digest = Hash256::from_state_words(state);
            match passes {
                Passes::One => digest,
                Passes::Two => digest.hashed_again(),
            }
        })
    }

    fn hash_pairs(self, pairs: &[[Hash256; 2]; LANES]) -> [Hash256; LANES] {
        pairs.each_ref().map(|pair| {
            let mut state = INITIAL_STATE;
            compress_blocks_portably(&mut state, &[Hash256::joined(pair)]);
            let padding = FinalBlocks::pad(&[], length_field(BLOCK_SIZE_BYTES as u64));
            compress_blocks_portably(&mut state, padding.as_blocks());
            Hash256::from_state_words(&state).hashed_again()
        })
    }
}

/// What the tests hash with.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Engine {
    /// Eight lanes, as many as with the vectors of AVX2.
    Reference,
    /// Two, as many as with the instructions of ARM.
    TwoReferenceLanes,
    OfThisProcessor(LaneEngine),
}

/// Every way this processor hashes several messages at once, those that it would not choose included.
pub(crate) fn engines() -> Vec<Engine> {
    let mut engines = vec![Engine::Reference, Engine::TwoReferenceLanes];
    engines.extend(LaneEngine::of_this_processor().map(Engine::OfThisProcessor));
    engines
}

pub(crate) fn hash_by(engine: Engine, messages: &[Message<'_>], passes: Passes) -> Vec<Hash256> {
    match engine {
        Engine::Reference => hash_in_lanes::<8>(ReferenceLanes, messages, passes),
        Engine::TwoReferenceLanes => hash_in_lanes::<2>(ReferenceLanes, messages, passes),
        Engine::OfThisProcessor(lanes) => lanes.hash_messages(messages, passes),
    }
}

pub(crate) fn double_sha256_by(engine: Engine, messages: &[Message<'_>]) -> Vec<Hash256> {
    hash_by(engine, messages, Passes::Two)
}

pub(crate) fn parents_by(engine: Engine, level: &[Hash256]) -> Vec<Hash256> {
    match engine {
        Engine::Reference => hash_level_in_lanes::<8>(ReferenceLanes, level),
        Engine::TwoReferenceLanes => hash_level_in_lanes::<2>(ReferenceLanes, level),
        Engine::OfThisProcessor(lanes) => lanes.hash_level(level),
    }
}
