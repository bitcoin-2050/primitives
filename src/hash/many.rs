// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The hashes of many messages, several at a time.
//!
//! The rounds of one message wait for each other; those of two messages do not. A processor compresses eight
//! messages at once with the vectors of AVX2, and two with the instructions of ARM: each one then has a lane.
//!
//! Messages go by groups, one in each lane, the longest first so that those of a group have about as many blocks:
//! `many/group.rs`. The few that are far longer than the others go before, in lanes that they leave as they end:
//! `many/long.rs`. Where the blocks of a message are, and its padding, is in `many/split.rs`.
//!
//! A short message takes no lane where it would lose time there: [`LaneEngine::shortest_message_bytes`].

use alloc::vec;
use alloc::vec::Vec;

mod after;
#[cfg(test)]
mod after_tests;
mod group;
#[cfg(test)]
mod lanes_tests;
mod long;
mod order;
#[cfg(test)]
pub(crate) mod reference_lanes;
mod split;
#[cfg(test)]
mod tests;

use self::after::{Beginning, hash_after};
use self::group::{hash_ends, hash_messages};
use self::long::compress_long_messages;
use self::order::longest_first;
use super::{
    BLOCK_SIZE_BYTES, DIGEST_SIZE_BYTES, Hash256, MIN_PADDING_LEN_BYTES, MessageBlock, Sha256,
    Sha256Backend, Sha256State,
};
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use crate::sha256_arm::ArmSha2;
#[cfg(target_arch = "x86_64")]
use crate::{sha256_avx2::X86Avx2, sha256_x86::X86ShaNi};

/// The bytes that stand apart on each side of a [`Message::Framed`].
pub(crate) const FRAME_SIZE_BYTES: usize = 4;

/// As many messages are put in order at once: enough to fill the lanes, whatever their lengths, and few enough to stay in the
/// memory next to the processor.
const BATCH_SIZE: usize = 2048;

/// Two lanes give back the time of putting messages in order from here on: 8 KiB.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
const FEWEST_BLOCKS_IN_ARM_LANES: u64 = 128;

/// How many times SHA-256 is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Passes {
    One,
    Two,
}

/// A message to hash.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Message<'bytes> {
    Whole(&'bytes [u8]),
    /// Three pieces, hashed as if they were one after the other.
    Framed {
        first: &'bytes [u8; FRAME_SIZE_BYTES],
        middle: &'bytes [u8],
        last: &'bytes [u8; FRAME_SIZE_BYTES],
    },
}

impl Message<'_> {
    fn len_bytes(&self) -> u64 {
        // Lossless: `usize` is never wider than `u64` here (asserted in `hash.rs`).
        match self {
            Message::Whole(bytes) => bytes.len() as u64,
            Message::Framed { middle, .. } => (middle.len() as u64).wrapping_add(8),
        }
    }

    /// How many blocks it takes, its padding included.
    #[inline]
    fn block_count(&self) -> u64 {
        let padded_len_bytes = self
            .len_bytes()
            .saturating_add(MIN_PADDING_LEN_BYTES as u64);
        padded_len_bytes.div_ceil(BLOCK_SIZE_BYTES as u64)
    }

    /// Its hash, with no other message beside it.
    #[inline]
    pub(crate) fn hash_alone(&self, passes: Passes) -> Hash256 {
        let hasher = match (self, passes) {
            (Message::Whole(bytes), Passes::One) => return Hash256(Sha256::digest(bytes)),
            (Message::Whole(bytes), Passes::Two) => return Hash256::double_sha256(bytes),
            (
                Message::Framed {
                    first,
                    middle,
                    last,
                },
                _,
            ) => {
                let mut hasher = Sha256::new();
                hasher.update(first.as_slice());
                hasher.update(middle);
                hasher.update(last.as_slice());
                hasher
            }
        };
        match passes {
            Passes::One => Hash256(hasher.finalize()),
            Passes::Two => Hash256::from_first_sha256_pass(hasher),
        }
    }
}

/// Compresses several messages at once, one in each lane.
pub(crate) trait Lanes<const LANES: usize>: Copy {
    /// Compresses into each state the blocks of its lane. Every lane has as many.
    fn compress(self, states: &mut [Sha256State; LANES], blocks: &[&[MessageBlock]; LANES]);

    /// Compresses the last blocks of the messages, as many in every lane, and gives their hashes.
    fn finish(
        self,
        states: &mut [Sha256State; LANES],
        last_blocks: &[&[MessageBlock]; LANES],
        passes: Passes,
    ) -> [Hash256; LANES];

    /// The double SHA-256 of each pair, a message of 64 bytes.
    fn hash_pairs(self, pairs: &[[Hash256; 2]; LANES]) -> [Hash256; LANES];
}

/// The block at `index` in each lane; `None` past the end of a lane.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn blocks_at<'blocks, const LANES: usize>(
    blocks: &[&'blocks [MessageBlock]; LANES],
    index: usize,
) -> Option<[&'blocks MessageBlock; LANES]> {
    const NO_BLOCK: &MessageBlock = &[0; BLOCK_SIZE_BYTES];
    let mut found = [NO_BLOCK; LANES];
    for (place, blocks_of_lane) in found.iter_mut().zip(blocks) {
        *place = blocks_of_lane.get(index)?;
    }
    Some(found)
}

/// What compresses several messages at once on the running processor.
#[derive(Debug, Clone, Copy)]
pub(crate) enum LaneEngine {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    ArmInstructions(ArmSha2),
    #[cfg(target_arch = "x86_64")]
    X86Vectors(X86Avx2),
}

impl LaneEngine {
    /// The lanes of this processor, when they beat one message after the other. The x86 instructions for SHA-256 are
    /// faster on one message than the vectors on eight.
    pub(crate) fn if_faster() -> Option<LaneEngine> {
        #[cfg(target_arch = "x86_64")]
        if X86ShaNi::detect().is_some() {
            return None;
        }
        LaneEngine::of_this_processor()
    }

    fn of_this_processor() -> Option<LaneEngine> {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        let engine = ArmSha2::detect().map(LaneEngine::ArmInstructions);
        #[cfg(target_arch = "x86_64")]
        let engine = X86Avx2::detect().map(LaneEngine::X86Vectors);
        #[cfg(not(any(
            all(target_arch = "aarch64", target_endian = "little"),
            target_arch = "x86_64"
        )))]
        let engine = None;
        engine
    }

    /// Whether these messages take less time in lanes, that of putting them in order included.
    fn gains_from(self, load: &LaneLoad, passes: Passes) -> bool {
        match self {
            // Eight kibibytes give back that time.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LaneEngine::ArmInstructions(_) => {
                load.blocks_to_compress(passes) >= FEWEST_BLOCKS_IN_ARM_LANES
            }
            // A block in each of eight lanes takes about twice the time of one block alone, and a little less in the second
            // pass, whose message is in the vectors already.
            #[cfg(target_arch = "x86_64")]
            LaneEngine::X86Vectors(_) => {
                let (alone, in_lanes) = (
                    load.blocks_to_compress(passes),
                    load.steps_of_groups::<8>(passes),
                );
                match passes {
                    Passes::One => alone > in_lanes.saturating_mul(2),
                    Passes::Two => alone.saturating_mul(10) >= in_lanes.saturating_mul(17),
                }
            }
        }
    }

    /// The length from which a message takes less time in a lane than out of the lanes.
    fn shortest_message_bytes(self, passes: Passes) -> u64 {
        match (self, passes) {
            // Five blocks with the padding. The blocks of a shorter message are over before those of the next ones have to
            // wait: a processor reads that far ahead, and compresses two messages at once by itself.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            (LaneEngine::ArmInstructions(_), Passes::One) => 248,
            // Three: the second pass is a block more, and waits for the first.
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            (LaneEngine::ArmInstructions(_), Passes::Two) => 120,
            #[cfg(target_arch = "x86_64")]
            (LaneEngine::X86Vectors(_), _) => 0,
        }
    }

    /// Whether this message takes a lane.
    #[inline]
    fn takes(self, message: &Message<'_>, passes: Passes) -> bool {
        message.len_bytes() >= self.shortest_message_bytes(passes)
    }

    /// The hash of each message, in their order: in a lane, or alone when it is too short for one.
    fn hash_batch<'bytes>(
        self,
        messages: impl ExactSizeIterator<Item = Message<'bytes>> + Clone,
        passes: Passes,
    ) -> Vec<Hash256> {
        let mut in_lanes = Vec::with_capacity(messages.len());
        in_lanes.extend(
            messages
                .clone()
                .filter(|message| self.takes(message, passes)),
        );
        let hashes = self.hash_messages(&in_lanes, passes);
        if hashes.len() == messages.len() {
            return hashes;
        }
        let mut hashes_of_lanes = hashes.into_iter();
        let hash_of = |message: Message| {
            if self.takes(&message, passes) {
                // One for each message that took a lane, in the same order.
                hashes_of_lanes
                    .next()
                    .unwrap_or_else(|| message.hash_alone(passes))
            } else {
                message.hash_alone(passes)
            }
        };
        messages.map(hash_of).collect()
    }

    fn hash_messages(self, messages: &[Message<'_>], passes: Passes) -> Vec<Hash256> {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LaneEngine::ArmInstructions(lanes) => hash_in_lanes(lanes, messages, passes),
            #[cfg(target_arch = "x86_64")]
            LaneEngine::X86Vectors(lanes) => hash_in_lanes(lanes, messages, passes),
        }
    }

    /// The lanes, where even a message of one block takes less time in them.
    fn if_faster_for_short_messages() -> Option<LaneEngine> {
        LaneEngine::if_faster().filter(|engine| engine.shortest_message_bytes(Passes::One) == 0)
    }

    /// The hash of `beginning` followed by each message, in their order.
    fn hash_after<'bytes>(
        self,
        beginning: &Beginning,
        messages: impl ExactSizeIterator<Item = &'bytes [u8]>,
    ) -> Vec<Hash256> {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LaneEngine::ArmInstructions(lanes) => hash_after(lanes, beginning, messages),
            #[cfg(target_arch = "x86_64")]
            LaneEngine::X86Vectors(lanes) => hash_after(lanes, beginning, messages),
        }
    }

    /// The parents of a level of a Merkle tree, the last node of an odd level paired with itself.
    pub(crate) fn hash_level(self, level: &[Hash256]) -> Vec<Hash256> {
        match self {
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            LaneEngine::ArmInstructions(lanes) => hash_level_in_lanes(lanes, level),
            #[cfg(target_arch = "x86_64")]
            LaneEngine::X86Vectors(lanes) => hash_level_in_lanes(lanes, level),
        }
    }
}

/// What messages would give the lanes to do.
#[derive(Debug, Clone, Copy, Default)]
struct LaneLoad {
    messages: u64,
    blocks: u64,
    longest_message_blocks: u64,
}

impl LaneLoad {
    fn of_messages<'bytes>(messages: impl Iterator<Item = Message<'bytes>>) -> LaneLoad {
        let mut load = LaneLoad::default();
        for message in messages {
            let block_count = message.block_count();
            load.messages += 1;
            load.blocks = load.blocks.saturating_add(block_count);
            load.longest_message_blocks = load.longest_message_blocks.max(block_count);
        }
        load
    }

    /// The digest of a first pass is one block more.
    fn blocks_to_compress(&self, passes: Passes) -> u64 {
        match passes {
            Passes::One => self.blocks,
            Passes::Two => self.blocks.saturating_add(self.messages),
        }
    }

    /// The blocks that the lanes compress one after the other, at least: a group takes as long as its longest message.
    #[cfg(target_arch = "x86_64")]
    fn steps_of_groups<const LANES: u64>(&self, passes: Passes) -> u64 {
        let groups = self.messages.div_ceil(LANES);
        let first_pass = self
            .longest_message_blocks
            .saturating_add(groups.saturating_sub(1));
        match passes {
            Passes::One => first_pass,
            Passes::Two => first_pass.saturating_add(groups),
        }
    }
}

/// The hash of each of `messages`, in their order, with what this processor has fastest.
pub(crate) fn hash_of_each(messages: &[Message<'_>], passes: Passes) -> Vec<Hash256> {
    let in_lanes = hash_in_lanes_if_faster(messages, |message| *message, passes);
    in_lanes.unwrap_or_else(|| {
        let alone = |message: &Message| message.hash_alone(passes);
        messages.iter().map(alone).collect()
    })
}

/// [`hash_of_each`] for messages in one piece, or `None` when each takes no more time alone.
fn hash_each_whole(messages: &[impl AsRef<[u8]>], passes: Passes) -> Option<Vec<Hash256>> {
    hash_in_lanes_if_faster(messages, |message| Message::Whole(message.as_ref()), passes)
}

fn hash_in_lanes_if_faster<'given, Given>(
    given: &'given [Given],
    message_of: impl Fn(&'given Given) -> Message<'given> + Copy,
    passes: Passes,
) -> Option<Vec<Hash256>> {
    if given.len() < 2 {
        return None;
    }
    let engine = LaneEngine::if_faster()?;
    let messages = given.iter().map(message_of);
    let in_lanes = messages.filter(|message| engine.takes(message, passes));
    if !engine.gains_from(&LaneLoad::of_messages(in_lanes), passes) {
        return None;
    }
    if given.len() <= BATCH_SIZE {
        return Some(engine.hash_batch(given.iter().map(message_of), passes));
    }
    let mut hashes = Vec::with_capacity(given.len());
    for batch in given.chunks(BATCH_SIZE) {
        hashes.append(&mut engine.hash_batch(batch.iter().map(message_of), passes));
    }
    Some(hashes)
}

fn hash_in_lanes<const LANES: usize>(
    lanes: impl Lanes<LANES>,
    messages: &[Message<'_>],
    passes: Passes,
) -> Vec<Hash256> {
    let mut hashes = vec![Hash256::ZERO; messages.len()];
    let positions = longest_first(messages);
    let (ends, positions_left) = compress_long_messages(lanes, messages, &positions);
    hash_ends(lanes, &ends, passes, &mut hashes);
    hash_messages(lanes, messages, positions_left, passes, &mut hashes);
    hashes
}

fn hash_level_in_lanes<const LANES: usize>(
    lanes: impl Lanes<LANES>,
    level: &[Hash256],
) -> Vec<Hash256> {
    let (pairs, odd_last) = level.as_chunks::<2>();
    let (groups, last_pairs) = pairs.as_chunks::<LANES>();
    let mut parents = Vec::with_capacity(level.len().div_ceil(2));
    for group in groups {
        parents.extend_from_slice(&lanes.hash_pairs(group));
    }
    // Fewer pairs than lanes, and the odd node with itself: they take some lanes of a last group.
    let odd_pair = odd_last.iter().map(|last| [*last, *last]);
    let mut last_group = [[Hash256::ZERO; 2]; LANES];
    let mut left_count = 0;
    for (place, pair) in last_group
        .iter_mut()
        .zip(last_pairs.iter().copied().chain(odd_pair))
    {
        *place = pair;
        left_count += 1;
    }
    match last_group.split_at(left_count) {
        ([], _) => {}
        // Alone, a pair takes less time without lanes: each level up to the root has one.
        ([pair], _) => parents.push(Hash256::double_sha256(&Hash256::joined(pair))),
        _ => parents.extend(lanes.hash_pairs(&last_group).into_iter().take(left_count)),
    }
    parents
}

impl Sha256 {
    /// The SHA-256 of each message, in their order: what [`Sha256::digest`] gives for each. It takes no more time, and
    /// up to four times less where the processor gains from several messages at once: on x86 with AVX2 and without
    /// the instructions for SHA-256, or on ARM, by a fifth at most, when they are longer than 247 bytes.
    ///
    /// ```
    /// use bitcoin2050_primitives::Sha256;
    ///
    /// let pieces = ["one", "two", "three"];
    /// let digests = Sha256::digest_many(&pieces);
    /// assert_eq!(digests[1], Sha256::digest(b"two"));
    /// ```
    #[must_use]
    pub fn digest_many(messages: &[impl AsRef<[u8]>]) -> Vec<[u8; DIGEST_SIZE_BYTES]> {
        if let Some(hashes) = hash_each_whole(messages, Passes::One) {
            return hashes.into_iter().map(|Hash256(digest)| digest).collect();
        }
        let alone = messages
            .iter()
            .map(|message| Sha256::digest(message.as_ref()));
        alone.collect()
    }

    /// [`Sha256::digest_after`] of each message, in their order: a secret hashed once, then the rows of a table. It takes no
    /// more time, and up to four times less for rows of up to 180 bytes, on x86 with AVX2 and without the instructions for
    /// SHA-256.
    ///
    /// These digests are no signature, whatever the secret: see [`Sha256::digest_after`]. [`HmacSha256`](crate::HmacSha256)
    /// signs.
    ///
    /// ```
    /// use bitcoin2050_primitives::Sha256;
    ///
    /// let mut after_the_secret = Sha256::new();
    /// after_the_secret.update(&[7; 64]);
    /// let digests = after_the_secret.digest_many_after(&["apples", "pears"]);
    /// assert_eq!(digests[1], after_the_secret.digest_after(b"pears"));
    /// ```
    #[must_use]
    pub fn digest_many_after(&self, messages: &[impl AsRef<[u8]>]) -> Vec<[u8; DIGEST_SIZE_BYTES]> {
        // The lanes are instructions of this processor: a hasher of the portable code takes none.
        let engine = match self.backend() {
            Sha256Backend::Portable => None,
            Sha256Backend::ArmSha2 | Sha256Backend::X86ShaNi | Sha256Backend::X86Avx2 => {
                LaneEngine::if_faster_for_short_messages()
            }
        };
        if let (Some(engine), Some(beginning)) = (engine, self.as_beginning()) {
            let hashes = engine.hash_after(&beginning, messages.iter().map(AsRef::as_ref));
            return hashes.into_iter().map(|Hash256(digest)| digest).collect();
        }
        let alone = messages
            .iter()
            .map(|message| self.digest_after(message.as_ref()));
        alone.collect()
    }

    /// What this hasher received, when it is whole blocks.
    fn as_beginning(&self) -> Option<Beginning> {
        self.pending.is_empty().then_some(Beginning {
            state: self.state,
            len_bytes: self.message_len_bytes,
        })
    }
}

impl Hash256 {
    /// [`Hash256::double_sha256`] of each message, in their order. As [`Sha256::digest_many`], it takes no more time, and up
    /// to four times less.
    ///
    /// ```
    /// use bitcoin2050_primitives::Hash256;
    ///
    /// let hashes = Hash256::double_sha256_many(&["one", "two", "three"]);
    /// assert_eq!(hashes[2], Hash256::double_sha256(b"three"));
    /// ```
    #[must_use]
    pub fn double_sha256_many(messages: &[impl AsRef<[u8]>]) -> Vec<Hash256> {
        if let Some(hashes) = hash_each_whole(messages, Passes::Two) {
            return hashes;
        }
        let alone = messages
            .iter()
            .map(|message| Hash256::double_sha256(message.as_ref()));
        alone.collect()
    }
}
