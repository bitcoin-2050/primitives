// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The blocks of a message, by where they stand: only the first and the last ones are ever put together.

use super::super::{
    BLOCK_SIZE_BYTES, FinalBlocks, MIN_PADDING_LEN_BYTES, MessageBlock, length_field,
};
use super::{FRAME_SIZE_BYTES, Message};

/// What the first block of a framed message takes from its middle.
const FIRST_BLOCK_REST_BYTES: usize = BLOCK_SIZE_BYTES - FRAME_SIZE_BYTES;

#[derive(Debug, Clone, Copy)]
pub(super) struct SplitMessage<'bytes> {
    /// The first block, when it stands in two places.
    first_block: Option<FirstBlock<'bytes>>,
    /// Those that are read where they stand.
    pub(super) whole_blocks: &'bytes [MessageBlock],
    /// The bytes after them, which need a padding.
    end_pieces: [&'bytes [u8]; 3],
    len_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct FirstBlock<'bytes> {
    start: &'bytes [u8; FRAME_SIZE_BYTES],
    rest: &'bytes [u8; FIRST_BLOCK_REST_BYTES],
}

/// What messages must have in common to go side by side from their first block to their last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Shape {
    pub(super) has_first_block: bool,
    pub(super) whole_block_count: usize,
    end_block_count: usize,
}

impl<'bytes> SplitMessage<'bytes> {
    pub(super) const EMPTY: SplitMessage<'static> = SplitMessage {
        first_block: None,
        whole_blocks: &[],
        end_pieces: [&[]; 3],
        len_bytes: 0,
    };

    #[inline]
    pub(super) fn new(message: &Message<'bytes>) -> SplitMessage<'bytes> {
        let (first_block, whole_blocks, end_pieces) = match message {
            Message::Whole(bytes) => {
                let (whole_blocks, tail) = bytes.as_chunks();
                (None, whole_blocks, [tail, &[], &[]])
            }
            Message::Framed {
                first,
                middle,
                last,
            } => match middle.split_first_chunk() {
                Some((rest, after)) => {
                    let (whole_blocks, tail) = after.as_chunks();
                    let first_block = FirstBlock { start: first, rest };
                    (Some(first_block), whole_blocks, [tail, *last, &[]])
                }
                None => (None, &[][..], [first.as_slice(), middle, *last]),
            },
        };
        SplitMessage {
            first_block,
            whole_blocks,
            end_pieces,
            len_bytes: message.len_bytes(),
        }
    }

    #[inline]
    pub(super) fn shape(&self) -> Shape {
        Shape {
            has_first_block: self.first_block.is_some(),
            whole_block_count: self.whole_blocks.len(),
            end_block_count: self.end_block_count(),
        }
    }

    #[inline]
    fn end_block_count(&self) -> usize {
        let [first, second, third] = self.end_pieces;
        let end_len_bytes = first.len() + second.len() + third.len();
        (end_len_bytes + MIN_PADDING_LEN_BYTES).div_ceil(BLOCK_SIZE_BYTES)
    }

    /// The first block, put together.
    #[inline]
    pub(super) fn first_block(&self) -> Option<MessageBlock> {
        let FirstBlock { start, rest } = self.first_block?;
        let mut block = [0; BLOCK_SIZE_BYTES];
        if let Some((block_start, block_rest)) = block.split_first_chunk_mut() {
            *block_start = *start;
            block_rest.copy_from_slice(rest);
        }
        Some(block)
    }

    /// The last blocks: the end of the message and its padding.
    #[inline]
    pub(super) fn write_last_blocks(&self, last_blocks: &mut FinalBlocks) {
        last_blocks.write(self.end_pieces, length_field(self.len_bytes));
    }

    /// What is left of it once every other block is compressed.
    pub(super) fn end_alone(self) -> SplitMessage<'bytes> {
        SplitMessage {
            first_block: None,
            whole_blocks: &[],
            ..self
        }
    }
}
