// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A walk asks for no memory, however large the block is, and hashing its identifiers asks for the same whatever is in it.
//!
//! Every heap allocation of this test binary goes through the `dhat` allocator, which counts them without any `unsafe` code
//! here. It has one test: another thread would count too.

use bitcoin2050_primitives::{BlockPiece, identifiers_of_block, walk_block, write_compact_size};

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

const BLOCK_965001: &[u8] = include_bytes!("data/block965001.raw");

/// The harness may still note a few bytes about this test after it starts.
const HARNESS_BYTES: usize = 4096;
/// What the identifiers of a batch take while they are hashed, at most.
const BATCH_BYTES: usize = 512 * 1024;
const IDENTIFIERS_SIZE_BYTES: usize = 64;

/// A block of the smallest transactions that nodes read: version, no input, zero flags, lock time.
fn block_of_smallest_transactions(transaction_count: u64) -> Vec<u8> {
    let mut encoded = vec![0; 80];
    write_compact_size(&mut encoded, transaction_count);
    for _ in 0..transaction_count {
        encoded.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    encoded
}

fn peak_heap_bytes_while(operation: impl FnOnce()) -> usize {
    let profiler = dhat::Profiler::builder().testing().build();
    operation();
    let peak_bytes = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    peak_bytes
}

#[test]
fn derived_a_walk_takes_no_memory_and_identifiers_a_bounded_one() {
    const HOSTILE_TRANSACTION_COUNT: u64 = 150_000;
    let hostile = block_of_smallest_transactions(HOSTILE_TRANSACTION_COUNT);
    for block in [BLOCK_965001, &hostile] {
        let mut transaction_count = 0;
        let walk_bytes = peak_heap_bytes_while(|| {
            walk_block(block, |piece| {
                transaction_count += usize::from(matches!(piece, BlockPiece::Transaction(_)));
            })
            .unwrap();
        });
        assert!(walk_bytes <= HARNESS_BYTES, "{walk_bytes} bytes");

        let identifiers_bytes =
            peak_heap_bytes_while(|| drop(identifiers_of_block(block).unwrap()));

        // The list grows once past the transactions that a valid block has room for: two lists for a moment.
        let allowed_bytes = 2 * transaction_count * IDENTIFIERS_SIZE_BYTES + BATCH_BYTES;
        assert!(
            identifiers_bytes <= allowed_bytes,
            "{identifiers_bytes} bytes for {transaction_count}"
        );
    }
}
