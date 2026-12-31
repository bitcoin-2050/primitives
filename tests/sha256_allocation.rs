// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Hashing never allocates: the padding of `Sha256::finalize`
//! is built on the stack. A double SHA-256 runs for each txid, wtxid and Merkle node,
//! so one allocation per pass would mean hundreds of millions of them during the
//! initial block download.
//!
//! Every heap allocation of this test binary goes through the `dhat` allocator, which
//! counts them without any `unsafe` code here. The count covers every thread of the
//! process, the test harness's own thread included: right after starting the test's
//! thread, the harness records it in its bookkeeping, and on a loaded machine those
//! allocations can land inside the measured window (seen as `[1, 1, 0, 0, 0]` once in
//! about 1,500 runs on a busy machine). So the hash is measured in
//! several windows in a row: an allocation made by the hash itself shows in every one
//! of them, while the harness's bookkeeping only spoils the first few.

use bitcoin2050_primitives::Hash256;

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// A block header: the most frequent double SHA-256 input after transactions.
const BLOCK_HEADER_SIZE_BYTES: usize = 80;

/// Windows in which one double SHA-256 is measured, one after the other. Enough of
/// them that the harness's bookkeeping, done once right after the test starts, cannot
/// reach the last ones.
const MEASUREMENT_WINDOW_COUNT: usize = 16;

/// Heap allocations, from any thread, while one double SHA-256 of `input` runs.
fn allocations_during_one_double_sha256(input: &[u8]) -> u64 {
    let blocks_before = dhat::HeapStats::get().total_blocks;
    let hash = Hash256::double_sha256(input);
    let blocks_after = dhat::HeapStats::get().total_blocks;
    std::hint::black_box(hash);
    // The count of allocated blocks only grows, so the difference is never negative.
    blocks_after.saturating_sub(blocks_before)
}

#[test]
fn derived_double_sha256_does_not_allocate() {
    let header = [0_u8; BLOCK_HEADER_SIZE_BYTES];
    let mut allocations_per_window = [0_u64; MEASUREMENT_WINDOW_COUNT];
    let profiler = dhat::Profiler::builder().testing().build();
    for window_allocations in &mut allocations_per_window {
        *window_allocations = allocations_during_one_double_sha256(&header);
    }
    drop(profiler);
    let has_window_without_allocation = allocations_per_window.contains(&0);
    assert!(
        has_window_without_allocation,
        "the hash allocated in every window: {allocations_per_window:?}"
    );
}
