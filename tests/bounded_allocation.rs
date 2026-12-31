// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Bounded allocation: decoding never takes more memory than a bound derived from the
//! size of the input, whatever the counts and lengths the input announces.
//!
//! Every heap allocation of this test binary goes through the `dhat` allocator, which
//! records the peak of live heap bytes of every thread. What other threads ask for only
//! adds to it, so the same operation is measured until its lowest peak is seen again: that
//! one is its own. The bound is not a measured number: it comes
//! from the size of each decoded element in memory divided by the smallest size of its
//! encoding, so a change of layout moves the bound with it.

#![allow(
    clippy::unwrap_used,
    reason = "test helpers: a failing unwrap is the test failure, with its location"
)]

use std::cell::Cell;
use std::mem::size_of;
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;

use bitcoin2050_primitives::constants::{
    MAX_DECODED_BYTES_PER_RECEIVED_BYTE, MAX_SIZE_OR_COUNT, MIN_INPUT_SIZE_BYTES,
    MIN_OUTPUT_SIZE_BYTES, MIN_TRANSACTION_SIZE_BYTES,
};
use bitcoin2050_primitives::{
    Block, BlockView, ByteReader, DecodeError, DecodeErrorKind, InputView, OutputView, Transaction,
    TransactionEncoding, TransactionIdentifiers, TransactionInput, TransactionOutput,
    TransactionView, identifiers_of_block, write_compact_size,
};

#[global_allocator]
static RECORDING_ALLOCATOR: dhat::Alloc = dhat::Alloc;

/// Tests run on parallel threads, and the profiler counts the allocations of every
/// thread: each test holds this lock from start to end, so no other test allocates
/// while it measures (only one profiler may run at a time anyway). The harness still does.
static EXCLUSIVE_HEAP: Mutex<()> = Mutex::new(());

/// Mainnet block 413 567.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

/// Heap bytes allowed on top of the proportional bound: the fixed-size vectors of a
/// single transaction, and allocations of the test harness while a test runs.
const FIXED_ALLOWANCE_BYTES: usize = 4096;

/// Enough empty witness items to make the per-item cost dominate the measurement.
const HOSTILE_WITNESS_ITEM_COUNT: usize = 100_000;

/// Enough of the smallest transactions to make the per-transaction cost dominate.
const HOSTILE_TRANSACTION_COUNT: usize = 50_000;

/// Version 1, little-endian, for the transactions built here.
const TRANSACTION_VERSION_BYTES: [u8; 4] = [1, 0, 0, 0];

/// The first field of an input, the txid of the output it spends.
const PREVIOUS_OUTPUT_TXID_SIZE_BYTES: usize = 32;

/// An all-zero block header: decoding does not judge its fields.
const ZERO_BLOCK_HEADER: [u8; 80] = [0; 80];

/// Taken first by every test, and held until its end.
fn exclusive_heap() -> MutexGuard<'static, ()> {
    EXCLUSIVE_HEAP
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// How many times an operation is measured, at most, before its lowest peak is seen twice.
const MOST_MEASURES: usize = 16;

/// The heap bytes that the result of an operation keeps, and the peak reached while it ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct HeapBytes {
    peak: usize,
    kept: usize,
}

/// The same with whatever the other threads of the process asked for meanwhile.
fn heap_bytes_with_other_threads<Output>(
    operation: impl FnOnce() -> Output,
) -> (Output, HeapBytes) {
    let profiler = dhat::Profiler::builder().testing().build();
    let output = operation();
    let stats = dhat::HeapStats::get();
    drop(profiler);
    let bytes = HeapBytes {
        peak: stats.max_bytes,
        kept: stats.curr_bytes,
    };
    (output, bytes)
}

/// The result of `operation` and its own heap bytes: the lowest that are measured, once they are seen twice. The harness, which notes
/// that a test starts or ends, asks for others now and then, and never for the same.
fn own_heap_bytes_of<Output>(operation: impl Fn() -> Output) -> (Output, HeapBytes) {
    let (mut output, mut lowest) = heap_bytes_with_other_threads(&operation);
    for _ in 1..MOST_MEASURES {
        drop(output);
        let measured;
        (output, measured) = heap_bytes_with_other_threads(&operation);
        if measured == lowest {
            break;
        }
        lowest = lowest.min(measured);
    }
    (output, lowest)
}

/// Runs `operation` and returns its result with the peak of live heap bytes reached
/// while it ran, its result included.
fn peak_heap_bytes_while<Output>(operation: impl Fn() -> Output) -> (Output, usize) {
    let (output, bytes) = own_heap_bytes_of(operation);
    (output, bytes.peak)
}

/// The heap bytes that the result of `operation` keeps, and the peak reached while it ran.
fn heap_bytes_of<Output>(operation: impl Fn() -> Output) -> (usize, usize) {
    let (_output, bytes) = own_heap_bytes_of(operation);
    (bytes.kept, bytes.peak)
}

/// Rounded-up ratio between the memory an element takes once decoded and the fewest
/// bytes that can encode it.
fn bytes_in_memory_per_encoded_byte(memory_size_bytes: usize, min_encoded_bytes: usize) -> usize {
    memory_size_bytes.div_ceil(min_encoded_bytes)
}

/// The largest memory amplification of owned decoding, element by element.
fn owned_amplification() -> usize {
    [
        bytes_in_memory_per_encoded_byte(size_of::<TransactionInput>(), MIN_INPUT_SIZE_BYTES),
        bytes_in_memory_per_encoded_byte(size_of::<TransactionOutput>(), MIN_OUTPUT_SIZE_BYTES),
        bytes_in_memory_per_encoded_byte(size_of::<Transaction>(), MIN_TRANSACTION_SIZE_BYTES),
    ]
    .into_iter()
    .max()
    .unwrap_or_default()
}

/// The largest memory amplification of view decoding: scripts and witnesses are borrowed, so only inputs,
/// outputs and transactions take memory.
fn view_amplification() -> usize {
    [
        bytes_in_memory_per_encoded_byte(size_of::<InputView<'_>>(), MIN_INPUT_SIZE_BYTES),
        bytes_in_memory_per_encoded_byte(size_of::<OutputView<'_>>(), MIN_OUTPUT_SIZE_BYTES),
        bytes_in_memory_per_encoded_byte(
            size_of::<TransactionView<'_>>(),
            MIN_TRANSACTION_SIZE_BYTES,
        ),
    ]
    .into_iter()
    .max()
    .unwrap_or_default()
}

/// The memory amplification of a transaction decoded with its identifiers, as `MAX_DECODED_BYTES_PER_RECEIVED_BYTE` counts it.
fn identified_amplification() -> usize {
    let memory_size_bytes = size_of::<Transaction>() + size_of::<TransactionIdentifiers>();
    bytes_in_memory_per_encoded_byte(memory_size_bytes, MIN_TRANSACTION_SIZE_BYTES)
}

fn allowed_peak_bytes(amplification: usize, input_size_bytes: usize) -> usize {
    amplification * input_size_bytes + FIXED_ALLOWANCE_BYTES
}

fn assert_peak_within(peak_bytes: usize, allowed_bytes: usize) {
    assert!(
        peak_bytes <= allowed_bytes,
        "peak of {peak_bytes} heap bytes, above the {allowed_bytes} bytes allowed"
    );
}

fn compact_size(value: u64) -> Vec<u8> {
    let mut encoded = Vec::new();
    write_compact_size(&mut encoded, value);
    encoded
}

/// A BIP144 transaction with one input whose witness is `item_count` empty items: the encoding that has the
/// most elements per byte.
fn transaction_with_empty_witness_items(item_count: usize) -> Vec<u8> {
    let mut encoded = TRANSACTION_VERSION_BYTES.to_vec();
    encoded.extend_from_slice(&[0x00, 0x01]);
    encoded.extend_from_slice(&[0x01]);
    encoded.extend_from_slice(&[0; 32 + 4]);
    encoded.extend_from_slice(&[0x00]);
    encoded.extend_from_slice(&[0xff; 4]);
    encoded.extend_from_slice(&[0x01]);
    encoded.extend_from_slice(&[0; 8]);
    encoded.extend_from_slice(&[0x00]);
    encoded.extend(compact_size(u64::try_from(item_count).unwrap()));
    encoded.extend(std::iter::repeat_n(0x00, item_count));
    encoded.extend_from_slice(&[0; 4]);
    encoded
}

/// A block of `transaction_count` transactions of ten bytes: an empty input list read as the
/// BIP144 marker, zero flags, so no output list (the network's historical reading).
fn block_of_smallest_transactions(transaction_count: usize) -> Vec<u8> {
    let mut encoded = ZERO_BLOCK_HEADER.to_vec();
    encoded.extend(compact_size(u64::try_from(transaction_count).unwrap()));
    for _ in 0..transaction_count {
        encoded.extend_from_slice(&TRANSACTION_VERSION_BYTES);
        encoded.extend_from_slice(&[0x00, 0x00]);
        encoded.extend_from_slice(&[0; 4]);
    }
    encoded
}

#[test]
fn passing_decoding_a_mainnet_block_stays_within_the_derived_bound() {
    let _exclusive_heap = exclusive_heap();
    let (owned, owned_peak_bytes) = peak_heap_bytes_while(|| Block::decode_exact(BLOCK_413567));
    let (view, view_peak_bytes) = peak_heap_bytes_while(|| BlockView::decode_exact(BLOCK_413567));
    assert!(owned.is_ok() && view.is_ok());
    let input_size_bytes = BLOCK_413567.len();
    assert_peak_within(
        owned_peak_bytes,
        allowed_peak_bytes(owned_amplification(), input_size_bytes),
    );
    assert_peak_within(
        view_peak_bytes,
        allowed_peak_bytes(view_amplification(), input_size_bytes),
    );
}

#[test]
fn breaking_counts_announced_without_their_data_allocate_almost_nothing() {
    let _exclusive_heap = exclusive_heap();
    let mut transaction = TRANSACTION_VERSION_BYTES.to_vec();
    transaction.extend(compact_size(MAX_SIZE_OR_COUNT));
    let mut block = ZERO_BLOCK_HEADER.to_vec();
    block.extend(compact_size(MAX_SIZE_OR_COUNT));
    let (transaction_verdict, transaction_peak_bytes) =
        peak_heap_bytes_while(|| Transaction::decode_exact(&transaction));
    let (block_verdict, block_peak_bytes) = peak_heap_bytes_while(|| Block::decode_exact(&block));
    let transaction_expected = DecodeError {
        kind: DecodeErrorKind::UnexpectedEnd {
            needed_bytes: PREVIOUS_OUTPUT_TXID_SIZE_BYTES,
            available_bytes: 0,
        },
        position_bytes: transaction.len(),
    };
    let block_expected = DecodeError {
        kind: DecodeErrorKind::UnexpectedEnd {
            needed_bytes: TRANSACTION_VERSION_BYTES.len(),
            available_bytes: 0,
        },
        position_bytes: block.len(),
    };
    assert_eq!(transaction_verdict, Err(transaction_expected));
    assert_eq!(block_verdict, Err(block_expected));
    assert_peak_within(transaction_peak_bytes, FIXED_ALLOWANCE_BYTES);
    assert_peak_within(block_peak_bytes, FIXED_ALLOWANCE_BYTES);
}

#[test]
fn breaking_script_length_announced_without_its_bytes_allocates_almost_nothing() {
    let _exclusive_heap = exclusive_heap();
    let mut transaction = TRANSACTION_VERSION_BYTES.to_vec();
    transaction.extend_from_slice(&[0x01]);
    transaction.extend_from_slice(&[0; 32 + 4]);
    transaction.extend(compact_size(MAX_SIZE_OR_COUNT));
    let (verdict, peak_bytes) = peak_heap_bytes_while(|| Transaction::decode_exact(&transaction));
    let expected = DecodeError {
        kind: DecodeErrorKind::UnexpectedEnd {
            needed_bytes: usize::try_from(MAX_SIZE_OR_COUNT).unwrap(),
            available_bytes: 0,
        },
        position_bytes: transaction.len(),
    };
    assert_eq!(verdict, Err(expected));
    assert_peak_within(peak_bytes, FIXED_ALLOWANCE_BYTES);
}

#[test]
fn neutral_view_decoding_takes_the_same_memory_whatever_the_witness_item_count() {
    let _exclusive_heap = exclusive_heap();
    let small_witness = transaction_with_empty_witness_items(1);
    let large_witness = transaction_with_empty_witness_items(HOSTILE_WITNESS_ITEM_COUNT);
    let (small_view, small_peak_bytes) =
        peak_heap_bytes_while(|| TransactionView::decode(&mut ByteReader::new(&small_witness)));
    let (large_view, large_peak_bytes) =
        peak_heap_bytes_while(|| TransactionView::decode(&mut ByteReader::new(&large_witness)));
    assert!(small_view.is_ok() && large_view.is_ok());
    // The test harness may still allocate a few bytes meanwhile; a single allocated
    // pointer per item would already be HOSTILE_WITNESS_ITEM_COUNT times larger.
    assert_peak_within(large_peak_bytes, small_peak_bytes + FIXED_ALLOWANCE_BYTES);
}

#[test]
fn inverse_worst_case_witness_owned_stays_within_the_bound_and_encodes_back() {
    let _exclusive_heap = exclusive_heap();
    let encoded = transaction_with_empty_witness_items(HOSTILE_WITNESS_ITEM_COUNT);
    let (decoded, peak_bytes) = peak_heap_bytes_while(|| Transaction::decode_exact(&encoded));
    let transaction = decoded.unwrap();
    assert_eq!(
        transaction.encode(TransactionEncoding::WithWitness),
        encoded
    );
    assert_peak_within(
        peak_bytes,
        allowed_peak_bytes(owned_amplification(), encoded.len()),
    );
}

#[test]
fn derived_smallest_transactions_in_a_block_stay_within_both_bounds() {
    let _exclusive_heap = exclusive_heap();
    let encoded = block_of_smallest_transactions(HOSTILE_TRANSACTION_COUNT);
    let (owned, owned_peak_bytes) = peak_heap_bytes_while(|| Block::decode_exact(&encoded));
    let (view, view_peak_bytes) = peak_heap_bytes_while(|| BlockView::decode_exact(&encoded));
    assert_eq!(owned.unwrap().transactions.len(), HOSTILE_TRANSACTION_COUNT);
    assert_eq!(view.unwrap().transactions.len(), HOSTILE_TRANSACTION_COUNT);
    assert_peak_within(
        owned_peak_bytes,
        allowed_peak_bytes(owned_amplification(), encoded.len()),
    );
    assert_peak_within(
        view_peak_bytes,
        allowed_peak_bytes(view_amplification(), encoded.len()),
    );
}

/// No valid block has room for more than 100,000 transactions: a longer list is not reserved at once, and a `Vec` left
/// alone would then keep twice what it needs.
#[test]
fn breaking_more_transactions_than_a_valid_block_has_stay_within_the_factor() {
    const MOST_IN_A_VALID_BLOCK: usize = 100_000;
    let _exclusive_heap = exclusive_heap();
    for extra_count in [1, 31_073, 150_000] {
        let encoded = block_of_smallest_transactions(MOST_IN_A_VALID_BLOCK + extra_count);
        let kept = MAX_DECODED_BYTES_PER_RECEIVED_BYTE;
        let owned = heap_bytes_of(|| Block::decode_exact(&encoded).unwrap());
        let view = heap_bytes_of(|| BlockView::decode_exact(&encoded).unwrap());
        let identified = heap_bytes_of(|| Block::decode_exact_with_identifiers(&encoded).unwrap());
        let identifiers = heap_bytes_of(|| identifiers_of_block(&encoded).unwrap());
        for (kept_bytes, peak_bytes) in [owned, view, identified, identifiers] {
            assert_peak_within(kept_bytes, allowed_peak_bytes(kept, encoded.len()));
            assert_peak_within(peak_bytes, allowed_peak_bytes(2 * kept, encoded.len()));
        }
    }
}

/// A witness is kept as it was received: a hundred thousand empty items take their hundred thousand bytes.
#[test]
fn derived_a_witness_takes_the_memory_of_its_bytes_however_many_items_it_has() {
    let _exclusive_heap = exclusive_heap();
    let encoded = transaction_with_empty_witness_items(HOSTILE_WITNESS_ITEM_COUNT);
    let (decoded, peak_bytes) = peak_heap_bytes_while(|| Transaction::decode_exact(&encoded));
    assert!(decoded.is_ok());
    assert_peak_within(peak_bytes, allowed_peak_bytes(1, encoded.len()));
}

/// The bound that the crate gives is the least one: the worst element reaches it.
#[test]
fn derived_the_documented_factor_is_that_of_the_worst_element() {
    let _exclusive_heap = exclusive_heap();
    let decoded = view_amplification().max(owned_amplification());
    let worst = decoded.max(identified_amplification());
    assert_eq!(worst, MAX_DECODED_BYTES_PER_RECEIVED_BYTE);
}

/// Another thread asks for a megabyte in the middle of a measure, as the harness asks for some when a test ends: none of it is the operation's.
#[test]
fn neutral_what_another_thread_asks_for_meanwhile_is_not_counted() {
    const OWN_BYTES: usize = 1_000;
    const OTHER_BYTES: usize = 1_000_000;
    let _exclusive_heap = exclusive_heap();
    let (ask, asked) = mpsc::channel::<()>();
    let (answer, answered) = mpsc::channel::<Vec<u8>>();
    let neighbour = thread::spawn(move || {
        for () in asked {
            answer.send(vec![0; OTHER_BYTES]).unwrap();
        }
    });
    let run_count = Cell::new(0);
    let operation = || {
        run_count.set(run_count.get() + 1);
        let own = vec![0_u8; OWN_BYTES];
        // The first measure alone has a neighbour.
        if run_count.get() == 1 {
            ask.send(()).unwrap();
            drop(answered.recv().unwrap());
        }
        own
    };

    let (_own, bytes) = own_heap_bytes_of(operation);

    assert_eq!(bytes.kept, OWN_BYTES);
    assert_eq!(bytes.peak, OWN_BYTES);
    assert!(run_count.get() > 1);
    drop(ask);
    neighbour.join().unwrap();
}
