// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Turns the raw bytes of Bitcoin into types you can read, and back into the same bytes.
//!
//! A block from a peer, a transaction from a wallet, a file on disk: for a block explorer, a
//! wallet, an indexer, a pool, a node, or a script that answers one question about the chain.
//!
//! Decoding accepts what nodes accept and never panics: a failure is a [`DecodeError`] with its
//! position. No rule of Bitcoin is checked.
//!
//! A block decodes three ways: [`Block`] owns its scripts, [`BlockView`] reads them in place,
//! and [`IdentifiedBlock`] comes with the txid and wtxid of each transaction. Constants are in
//! [`constants`], addresses in [`address`]. [`ChainWork`] compares two branches of the chain.
//!
//! ```
//! use bitcoin2050_primitives::{Transaction, TransactionEncoding};
//!
//! // The smallest transaction with an input: nothing in its scripts, no output.
//! let bytes = [&[1, 0, 0, 0, 1][..], &[0; 36], &[0], &[0xff; 4], &[0], &[0; 4]].concat();
//!
//! let transaction = Transaction::decode_exact(&bytes)?;
//!
//! assert_eq!(transaction.inputs.len(), 1);
//! assert_eq!(transaction.encode(TransactionEncoding::WithWitness), bytes);
//! # Ok::<(), bitcoin2050_primitives::DecodeError>(())
//! ```

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![warn(missing_debug_implementations)]
#![warn(missing_docs)]

extern crate alloc;

/// Whether the processor has these instructions: it is asked while the program runs.
#[cfg(all(feature = "std", target_arch = "x86_64"))]
macro_rules! processor_has {
    ($instructions:tt) => {
        std::arch::is_x86_feature_detected!($instructions)
    };
}

/// The same for a processor of 64 bits by ARM.
#[cfg(all(feature = "std", target_arch = "aarch64", target_endian = "little"))]
macro_rules! processor_has {
    ($instructions:tt) => {
        std::arch::is_aarch64_feature_detected!($instructions)
    };
}

/// The same when nothing can be asked: the processor has what the program was compiled for.
#[cfg(all(
    not(feature = "std"),
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_endian = "little")
    )
))]
macro_rules! processor_has {
    ($instructions:tt) => {
        cfg!(target_feature = $instructions)
    };
}

pub mod address;
mod amount_text;
mod block;
pub mod constants;
mod decoder;
mod encode;
mod hash;
pub mod hex;
mod integrity;
mod merkle;
mod merkle_proof;
mod parse_hash;
#[cfg(kani)]
mod proofs;
mod reader;
mod ripemd160;
mod script_bytes;
mod sha1;
// Little-endian only: the module reads byte lanes as little-endian words.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
mod sha256_arm;
#[cfg(target_arch = "x86_64")]
mod sha256_avx2;
#[cfg(target_arch = "x86_64")]
mod sha256_x86;
mod transaction;
mod view;
mod walk;
mod witness;
mod work;

pub use amount_text::ParseAmountError;
pub use block::{Block, BlockHeader, BlockView, IdentifiedBlock, weight_units_from_sizes};
pub use encode::{ByteCounter, ByteSink, compact_size_length_bytes, write_compact_size};
pub use hash::{
    BlockHash, Hash256, HmacSha256, MerkleRoot, Sha256, Sha256Backend, Txid, WitnessMerkleRoot,
    Wtxid,
};
pub use integrity::BlockIntegrity;
pub use merkle::{ComputedMerkleRoot, compute_merkle_root, compute_witness_merkle_root};
pub use merkle_proof::MerkleProof;
pub use parse_hash::ParseHashError;
pub use reader::{ByteReader, DecodeError, DecodeErrorKind};
pub use ripemd160::ripemd160;
pub use script_bytes::ScriptBytes;
pub use sha1::sha1;
pub use transaction::{
    OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionIdentifiers,
    TransactionInput, TransactionOutput,
};
pub use view::{InputView, OutputView, TransactionView, WitnessItems, WitnessView};
pub use walk::{BlockPiece, ReceivedTransaction, identifiers_of_block, walk_block};
pub use witness::Witness;
pub use work::ChainWork;

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
