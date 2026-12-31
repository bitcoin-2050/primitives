// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Generated inputs: round trips, invariants, and agreement with the references: the `sha2`
//! crate for SHA-256, rust-bitcoin and the network's rule for the codec.
//!
//! Every property runs from a fixed seed ([`DEFAULT_RNG_SEED`]): it sees the same cases on
//! every run and every machine, so it cannot fail by chance. An exploratory run picks
//! another seed, for example `PROPTEST_RNG_SEED=$RANDOM cargo test --test generated`; a
//! failing case found that way is written to `tests/generated.proptest-regressions`,
//! which is versioned and replayed first by every later run.

#[path = "support/exact_view.rs"]
mod exact_view;
#[path = "support/network_rule.rs"]
mod network_rule;
#[path = "support/reference_identifiers.rs"]
mod reference_identifiers;

use bitcoin2050_primitives::constants::{COMPACT_SIZE_SINGLE_BYTE_MAX, COMPACT_SIZE_U32_MIN};
use bitcoin2050_primitives::{
    ByteReader, ChainWork, Hash256, OutPoint, SerializedAmount, Sha256, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};
use network_rule::Verdict;
use proptest::collection::vec;
use proptest::prelude::{Just, Strategy, any, prop_assert, prop_assert_eq, prop_oneof, proptest};
use proptest::sample::{Index, select};
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, FileFailurePersistence, RngSeed, TestRunner};
use sha2::Digest;

/// Seed of every property of this file when `PROPTEST_RNG_SEED` is not set. Any fixed
/// number would do.
const DEFAULT_RNG_SEED: u64 = 20_261_216;

/// Cases of the cheap properties (proptest's default count).
const CASES_PER_PROPERTY: u32 = 256;

/// Cases of the properties on transactions with scripts or counts at the `CompactSize`
/// boundaries: up to 65 536 elements each, so fewer cases keep the suite fast.
const CASES_PER_LONG_PROPERTY: u32 = 32;

/// Cases of the mutated-transaction property against the network's verdict: the property that
/// replaced random bytes gets twice the default.
const CASES_PER_MUTATION_PROPERTY: u32 = 512;

/// Largest generated script: one below the last `CompactSize` written on one byte (252).
const SHORT_SCRIPT_MAX_LEN_BYTES: usize = 119;

/// Largest generated witness stack, in items, outside the boundary properties.
const SHORT_WITNESS_MAX_ITEM_COUNT: usize = 3;

/// Largest generated input and output lists, outside the boundary properties.
const SHORT_LIST_MAX_COUNT: usize = 3;

/// Largest message given to the SHA-256 properties: 32 blocks of 64 bytes, enough to
/// cross every padding case many times.
const HASHED_MESSAGE_MAX_LEN_BYTES: usize = 2_048;

/// On each side of the ends of the first four blocks, padding included, and past the length of a page of memory.
const MESSAGE_LENGTHS_BYTES: [usize; 22] = [
    0, 1, 54, 55, 56, 63, 64, 65, 118, 119, 120, 127, 128, 183, 184, 191, 192, 247, 248, 3_900,
    3_967, 5_000,
];

/// The configuration of every property: a fixed seed unless one is given in the
/// environment, and failing cases kept beside this file.
fn seeded_config(cases: u32) -> Config {
    let environment_config = Config::default();
    let rng_seed = match environment_config.rng_seed {
        RngSeed::Random => RngSeed::Fixed(DEFAULT_RNG_SEED),
        RngSeed::Fixed(chosen_seed) => RngSeed::Fixed(chosen_seed),
    };
    let failure_persistence = FileFailurePersistence::WithSource("proptest-regressions");
    Config {
        cases,
        rng_seed,
        failure_persistence: Some(Box::new(failure_persistence)),
        ..environment_config
    }
}

/// The lengths and counts where `CompactSize` changes form: the last one-byte value (252), the
/// first three-byte value (253), the last three-byte value (65 535) and the first five-byte
/// value (65 536). The nine-byte form only encodes values above the limit, so no decodable
/// transaction uses it.
fn compact_size_boundaries() -> [usize; 4] {
    let last_single_byte_value = usize::try_from(COMPACT_SIZE_SINGLE_BYTE_MAX).unwrap();
    let first_five_byte_value = usize::try_from(COMPACT_SIZE_U32_MIN).unwrap();
    [
        last_single_byte_value,
        last_single_byte_value + 1,
        first_five_byte_value - 1,
        first_five_byte_value,
    ]
}

fn short_bytes_strategy() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..=SHORT_SCRIPT_MAX_LEN_BYTES)
}

/// The generated parts of one input, named instead of a five-field tuple.
#[derive(Debug, Clone)]
struct InputParts {
    previous_txid_bytes: [u8; 32],
    output_index: u32,
    script_sig: Vec<u8>,
    sequence: u32,
    witness_items: Vec<Vec<u8>>,
}

impl InputParts {
    fn into_input(self) -> TransactionInput {
        TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes(self.previous_txid_bytes)),
                output_index: self.output_index,
            },
            script_sig: self.script_sig,
            sequence: self.sequence,
            witness: Witness::from_items(self.witness_items),
        }
    }
}

fn input_strategy() -> impl Strategy<Value = TransactionInput> {
    let witness_strategy = vec(short_bytes_strategy(), 0..=SHORT_WITNESS_MAX_ITEM_COUNT);
    let parts = (
        any::<[u8; 32]>(),
        any::<u32>(),
        short_bytes_strategy(),
        any::<u32>(),
        witness_strategy,
    );
    parts.prop_map(
        |(previous_txid_bytes, output_index, script_sig, sequence, witness_items)| {
            let input_parts = InputParts {
                previous_txid_bytes,
                output_index,
                script_sig,
                sequence,
                witness_items,
            };
            input_parts.into_input()
        },
    )
}

fn output_strategy() -> impl Strategy<Value = TransactionOutput> {
    (any::<i64>(), short_bytes_strategy()).prop_map(|(value, script_pubkey)| TransactionOutput {
        value: SerializedAmount(value),
        script_pubkey: script_pubkey.into(),
    })
}

/// At least one input: with none, the network's format is ambiguous (an empty input list reads
/// as the segwit marker), so such transactions cannot round-trip in any implementation.
fn transaction_strategy() -> impl Strategy<Value = Transaction> {
    let input_list = vec(input_strategy(), 1..=SHORT_LIST_MAX_COUNT);
    let output_list = vec(output_strategy(), 0..=SHORT_LIST_MAX_COUNT);
    let parts = (any::<i32>(), input_list, output_list, any::<u32>());
    parts.prop_map(|(version, inputs, outputs, lock_time)| Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    })
}

/// One field of a short transaction stretched to a `CompactSize` boundary, so that the
/// three- and five-byte length forms are decoded inside real transactions.
#[derive(Debug, Clone, Copy)]
enum Stretch {
    ScriptSigLength(usize),
    ScriptPubkeyLength(usize),
    WitnessItemLength(usize),
    WitnessItemCount(usize),
    InputCount(usize),
    OutputCount(usize),
}

/// Fill byte of stretched scripts: `OP_NOP` (0x61), so the content is easy to spot.
const STRETCH_FILL_BYTE: u8 = 0x61;

fn stretch_strategy() -> impl Strategy<Value = Stretch> {
    let boundary = select(compact_size_boundaries().to_vec());
    boundary.prop_flat_map(|size| {
        prop_oneof![
            Just(Stretch::ScriptSigLength(size)),
            Just(Stretch::ScriptPubkeyLength(size)),
            Just(Stretch::WitnessItemLength(size)),
            Just(Stretch::WitnessItemCount(size)),
            Just(Stretch::InputCount(size)),
            Just(Stretch::OutputCount(size)),
        ]
    })
}

/// Applies `stretch` to the first input or output; lists are lengthened by repeating
/// their first element.
fn stretch_transaction(mut transaction: Transaction, stretch: Stretch) -> Transaction {
    let first_input = transaction.inputs.first().unwrap().clone();
    match stretch {
        Stretch::ScriptSigLength(len_bytes) => {
            transaction.inputs.first_mut().unwrap().script_sig = vec![STRETCH_FILL_BYTE; len_bytes];
        }
        Stretch::ScriptPubkeyLength(len_bytes) => {
            let output = TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: vec![STRETCH_FILL_BYTE; len_bytes].into(),
            };
            transaction.outputs.insert(0, output);
        }
        Stretch::WitnessItemLength(len_bytes) => {
            transaction.inputs.first_mut().unwrap().witness =
                Witness::from_items([vec![STRETCH_FILL_BYTE; len_bytes]]);
        }
        Stretch::WitnessItemCount(item_count) => {
            transaction.inputs.first_mut().unwrap().witness =
                Witness::from_items(vec![Vec::new(); item_count]);
        }
        Stretch::InputCount(input_count) => transaction.inputs.resize(input_count, first_input),
        Stretch::OutputCount(output_count) => {
            let output = TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: Vec::new().into(),
            };
            transaction.outputs.resize(output_count, output);
        }
    }
    transaction
}

fn long_transaction_strategy() -> impl Strategy<Value = Transaction> {
    (transaction_strategy(), stretch_strategy())
        .prop_map(|(transaction, stretch)| stretch_transaction(transaction, stretch))
}

/// A small change to a valid encoding: most mutated encodings still decode, or fail at
/// a precise place, which random bytes almost never do (3 decodable inputs in 10 million
/// random strings).
#[derive(Debug, Clone, Copy)]
enum Mutation {
    Unchanged,
    FlipBit { position: Index, bit: u8 },
    OverwriteByte { position: Index, byte: u8 },
    InsertByte { position: Index, byte: u8 },
    RemoveByte { position: Index },
    Truncate { kept_len: Index },
}

/// Bits in a byte, for the bit flips.
const BITS_PER_BYTE: u8 = 8;

fn mutation_strategy() -> impl Strategy<Value = Mutation> {
    let position = any::<Index>();
    prop_oneof![
        4 => Just(Mutation::Unchanged),
        2 => (position.clone(), 0..BITS_PER_BYTE)
            .prop_map(|(position, bit)| Mutation::FlipBit { position, bit }),
        2 => (position.clone(), any::<u8>())
            .prop_map(|(position, byte)| Mutation::OverwriteByte { position, byte }),
        1 => (position.clone(), any::<u8>())
            .prop_map(|(position, byte)| Mutation::InsertByte { position, byte }),
        1 => position.clone().prop_map(|position| Mutation::RemoveByte { position }),
        1 => position.prop_map(|kept_len| Mutation::Truncate { kept_len }),
    ]
}

/// The mutated encoding. Every encoding of a generated transaction is at least ten
/// bytes long, so every position below is inside it.
fn mutate(mut bytes: Vec<u8>, mutation: Mutation) -> Vec<u8> {
    match mutation {
        Mutation::Unchanged => {}
        Mutation::FlipBit { position, bit } => {
            let byte_position = position.index(bytes.len());
            *bytes.get_mut(byte_position).unwrap() ^= 1 << bit;
        }
        Mutation::OverwriteByte { position, byte } => {
            let byte_position = position.index(bytes.len());
            *bytes.get_mut(byte_position).unwrap() = byte;
        }
        Mutation::InsertByte { position, byte } => {
            let insert_position = position.index(bytes.len() + 1);
            bytes.insert(insert_position, byte);
        }
        Mutation::RemoveByte { position } => {
            let byte_position = position.index(bytes.len());
            bytes.remove(byte_position);
        }
        Mutation::Truncate { kept_len } => bytes.truncate(kept_len.index(bytes.len())),
    }
    bytes
}

fn mutated_encoding_strategy() -> impl Strategy<Value = Vec<u8>> {
    (transaction_strategy(), mutation_strategy()).prop_map(|(transaction, mutation)| {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        mutate(bytes, mutation)
    })
}

/// Decodes `bytes` with this crate, owned and as a view, and with rust-bitcoin, and checks that
/// this crate gives the network's verdict and, when it accepts, the reference's identifiers.
/// Returns the verdict, or what disagreed.
fn compare_with_the_network(bytes: &[u8]) -> Result<Verdict, String> {
    let owned = Transaction::decode_exact(bytes);
    let view_made_owned =
        exact_view::decode_transaction_view_exact(bytes).map(|view| view.to_owned_transaction());
    if view_made_owned != owned {
        return Err(format!(
            "owned {owned:?} and view {view_made_owned:?} differ"
        ));
    }
    // Only rust-bitcoin's verdict and decoding matter here; its exact refusal reasons
    // are asserted in `tests/vectors.rs` and `tests/reference_divergences.rs`.
    let reference = bitcoin::consensus::deserialize::<bitcoin::Transaction>(bytes).ok();
    let reads_no_inputs = owned
        .as_ref()
        .is_ok_and(|transaction| transaction.inputs.is_empty());
    let expected_verdict =
        network_rule::network_verdict(bytes, reads_no_inputs, reference.as_ref());
    let our_verdict = Verdict::of_decoding(&owned);
    if our_verdict != expected_verdict {
        return Err(format!(
            "{our_verdict:?}, the network: {expected_verdict:?}, {owned:?}"
        ));
    }
    if let (Ok(transaction), Some(reference)) = (&owned, &reference) {
        compare_identifiers(transaction, reference)?;
    }
    Ok(our_verdict)
}

fn compare_identifiers(
    transaction: &Transaction,
    reference: &bitcoin::Transaction,
) -> Result<(), String> {
    let identifiers = transaction.identifiers();
    if reference_identifiers::matches_reference_identifiers(&identifiers, reference) {
        return Ok(());
    }
    Err(format!(
        "identifiers differ from rust-bitcoin's: {identifiers:?}"
    ))
}

fn sha2_digest(message: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(message).into()
}

/// The first `case_count` values of `strategy` drawn by the seeded runner.
fn draw_seeded_cases<GeneratedStrategy: Strategy>(
    strategy: &GeneratedStrategy,
    case_count: u32,
) -> Vec<GeneratedStrategy::Value> {
    let mut runner = TestRunner::new(seeded_config(case_count));
    let mut cases = Vec::new();
    for _ in 0..case_count {
        cases.push(strategy.new_tree(&mut runner).unwrap().current());
    }
    cases
}

proptest! {
    #![proptest_config(seeded_config(CASES_PER_PROPERTY))]

    #[test]
    fn passing_sha256_matches_the_sha2_crate(
        message in vec(any::<u8>(), 0..HASHED_MESSAGE_MAX_LEN_BYTES),
    ) {
        let reference: [u8; 32] = sha2::Sha256::digest(&message).into();
        prop_assert_eq!(Sha256::digest(&message), reference);
    }

    /// Every way to hash many messages, given together with lengths on each side of the ends of blocks, and long ones that do
    /// not go by groups.
    #[test]
    fn passing_every_way_to_hash_many_messages_matches_the_sha2_crate(
        beginning in vec(any::<u8>(), 0..200),
        whole_block_count in 0_usize..3,
        lengths in vec(select(MESSAGE_LENGTHS_BYTES.to_vec()), 0..50),
        first_byte in any::<u8>(),
    ) {
        let numbered = (first_byte..=u8::MAX).cycle().zip(&lengths);
        let messages: Vec<Vec<u8>> = numbered
            .map(|(start, length)| (start..=u8::MAX).chain(0..=u8::MAX).cycle().take(*length).collect())
            .collect();
        let digests: Vec<_> = messages.iter().map(|message| sha2_digest(message)).collect();
        prop_assert_eq!(&Sha256::digest_many(&messages), &digests);
        let doubles: Vec<_> = digests.iter().map(|digest| Hash256::from_bytes(sha2_digest(digest))).collect();
        prop_assert_eq!(Hash256::double_sha256_many(&messages), doubles);

        for same_beginning in [beginning, vec![first_byte; 64 * whole_block_count]] {
            let expected: Vec<_> = messages
                .iter()
                .map(|message| sha2_digest(&[&same_beginning[..], message].concat()))
                .collect();
            for mut hasher in [Sha256::new(), Sha256::new_portable()] {
                hasher.update(&same_beginning);
                prop_assert_eq!(&hasher.digest_many_after(&messages), &expected);
                let one_by_one: Vec<_> = messages.iter().map(|message| hasher.digest_after(message)).collect();
                prop_assert_eq!(&one_by_one, &expected);
            }
        }
    }

    /// The work of a target, against rust-bitcoin, which counts on 256 bits.
    #[test]
    fn passing_the_work_of_any_target_matches_rust_bitcoin(
        size_bytes in 3_u32..36,
        mantissa in 1_u32..0x0080_0000,
    ) {
        let bits = (size_bytes << 24) | mantissa;
        let is_above_256_bits = mantissa.ilog2() + 1 + 8 * (size_bytes - 3) > 256;
        let expected = if is_above_256_bits {
            0
        } else {
            let target = bitcoin::Target::from_compact(bitcoin::CompactTarget::from_consensus(bits));
            // More work than 128 bits count stands at the largest number.
            u128::from_str_radix(&format!("{:x}", target.to_work()), 16).unwrap_or(u128::MAX)
        };
        prop_assert_eq!(ChainWork::of_target(bits).hashes(), expected, "{:#x}", bits);
    }

    /// The portable code is the reference: it must stay tested even where `Sha256::new`
    /// uses the processor's instructions.
    #[test]
    fn passing_portable_sha256_matches_the_sha2_crate(
        message in vec(any::<u8>(), 0..HASHED_MESSAGE_MAX_LEN_BYTES),
    ) {
        let reference: [u8; 32] = sha2::Sha256::digest(&message).into();
        let mut portable = Sha256::new_portable();
        portable.update(&message);
        prop_assert_eq!(portable.finalize(), reference);
    }

    #[test]
    fn passing_generated_transactions_are_read_alike_by_rust_bitcoin(
        transaction in transaction_strategy(),
    ) {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        prop_assert_eq!(compare_identifiers(&transaction, &reference), Ok(()));
    }

    /// Any split into two parts, at a generated position: the fixed chunk sizes are
    /// tested beside the hasher (`src/hash.rs`).
    #[test]
    fn neutral_any_two_part_split_of_a_generated_message_keeps_the_digest(
        message in vec(any::<u8>(), 0..HASHED_MESSAGE_MAX_LEN_BYTES),
        split_position in any::<Index>(),
    ) {
        let split_at = split_position.index(message.len() + 1);
        let (head, tail) = message.split_at(split_at);
        let mut hasher = Sha256::new();
        hasher.update(head);
        hasher.update(tail);
        prop_assert_eq!(hasher.finalize(), Sha256::digest(&message));
    }

    #[test]
    fn inverse_decoding_an_encoded_transaction_gives_it_back(transaction in transaction_strategy()) {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        prop_assert_eq!(Transaction::decode_exact(&bytes), Ok(transaction));
    }

    #[test]
    fn derived_generated_transactions_hashed_from_received_bytes_keep_their_identifiers(
        transaction in transaction_strategy(),
    ) {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let mut reader = ByteReader::new(&bytes);
        let (_, identifiers) = Transaction::decode_with_identifiers(&mut reader).unwrap();
        prop_assert_eq!(identifiers, transaction.identifiers());
    }

    #[test]
    fn derived_txid_is_the_hash_of_the_encoding_without_witness(transaction in transaction_strategy()) {
        let legacy_bytes = transaction.encode(TransactionEncoding::WithoutWitness);
        prop_assert_eq!(*transaction.txid().as_hash(), Hash256::double_sha256(&legacy_bytes));
    }
}

proptest! {
    #![proptest_config(seeded_config(CASES_PER_MUTATION_PROPERTY))]

    /// Replaces the random-bytes property: valid encodings and small
    /// mutations of them, so that most cases decode and acceptance is compared too.
    #[test]
    fn passing_mutated_transactions_get_the_verdict_of_the_network_and_reference_identifiers(
        bytes in mutated_encoding_strategy(),
    ) {
        let comparison = compare_with_the_network(&bytes);
        prop_assert!(comparison.is_ok(), "{:?} on {:02x?}", comparison, bytes);
    }
}

proptest! {
    #![proptest_config(seeded_config(CASES_PER_LONG_PROPERTY))]

    #[test]
    fn inverse_long_scripts_and_large_counts_round_trip(transaction in long_transaction_strategy()) {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        prop_assert_eq!(Transaction::decode_exact(&bytes), Ok(transaction));
    }

    #[test]
    fn passing_generated_long_transactions_are_read_alike_by_rust_bitcoin(
        transaction in long_transaction_strategy(),
    ) {
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let reference: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        prop_assert_eq!(compare_identifiers(&transaction, &reference), Ok(()));
    }
}

/// Fewest accepted cases among the mutated transactions, in percent: the
/// comparison must mostly compare acceptances. Measured with the default
/// seed: 370 accepted and 142 refused out of 512 (72 and 28 percent).
const MIN_ACCEPTED_PERCENT: usize = 60;

/// Fewest refused cases, in percent: refusals must be compared too.
const MIN_REFUSED_PERCENT: usize = 15;

/// Percentages are compared without division, by cross-multiplying with this.
const PERCENT: usize = 100;

#[test]
fn derived_mutated_cases_mostly_compare_accepted_transactions() {
    let cases = draw_seeded_cases(&mutated_encoding_strategy(), CASES_PER_MUTATION_PROPERTY);
    let mut accepted_count = 0;
    for bytes in &cases {
        if compare_with_the_network(bytes).unwrap() == Verdict::Accepted {
            accepted_count += 1;
        }
    }
    let refused_count = cases.len() - accepted_count;
    let counts = format!("{accepted_count} accepted, {refused_count} refused");
    assert!(
        accepted_count * PERCENT >= MIN_ACCEPTED_PERCENT * cases.len(),
        "{counts}"
    );
    assert!(
        refused_count * PERCENT >= MIN_REFUSED_PERCENT * cases.len(),
        "{counts}"
    );
}

/// The generated transactions do use the three- and five-byte `CompactSize` forms.
#[test]
fn derived_long_cases_reach_every_compact_size_boundary() {
    let cases = draw_seeded_cases(&long_transaction_strategy(), CASES_PER_LONG_PROPERTY);
    let mut largest_element_counts = Vec::new();
    for transaction in &cases {
        let input_count = transaction.inputs.len();
        let output_count = transaction.outputs.len();
        let script_sig_len = transaction.inputs.first().unwrap().script_sig.len();
        let witness = &transaction.inputs.first().unwrap().witness;
        let witness_item_count = witness.item_count();
        let first_item_len = witness.items().next().map_or(0, <[u8]>::len);
        let first_script_pubkey_len = transaction
            .outputs
            .first()
            .map_or(0, |output| output.script_pubkey.len());
        let sizes = [
            input_count,
            output_count,
            script_sig_len,
            witness_item_count,
            first_item_len,
            first_script_pubkey_len,
        ];
        largest_element_counts.push(sizes.into_iter().max().unwrap());
    }
    for boundary in compact_size_boundaries() {
        assert!(
            largest_element_counts.contains(&boundary),
            "{boundary} never generated"
        );
    }
}

/// Two draws with the default seed give the same cases: a failure seen once is seen again
/// on any machine.
#[test]
fn derived_generated_cases_are_the_same_on_every_run() {
    assert!(matches!(seeded_config(1).rng_seed, RngSeed::Fixed(_)));
    let first_draw = draw_seeded_cases(&mutated_encoding_strategy(), CASES_PER_PROPERTY);
    let second_draw = draw_seeded_cases(&mutated_encoding_strategy(), CASES_PER_PROPERTY);
    assert_eq!(first_draw, second_draw);
}
