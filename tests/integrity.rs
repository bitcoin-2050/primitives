// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Whether a block holds what it says, on two real blocks, one from before segwit and one from today, and on what a
//! damaged disk or a liar makes of them.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, BlockIntegrity, BlockView, Hash256, MerkleRoot, OutPoint,
    SerializedAmount, Transaction, TransactionEncoding, TransactionInput, TransactionOutput, Txid,
    Witness,
};

/// Mainnet block 413,567, before segwit.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");
/// Mainnet block 965,001.
const BLOCK_965001: &[u8] = include_bytes!("data/block965001.raw");
const HEADER_SIZE_BYTES: usize = 80;

/// The verdict on `block`, the same whether it is read in place or not, and that of rust-bitcoin.
fn verdict(block: &Block) -> BlockIntegrity {
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let integrity = block.integrity();
    assert_eq!(
        BlockView::decode_exact(&bytes).unwrap().integrity(),
        integrity
    );

    let reference: bitcoin::Block = bitcoin::consensus::deserialize(&bytes).unwrap();
    let has_its_transactions = integrity != BlockIntegrity::OtherTransactions;
    assert_eq!(reference.check_merkle_root(), has_its_transactions);
    if has_its_transactions {
        let has_its_witnesses = integrity == BlockIntegrity::Whole;
        assert_eq!(reference.check_witness_commitment(), has_its_witnesses);
    }
    integrity
}

fn segwit_block() -> Block {
    Block::decode_exact(BLOCK_965001).unwrap()
}

#[test]
fn passing_real_blocks_are_whole() {
    assert_eq!(verdict(&segwit_block()), BlockIntegrity::Whole);
    let before_segwit = Block::decode_exact(BLOCK_413567).unwrap();
    assert_eq!(verdict(&before_segwit), BlockIntegrity::Whole);
}

/// The first root does not see it: the txid leaves the witnesses out.
#[test]
fn breaking_one_bit_changed_in_a_signature_is_seen() {
    let mut block = segwit_block();
    let signed = block
        .transactions
        .iter()
        .skip(1)
        .position(Transaction::has_witness);
    let input = block.transactions[signed.unwrap() + 1]
        .inputs
        .first_mut()
        .unwrap();
    input.witness.edit(|items| items[0][9] ^= 1);

    assert_eq!(verdict(&block), BlockIntegrity::OtherWitnesses);
    assert_eq!(block.compute_merkle_root().root(), block.header.merkle_root);
}

/// Bits drawn all along the block: those after the header give another block, which is seen, or no block at all.
#[test]
fn breaking_a_bit_changed_anywhere_after_the_header_is_seen() {
    const BITS: usize = 48;
    let mut seen = 0;
    for number in 0..BITS {
        let position = HEADER_SIZE_BYTES + number * (BLOCK_965001.len() - HEADER_SIZE_BYTES) / BITS;
        let mut bytes = BLOCK_965001.to_vec();
        bytes[position] ^= 1 << (number % 8);
        if let Ok(block) = BlockView::decode_exact(&bytes) {
            assert_ne!(block.integrity(), BlockIntegrity::Whole, "byte {position}");
            seen += 1;
        }
    }
    assert!(seen > BITS / 2, "{seen}");
}

#[test]
fn breaking_other_transactions_are_seen_first() {
    let mut paid_to_another = segwit_block();
    paid_to_another.transactions[1].outputs[0].value.0 -= 1;
    assert_eq!(verdict(&paid_to_another), BlockIntegrity::OtherTransactions);

    let mut empty = segwit_block();
    empty.transactions.clear();
    assert_eq!(empty.integrity(), BlockIntegrity::OtherTransactions);

    // The last transaction twice: the root stays the same (CVE-2012-2459).
    let mut repeated = Block::decode_exact(BLOCK_413567).unwrap();
    while repeated.transactions.len().is_multiple_of(2) {
        repeated.transactions.pop();
    }
    repeated.header.merkle_root = repeated.compute_merkle_root().root();
    assert_eq!(repeated.integrity(), BlockIntegrity::Whole);
    repeated
        .transactions
        .push(repeated.transactions.last().unwrap().clone());
    assert_eq!(
        repeated.compute_merkle_root().root(),
        repeated.header.merkle_root
    );
    assert_eq!(repeated.integrity(), BlockIntegrity::OtherTransactions);
}

/// As a node gives a block to those who do not know segwit.
#[test]
fn inverse_a_block_without_its_witnesses_says_so() {
    let stripped = segwit_block().encode(TransactionEncoding::WithoutWitness);
    let block = Block::decode_exact(&stripped).unwrap();
    assert_eq!(block.integrity(), BlockIntegrity::WithoutItsWitnesses);
    assert_eq!(
        BlockView::decode_exact(&stripped).unwrap().integrity(),
        BlockIntegrity::WithoutItsWitnesses
    );
}

/// Witnesses that nothing commits to: added by whoever gave the block.
#[test]
fn breaking_witnesses_in_a_block_that_commits_to_none_are_seen() {
    let mut block = Block::decode_exact(BLOCK_413567).unwrap();
    block.transactions[1].inputs[0].witness = Witness::from_items([[7; 64]]);
    assert_eq!(block.integrity(), BlockIntegrity::OtherWitnesses);
}

/// The value that the coinbase hides is one item of 32 bytes, and nothing else.
#[test]
fn derived_the_witness_of_the_coinbase_has_one_form() {
    let items: [&[&[u8]]; 4] = [&[], &[&[0; 31]], &[&[0; 32], &[0; 32]], &[&[1; 32]]];
    for wrong in items {
        let mut block = segwit_block();
        block.transactions[0].inputs[0].witness = Witness::from_items(wrong);
        assert_eq!(verdict(&block), BlockIntegrity::OtherWitnesses, "{wrong:?}");
    }
}

/// An output that looks like a commitment before the true one changes nothing: the last one counts.
/// Nodes refuse a hidden value of another length than 32 bytes, even when the commitment was made with it.
#[test]
fn breaking_a_commitment_made_with_a_value_of_another_length_is_seen() {
    for (value_len_bytes, expected) in [
        (31, BlockIntegrity::OtherWitnesses),
        (32, BlockIntegrity::Whole),
        (33, BlockIntegrity::OtherWitnesses),
    ] {
        let hidden_value = vec![5; value_len_bytes];
        let mut coinbase = chosen_transaction(OutPoint::NULL, |_| true);
        coinbase.inputs[0].witness = Witness::from_items([&hidden_value]);
        // The wtxid of a coinbase counts as zeros, and alone it is the root.
        let committed = Hash256::double_sha256(&[&[0; 32][..], &hidden_value].concat());
        let commitment_header = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        let script = [&commitment_header[..], committed.as_bytes()].concat();
        coinbase.outputs[0].script_pubkey = script.into();

        let block = block_of(vec![coinbase]);

        assert_eq!(both_verdicts(&block), [expected; 2], "{value_len_bytes}");
    }
}

#[test]
fn neutral_only_the_last_commitment_counts() {
    let mut block = segwit_block();
    let decoy = [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &[9; 32]].concat();
    let decoy = TransactionOutput {
        value: SerializedAmount(0),
        script_pubkey: decoy.into(),
    };
    block.transactions[0].outputs.insert(0, decoy.clone());
    block.header.merkle_root = block.compute_merkle_root().root();
    assert_eq!(verdict(&block), BlockIntegrity::Whole);

    block.transactions[0].outputs.push(decoy);
    block.header.merkle_root = block.compute_merkle_root().root();
    assert_eq!(verdict(&block), BlockIntegrity::OtherWitnesses);
}

/// The first transaction that spends `previous_output` and whose txid has the bytes asked for.
fn chosen_transaction(
    previous_output: OutPoint,
    has_the_bytes: impl Fn(&[u8; 32]) -> bool,
) -> Transaction {
    let with_lock_time = |lock_time| Transaction {
        version: 1,
        inputs: vec![TransactionInput {
            previous_output,
            script_sig: vec![3, 1, 2, 3],
            sequence: u32::MAX,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(1),
            script_pubkey: vec![0x51].into(),
        }],
        lock_time,
    };
    (0..u32::MAX)
        .map(with_lock_time)
        .find(|transaction| has_the_bytes(transaction.txid().as_hash().as_bytes()))
        .unwrap()
}

/// A block of these transactions, under a header that has their root.
fn block_of(transactions: Vec<Transaction>) -> Block {
    let header = BlockHeader {
        version: 1,
        previous_block_hash: BlockHash::default(),
        merkle_root: MerkleRoot::default(),
        time: 0,
        bits: 0,
        nonce: 0,
    };
    let mut block = Block {
        header,
        transactions,
    };
    block.header.merkle_root = block.compute_merkle_root().root();
    block
}

/// The verdicts on `block`, owned then read in place. Others are not asked here: comparing the root alone, they are fooled.
fn both_verdicts(block: &Block) -> [BlockIntegrity; 2] {
    let bytes = block.encode(TransactionEncoding::WithWitness);
    let in_place = BlockView::decode_exact(&bytes).unwrap();
    [block.integrity(), in_place.integrity()]
}

fn some_coin() -> OutPoint {
    OutPoint {
        txid: Txid::from_hash(Hash256::double_sha256(b"spent")),
        output_index: 0,
    }
}

/// The tree hashes two txids side by side, 64 bytes. A miner needs some seventy thousand tries for two transactions whose
/// txids also read, side by side, as one: that one in the place of the two leaves the header and the root as they were.
#[test]
fn breaking_two_hashes_of_the_tree_in_the_place_of_a_transaction_are_seen() {
    let coinbase = chosen_transaction(OutPoint::NULL, |txid| txid[4] == 1);
    let payment = chosen_transaction(some_coin(), |txid| txid[9] == 13 && txid[27] == 0);
    let two_txids = [
        &coinbase.txid().as_hash().as_bytes()[..],
        payment.txid().as_hash().as_bytes(),
    ]
    .concat();
    let honest = block_of(vec![coinbase, payment]);
    assert_eq!(both_verdicts(&honest), [BlockIntegrity::Whole; 2]);

    let forged = Block {
        header: honest.header,
        transactions: vec![Transaction::decode_exact(&two_txids).unwrap()],
    };
    assert_eq!(forged.block_hash(), honest.block_hash());
    assert_eq!(
        forged.compute_merkle_root().root(),
        honest.header.merkle_root
    );
    assert_eq!(
        both_verdicts(&forged),
        [BlockIntegrity::OtherTransactions; 2]
    );
}

/// A payment of 64 bytes is allowed: behind a coinbase, it is what it seems.
#[test]
fn neutral_a_payment_of_64_bytes_behind_a_coinbase_is_whole() {
    let coinbase = chosen_transaction(OutPoint::NULL, |_| true);
    let mut payment = chosen_transaction(some_coin(), |_| true);
    payment.outputs[0].script_pubkey = vec![0x51].into();
    payment.inputs[0].script_sig = vec![0x51; 3];
    let size_bytes = payment.encoded_size_bytes(TransactionEncoding::WithoutWitness);
    let missing_bytes = 64_usize.checked_sub(size_bytes).unwrap();
    payment.inputs[0]
        .script_sig
        .extend(vec![0x51; missing_bytes]);
    assert_eq!(
        payment.encoded_size_bytes(TransactionEncoding::WithoutWitness),
        64
    );
    let block = block_of(vec![coinbase, payment]);
    assert_eq!(both_verdicts(&block), [BlockIntegrity::Whole; 2]);
}
