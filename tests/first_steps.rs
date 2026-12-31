// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What someone does first with a transaction: read it from the text that a node prints, show its amounts,
//! know its size for the fees. Compared with the `bitcoin` crate on every transaction of two blocks.

#![allow(
    clippy::unwrap_used,
    reason = "a failure is the test failure, with its location"
)]

use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    Block, BlockHeader, DecodeErrorKind, SerializedAmount, Transaction, TransactionEncoding, hex,
};

const BLOCKS: [&[u8]; 2] = [
    include_bytes!("data/block413567.raw"),
    include_bytes!("data/block965001.raw"),
];

#[test]
fn passing_the_weight_and_the_virtual_size_are_those_of_the_reference() {
    for bytes in BLOCKS {
        let block = Block::decode_exact(bytes).unwrap();
        let reference: bitcoin::Block = bitcoin::consensus::deserialize(bytes).unwrap();
        for (transaction, expected) in block.transactions.iter().zip(&reference.txdata) {
            assert_eq!(transaction.weight_units(), expected.weight().to_wu());
            let vsize = u64::try_from(expected.vsize()).unwrap();
            assert_eq!(transaction.virtual_size_vbytes(), vsize);
        }
    }
}

#[test]
fn breaking_a_header_of_another_length_is_refused() {
    let header = BLOCKS[0].get(..BLOCK_HEADER_SIZE_BYTES).unwrap();
    let longer = BLOCKS[0].get(..=BLOCK_HEADER_SIZE_BYTES).unwrap();
    let shorter = header.get(1..).unwrap();
    assert!(BlockHeader::decode_exact(header).is_ok());
    let trailing = BlockHeader::decode_exact(longer).unwrap_err();
    assert_eq!(
        trailing.kind,
        DecodeErrorKind::TrailingBytes { unread_bytes: 1 }
    );
    assert_eq!(trailing.position_bytes, BLOCK_HEADER_SIZE_BYTES);
    let truncated = BlockHeader::decode_exact(shorter).unwrap_err();
    assert!(matches!(
        truncated.kind,
        DecodeErrorKind::UnexpectedEnd { .. }
    ));
}

#[test]
fn inverse_a_transaction_goes_through_its_text() {
    let block = Block::decode_exact(BLOCKS[1]).unwrap();
    for transaction in &block.transactions {
        let text = hex::encode(&transaction.encode(TransactionEncoding::WithWitness));
        let read = Transaction::decode_exact(&hex::decode(&text).unwrap());
        assert_eq!(read.as_ref(), Ok(transaction));
    }
}

/// As the reference shows it, to the last digit, and any value that a transaction can hold.
#[test]
fn derived_an_amount_is_shown_in_bitcoins() {
    for (satoshis, expected) in [
        (0, "0.00000000 BTC"),
        (1, "0.00000001 BTC"),
        (50_000, "0.00050000 BTC"),
        (2_100_000_000_000_000, "21000000.00000000 BTC"),
        (-1, "-0.00000001 BTC"),
        (i64::MIN, "-92233720368.54775808 BTC"),
    ] {
        assert_eq!(SerializedAmount(satoshis).to_string(), expected);
    }
    let block = Block::decode_exact(BLOCKS[1]).unwrap();
    let reference: bitcoin::Block = bitcoin::consensus::deserialize(BLOCKS[1]).unwrap();
    let outputs = block.transactions.iter().flat_map(|one| &one.outputs);
    let expected = reference.txdata.iter().flat_map(|one| &one.output);
    for (output, reference_output) in outputs.zip(expected) {
        let shown = format!("{:.8}", reference_output.value);
        assert_eq!(output.value.to_string(), shown);
    }
}
