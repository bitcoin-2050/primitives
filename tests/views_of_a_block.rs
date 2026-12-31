// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The transactions of a `BlockView` share the lists of their inputs and outputs. Nobody sees it: each is what it would be,
//! decoded alone from its own bytes.

use bitcoin2050_primitives::{BlockView, ByteReader, TransactionEncoding, TransactionView};

/// Mainnet block 965 001: 4,800 transactions, most of them with witnesses.
const BLOCK_965001: &[u8] = include_bytes!("data/block965001.raw");

fn decoded_alone(bytes: &[u8]) -> TransactionView<'_> {
    TransactionView::decode(&mut ByteReader::new(bytes)).unwrap()
}

#[test]
fn passing_each_transaction_of_a_block_has_its_own_inputs_and_outputs() {
    let block = BlockView::decode_exact(BLOCK_965001).unwrap();
    assert_eq!(block.transactions.len(), 4_800);
    for transaction in &block.transactions {
        let alone = decoded_alone(transaction.encoding());

        assert_eq!(transaction.inputs(), alone.inputs());
        assert_eq!(transaction.outputs(), alone.outputs());
        assert_eq!(*transaction, alone);
    }
}

/// One bit of a witness, of a script or of an amount is enough.
#[test]
fn breaking_views_of_different_bytes_are_not_equal() {
    let block = BlockView::decode_exact(BLOCK_965001).unwrap();
    let transaction = &block.transactions[0];
    assert_ne!(*transaction, block.transactions[1]);
    let last_place = transaction.encoding().len() - 1;
    for place in [0, last_place / 2, last_place] {
        let mut changed = transaction.encoding().to_vec();
        changed[place] ^= 1;

        assert_ne!(*transaction, decoded_alone(&changed), "byte {place}");
    }
}

#[test]
fn neutral_a_copy_of_a_transaction_outlives_the_view_of_its_block() {
    let block = BlockView::decode_exact(BLOCK_965001).unwrap();
    let copy = block.transactions[7].clone();
    drop(block);

    let alone = decoded_alone(copy.encoding());
    assert_eq!(copy.inputs(), alone.inputs());
    assert_eq!(copy.outputs(), alone.outputs());
}

#[test]
fn inverse_every_view_of_a_block_encodes_back_to_its_bytes() {
    let block = BlockView::decode_exact(BLOCK_965001).unwrap();
    for transaction in &block.transactions {
        let owned = transaction.to_owned_transaction();

        assert_eq!(
            owned.encode(TransactionEncoding::WithWitness),
            transaction.encoding()
        );
    }
}

/// Printed, a transaction shows itself, and not the four thousand others whose lists it shares.
#[test]
fn derived_a_transaction_of_a_block_is_printed_as_if_alone() {
    let block = BlockView::decode_exact(BLOCK_965001).unwrap();
    let transaction = &block.transactions[7];

    let alone = decoded_alone(transaction.encoding());

    assert_eq!(format!("{transaction:?}"), format!("{alone:?}"));
}

/// What a program may do with a view, checked when the test is compiled: send it to another thread, share it, and use it
/// where a view of a shorter life is asked for.
#[test]
fn derived_a_view_goes_wherever_its_bytes_go() {
    fn is_sent_and_shared<View: Send + Sync + Unpin>(view: View) -> View {
        view
    }
    fn for_a_shorter_life<'short>(
        view: BlockView<'static>,
        _shorter: &'short [u8],
    ) -> BlockView<'short> {
        view
    }
    let view = is_sent_and_shared(BlockView::decode_exact(BLOCK_965001).unwrap());
    let shorter = vec![0];

    let view = for_a_shorter_life(view, &shorter);

    let count = std::thread::scope(|scope| {
        let counting = scope.spawn(|| {
            view.transactions
                .iter()
                .map(|one| one.inputs().len())
                .sum::<usize>()
        });
        counting.join().unwrap()
    });
    assert_eq!(count, 7_850);
}
