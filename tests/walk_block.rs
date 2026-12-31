// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A block shown piece by piece is the block that the decoders give, and what they refuse is refused alike.

use bitcoin2050_primitives::{
    Block, BlockHeader, BlockPiece, BlockView, DecodeError, DecodeErrorKind, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Witness, identifiers_of_block,
    walk_block,
};
use proptest::prelude::{ProptestConfig, any, prop, proptest};

/// Mainnet block 965 001: most of its transactions have witnesses.
const BLOCK_965001: &[u8] = include_bytes!("data/block965001.raw");
/// Mainnet block 413 567: from before witnesses.
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

/// The block that the pieces make, each put where its indices say.
fn block_of_the_pieces(bytes: &[u8]) -> Result<Block, DecodeError> {
    let mut header = None;
    let mut transactions = Vec::new();
    let mut inputs: Vec<TransactionInput> = Vec::new();
    let mut outputs: Vec<TransactionOutput> = Vec::new();
    let mut witnesses: Vec<Vec<&[u8]>> = Vec::new();
    walk_block(bytes, |piece| match piece {
        BlockPiece::Header(shown) => header = Some(shown),
        BlockPiece::Input {
            input_index,
            previous_output,
            script_sig,
            sequence,
        } => {
            assert_eq!(input_index, inputs.len());
            witnesses.push(Vec::new());
            inputs.push(TransactionInput {
                previous_output,
                script_sig: script_sig.to_vec(),
                sequence,
                witness: Witness::default(),
            });
        }
        BlockPiece::Output {
            output_index,
            value,
            script_pubkey,
        } => {
            assert_eq!(output_index, outputs.len());
            outputs.push(TransactionOutput {
                value,
                script_pubkey: script_pubkey.into(),
            });
        }
        BlockPiece::WitnessItem { input_index, item } => witnesses[input_index].push(item),
        BlockPiece::Transaction(received) => {
            for (input, items) in inputs.iter_mut().zip(witnesses.drain(..)) {
                input.witness = Witness::from_items(items);
            }
            let transaction = Transaction {
                version: received.version(),
                inputs: std::mem::take(&mut inputs),
                outputs: std::mem::take(&mut outputs),
                lock_time: received.lock_time(),
            };
            assert_eq!(received.has_witness(), transaction.has_witness());
            transactions.push(transaction);
        }
    })?;
    Ok(Block {
        header: header.unwrap(),
        transactions,
    })
}

/// A transaction with a witness and one without, in a block of a few hundred bytes.
fn small_block() -> Vec<u8> {
    let real = Block::decode_exact(BLOCK_965001).unwrap();
    let with_witness = real.transactions[0].clone();
    let mut without_witness = with_witness.clone();
    without_witness.inputs[0].witness = Witness::default();
    let block = Block {
        header: real.header,
        transactions: vec![with_witness, without_witness],
    };
    block.encode(TransactionEncoding::WithWitness)
}

#[test]
fn passing_the_pieces_of_a_real_block_make_the_block() {
    for bytes in [BLOCK_965001, BLOCK_413567] {
        assert_eq!(block_of_the_pieces(bytes), Block::decode_exact(bytes));
    }
}

/// Cut anywhere, a block gives the error of the decoders, at the same position.
#[test]
fn breaking_a_block_cut_anywhere_is_refused_as_by_the_decoders() {
    let bytes = small_block();
    for cut_len_bytes in 0..bytes.len() {
        let cut = &bytes[..cut_len_bytes];
        let expected = BlockView::decode_exact(cut).unwrap_err();

        assert_eq!(
            walk_block(cut, |_piece| {}),
            Err(expected),
            "cut at {cut_len_bytes}"
        );
        assert_eq!(
            identifiers_of_block(cut),
            Err(expected),
            "cut at {cut_len_bytes}"
        );
    }
}

#[test]
fn breaking_a_byte_after_the_block_is_refused() {
    let mut bytes = small_block();
    let block_len_bytes = bytes.len();
    bytes.push(0);

    let expected = DecodeError {
        kind: DecodeErrorKind::TrailingBytes { unread_bytes: 1 },
        position_bytes: block_len_bytes,
    };
    assert_eq!(walk_block(&bytes, |_piece| {}), Err(expected));
    assert_eq!(identifiers_of_block(&bytes), Err(expected));
}

/// A block without transactions has its header to show, and nothing else.
#[test]
fn neutral_a_block_without_transactions_shows_its_header_alone() {
    let header = BlockHeader::decode_exact(&BLOCK_413567[..80]).unwrap();
    let mut bytes = header.encode();
    bytes.push(0);

    let mut pieces = Vec::new();
    walk_block(&bytes, |piece| pieces.push(piece)).unwrap();

    assert_eq!(pieces, [BlockPiece::Header(header)]);
    assert_eq!(identifiers_of_block(&bytes), Ok(Vec::new()));
}

/// The transactions shown, one after the other, are the bytes of the block after its header and their number.
#[test]
fn inverse_the_transactions_shown_are_the_bytes_received() {
    const NUMBER_SIZE_BYTES: usize = 3;
    for bytes in [BLOCK_965001, BLOCK_413567] {
        let mut encodings = Vec::new();
        walk_block(bytes, |piece| {
            if let BlockPiece::Transaction(transaction) = piece {
                encodings.extend_from_slice(transaction.encoding());
            }
        })
        .unwrap();

        assert!(encodings == bytes[80 + NUMBER_SIZE_BYTES..]);
    }
}

/// From the walk, from the view and from the owned transactions, the identifiers are the same: more transactions than are
/// hashed together, with witnesses and without.
#[test]
fn derived_every_way_to_the_identifiers_gives_the_same() {
    for bytes in [BLOCK_965001, BLOCK_413567] {
        let owned = Block::decode_exact(bytes).unwrap();
        let expected: Vec<_> = owned
            .transactions
            .iter()
            .map(Transaction::identifiers)
            .collect();

        let mut one_by_one = Vec::new();
        walk_block(bytes, |piece| {
            if let BlockPiece::Transaction(transaction) = piece {
                assert_eq!(transaction.txid(), transaction.identifiers().txid);
                one_by_one.push(transaction.identifiers());
            }
        })
        .unwrap();

        assert_eq!(one_by_one, expected);
        assert_eq!(identifiers_of_block(bytes).unwrap(), expected);
        let view = BlockView::decode_exact(bytes).unwrap();
        assert_eq!(view.transaction_identifiers(), expected);
        let identified = Block::decode_exact_with_identifiers(bytes).unwrap();
        assert_eq!(identified.identifiers(), expected);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    /// Bytes changed anywhere in a block, its counts and its flags among them: the walk accepts what the decoders accept, and
    /// refuses the rest with their error.
    #[test]
    fn derived_the_walk_and_the_decoders_have_one_verdict(
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4)
    ) {
        let mut bytes = small_block();
        for (place, byte) in changes {
            // Past the header, which no decoder judges.
            let place = 80 + place.index(bytes.len() - 80);
            bytes[place] = byte;
        }

        let decoded = Block::decode_exact(&bytes);

        assert_eq!(identifiers_of_block(&bytes).map(|identifiers| identifiers.len()), decoded.as_ref().map(|block| block.transactions.len()).map_err(|error| *error));
        assert_eq!(block_of_the_pieces(&bytes), decoded);
    }
}
