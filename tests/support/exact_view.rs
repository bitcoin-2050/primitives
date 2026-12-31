// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Decoding into a view that must use every byte: the validation path, compared with
//! the owned decoding by the tests and the fuzz targets that include this file.

use bitcoin2050_primitives::{ByteReader, DecodeError, TransactionView};

/// Decodes one transaction view from `bytes`, refusing trailing bytes like
/// `Transaction::decode_exact` does.
pub(crate) fn decode_transaction_view_exact(
    bytes: &[u8],
) -> Result<TransactionView<'_>, DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let view = TransactionView::decode(&mut reader)?;
    reader.expect_end()?;
    Ok(view)
}
