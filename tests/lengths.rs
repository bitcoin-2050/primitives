// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The lengths before scripts, items and lists. Nearly all are written in one byte or in three, and read by a short path: it
//! takes what the general one takes, refuses the rest with the same errors, and leaves the reader at the same place.

use bitcoin2050_primitives::constants::MAX_SIZE_OR_COUNT;
use bitcoin2050_primitives::{ByteReader, DecodeError, DecodeErrorKind, write_compact_size};
use proptest::prelude::{ProptestConfig, any, prop, proptest};

/// The largest length that one byte holds.
const LARGEST_IN_ONE_BYTE: u16 = 252;

fn encoded(length: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    write_compact_size(&mut bytes, length);
    bytes
}

/// A length from its number alone, then its limit: what the short path stands for.
fn read_step_by_step(reader: &mut ByteReader<'_>) -> Result<usize, DecodeError> {
    let position_bytes = reader.consumed_bytes();
    let value = reader.read_compact_size()?;
    if value > MAX_SIZE_OR_COUNT {
        let kind = DecodeErrorKind::SizeOrCountAboveLimit {
            value,
            limit: MAX_SIZE_OR_COUNT,
        };
        return Err(DecodeError {
            kind,
            position_bytes,
        });
    }
    Ok(usize::try_from(value).unwrap())
}

#[test]
fn passing_every_length_of_three_bytes_or_less_is_read() {
    for length in 0..=u16::MAX {
        let bytes = encoded(u64::from(length));
        let mut reader = ByteReader::new(&bytes);

        assert_eq!(reader.read_size_or_count(), Ok(usize::from(length)));
        assert_eq!(reader.expect_end(), Ok(()));
    }
}

/// A length that one byte holds, written in three: nodes refuse it, and so does each way to read it.
#[test]
fn breaking_a_length_written_in_three_bytes_when_one_is_enough_is_refused() {
    for length in 0..=LARGEST_IN_ONE_BYTE {
        let [low, high] = length.to_le_bytes();
        let mut bytes = vec![0xfd, low, high];
        bytes.extend(vec![0xab; usize::from(length)]);
        let expected = DecodeError {
            kind: DecodeErrorKind::NonCanonicalCompactSize {
                value: u64::from(length),
            },
            position_bytes: 0,
        };

        assert_eq!(ByteReader::new(&bytes).read_size_or_count(), Err(expected));
        let mut reader = ByteReader::new(&bytes);
        assert_eq!(reader.read_length_prefixed_bytes(), Err(expected));
    }
}

/// What comes after a string is left as it was.
#[test]
fn neutral_the_bytes_after_a_string_are_not_read() {
    for length in [0, 1, 252, 253, 254, 70_000] {
        let mut bytes = encoded(length);
        bytes.extend(vec![0xab; usize::try_from(length).unwrap()]);
        bytes.extend_from_slice(&[1, 2, 3]);
        let mut reader = ByteReader::new(&bytes);

        let string = reader.read_length_prefixed_bytes().unwrap();

        assert_eq!(u64::try_from(string.len()).unwrap(), length);
        assert_eq!(reader.unread_bytes(), [1, 2, 3]);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4_000))]

    /// Any bytes, those that announce a longer number first among them often: one result, and the reader at one place,
    /// after an error too.
    #[test]
    fn inverse_a_string_is_its_length_then_its_bytes(
        prefix in prop::sample::select(vec![0_u8, 1, 40, 252, 253, 254, 255]),
        rest in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        let bytes = [&[prefix][..], &rest].concat();
        let (mut at_once, mut by_steps) = (ByteReader::new(&bytes), ByteReader::new(&bytes));
        assert_eq!(at_once.read_size_or_count(), read_step_by_step(&mut by_steps));
        assert_eq!(at_once.consumed_bytes(), by_steps.consumed_bytes());

        let (mut whole, mut in_two) = (ByteReader::new(&bytes), ByteReader::new(&bytes));
        let expected = read_step_by_step(&mut in_two).and_then(|length| in_two.read_bytes(length));
        assert_eq!(whole.read_length_prefixed_bytes(), expected);
        assert_eq!(whole.consumed_bytes(), in_two.consumed_bytes());
    }
}

/// The limit is that of nodes, 32 MiB, and one more is refused at its first byte.
#[test]
fn derived_the_longest_length_is_the_limit() {
    let read = |length: u64| ByteReader::new(&encoded(length)).read_size_or_count();

    assert_eq!(
        read(MAX_SIZE_OR_COUNT).map(u64::try_from),
        Ok(Ok(MAX_SIZE_OR_COUNT))
    );
    let expected = DecodeErrorKind::SizeOrCountAboveLimit {
        value: MAX_SIZE_OR_COUNT + 1,
        limit: MAX_SIZE_OR_COUNT,
    };
    assert_eq!(
        read(MAX_SIZE_OR_COUNT + 1).map_err(|error| error.kind),
        Err(expected)
    );
}
