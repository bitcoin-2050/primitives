// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The witness of an owned transaction, kept in one piece.
//!
//! A witness is a list of byte strings: a signature, a key, a script. Kept one by one, each would be
//! an allocation to make when a block is decoded and a jump when it is encoded. Kept as they are encoded,
//! each after its length, they are one copy both ways.

use alloc::vec::Vec;
use core::fmt;

use crate::encode::write_length_prefixed_bytes;
use crate::view::{WitnessItems, WitnessView};

/// The witness stack of one input (BIP141). Empty for inputs without witness.
///
/// ```
/// use bitcoin2050_primitives::Witness;
///
/// let mut witness = Witness::from_items([vec![0x30; 71], vec![0x02; 33]]);
/// assert_eq!(witness.item_count(), 2);
/// assert_eq!(witness.items().last(), Some(&[0x02; 33][..]));
///
/// witness.edit(|items| items[0].push(0x01));
/// assert_eq!(witness.items().next().map(<[u8]>::len), Some(72));
/// ```
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Witness {
    /// The items, each after its length as a `CompactSize`.
    encoded_items: Vec<u8>,
    item_count: usize,
}

impl Witness {
    /// The witness made of `items`, in this order.
    #[must_use]
    pub fn from_items<Items>(items: Items) -> Witness
    where
        Items: IntoIterator,
        Items::Item: AsRef<[u8]>,
    {
        let mut witness = Witness::default();
        for item in items {
            witness.push(item.as_ref());
        }
        // Its bytes grew by doubling, and a witness lasts as long as its transaction: the room that is left goes back.
        witness.encoded_items.shrink_to_fit();
        witness
    }

    /// Items already encoded, that fill `encoded_items` exactly: those of a view.
    pub(crate) fn from_checked_items(encoded_items: &[u8], item_count: usize) -> Witness {
        Witness {
            encoded_items: encoded_items.to_vec(),
            item_count,
        }
    }

    /// Adds an item on top of the stack: the last one.
    pub fn push(&mut self, item: &[u8]) {
        write_length_prefixed_bytes(&mut self.encoded_items, item);
        // Each item takes a byte at least, so memory ends before the count does.
        self.item_count = self.item_count.saturating_add(1);
    }

    /// True when the stack has no item: the input has no witness. A stack of one empty item is
    /// not empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.item_count == 0
    }

    /// Number of items on the stack.
    #[must_use]
    pub fn item_count(&self) -> usize {
        self.item_count
    }

    /// The stack items, in order.
    #[must_use]
    pub fn items(&self) -> WitnessItems<'_> {
        WitnessView::from_checked_items(&self.encoded_items, self.item_count).items()
    }

    /// The item of a stack that has exactly one, as that of a coinbase that commits to witnesses.
    #[must_use]
    pub fn only_item(&self) -> Option<&[u8]> {
        if self.item_count != 1 {
            return None;
        }
        self.items().next()
    }

    /// A copy of the items, each on its own.
    #[must_use]
    pub fn to_items(&self) -> Vec<Vec<u8>> {
        self.items().map(<[u8]>::to_vec).collect()
    }

    /// Changes the items in any way: they are taken apart, given to `change`, and put together again.
    pub fn edit<Outcome>(&mut self, change: impl FnOnce(&mut Vec<Vec<u8>>) -> Outcome) -> Outcome {
        let mut items = self.to_items();
        let outcome = change(&mut items);
        *self = Witness::from_items(items);
        outcome
    }

    /// The items as they are encoded, each after its length, without their count: what the witness holds in
    /// memory.
    #[must_use]
    pub fn encoded_items(&self) -> &[u8] {
        &self.encoded_items
    }
}

/// The items, as a list.
impl fmt::Debug for Witness {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Witness ")?;
        formatter.debug_list().entries(self.items()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Witness;

    /// Around each length whose `CompactSize` grows, and longer than any item a decoder accepts.
    const ITEM_LENGTHS: [usize; 8] = [0, 1, 0xfc, 0xfd, 0xffff, 0x1_0000, 4_000_001, 0x0200_0001];

    #[test]
    fn passing_items_come_back_in_their_order() {
        let items: Vec<Vec<u8>> = (0..300_u16)
            .map(|size| vec![7; usize::from(size)])
            .collect();
        let witness = Witness::from_items(&items);

        assert_eq!(witness.item_count(), 300);
        assert_eq!(witness.items().len(), 300);
        assert!(witness.items().eq(items.iter().map(Vec::as_slice)));
        assert_eq!(witness.to_items(), items);
    }

    /// A witness is kept as long as its transaction: the room that its bytes grew in is given back.
    #[test]
    fn derived_a_witness_made_of_items_keeps_no_more_room_than_its_bytes() {
        let signature_and_key = Witness::from_items([vec![0x30; 71], vec![0x02; 33]]);
        let many_items = Witness::from_items((0..300_u16).map(|size| vec![7; usize::from(size)]));

        for witness in [signature_and_key, many_items] {
            let encoded = &witness.encoded_items;
            assert_eq!(encoded.capacity(), encoded.len());
        }
    }

    #[test]
    fn breaking_a_stack_of_none_or_of_two_has_no_only_item() {
        assert_eq!(Witness::default().only_item(), None);
        assert_eq!(Witness::from_items([[1], [2]]).only_item(), None);
        assert_eq!(Witness::from_items([[1]]).only_item(), Some(&[1][..]));
        assert_eq!(Witness::from_items([[]]).only_item(), Some(&[][..]));
    }

    #[test]
    fn breaking_a_stack_of_one_empty_item_is_not_an_empty_stack() {
        let one_empty_item = Witness::from_items([[]]);

        assert!(Witness::default().is_empty());
        assert!(!one_empty_item.is_empty());
        assert_ne!(one_empty_item, Witness::default());
        assert_eq!(one_empty_item.to_items(), vec![Vec::<u8>::new()]);
    }

    /// The same bytes cut elsewhere are another witness.
    #[test]
    fn breaking_items_cut_elsewhere_are_not_equal() {
        let cut_after_one = Witness::from_items([vec![1], vec![2, 3]]);
        let cut_after_two = Witness::from_items([vec![1, 2], vec![3]]);

        assert_ne!(cut_after_one, cut_after_two);
    }

    #[test]
    fn neutral_an_edit_that_changes_nothing_leaves_the_same_witness() {
        let witness = Witness::from_items([vec![0x30; 71], Vec::new(), vec![0x02; 33]]);
        let mut edited = witness.clone();

        assert_eq!(edited.edit(|items| items.len()), 3);
        assert_eq!(edited, witness);
    }

    #[test]
    fn inverse_items_of_every_length_are_read_back() {
        for length in ITEM_LENGTHS {
            let mut witness = Witness::from_items([[5]]);
            witness.push(&vec![9; length]);
            witness.push(&[6]);

            let lengths: Vec<usize> = witness.items().map(<[u8]>::len).collect();
            assert_eq!(lengths, [1, length, 1], "{length}");
        }
    }

    /// However it was made, a witness of the same items is the same.
    #[test]
    fn derived_pushed_edited_and_built_witnesses_are_equal() {
        let built = Witness::from_items([vec![1, 2], vec![3]]);
        let mut pushed = Witness::default();
        pushed.push(&[1, 2]);
        pushed.push(&[3]);
        let mut edited = Witness::from_items([vec![1, 9], vec![3], vec![4]]);
        edited.edit(|items| {
            items[0][1] = 2;
            items.pop()
        });

        assert_eq!(pushed, built);
        assert_eq!(edited, built);
        assert_eq!(built.encoded_items(), [2, 1, 2, 1, 3]);
    }

    #[test]
    fn derived_it_prints_its_items() {
        let witness = Witness::from_items([vec![1, 2], Vec::new()]);
        assert_eq!(format!("{witness:?}"), "Witness [[1, 2], []]");
    }
}
