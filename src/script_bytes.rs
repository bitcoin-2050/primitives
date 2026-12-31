// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The bytes of a script, kept in place when they are few.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::ops::{Deref, DerefMut};

/// The longest script kept in place. All those that pay one address hold at most 35 bytes; three more
/// take no more room.
const IN_PLACE_BYTES: usize = 38;

/// The bytes of a script. Nearly all of them are of an address, 22 to 35 bytes: those are kept in the
/// value itself, and ask the allocator for nothing.
#[derive(Clone)]
pub struct ScriptBytes {
    held: Held,
}

#[derive(Clone)]
enum Held {
    InPlace {
        length: u8,
        bytes: [u8; IN_PLACE_BYTES],
    },
    Apart(Box<[u8]>),
}

const _: () = assert!(size_of::<ScriptBytes>() == 40);

impl ScriptBytes {
    /// No byte.
    pub const EMPTY: ScriptBytes = ScriptBytes {
        held: Held::InPlace {
            length: 0,
            bytes: [0; IN_PLACE_BYTES],
        },
    };

    /// The script made of `parts`, one after the other. It is put together in place when it is short: for
    /// who rebuilds a script from its template and the hash or the key it holds.
    #[must_use]
    pub fn from_parts(parts: &[&[u8]]) -> ScriptBytes {
        ScriptBytes::parts_in_place(parts).unwrap_or_else(|| ScriptBytes {
            held: Held::Apart(parts.concat().into_boxed_slice()),
        })
    }

    /// Puts the bytes of `script` in the place of these. For who reads scripts one after the other into the same value:
    /// a short one is written once, where it stays, and nothing is asked of the allocator.
    #[inline]
    pub fn replace_with(&mut self, script: &[u8]) {
        if let Held::InPlace { length, bytes } = &mut self.held
            && let Some(place) = bytes.get_mut(..script.len())
            && let Ok(new_length) = u8::try_from(script.len())
        {
            place.copy_from_slice(script);
            *length = new_length;
            return;
        }
        *self = ScriptBytes::from(script);
    }

    /// The bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &self.held {
            Held::InPlace { length, bytes } => bytes.get(..usize::from(*length)).unwrap_or(bytes),
            Held::Apart(bytes) => bytes,
        }
    }

    /// The bytes held out of the value itself.
    #[must_use]
    pub fn bytes_apart(&self) -> usize {
        match &self.held {
            Held::InPlace { .. } => 0,
            Held::Apart(bytes) => bytes.len(),
        }
    }

    fn in_place(script: &[u8]) -> Option<ScriptBytes> {
        ScriptBytes::parts_in_place(&[script])
    }

    /// `None` when the parts are too long together.
    fn parts_in_place(parts: &[&[u8]]) -> Option<ScriptBytes> {
        let mut bytes = [0; IN_PLACE_BYTES];
        let mut length_bytes = 0_usize;
        for part in parts {
            let end = length_bytes.checked_add(part.len())?;
            bytes.get_mut(length_bytes..end)?.copy_from_slice(part);
            length_bytes = end;
        }
        let length = u8::try_from(length_bytes).ok()?;
        Some(ScriptBytes {
            held: Held::InPlace { length, bytes },
        })
    }
}

impl From<&[u8]> for ScriptBytes {
    fn from(script: &[u8]) -> ScriptBytes {
        ScriptBytes::in_place(script).unwrap_or_else(|| ScriptBytes {
            held: Held::Apart(script.into()),
        })
    }
}

impl From<Vec<u8>> for ScriptBytes {
    fn from(script: Vec<u8>) -> ScriptBytes {
        ScriptBytes::in_place(&script).unwrap_or_else(|| ScriptBytes {
            held: Held::Apart(script.into_boxed_slice()),
        })
    }
}

impl<const LENGTH: usize> From<[u8; LENGTH]> for ScriptBytes {
    fn from(script: [u8; LENGTH]) -> ScriptBytes {
        ScriptBytes::from(script.as_slice())
    }
}

impl From<ScriptBytes> for Vec<u8> {
    fn from(script: ScriptBytes) -> Vec<u8> {
        script.as_slice().to_vec()
    }
}

impl Default for ScriptBytes {
    fn default() -> ScriptBytes {
        ScriptBytes::EMPTY
    }
}

impl Deref for ScriptBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for ScriptBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        match &mut self.held {
            Held::InPlace { length, bytes } => {
                let length = usize::from(*length).min(IN_PLACE_BYTES);
                bytes.split_at_mut(length).0
            }
            Held::Apart(bytes) => bytes,
        }
    }
}

impl AsRef<[u8]> for ScriptBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl core::borrow::Borrow<[u8]> for ScriptBytes {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for ScriptBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.as_slice().fmt(formatter)
    }
}

impl PartialEq for ScriptBytes {
    fn eq(&self, other: &ScriptBytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for ScriptBytes {}

impl PartialEq<Vec<u8>> for ScriptBytes {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<ScriptBytes> for Vec<u8> {
    fn eq(&self, other: &ScriptBytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u8]> for ScriptBytes {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u8]> for ScriptBytes {
    fn eq(&self, other: &&[u8]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<ScriptBytes> for [u8] {
    fn eq(&self, other: &ScriptBytes) -> bool {
        self == other.as_slice()
    }
}

impl PartialEq<ScriptBytes> for &[u8] {
    fn eq(&self, other: &ScriptBytes) -> bool {
        *self == other.as_slice()
    }
}

impl<const LENGTH: usize> PartialEq<[u8; LENGTH]> for ScriptBytes {
    fn eq(&self, other: &[u8; LENGTH]) -> bool {
        self.as_slice() == other
    }
}

impl Hash for ScriptBytes {
    fn hash<State: Hasher>(&self, state: &mut State) {
        self.as_slice().hash(state);
    }
}

impl PartialOrd for ScriptBytes {
    fn partial_cmp(&self, other: &ScriptBytes) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScriptBytes {
    fn cmp(&self, other: &ScriptBytes) -> core::cmp::Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::collections::hash_map::DefaultHasher;

    use super::*;

    /// A script of `length` bytes, none of which is zero.
    fn script_of_length(length: usize) -> Vec<u8> {
        (0..length)
            .map(|position| u8::try_from(position % 255).unwrap() + 1)
            .collect()
    }

    fn hash_of(value: &impl Hash) -> u64 {
        let mut state = DefaultHasher::new();
        value.hash(&mut state);
        state.finish()
    }

    #[test]
    fn passing_a_script_of_any_length_keeps_its_bytes() {
        for length in [0, 1, 22, 34, 37, 38, 39, 67, 10_000] {
            let script = script_of_length(length);
            assert_eq!(ScriptBytes::from(script.as_slice()).as_slice(), script);
            assert_eq!(ScriptBytes::from(script.clone()).as_slice(), script);
        }
    }

    #[test]
    fn passing_the_parts_of_a_script_are_put_one_after_the_other() {
        let script = script_of_length(25);
        let rebuilt = ScriptBytes::from_parts(&[&script[..3], &script[3..23], &script[23..]]);
        assert_eq!(rebuilt.as_slice(), script);
        assert_eq!(rebuilt.bytes_apart(), 0);
        assert_eq!(ScriptBytes::from_parts(&[]), ScriptBytes::EMPTY);
    }

    #[test]
    fn breaking_one_byte_too_many_to_stay_in_place_is_kept_apart_and_not_cut() {
        let longest_in_place = script_of_length(IN_PLACE_BYTES);
        let one_more = script_of_length(IN_PLACE_BYTES + 1);
        assert_eq!(ScriptBytes::from(longest_in_place).bytes_apart(), 0);
        let kept = ScriptBytes::from(one_more.as_slice());
        assert_eq!(kept.bytes_apart(), one_more.len());
        assert_eq!(kept.as_slice(), one_more);
        let from_parts = ScriptBytes::from_parts(&[&one_more[..20], &one_more[20..]]);
        assert_eq!(from_parts.bytes_apart(), one_more.len());
        assert_eq!(from_parts.as_slice(), one_more);
    }

    #[test]
    fn breaking_two_scripts_that_differ_by_their_last_zeros_are_not_equal() {
        // The bytes that are not used are zeros: they must never pass for bytes of the script.
        let short = ScriptBytes::from([0x51]);
        let with_a_zero = ScriptBytes::from([0x51, 0x00]);
        assert_ne!(short, with_a_zero);
        assert_ne!(ScriptBytes::EMPTY, ScriptBytes::from([0x00]));
        assert!(short < with_a_zero);
    }

    #[test]
    fn neutral_a_script_compares_hashes_and_prints_as_its_bytes() {
        for length in [0, 5, 38, 39, 200] {
            let script = script_of_length(length);
            let kept = ScriptBytes::from(script.as_slice());
            assert_eq!(kept, script);
            assert_eq!(script, kept);
            assert_eq!(kept, *script.as_slice());
            assert_eq!(script.as_slice(), kept);
            assert_eq!(hash_of(&kept), hash_of(&script));
            assert_eq!(format!("{kept:?}"), format!("{script:?}"));
        }
    }

    #[test]
    fn inverse_a_script_given_back_as_a_vector_is_the_one_given() {
        for length in [0, 23, 38, 39, 520] {
            let script = script_of_length(length);
            assert_eq!(Vec::from(ScriptBytes::from(script.clone())), script);
        }
    }

    /// A byte changed is changed for good, and no byte past the script can be reached.
    #[test]
    fn passing_the_bytes_of_a_script_can_be_changed_where_they_are() {
        for length in [1, 38, 39, 200] {
            let mut expected = script_of_length(length);
            let mut kept = ScriptBytes::from(expected.as_slice());
            expected[length - 1] ^= 0xff;
            kept[length - 1] ^= 0xff;
            assert_eq!(kept, expected);
            assert_eq!(kept.get_mut(length), None);
        }
    }

    /// Whatever was there, longer or shorter, in place or apart, nothing of it stays to be seen.
    #[test]
    fn neutral_a_script_put_in_the_place_of_another_is_as_if_alone() {
        let lengths = [0, 22, 34, 38, 39, 200];
        for before in lengths {
            for after in lengths {
                let mut kept = ScriptBytes::from(vec![0xee; before]);
                let script = script_of_length(after);
                kept.replace_with(&script);
                assert_eq!(kept, script, "{before} bytes, then {after}");
                assert_eq!(hash_of(&kept), hash_of(&script));
                assert_eq!(kept.get_mut(after), None);
                assert_eq!(kept.bytes_apart(), if after > 38 { after } else { 0 });
            }
        }
    }

    #[test]
    fn derived_scripts_are_ordered_and_found_as_their_bytes() {
        let scripts: Vec<Vec<u8>> = [40, 3, 38, 39, 0, 22]
            .into_iter()
            .map(script_of_length)
            .chain([vec![0xff], vec![0x00; 39]])
            .collect();
        let mut sorted_bytes = scripts.clone();
        sorted_bytes.sort();
        let mut sorted_scripts: Vec<ScriptBytes> =
            scripts.iter().cloned().map(ScriptBytes::from).collect();
        sorted_scripts.sort();
        assert_eq!(sorted_scripts, sorted_bytes);

        let known: HashSet<ScriptBytes> = sorted_scripts.into_iter().collect();
        for script in &scripts {
            assert!(known.contains(script.as_slice()));
        }
    }
}
