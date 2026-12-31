// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! HMAC-SHA-256 (RFC 2104): the signature of a message that only those who hold a secret can make, or check.

use super::{BLOCK_SIZE_BYTES, DIGEST_SIZE_BYTES, Sha256};

/// The bytes mixed with the key before the message, and before its hash (RFC 2104, section 2).
const INNER_PAD: u8 = 0x36;
const OUTER_PAD: u8 = 0x5c;

/// HMAC-SHA-256, piece by piece: [`HmacSha256::update`] as often as you like, then [`HmacSha256::finalize`], or
/// [`HmacSha256::matches`] to check what somebody else sent.
///
/// ```
/// use bitcoin2050_primitives::HmacSha256;
///
/// let signature = HmacSha256::digest(b"our secret", b"order 41 is paid");
///
/// let mut received = HmacSha256::new(b"our secret");
/// received.update(b"order 41 ");
/// received.update(b"is paid");
/// assert!(received.matches(&signature));
/// ```
#[derive(Clone)]
pub struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    /// With a secret of any length; 32 random bytes are a good one.
    #[must_use]
    pub fn new(secret: &[u8]) -> Self {
        let mut key = [0; BLOCK_SIZE_BYTES];
        let hashed_secret;
        let start = if secret.len() > BLOCK_SIZE_BYTES {
            hashed_secret = Sha256::digest(secret);
            &hashed_secret[..]
        } else {
            secret
        };
        for (byte, given) in key.iter_mut().zip(start) {
            *byte = *given;
        }
        let (mut inner, mut outer) = (Sha256::new(), Sha256::new());
        inner.update(&key.map(|byte| byte ^ INNER_PAD));
        outer.update(&key.map(|byte| byte ^ OUTER_PAD));
        Self { inner, outer }
    }

    /// The HMAC of a whole message, in one call.
    #[must_use]
    pub fn digest(secret: &[u8], message: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
        let mut hmac = Self::new(secret);
        hmac.update(message);
        hmac.finalize()
    }

    /// Adds `data` to the message. Calls can split the message anywhere.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// The HMAC of the message.
    #[must_use]
    pub fn finalize(self) -> [u8; DIGEST_SIZE_BYTES] {
        let mut outer = self.outer;
        outer.update(&self.inner.finalize());
        outer.finalize()
    }

    /// Whether `given` is the HMAC of the message. Every byte is looked at, always: an answer that comes sooner would tell
    /// a forger where the first wrong one is, which `==` does.
    #[must_use]
    pub fn matches(self, given: &[u8]) -> bool {
        let expected = self.finalize();
        given.len() == expected.len() && are_the_same(&expected, given)
    }
}

/// Whether the bytes of `given` are those of `expected`. Each one is taken, wherever the first wrong one is.
fn are_the_same<'given>(
    expected: &[u8; DIGEST_SIZE_BYTES],
    given: impl IntoIterator<Item = &'given u8>,
) -> bool {
    let differences = expected
        .iter()
        .zip(given)
        .fold(0, |seen, (one, other)| seen | (one ^ other));
    core::hint::black_box(differences) == 0
}

impl core::fmt::Debug for HmacSha256 {
    /// The secret never reaches a log.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("HmacSha256").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;

    use super::{DIGEST_SIZE_BYTES, HmacSha256, are_the_same};
    use crate::hex;

    /// The seven cases of RFC 4231, section 4: the secret, the message, the HMAC.
    fn cases_of_rfc_4231() -> [(Vec<u8>, Vec<u8>, &'static str); 7] {
        [
            (
                vec![0x0b; 20],
                b"Hi There".to_vec(),
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe".to_vec(),
                b"what do ya want for nothing?".to_vec(),
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                vec![0xaa; 20],
                vec![0xdd; 50],
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                (1..=25).collect(),
                vec![0xcd; 50],
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                vec![0x0c; 20],
                b"Test With Truncation".to_vec(),
                "a3b6167473100ee06e0c796c2955552b",
            ),
            (
                vec![0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                vec![0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key \
                  needs to be hashed before being used by the HMAC algorithm."
                    .to_vec(),
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ]
    }

    #[test]
    fn passing_the_cases_of_the_standard_are_found() {
        for (secret, message, expected) in cases_of_rfc_4231() {
            let found = hex::encode(&HmacSha256::digest(&secret, &message));
            assert!(found.starts_with(expected), "{found}");
        }
    }

    #[test]
    fn breaking_another_secret_message_or_length_is_refused() {
        let hmac = |secret: &[u8], message: &[u8]| {
            let mut hmac = HmacSha256::new(secret);
            hmac.update(message);
            hmac
        };
        let good = hmac(b"secret", b"paid").finalize();
        assert!(!hmac(b"secreT", b"paid").matches(&good));
        assert!(!hmac(b"secret", b"Paid").matches(&good));
        for bit in 0..256 {
            let mut changed = good;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(!hmac(b"secret", b"paid").matches(&changed), "bit {bit}");
        }
        for short in [&good[..31], &[], &[&good[..], &[0]].concat()] {
            assert!(!hmac(b"secret", b"paid").matches(short));
        }
    }

    /// An answer that comes sooner when the first byte is wrong would help a forger find it, then the next one.
    #[test]
    fn neutral_a_wrong_signature_is_read_to_its_end_wherever_it_is_wrong() {
        let expected = HmacSha256::digest(b"secret", b"paid");
        for wrong_place in 0..DIGEST_SIZE_BYTES {
            let mut given = expected;
            given[wrong_place] ^= 1;
            let taken = Cell::new(0);
            let watched = given.iter().inspect(|_| taken.set(taken.get() + 1));
            assert!(!are_the_same(&expected, watched));
            assert_eq!(taken.get(), DIGEST_SIZE_BYTES, "wrong at {wrong_place}");
        }
    }

    #[test]
    fn neutral_the_message_may_come_in_pieces() {
        for (secret, message, _) in cases_of_rfc_4231() {
            let mut hmac = HmacSha256::new(&secret);
            for piece in message.chunks(3) {
                hmac.update(piece);
            }
            assert_eq!(hmac.finalize(), HmacSha256::digest(&secret, &message));
        }
    }

    #[test]
    fn inverse_what_is_signed_is_recognised() {
        for (secret, message, _) in cases_of_rfc_4231() {
            let mut received = HmacSha256::new(&secret);
            received.update(&message);
            assert!(received.matches(&HmacSha256::digest(&secret, &message)));
        }
    }

    /// RFC 2104, section 2: a key shorter than a block is filled with zeros, and one longer is hashed first.
    #[test]
    fn derived_a_secret_is_brought_to_the_length_of_a_block() {
        let filled = [&[7; 20][..], &[0; 44]].concat();
        assert_eq!(
            HmacSha256::digest(&[7; 20], b"m"),
            HmacSha256::digest(&filled, b"m")
        );
        let long = [9; 65];
        let hashed = crate::Sha256::digest(&long);
        assert_eq!(
            HmacSha256::digest(&long, b"m"),
            HmacSha256::digest(&hashed, b"m")
        );
        assert_ne!(
            HmacSha256::digest(&[9; 64], b"m"),
            HmacSha256::digest(&crate::Sha256::digest(&[9; 64]), b"m")
        );
        assert_eq!(
            format!("{:?}", HmacSha256::new(b"secret")),
            "HmacSha256 { .. }"
        );
    }
}
