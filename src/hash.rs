// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! SHA-256 (FIPS 180-4), the double SHA-256 Bitcoin uses for its identifiers, and one
//! type per kind of identifier so that a txid can never be mistaken for a block hash.
//!
//! Section numbers below refer to FIPS 180-4 (August 2015).

use alloc::string::String;
use alloc::string::ToString;
use core::fmt;

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
use crate::sha256_arm::ArmSha2;
#[cfg(target_arch = "x86_64")]
use crate::sha256_avx2::X86Avx2;
#[cfg(target_arch = "x86_64")]
use crate::sha256_x86::X86ShaNi;

/// Section 1, figure 1: SHA-256 processes the message in 512-bit blocks.
pub(crate) const BLOCK_SIZE_BYTES: usize = 64;
/// Section 1, figure 1: the digest has 256 bits.
const DIGEST_SIZE_BYTES: usize = 32;
/// Section 3.1: SHA-256 works on 32-bit words.
const WORD_SIZE_BYTES: usize = 4;
/// Section 6.2: the hash value `H` is eight 32-bit words.
const STATE_WORDS: usize = 8;
/// Section 6.2.2: 64 rounds per block.
const ROUNDS_PER_BLOCK: usize = 64;
/// Section 6.2.2, step 1: the first 16 schedule words are the words of the block.
const SCHEDULE_WINDOW_WORDS: usize = BLOCK_SIZE_BYTES / WORD_SIZE_BYTES;
/// Section 5.1.1: the message length is appended as a 64-bit number.
pub(crate) const LENGTH_FIELD_SIZE_BYTES: usize = 8;
/// Section 5.1.1: the bit `1` appended right after the message, then zeros.
const PADDING_START_BYTE: u8 = 0x80;
const BITS_PER_BYTE: u64 = 8;

/// Section 5.2.1: a block of the message, sixteen words of 32 bits.
pub(crate) type MessageBlock = [u8; BLOCK_SIZE_BYTES];
/// The hash value `H` of section 6.2: eight 32-bit words, `a` to `h` at each round.
pub(crate) type Sha256State = [u32; STATE_WORDS];

/// Section 5.3.3: initial hash value.
pub(crate) const INITIAL_STATE: Sha256State = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Section 4.2.2: the first 32 bits of the fractional parts of the cube roots of the
/// first 64 prime numbers.
pub(crate) const ROUND_CONSTANTS: [u32; ROUNDS_PER_BLOCK] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Sizes shared by the modules of the ARM and x86 instructions for SHA-256, derived from the FIPS sizes above so that
/// they are declared once.
#[cfg(any(
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
pub(crate) mod vector_layout {
    use super::{BLOCK_SIZE_BYTES, ROUNDS_PER_BLOCK, SCHEDULE_WINDOW_WORDS, WORD_SIZE_BYTES};

    /// Both instruction sets work on 128-bit vectors.
    pub(crate) const VECTOR_SIZE_BYTES: usize = 16;
    /// One vector holds four schedule words, so one group of instructions runs four rounds.
    pub(crate) const ROUNDS_PER_VECTOR: usize = VECTOR_SIZE_BYTES / WORD_SIZE_BYTES;
    /// The schedule words 16 to 63 are computed four at a time during the first 12
    /// groups; the last four groups only read words already computed.
    pub(crate) const SCHEDULE_EXTENSION_GROUPS: usize =
        (ROUNDS_PER_BLOCK - SCHEDULE_WINDOW_WORDS) / ROUNDS_PER_VECTOR;
    /// A block loads into exactly four vectors: the hardware modules rely on it when
    /// they split a block with `as_chunks`, so no vector can stay unfilled.
    pub(crate) const VECTORS_PER_BLOCK: usize = 4;
    const _: () = assert!(VECTORS_PER_BLOCK * VECTOR_SIZE_BYTES == BLOCK_SIZE_BYTES);
    const _: () = assert!(SCHEDULE_EXTENSION_GROUPS == 12);
}

/// Which compression a [`Sha256`] uses, as reported by [`Sha256::backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256Backend {
    /// FIPS 180-4 in plain Rust: the reference, available everywhere.
    Portable,
    /// The `ARMv8` SHA-2 instructions (little-endian aarch64 only).
    ArmSha2,
    /// The x86 SHA extensions (SHA-NI) with SSSE3 and SSE4.1.
    X86ShaNi,
    /// The vectors of AVX2 and the rotations of BMI2, on the x86 processors without the SHA extensions.
    X86Avx2,
}

impl Sha256Backend {
    /// Every backend, in declaration order.
    pub const ALL: [Sha256Backend; 4] = [
        Sha256Backend::Portable,
        Sha256Backend::ArmSha2,
        Sha256Backend::X86ShaNi,
        Sha256Backend::X86Avx2,
    ];

    /// Stable lowercase name, the one the environment variable `EXPECTED_SHA256_BACKEND`
    /// takes when the tests run.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Sha256Backend::Portable => "portable",
            Sha256Backend::ArmSha2 => "arm-sha2",
            Sha256Backend::X86ShaNi => "x86-sha-ni",
            Sha256Backend::X86Avx2 => "x86-avx2",
        }
    }
}

impl fmt::Display for Sha256Backend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// How blocks are compressed: the portable code, or the processor's own instructions
/// together with the proof that this processor has them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompressionBackend {
    Portable,
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    ArmInstructions(ArmSha2),
    #[cfg(target_arch = "x86_64")]
    X86Instructions(X86ShaNi),
    #[cfg(target_arch = "x86_64")]
    X86Vectors(X86Avx2),
}

#[cfg(test)]
thread_local! {
    /// Calls that reached a compression engine, counted for the test that proves small
    /// updates never pay for loading the state.
    static ENGINE_CALL_COUNT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl CompressionBackend {
    /// The processor's instructions when present, the portable code otherwise.
    fn fastest_available() -> CompressionBackend {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let Some(arm_instructions) = ArmSha2::detect() {
            return CompressionBackend::ArmInstructions(arm_instructions);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(x86_instructions) = X86ShaNi::detect() {
            return CompressionBackend::X86Instructions(x86_instructions);
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(x86_vectors) = X86Avx2::detect() {
            return CompressionBackend::X86Vectors(x86_vectors);
        }
        CompressionBackend::Portable
    }

    fn public_name(self) -> Sha256Backend {
        match self {
            CompressionBackend::Portable => Sha256Backend::Portable,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            CompressionBackend::ArmInstructions(_) => Sha256Backend::ArmSha2,
            #[cfg(target_arch = "x86_64")]
            CompressionBackend::X86Instructions(_) => Sha256Backend::X86ShaNi,
            #[cfg(target_arch = "x86_64")]
            CompressionBackend::X86Vectors(_) => Sha256Backend::X86Avx2,
        }
    }

    /// Compresses as many blocks of each of two messages as the shorter one has: side by side where the
    /// instructions gain from it, one message after the other elsewhere.
    fn compress_two_messages(
        self,
        states: [&mut Sha256State; 2],
        [first_blocks, second_blocks]: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
    ) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let CompressionBackend::ArmInstructions(arm_instructions) = self {
            arm_instructions.compress_two_messages(states, [first_blocks, second_blocks]);
            return;
        }
        let [first_state, second_state] = states;
        for (first_block, second_block) in first_blocks.iter().zip(second_blocks) {
            self.compress_blocks(first_state, core::slice::from_ref(first_block));
            self.compress_blocks(second_state, core::slice::from_ref(second_block));
        }
    }

    /// Compresses the last blocks of two messages, as many for each, then hashes their digests again.
    fn finish_two_double_hashes(
        self,
        [first_state, second_state]: [&mut Sha256State; 2],
        last_blocks: [&[[u8; BLOCK_SIZE_BYTES]]; 2],
    ) {
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        if let CompressionBackend::ArmInstructions(arm_instructions) = self {
            arm_instructions.finish_two_double_hashes([first_state, second_state], last_blocks);
            return;
        }
        self.compress_two_messages([&mut *first_state, &mut *second_state], last_blocks);
        for state in [first_state, second_state] {
            let digest = state_to_digest(state);
            let digest_blocks = FinalBlocks::pad(&digest, length_field(DIGEST_SIZE_BYTES as u64));
            *state = INITIAL_STATE;
            self.compress_blocks(state, digest_blocks.as_blocks());
        }
    }

    fn compress_blocks(self, state: &mut Sha256State, blocks: &[[u8; BLOCK_SIZE_BYTES]]) {
        // The hardware engines load and store the whole state on each call, which costs as much
        // as a few rounds; encoding a transaction into the hasher makes one tiny `update` per
        // field, which rarely completes a block.
        if blocks.is_empty() {
            return;
        }
        #[cfg(test)]
        ENGINE_CALL_COUNT.set(ENGINE_CALL_COUNT.get() + 1);
        match self {
            CompressionBackend::Portable => compress_blocks_portably(state, blocks),
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            CompressionBackend::ArmInstructions(arm_instructions) => {
                arm_instructions.compress_blocks(state, blocks);
            }
            #[cfg(target_arch = "x86_64")]
            CompressionBackend::X86Instructions(x86_instructions) => {
                x86_instructions.compress_blocks(state, blocks);
            }
            #[cfg(target_arch = "x86_64")]
            CompressionBackend::X86Vectors(x86_vectors) => {
                x86_vectors.compress_blocks(state, blocks);
            }
        }
    }
}

/// The start of a block that is not compressed yet. Its length never exceeds one block:
/// [`PendingBlock::append`] copies only what fits and hands back the rest, so no byte
/// can be dropped while the length still advances.
///
/// No `Debug`: these may be the bytes of a secret.
#[derive(Clone)]
struct PendingBlock {
    bytes: [u8; BLOCK_SIZE_BYTES],
    len_bytes: usize,
}

impl PendingBlock {
    const EMPTY: PendingBlock = PendingBlock {
        bytes: [0; BLOCK_SIZE_BYTES],
        len_bytes: 0,
    };

    fn is_empty(&self) -> bool {
        self.len_bytes == 0
    }

    /// Copies the start of `data` into the free space, and returns what did not fit.
    fn append<'data>(&mut self, data: &'data [u8]) -> &'data [u8] {
        // Every split below is bounded by a `min`, so none of them can panic.
        let filled_len_bytes = self.len_bytes.min(BLOCK_SIZE_BYTES);
        let (_, free_space) = self.bytes.split_at_mut(filled_len_bytes);
        let copied_len_bytes = free_space.len().min(data.len());
        let (copied, rest) = data.split_at(copied_len_bytes);
        let (destination, _) = free_space.split_at_mut(copied_len_bytes);
        destination.copy_from_slice(copied);
        self.len_bytes = filled_len_bytes + copied_len_bytes;
        rest
    }

    /// The bytes received so far.
    fn filled(&self) -> &[u8] {
        let (filled, _) = self.bytes.split_at(self.len_bytes.min(BLOCK_SIZE_BYTES));
        filled
    }

    /// The block, once all of its bytes are there.
    fn full_block(&self) -> Option<&[u8; BLOCK_SIZE_BYTES]> {
        if self.len_bytes == BLOCK_SIZE_BYTES {
            return Some(&self.bytes);
        }
        None
    }

    /// Forgets the bytes too: a secret given in pieces would stay whole beside the state that it gave.
    fn clear(&mut self) {
        *self = PendingBlock::EMPTY;
    }
}

/// Incremental SHA-256: feed bytes with [`Sha256::update`], then [`Sha256::finalize`].
///
/// [`Sha256::new`] uses the processor's instructions when it has some that go faster; the portable
/// code ([`Sha256::new_portable`]) is the reference that each of them is tested against.
#[derive(Clone)]
pub struct Sha256 {
    backend: CompressionBackend,
    state: Sha256State,
    pending: PendingBlock,
    message_len_bytes: u64,
}

impl fmt::Debug for Sha256 {
    /// Neither the bytes received nor the state, which is enough to hash after a secret: a log would show them.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Sha256")
            .field("backend", &self.backend())
            .field("message_len_bytes", &self.message_len_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

// `update` counts bytes in a `u64`: lossless on every target whose `usize` fits in it.
const _: () = assert!(usize::BITS <= u64::BITS);

impl Sha256 {
    /// A hasher with no input yet, using the fastest compression this processor offers.
    #[must_use]
    pub fn new() -> Self {
        Sha256::with_backend(CompressionBackend::fastest_available())
    }

    /// A hasher that always uses the portable code: the reference that differential
    /// tests, fuzzing and benchmarks compare the hardware path with.
    #[must_use]
    pub fn new_portable() -> Self {
        Sha256::with_backend(CompressionBackend::Portable)
    }

    /// A hasher that has received `hashed_blocks` blocks of 64 bytes, which left it in `state`: what comes next is hashed after them,
    /// without hashing them again.
    ///
    /// For a beginning that never changes, the tag of a hash of BIP340 for instance: a program keeps the state that it leaves as a constant,
    /// read once with [`Sha256::state_between_blocks`].
    ///
    /// ```
    /// use bitcoin2050_primitives::Sha256;
    ///
    /// let mut after_the_beginning = Sha256::new();
    /// after_the_beginning.update(&[7; 128]);
    /// let state = after_the_beginning.state_between_blocks().ok_or("these are two whole blocks")?;
    ///
    /// let resumed = Sha256::resume(state, 2);
    /// assert_eq!(resumed.digest_after(b"apples"), after_the_beginning.digest_after(b"apples"));
    /// # Ok::<(), &str>(())
    /// ```
    #[must_use]
    pub fn resume(state: [u32; 8], hashed_blocks: u64) -> Self {
        Sha256 {
            state,
            // Beyond 2^64 bytes the count wraps, as in `update`.
            message_len_bytes: hashed_blocks.wrapping_mul(BLOCK_SIZE_BYTES as u64),
            ..Sha256::new()
        }
    }

    /// What the blocks received so far leave, to start again from there with [`Sha256::resume`]; `None` in the middle of a block.
    ///
    /// After a secret, this state is a secret too: whoever has it hashes after that secret as you do.
    #[must_use]
    pub fn state_between_blocks(&self) -> Option<[u32; 8]> {
        self.pending.is_empty().then_some(self.state)
    }

    /// The compression this hasher uses.
    #[must_use]
    pub fn backend(&self) -> Sha256Backend {
        self.backend.public_name()
    }

    fn with_backend(backend: CompressionBackend) -> Self {
        Sha256 {
            backend,
            state: INITIAL_STATE,
            pending: PendingBlock::EMPTY,
            message_len_bytes: 0,
        }
    }

    /// The SHA-256 digest of `data`, in one call.
    #[must_use]
    #[inline]
    pub fn digest(data: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
        Sha256::digest_by(CompressionBackend::fastest_available(), data)
    }

    /// Nothing is kept for a later call: the message is compressed where it stands, and its end is padded once.
    #[inline]
    fn digest_by(backend: CompressionBackend, data: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
        // Lossless: see the assertion on `usize::BITS` above.
        digest_from(backend, INITIAL_STATE, data, data.len() as u64)
    }

    /// The digest of all that this hasher received, then `data`. The hasher does not change: the next call starts from the
    /// same place.
    ///
    /// For many messages that begin alike, a secret of 64 bytes for instance: that beginning is hashed once, and each message
    /// takes less time than with a clone, [`Sha256::update`] and [`Sha256::finalize`].
    ///
    /// This digest is no signature: whoever has seen that of one message makes that of a longer one that starts with it,
    /// without the secret. To sign, take [`HmacSha256`]. A secret here only keeps others from choosing messages whose
    /// digests fall where they want, in a table for instance; the digests stay with you.
    ///
    /// ```
    /// use bitcoin2050_primitives::Sha256;
    ///
    /// let mut after_the_secret = Sha256::new();
    /// after_the_secret.update(&[7; 64]);
    /// let digests = ["apples", "pears"].map(|name| after_the_secret.digest_after(name.as_bytes()));
    /// assert_ne!(digests[0], digests[1]);
    /// ```
    #[must_use]
    #[inline]
    pub fn digest_after(&self, data: &[u8]) -> [u8; DIGEST_SIZE_BYTES] {
        if !self.pending.is_empty() {
            let mut hasher = self.clone();
            hasher.update(data);
            return hasher.finalize();
        }
        // Lossless: see the assertion on `usize::BITS` above. Beyond 2^64 bytes the count wraps, as in `update`.
        let message_len_bytes = self.message_len_bytes.wrapping_add(data.len() as u64);
        digest_from(self.backend, self.state, data, message_len_bytes)
    }

    /// Adds `data` to the message. Calls can split the message anywhere.
    pub fn update(&mut self, data: &[u8]) {
        // Lossless: see the assertion on `usize::BITS` above.
        let data_len_bytes = data.len() as u64;
        // Section 5.1.1 defines SHA-256 for messages shorter than 2^64 bits only. Beyond, the
        // count wraps; `length_field` explains why the written length stays the bit count
        // modulo 2^64 anyway.
        self.message_len_bytes = self.message_len_bytes.wrapping_add(data_len_bytes);
        // Most fields of a transaction end inside the pending block.
        if data.len() < BLOCK_SIZE_BYTES.saturating_sub(self.pending.len_bytes) {
            self.pending.append(data);
            return;
        }
        let unprocessed = self.complete_pending_block(data);
        let (whole_blocks, tail) = unprocessed.as_chunks::<BLOCK_SIZE_BYTES>();
        self.backend.compress_blocks(&mut self.state, whole_blocks);
        let tail_not_stored = self.pending.append(tail);
        debug_assert!(
            tail_not_stored.is_empty(),
            "a tail shorter than a block always fits the emptied pending block"
        );
    }

    /// Pads the message (section 5.1.1) and returns the digest. The padding is built on
    /// the stack and compressed directly: hashing never allocates.
    #[must_use]
    pub fn finalize(self) -> [u8; DIGEST_SIZE_BYTES] {
        let final_blocks =
            FinalBlocks::pad(self.pending.filled(), length_field(self.message_len_bytes));
        let mut state = self.state;
        self.backend
            .compress_blocks(&mut state, final_blocks.as_blocks());
        state_to_digest(&state)
    }

    /// Completes a pending block with the start of `data` and compresses it once full.
    /// Returns the part of `data` not consumed.
    fn complete_pending_block<'data>(&mut self, data: &'data [u8]) -> &'data [u8] {
        if self.pending.is_empty() {
            return data;
        }
        let rest = self.pending.append(data);
        if let Some(full_block) = self.pending.full_block() {
            let one_block = core::slice::from_ref(full_block);
            self.backend.compress_blocks(&mut self.state, one_block);
            self.pending.clear();
        }
        rest
    }
}

/// Ends a message of `message_len_bytes` whose last bytes are `data`, from the state that the blocks before left.
#[inline]
fn digest_from(
    backend: CompressionBackend,
    mut state: Sha256State,
    data: &[u8],
    message_len_bytes: u64,
) -> [u8; DIGEST_SIZE_BYTES] {
    let (whole_blocks, tail) = data.as_chunks();
    if !whole_blocks.is_empty() {
        backend.compress_blocks(&mut state, whole_blocks);
    }
    let final_blocks = FinalBlocks::pad(tail, length_field(message_len_bytes));
    backend.compress_blocks(&mut state, final_blocks.as_blocks());
    state_to_digest(&state)
}

/// Section 5.1.1: the length field, `l` in bits as a 64-bit big-endian number.
///
/// `message_len_bytes` is the true length modulo 2^64, and so is the product below: `(n mod
/// 2^64) * 8 = n * 8 (mod 2^64)`.
pub(crate) const fn length_field(message_len_bytes: u64) -> [u8; LENGTH_FIELD_SIZE_BYTES] {
    length_in_bits(message_len_bytes).to_be_bytes()
}

/// `l` of section 5.1.1, modulo 2^64.
pub(crate) const fn length_in_bits(message_len_bytes: u64) -> u64 {
    message_len_bytes.wrapping_mul(BITS_PER_BYTE)
}

/// The padding of a message of 64 bytes (section 5.1.1): a block of its own, the same whatever the message.
#[cfg(any(
    test,
    all(target_arch = "aarch64", target_endian = "little"),
    target_arch = "x86_64"
))]
pub(crate) const PADDING_AFTER_A_BLOCK: MessageBlock = {
    let mut block = [0; BLOCK_SIZE_BYTES];
    if let Some(padding_start) = block.first_mut() {
        *padding_start = PADDING_START_BYTE;
    }
    if let Some(length_slot) = block.last_chunk_mut::<LENGTH_FIELD_SIZE_BYTES>() {
        *length_slot = length_field(BLOCK_SIZE_BYTES as u64);
    }
    block
};

/// How many blocks the end of a padded message takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FinalBlockCount {
    One,
    Two,
}

/// Bytes the padding adds at least: the `0x80` byte and the length field.
const MIN_PADDING_LEN_BYTES: usize = 1 + LENGTH_FIELD_SIZE_BYTES;

/// Pending bytes that still leave room for the minimal padding in their own block (55).
const MAX_PENDING_LEN_FOR_ONE_FINAL_BLOCK_BYTES: usize = BLOCK_SIZE_BYTES - MIN_PADDING_LEN_BYTES;

/// The end of a padded message (section 5.1.1): the pending bytes, `0x80`, zeros, and
/// the length field, in one block or two. SHA-1 and RIPEMD-160 pad the same way, the
/// second with a little-endian length.
///
/// No `Debug`: these may be the bytes of a secret.
#[derive(Clone)]
pub(crate) struct FinalBlocks {
    blocks: [[u8; BLOCK_SIZE_BYTES]; 2],
    count: FinalBlockCount,
}

impl FinalBlocks {
    pub(crate) const ZEROS: FinalBlocks = FinalBlocks::one([0; BLOCK_SIZE_BYTES]);

    /// One block, given whole.
    pub(crate) const fn one(block: MessageBlock) -> FinalBlocks {
        FinalBlocks {
            blocks: [block, [0; BLOCK_SIZE_BYTES]],
            count: FinalBlockCount::One,
        }
    }

    /// `pending_bytes` is shorter than a block (the invariant of [`PendingBlock`]).
    #[inline]
    pub(crate) fn pad(
        pending_bytes: &[u8],
        length_field: [u8; LENGTH_FIELD_SIZE_BYTES],
    ) -> FinalBlocks {
        let mut final_blocks = FinalBlocks::ZEROS;
        let bytes = final_blocks.blocks.as_flattened_mut();
        if let Some(place) = bytes.get_mut(..pending_bytes.len()) {
            place.copy_from_slice(pending_bytes);
        }
        final_blocks.close(pending_bytes.len(), length_field);
        final_blocks
    }

    /// [`FinalBlocks::pad`] in place, for pending bytes in three pieces, one after the other: together they leave room
    /// for the padding in two blocks.
    #[inline]
    pub(crate) fn write(
        &mut self,
        pending_pieces: [&[u8]; 3],
        length_field: [u8; LENGTH_FIELD_SIZE_BYTES],
    ) {
        self.blocks = [[0; BLOCK_SIZE_BYTES]; 2];
        let bytes = self.blocks.as_flattened_mut();
        let mut pending_len_bytes = 0;
        for piece in pending_pieces {
            let end = pending_len_bytes + piece.len();
            if !piece.is_empty()
                && let Some(place) = bytes.get_mut(pending_len_bytes..end)
            {
                place.copy_from_slice(piece);
                pending_len_bytes = end;
            }
        }
        self.close(pending_len_bytes, length_field);
    }

    /// Whether pending bytes of this length leave no room for the padding in their own block.
    #[inline]
    pub(crate) const fn takes_two_blocks(pending_len_bytes: usize) -> bool {
        pending_len_bytes > MAX_PENDING_LEN_FOR_ONE_FINAL_BLOCK_BYTES
    }

    /// The bit `1` after the pending bytes, which zeros follow, and the length of the message at the end.
    #[inline]
    fn close(&mut self, pending_len_bytes: usize, length_field: [u8; LENGTH_FIELD_SIZE_BYTES]) {
        self.count = if FinalBlocks::takes_two_blocks(pending_len_bytes) {
            FinalBlockCount::Two
        } else {
            FinalBlockCount::One
        };
        // Within two blocks, the pending bytes always leave room for the byte after them.
        if let Some(padding_start) = self.blocks.as_flattened_mut().get_mut(pending_len_bytes) {
            *padding_start = PADDING_START_BYTE;
        }
        let [first_block, second_block] = &mut self.blocks;
        let last_block = match self.count {
            FinalBlockCount::One => first_block,
            FinalBlockCount::Two => second_block,
        };
        if let Some(length_slot) = last_block.last_chunk_mut::<LENGTH_FIELD_SIZE_BYTES>() {
            *length_slot = length_field;
        }
    }

    #[inline]
    pub(crate) fn as_blocks(&self) -> &[[u8; BLOCK_SIZE_BYTES]] {
        match self.count {
            FinalBlockCount::One => {
                let [first_block, _] = &self.blocks;
                core::slice::from_ref(first_block)
            }
            FinalBlockCount::Two => &self.blocks,
        }
    }
}

fn state_to_digest(state: &Sha256State) -> [u8; DIGEST_SIZE_BYTES] {
    let mut digest = [0; DIGEST_SIZE_BYTES];
    let (digest_words, _) = digest.as_chunks_mut::<WORD_SIZE_BYTES>();
    for (digest_word, state_word) in digest_words.iter_mut().zip(state) {
        *digest_word = state_word.to_be_bytes();
    }
    digest
}

/// Rounds processed by one call of [`eight_rounds`]: after eight rounds, the roles of
/// the working variables are back to their starting slots.
const PORTABLE_ROUNDS_PER_GROUP: usize = 8;

/// Position of `W_t-words_back` in the window, relative to `W_t-16`, the word that `W_t`
/// replaces (section 6.2.2, step 1). One rule for the three offsets: three hand-written
/// subtractions let `16 - 15` become `16 / 15` unnoticed, both being 1.
const fn window_offset(words_back: usize) -> usize {
    SCHEDULE_WINDOW_WORDS - words_back
}

const TWO_BACK_OFFSET: usize = window_offset(2);
const SEVEN_BACK_OFFSET: usize = window_offset(7);
const FIFTEEN_BACK_OFFSET: usize = window_offset(15);

/// Section 6.2.2 on each block, in order: the reference the hardware paths are
/// compared with.
pub(crate) fn compress_blocks_portably(state: &mut Sha256State, blocks: &[[u8; BLOCK_SIZE_BYTES]]) {
    for block in blocks {
        compress(state, block);
    }
}

/// Section 6.2.2: processes one 64-byte block.
///
/// FIPS 180-4 only ever reads the last 16 schedule words, so the schedule is a sliding
/// window of 16 words, extended in place while the rounds run. The 64 rounds run as
/// four windows of two eight-round groups. The first window reads the block's own
/// words; the next ones extend the schedule, word by word.
fn compress(state: &mut Sha256State, block: &[u8; BLOCK_SIZE_BYTES]) {
    let mut schedule_window = first_schedule_words(block);
    let (constants_per_window, _) = ROUND_CONSTANTS.as_chunks::<SCHEDULE_WINDOW_WORDS>();
    let mut working_variables = *state;
    for (window_index, window_constants) in constants_per_window.iter().enumerate() {
        let schedule_step = if window_index == 0 {
            ScheduleStep::ReadBlockWord
        } else {
            ScheduleStep::ExtendSchedule
        };
        let (constant_groups, _) = window_constants.as_chunks::<PORTABLE_ROUNDS_PER_GROUP>();
        for (group_in_window, group_constants) in constant_groups.iter().enumerate() {
            let schedule = GroupSchedule {
                window: &mut schedule_window,
                first_window_word: group_in_window * PORTABLE_ROUNDS_PER_GROUP,
                step: schedule_step,
            };
            eight_rounds(&mut working_variables, group_constants, schedule);
        }
    }
    for (state_word, working_word) in state.iter_mut().zip(working_variables) {
        *state_word = state_word.wrapping_add(working_word);
    }
}

/// `Ch(x, y, z)` of section 4.1.2: bits of `y` where `x` is set, of `z` elsewhere.
#[inline]
fn choice(selector: u32, when_set: u32, when_clear: u32) -> u32 {
    (selector & when_set) ^ (!selector & when_clear)
}

/// `Maj(x, y, z)` of section 4.1.2: the majority value of each bit.
#[inline]
fn majority(first: u32, second: u32, third: u32) -> u32 {
    (first & second) ^ (first & third) ^ (second & third)
}

/// `Σ0(x)` of section 4.1.2, equation 4.4.
#[inline]
fn big_sigma_zero(word: u32) -> u32 {
    word.rotate_right(2) ^ word.rotate_right(13) ^ word.rotate_right(22)
}

/// `Σ1(x)` of section 4.1.2, equation 4.5.
#[inline]
fn big_sigma_one(word: u32) -> u32 {
    word.rotate_right(6) ^ word.rotate_right(11) ^ word.rotate_right(25)
}

/// `σ0(x)` of section 4.1.2, equation 4.6.
#[inline]
const fn small_sigma_zero(word: u32) -> u32 {
    word.rotate_right(7) ^ word.rotate_right(18) ^ (word >> 3)
}

/// `σ1(x)` of section 4.1.2, equation 4.7.
#[inline]
const fn small_sigma_one(word: u32) -> u32 {
    word.rotate_right(17) ^ word.rotate_right(19) ^ (word >> 10)
}

/// Section 6.2.2, step 1, words 0 to 15: the block as big-endian words.
fn first_schedule_words(block: &[u8; BLOCK_SIZE_BYTES]) -> [u32; SCHEDULE_WINDOW_WORDS] {
    let mut words = [0_u32; SCHEDULE_WINDOW_WORDS];
    let (block_words, _) = block.as_chunks::<WORD_SIZE_BYTES>();
    for (word, block_word) in words.iter_mut().zip(block_words) {
        *word = u32::from_be_bytes(*block_word);
    }
    words
}

/// Whether a round uses a word of the block as is (rounds 0 to 15), or first extends the
/// schedule (rounds 16 to 63).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScheduleStep {
    ReadBlockWord,
    ExtendSchedule,
}

/// The part of the schedule window that eight rounds read.
struct GroupSchedule<'window> {
    window: &'window mut [u32; SCHEDULE_WINDOW_WORDS],
    first_window_word: usize,
    step: ScheduleStep,
}

impl GroupSchedule<'_> {
    /// `W_t` for the round at `round_in_group`, computed in place when extending:
    /// `W_t = σ1(W_t-2) + W_t-7 + σ0(W_t-15) + W_t-16` (section 6.2.2, step 1).
    #[inline]
    #[expect(
        clippy::indexing_slicing,
        reason = "every index is reduced modulo the window length of 16"
    )]
    fn word(&mut self, round_in_group: usize) -> u32 {
        let slot_in_window = (self.first_window_word + round_in_group) % SCHEDULE_WINDOW_WORDS;
        if self.step == ScheduleStep::ExtendSchedule {
            let two_back = self.window[(slot_in_window + TWO_BACK_OFFSET) % SCHEDULE_WINDOW_WORDS];
            let seven_back =
                self.window[(slot_in_window + SEVEN_BACK_OFFSET) % SCHEDULE_WINDOW_WORDS];
            let fifteen_back =
                self.window[(slot_in_window + FIFTEEN_BACK_OFFSET) % SCHEDULE_WINDOW_WORDS];
            let sixteen_back = self.window[slot_in_window];
            self.window[slot_in_window] = small_sigma_one(two_back)
                .wrapping_add(seven_back)
                .wrapping_add(small_sigma_zero(fifteen_back))
                .wrapping_add(sixteen_back);
        }
        self.window[slot_in_window]
    }
}

/// Eight consecutive rounds. Instead of shifting the eight working variables after each
/// round (h ← g, …, b ← a), each round rotates which slot plays which role: a round
/// writes only the new `a` (into the slot of the old `h`) and the new `e` (into the slot
/// of the old `d`). The arithmetic is unchanged; only the moves disappear.
#[inline]
fn eight_rounds(
    working_variables: &mut Sha256State,
    group_constants: &[u32; PORTABLE_ROUNDS_PER_GROUP],
    mut schedule: GroupSchedule<'_>,
) {
    let [
        constant_0,
        constant_1,
        constant_2,
        constant_3,
        constant_4,
        constant_5,
        constant_6,
        constant_7,
    ] = *group_constants;
    compression_round::<0>(working_variables, constant_0.wrapping_add(schedule.word(0)));
    compression_round::<1>(working_variables, constant_1.wrapping_add(schedule.word(1)));
    compression_round::<2>(working_variables, constant_2.wrapping_add(schedule.word(2)));
    compression_round::<3>(working_variables, constant_3.wrapping_add(schedule.word(3)));
    compression_round::<4>(working_variables, constant_4.wrapping_add(schedule.word(4)));
    compression_round::<5>(working_variables, constant_5.wrapping_add(schedule.word(5)));
    compression_round::<6>(working_variables, constant_6.wrapping_add(schedule.word(6)));
    compression_round::<7>(working_variables, constant_7.wrapping_add(schedule.word(7)));
}

/// Slot holding the variable of role `role` (0 for `a` … 7 for `h`, as in FIPS 180-4)
/// at round `round_in_group` of a group of eight.
const fn slot(role: usize, round_in_group: usize) -> usize {
    (role + PORTABLE_ROUNDS_PER_GROUP - round_in_group) % PORTABLE_ROUNDS_PER_GROUP
}

/// One round of section 6.2.2, step 3. `round_input` is `K_t + W_t`.
/// The variable names keep the standard's letters (`word_a` is its `a`).
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "slot() returns a value below 8, computed from compile-time constants"
)]
fn compression_round<const ROUND_IN_GROUP: usize>(
    working_variables: &mut Sha256State,
    round_input: u32,
) {
    let word_a = working_variables[slot(0, ROUND_IN_GROUP)];
    let word_b = working_variables[slot(1, ROUND_IN_GROUP)];
    let word_c = working_variables[slot(2, ROUND_IN_GROUP)];
    let word_d = working_variables[slot(3, ROUND_IN_GROUP)];
    let word_e = working_variables[slot(4, ROUND_IN_GROUP)];
    let word_f = working_variables[slot(5, ROUND_IN_GROUP)];
    let word_g = working_variables[slot(6, ROUND_IN_GROUP)];
    let word_h = working_variables[slot(7, ROUND_IN_GROUP)];
    let round_choice = choice(word_e, word_f, word_g);
    let temporary_one = word_h
        .wrapping_add(big_sigma_one(word_e))
        .wrapping_add(round_choice)
        .wrapping_add(round_input);
    let round_majority = majority(word_a, word_b, word_c);
    let temporary_two = big_sigma_zero(word_a).wrapping_add(round_majority);
    working_variables[slot(3, ROUND_IN_GROUP)] = word_d.wrapping_add(temporary_one);
    working_variables[slot(7, ROUND_IN_GROUP)] = temporary_one.wrapping_add(temporary_two);
}

/// Writes `bytes` in reversed order as lowercase hexadecimal, two digits per byte,
/// straight into the formatter (no intermediate string).
fn write_reversed_hex(bytes: &[u8], formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
    for byte in bytes.iter().rev() {
        write!(formatter, "{byte:02x}")?;
    }
    Ok(())
}

/// A 32-byte double SHA-256 digest, stored in the byte order it is computed and serialized.
///
/// `Ord` compares the serialized bytes from the first one. It is **not** the numeric order of
/// the hash read as a little-endian 256-bit number, which proof of work uses: a target check
/// must never be written with this `Ord`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hash256([u8; DIGEST_SIZE_BYTES]);

impl Hash256 {
    /// All zeros: the "null" hash of Bitcoin (coinbase previous output, witness leaf 0).
    pub const ZERO: Hash256 = Hash256([0; DIGEST_SIZE_BYTES]);

    /// Wraps bytes in serialization order.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_SIZE_BYTES]) -> Self {
        Hash256(bytes)
    }

    /// The bytes in serialization order.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_SIZE_BYTES] {
        &self.0
    }

    /// The two hashes, one after the other: the message that a node of a Merkle tree hashes.
    pub(crate) fn joined([left, right]: &[Hash256; 2]) -> MessageBlock {
        let mut message = [0; BLOCK_SIZE_BYTES];
        if let ([first_half, second_half], _) = message.as_chunks_mut() {
            *first_half = left.0;
            *second_half = right.0;
        }
        message
    }

    /// The digest of a hash value (section 6.2).
    pub(crate) fn from_state_words(state: &Sha256State) -> Hash256 {
        Hash256(state_to_digest(state))
    }

    /// SHA-256 applied twice, as Bitcoin does for txids, block hashes and Merkle nodes.
    #[must_use]
    #[inline]
    pub fn double_sha256(data: &[u8]) -> Self {
        let backend = CompressionBackend::fastest_available();
        Hash256(Sha256::digest_by(backend, data)).hashed_again_by(backend)
    }

    /// [`Hash256::double_sha256`] of a message that ends in its second block with its padding, as a block header does: the
    /// engine loads and stores its state once for the two blocks.
    #[inline]
    pub(crate) fn double_sha256_in_two_blocks<const LENGTH: usize>(message: &[u8; LENGTH]) -> Self {
        const {
            assert!(FinalBlocks::takes_two_blocks(LENGTH));
            assert!(LENGTH <= BLOCK_SIZE_BYTES + MAX_PENDING_LEN_FOR_ONE_FINAL_BLOCK_BYTES);
        }
        let backend = CompressionBackend::fastest_available();
        // Lossless: see the assertion on `usize::BITS` above.
        let blocks = FinalBlocks::pad(message, length_field(LENGTH as u64));
        let mut state = INITIAL_STATE;
        backend.compress_blocks(&mut state, blocks.as_blocks());
        Hash256(state_to_digest(&state)).hashed_again_by(backend)
    }

    /// The SHA-256 of this digest.
    fn hashed_again(&self) -> Self {
        self.hashed_again_by(CompressionBackend::fastest_available())
    }

    #[inline]
    fn hashed_again_by(&self, backend: CompressionBackend) -> Self {
        Hash256(Sha256::digest_by(backend, &self.0))
    }

    /// Completes a double SHA-256 whose first pass was fed incrementally.
    #[must_use]
    pub fn from_first_sha256_pass(first_pass: Sha256) -> Self {
        Hash256(first_pass.finalize()).hashed_again()
    }

    /// Hexadecimal in reversed byte order, the way Bitcoin software displays hashes. `parse` reads it
    /// back.
    #[must_use]
    pub fn to_display_hex(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Hash256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_reversed_hex(&self.0, formatter)
    }
}

impl fmt::Debug for Hash256 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_reversed_hex(&self.0, formatter)
    }
}

/// Declares an identifier type wrapping a [`Hash256`], so that kinds never mix.
macro_rules! hash_identifier {
    ($(#[$documentation:meta])* $name:ident) => {
        $(#[$documentation])*
        ///
        /// `Ord` is the serialized byte order of [`Hash256`], not a numeric order.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
        pub struct $name(Hash256);

        impl $name {
            /// Wraps a hash.
            #[must_use]
            pub const fn from_hash(hash: Hash256) -> Self {
                $name(hash)
            }

            /// The underlying hash.
            #[must_use]
            pub const fn as_hash(&self) -> &Hash256 {
                &self.0
            }
        }

        /// The all-zero hash, Bitcoin's "null" value (for example the previous block of
        /// the genesis block). [`Hash256`] spells it [`Hash256::ZERO`] instead.
        impl Default for $name {
            fn default() -> Self {
                $name(Hash256::ZERO)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, formatter)
            }
        }

        /// Reads back what it displays.
        impl core::str::FromStr for $name {
            type Err = crate::parse_hash::ParseHashError;

            fn from_str(display_hex: &str) -> Result<Self, Self::Err> {
                display_hex.parse().map($name)
            }
        }
    };
}

hash_identifier!(
    /// Transaction identifier: double SHA-256 of the transaction without witness.
    Txid
);
hash_identifier!(
    /// Witness transaction identifier: double SHA-256 of the full transaction (BIP141).
    Wtxid
);
hash_identifier!(
    /// Block identifier: double SHA-256 of the 80-byte header.
    BlockHash
);
hash_identifier!(
    /// Root of a Merkle tree of transaction identifiers.
    MerkleRoot
);
hash_identifier!(
    /// Root of the witness Merkle tree of a block (BIP141), committed in the coinbase:
    /// a distinct type, so it cannot be compared to the header's root by mistake.
    WitnessMerkleRoot
);

mod batch;
#[cfg(target_arch = "x86_64")]
pub(crate) mod eight;
mod hmac;
pub(crate) mod many;
pub use hmac::HmacSha256;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(target_arch = "x86_64")]
pub(crate) mod two_blocks;
