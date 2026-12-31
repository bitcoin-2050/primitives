# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Turns the raw bytes of Bitcoin, blocks, transactions, scripts and addresses, into types you can read, and back into the same bytes.

### Blocks

- Decode a block into a value of its own, and encode it again: `Block::decode_exact`, `Block::encode`.
- Decode a block in place, without copying its scripts: `BlockView`.
- Decode a block with the txid and the wtxid of each transaction: `Block::decode_exact_with_identifiers`, `IdentifiedBlock`.
- Go through the pieces of a block one after the other, and keep none: `walk_block`, `BlockPiece`.
- Compute only the txids and wtxids of a block from its bytes: `identifiers_of_block`.
- Read and write a header, and compute the hash of its block: `BlockHeader`, `BlockHeader::block_hash`.
- Know whether a block holds the transactions and the witnesses that it commits to: `Block::integrity`, `BlockIntegrity`.
- Compute the size and the weight of a block: `Block::weight_units`, `Block::base_size_bytes`, `weight_units_from_sizes`.
- Add up the work of a chain, and compare two branches: `ChainWork`.

### Transactions

- Decode a transaction, and encode it with or without its witnesses: `Transaction::decode_exact`, `Transaction::encode`, `TransactionEncoding`.
- Build a transaction by hand: `Transaction`, `TransactionInput`, `TransactionOutput`.
- Decode a transaction in place: `TransactionView`, `InputView`, `OutputView`, `WitnessView`.
- Compute the txid and the wtxid: `Transaction::txid`, `Transaction::wtxid`, `TransactionIdentifiers`.
- Compute the weight and the virtual size of a transaction: `Transaction::weight_units`, `Transaction::virtual_size_vbytes`.
- Read, build and change the witness of an input: `Witness`.
- Hold a script, a short one without an allocation: `ScriptBytes`.
- Name an output of an earlier transaction, and spot a coinbase: `OutPoint`, `Transaction::is_coinbase`.

### Amounts

- Read an amount in bitcoins that somebody typed, and write it back: `SerializedAmount`, `SerializedAmount::to_decimal`.
- Read an amount to pay, from one satoshi to 21 million coins: `SerializedAmount::parse_payment`.

### Addresses

- Read an address of any usual kind, from P2PKH to taproot, and get its script: `decode_destination`, `Destination::script_pubkey`.
- Write the address that a script pays: `Destination::of_script`, `encode_destination`.
- Make the destination of a witness program, known or still to come: `Destination::of_witness`, `FutureWitnessProgram`.
- Choose the chain of an address, or tell an address of the main chain from one of a test chain: `AddressPrefixes`, `AddressPrefixes::of_address`.
- Know what is wrong with an address: `AddressError`, `Bech32Error`.
- Read and write Base58, with or without its checksum: `encode_base58`, `decode_base58`, `encode_base58_check_bytes`, `decode_base58_check`.
- Read and write Base58 of a private key in a buffer that you wipe: `encode_base58_check_in`, `decode_base58_check_in`.
- Compute a Bech32 or Bech32m checksum (BIP173, BIP350): `bech32_polymod`, `expand_human_readable_part`.

### Hashes

- Hash a message with SHA-256, whole or piece by piece: `Sha256::digest`, `Sha256::update`.
- Hash twice, as Bitcoin does, one message or two side by side: `Hash256::double_sha256`, `Hash256::double_sha256_pair`.
- Hash many messages at once: `Sha256::digest_many`, `Hash256::double_sha256_many`.
- Hash a common beginning once, then each message after it: `Sha256::digest_after`, `Sha256::digest_many_after`, `Sha256::resume`.
- Authenticate a message with a shared secret, and check that of others: `HmacSha256`, `HmacSha256::matches`.
- Hash with RIPEMD-160 or SHA-1, for the formats that ask for them: `ripemd160`, `sha1`.
- Know which instructions of the processor SHA-256 uses: `Sha256Backend`.
- Keep the kinds of hashes apart, and read or show them as Bitcoin does: `Txid`, `Wtxid`, `BlockHash`, `MerkleRoot`, `WitnessMerkleRoot`.

### Merkle trees

- Compute the Merkle root of a list, and know if another list has the same one: `compute_merkle_root`, `ComputedMerkleRoot::is_mutated`.
- Compute the root of the witnesses of a block (BIP141): `compute_witness_merkle_root`.
- Prove that one item is in a list, and check such a proof: `MerkleProof::for_item`, `MerkleProof::root_from`.
- Make the proofs of every item at once: `MerkleProof::for_every_item`.

### Bytes

- Read a binary format of your own, never past its end: `ByteReader`.
- Write one into a buffer, a hasher or a counter: `ByteSink`, `ByteCounter`, `write_compact_size`, `compact_size_length_bytes`.
- Know where bytes are wrong, and why: `DecodeError`, `DecodeErrorKind`.
- Read and write hexadecimal: `hex::decode`, `hex::encode`.
- Know why a text is not a hash, an amount or hexadecimal: `ParseHashError`, `ParseAmountError`, `HexError`.
- Use the sizes and limits of the format of Bitcoin by name: `constants`.
- Build without the standard library, with `alloc` alone, by turning off the default feature `std`.

### Limits

- No signature, script or rule of Bitcoin is checked: a block that decodes can still be invalid.
- The only `unsafe` code is that of SHA-256, which calls the instructions of the processor.
- Nothing is signed: you fill the transaction, its signatures included.
- Rust 1.89 or later, on Linux, macOS and Windows.
