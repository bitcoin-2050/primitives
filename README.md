# bitcoin2050-primitives

[![tests](https://github.com/bitcoin-2050/primitives/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/primitives/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-primitives)](https://crates.io/crates/bitcoin2050-primitives) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-primitives)](https://docs.rs/bitcoin2050-primitives) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/primitives/blob/main/LICENSE)

![bitcoin2050-primitives turns the raw bytes of Bitcoin into transactions, amounts and addresses that a Rust program reads, and back into the same bytes.](https://bitcoin2050.org/pictures/primitives/cover.svg)

Bitcoin moves around as raw bytes: a block from a peer, a transaction from a wallet, a file on disk. This crate turns those bytes into Rust types you can read, and back into the same bytes.

```sh
cargo add bitcoin2050-primitives
```

Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_primitives::{Transaction, hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The reward of block 1, as `getrawtransaction` gives it.
    let text = "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff0704\
                ffff001d0104ffffffff0100f2052a0100000043410496b538e853519c726a2c91e61ec11600ae139081\
                3a627c66fb8be7947be63c52da7589379515d4e0a604f8141781e62294721166bf621e73a82cbf2342c8\
                58eeac00000000";
    let transaction = Transaction::decode_exact(&hex::decode(text)?)?;

    println!("transaction {}", transaction.txid());
    for output in &transaction.outputs {
        println!("pays {}", output.value);
    }
    Ok(())
}
```

```text
transaction 0e3e2357e806b6cdb1f70b54c3a3a17b6714ee1f0e68bebb44a74b1efd512098
pays 50.00000000 BTC
```

Use it when you write a block explorer, a wallet, an indexer, a pool, a node, or a script that answers one question about the chain. It needs no node, no network, and no other crate.

| You want to | Look at |
| --- | --- |
| read a transaction, and what it pays | [a transaction](#read-a-transaction), [its addresses](#see-who-a-transaction-pays), [its fee](#compute-a-fee) |
| read a block, and find a payment in it | [a block](#read-a-block), [an address](#find-the-payments-to-an-address) |
| check what somebody typed before you pay | [an address](#check-an-address-before-paying-it), [an amount](#read-an-amount-that-somebody-typed) |
| write a transaction | [a transaction of yours](#make-a-transaction) |
| go through the whole chain | [the pieces of a block](#read-a-lot-of-blocks-fast) |
| know whether a block was changed on its way | [its integrity](#has-this-block-been-changed) |
| hash a file, or many messages | [SHA-256](#hash-a-file) |
| know that a message comes from your partner | [HMAC](#know-who-sent-a-message) |
| prove that one item is in a batch | [a Merkle tree](#prove-that-one-item-is-in-a-batch) |
| read a binary format of your own | [a reader of bytes](#read-a-format-of-your-own) |
| compare it with the other crates | [its speed](#speed) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/primitives/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

Nothing to do with Bitcoin? Files, messages, batches and binary formats serve any program.

## Speed

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Compute the Merkle root of a block of 1.5 MB, from its txids | **258 µs** | 1,730 µs, `bitcoin` | 6.7× faster |
| Compute the txids of a block of 1.5 MB | **537 µs** | 2,566 µs, `bitcoin` | 4.8× faster |
| Decode a block of 1.5 MB, with its txids and wtxids | **1.5 ms** | 7.8 ms, `bitcoin` | 5.2× faster |
| Decode a block of 1 MB without witnesses | **214 µs** | 464 µs, `bitcoin` | 2.2× faster |
| Decode a block of 1.5 MB | **529 µs** | 1,205 µs, `bitcoin` | 2.3× faster |
| Encode a block of 1.5 MB | **160 µs** | 177 µs, `bitcoin` | 1.1× faster |
| SHA-256 of 1 MiB, against `sha2` | **353 µs** | 409 µs, `sha2` | 1.16× faster |
| SHA-256 of 1 MiB, against `ring` | **351 µs** | 348 µs, `ring` | the same |

One thread of a 64-bit ARM processor, `bitcoin` 0.32.103, `sha2` 0.11.3, `ring` 0.17.14. Measure it again: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | Other | |
| --- | ---: | ---: | ---: |
| Compute the Merkle root of a block of 1.5 MB, from its txids | **626 µs** | 4,371 µs, `bitcoin` | 7.0× faster |
| Compute the txids of a block of 1.5 MB | **6.2 ms** | 6.4 ms, `bitcoin` | 1.03× faster |
| Decode a block of 1.5 MB, with its txids and wtxids | **4.0 ms** | 19.8 ms, `bitcoin` | 5.0× faster |
| Decode a block of 1 MB without witnesses | **396 µs** | 779 µs, `bitcoin` | 2.0× faster |
| Decode a block of 1.5 MB | **1.0 ms** | 2.5 ms, `bitcoin` | 2.5× faster |
| Encode a block of 1.5 MB | **301 µs** | 312 µs, `bitcoin` | 1.04× faster |
| SHA-256 of 1 MiB, against `sha2` | **3.3 ms** | 4.7 ms, `sha2` | 1.4× faster |
| SHA-256 of 1 MiB, against `ring` | 3.3 ms | 2.9 ms, `ring` | 1.14× slower |

<!-- end of x86-64 -->

Other crates do one of these things, and nothing else: `bitcoin_slices` goes through a block, `tape-sha256` and `rotary-sha256` hash many messages at once. Our time, then the time of the fastest of them divided by ours: above 1, this crate is faster.

| | x86-64 | | ARM | |
| --- | ---: | ---: | ---: | ---: |
| Go through a block of 1.5 MB, `walk_block` | 121 µs | **1.17×** | 52 µs | **1.45×** |
| Go through a block of 1 MB without witnesses | 33 µs | **1.19×** | 15 µs | **1.52×** |
| The block of 1.5 MB as a `BlockView`, then gone through | 362 µs | 0.39× | 132 µs | 0.58× |
| Its txids and wtxids, `identifiers_of_block` | 3.0 ms | **1.10×** | 0.98 ms | **1.14×** |
| Those of the block of 1 MB | 0.99 ms | **1.08×** | 0.36 ms | **1.02×** |
| Merkle root of 4,800 txids | 0.64 ms | **1.29×** | 0.26 ms | **1.20×** |
| Double SHA-256 of 1,000 messages of 100 bytes | 164 µs | **1.04×** | 56 µs | **1.18×** |
| 1,000 messages of 250 bytes | 311 µs | the same | 105 µs | **1.11×** |
| 1,000 messages as long as transactions | 716 µs | **1.15×** | 256 µs | the same |

An x86-64 server with AVX2, a 64-bit ARM processor, one thread. `bitcoin_slices` 0.13.0, `tape-sha256` 0.2.2, `rotary-sha256` 0.1.0; for the identifiers, `bitcoin_slices` and `rotary-sha256` put together when that is faster than the first alone. Measure it again: `cargo run --release --manifest-path comparison/Cargo.toml`.

- **The view** is slower than `bitcoin_slices` because it keeps where each input and each output stands, to be read again in any order. `bitcoin_slices` keeps nothing. When you need nothing kept either, that is `walk_block`, on the lines above.
- **Messages of 250 bytes on x86-64**: `tape-sha256` hashes eight messages at once with the same instructions of the processor. At 500 bytes it is ahead by one or two hundredths.
- **Messages of many lengths on ARM**: `rotary-sha256` takes four messages at a time where this crate takes two, and a new one as soon as one ends.
- **Other x86-64 processors**: with instructions for SHA-256, this crate hashes one message after the other, and the two others several at once; they use AVX-512, and this crate does not. Expect them to be ahead there: we have not measured it.

## Read a transaction

This prints what a transaction spends and what it pays, then writes it back as `sendrawtransaction` takes it:

```rust
use bitcoin2050_primitives::{Transaction, TransactionEncoding, hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The first payment ever made with Bitcoin, as `getrawtransaction` gives it.
    let text = "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000004847\
                304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd410220181522ec8e\
                ca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca9a3b000000004341\
                04ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa28414e7aab37397f554a7df5f\
                142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000043410411db93e1dcdb8a016b\
                49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb84ccf9744464f82e160bfa9b8b64f9\
                d4c03f999b8643f656b412a3ac00000000";
    let transaction = Transaction::decode_exact(&hex::decode(text)?)?;

    println!("transaction {}", transaction.txid());
    println!("{} vbytes", transaction.virtual_size_vbytes());
    for input in &transaction.inputs {
        let spent = &input.previous_output;
        println!("  spends output {} of {}", spent.output_index, spent.txid);
    }
    for output in &transaction.outputs {
        println!("  pays {}", output.value);
    }

    // And back into the same bytes, as `sendrawtransaction` takes them.
    let bytes = transaction.encode(TransactionEncoding::WithWitness);
    assert_eq!(hex::encode(&bytes), text);
    Ok(())
}
```

```text
transaction f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16
275 vbytes
  spends output 0 of 0437cd7f8525ceed2324359c2d0ba26006d92d856a9c20fa0241106ee5a597c9
  pays 10.00000000 BTC
  pays 40.00000000 BTC
```

It shows amounts and no address: for these, [see who a transaction pays](#see-who-a-transaction-pays).

## Read a block

A node gives a block in hexadecimal, with `getblock <hash> 0`, and so do most explorers. Put that text in `block.hex`:

```rust,no_run
use bitcoin2050_primitives::{Block, hex};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let text = std::fs::read_to_string("block.hex")?;
    let block = Block::decode_exact(&hex::decode(&text)?)?;

    println!("block {}, after {}", block.block_hash(), block.header.previous_block_hash);
    println!("mined at {}, {} transactions", block.header.time, block.transactions.len());
    Ok(())
}
```

With block 965,001:

```text
block 000000000000000000015aaf7bd406c54e2f09b97941e8ed7fc41a48a26f52a1, after 00000000000000000001595977e6000ce56129f5c9b4073e31ccc30b90b97da9
mined at 1788245320, 4800 transactions
```

The time is in seconds since 1970, and it is the miner who says it. `hex::decode` leaves out the spaces and the line ends around the text. A file of raw bytes, or a block from a peer, needs none of it: `Block::decode_exact(&std::fs::read("block.raw")?)?`. To write one, `block.encode(TransactionEncoding::WithWitness)`, and `block.header.encode()` for the 80 bytes of its header.

## Find the payments to an address

This prints each payment of a block to one address, then their total. It reads the `block.hex` of [the section before](#read-a-block):

```rust,no_run
use bitcoin2050_primitives::address::{AddressPrefixes, decode_destination};
use bitcoin2050_primitives::{Block, SerializedAmount, hex};

/// Prints what `block` pays to `address`, and gives the total.
fn paid_to(block: &Block, address: &str) -> Result<SerializedAmount, Box<dyn std::error::Error>> {
    // `TEST_CHAINS` for testnet and signet, `REGTEST` for regtest.
    let wanted = decode_destination(address, &AddressPrefixes::MAINNET)?.script_pubkey();
    let mut total_sats = 0_i64;
    for transaction in &block.transactions {
        for output in &transaction.outputs {
            if output.script_pubkey == wanted {
                println!("{} pays {}", transaction.txid(), output.value);
                // In satoshis. A block that decodes may still be false, and say amounts that no sum holds.
                total_sats = total_sats.checked_add(output.value.0).ok_or("amounts too large for a true block")?;
            }
        }
    }
    Ok(SerializedAmount(total_sats))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let block = Block::decode_exact(&hex::decode(&std::fs::read_to_string("block.hex")?)?)?;
    let total = paid_to(&block, "bc1qpqv6qa6jngqc6wz2dcmxh2f74qxycktedayd2g")?;
    println!("{total} in all");
    Ok(())
}
```

```text
f2a9d762e6523d665e62443bcfcfa466e8f726c21ce03570ba10eb8843a2ec0a pays 0.00049000 BTC
9fa0e1ed4837ada5a4aa4a6511afbf1567f30b2a73dd78fbc53917b54c47b02e pays 0.00044600 BTC
9b2a732cf79eea177b48338d0c560d33ae62dcaa276eb53afc994eb920bc9934 pays 0.00354600 BTC
0.00448200 BTC in all
```

## See who a transaction pays

An output holds a script. This writes the address that stands for it, when there is one:

```rust,no_run
use bitcoin2050_primitives::address::{AddressPrefixes, Destination, encode_destination};
use bitcoin2050_primitives::{Block, Transaction, hex};

fn print_payments(transaction: &Transaction) {
    for output in &transaction.outputs {
        match Destination::of_script(&output.script_pubkey) {
            Some(destination) => {
                let address = encode_destination(&destination, &AddressPrefixes::MAINNET);
                println!("{} to {address}", output.value);
            }
            None => println!("{} to a script that has no address", output.value),
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let block = Block::decode_exact(&hex::decode(&std::fs::read_to_string("block.hex")?)?)?;
    print_payments(&block.transactions[0]); // the reward of the miner
    Ok(())
}
```

```text
3.14312583 BTC to bc1qwzrryqr3ja8w7hnja2spmkgfdcgvqwp5swz4af4ngsjecfz0w0pqud7k38
0.00000000 BTC to a script that has no address
```

Some outputs have no address: data (`OP_RETURN`), which nobody can spend; a bare public key, as in the rewards of the first blocks; a bare multisig; and any script that has none of the usual forms.

## Make a transaction

A transaction is a struct that you fill. This one spends an output that anybody can spend, the script `OP_TRUE` behind a segwit address, and pays an address:

```rust
use bitcoin2050_primitives::address::{AddressPrefixes, decode_destination};
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Witness,
};

const OP_TRUE: u8 = 0x51;

fn spend(
    origin: OutPoint,
    amount_sats: i64,
    address: &str,
) -> Result<Transaction, Box<dyn std::error::Error>> {
    let payee = decode_destination(address, &AddressPrefixes::REGTEST)?;
    Ok(Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: origin,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            // For your own coins: the signature, then the key. For a script: what it asks for, then the script.
            witness: Witness::from_items([[OP_TRUE]]),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(amount_sats), // the rest is the fee
            script_pubkey: payee.script_pubkey().into(),
        }],
        lock_time: 0,
    })
}
```

`hex::encode(&transaction.encode(TransactionEncoding::WithWitness))` is the text that `sendrawtransaction` takes.

This crate signs nothing. [`bitcoin2050-script`](https://github.com/bitcoin-2050/script) gives the hash to sign, and checks the signature that you put in.

## Compute a fee

![The fee is what the inputs hold, less what the outputs pay.](https://bitcoin2050.org/pictures/primitives/fee.svg)

A transaction does not say its fee: it is what its inputs hold, less what its outputs pay. The amounts of the inputs are in the transactions that it spends, so read these too. A node that runs with `-txindex` gives them, with `getrawtransaction`:

```rust
use bitcoin2050_primitives::Transaction;

/// The fee, and the fee for each virtual byte, both in satoshis. `spent` holds the transactions that
/// `transaction` spends. `None` when one is missing.
fn fee_of(transaction: &Transaction, spent: &[Transaction]) -> Option<(i128, f64)> {
    let mut fee_sats = 0;
    for input in &transaction.inputs {
        let origin = &input.previous_output;
        let parent = spent.iter().find(|parent| parent.txid() == origin.txid)?;
        let output = parent.outputs.get(usize::try_from(origin.output_index).ok()?)?;
        fee_sats += i128::from(output.value.0);
    }
    for output in &transaction.outputs {
        fee_sats -= i128::from(output.value.0);
    }
    Some((fee_sats, fee_sats as f64 / transaction.virtual_size_vbytes() as f64))
}
```

## Check an address before paying it

![An address typed with one wrong letter is refused, and the error says why.](https://bitcoin2050.org/pictures/primitives/address.svg)

One wrong letter is refused, and the error says why:

```rust
use bitcoin2050_primitives::address::{AddressPrefixes, decode_destination};
use bitcoin2050_primitives::hex;

fn main() {
    let typed = [
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdd", // the last letter is wrong
    ];
    for address in typed {
        match decode_destination(address, &AddressPrefixes::MAINNET) {
            // What to put in the output that pays it.
            Ok(destination) => println!("script {}", hex::encode(&destination.script_pubkey())),
            Err(error) => println!("refused: {error}"),
        }
    }
}
```

```text
script 0014e8df018c7e326cc253faac7e46cdc51e68542c42
refused: the Bech32 does not decode: wrong checksum
```

An address of the main chain is refused on a test chain, and the other way round. Testnet and signet have the same addresses, and regtest shares those that start with `m`, `n` or `2`. `AddressPrefixes::of_address` finds the prefixes that an address goes with. Take the spaces off what somebody pasted, with `trim`, before you read it.

## Read an amount that somebody typed

`0.29` becomes 29,000,000 satoshis, and never 28,999,999 as with a floating-point number:

```rust
use bitcoin2050_primitives::{ParseAmountError, SerializedAmount};

fn main() -> Result<(), ParseAmountError> {
    let amount = SerializedAmount::parse_payment("0.29")?; // from one satoshi to 21 million coins
    println!("{amount}");
    println!("{} satoshis, to compute with", amount.0);
    println!("{}, for a `bitcoin:` link", amount.to_decimal());

    for typed in ["0,29", "-5"] {
        if let Err(error) = SerializedAmount::parse_payment(typed) {
            println!("{typed} is refused: {error}");
        }
    }
    Ok(())
}
```

```text
0.29000000 BTC
29000000 satoshis, to compute with
0.29000000, for a `bitcoin:` link
0,29 is refused: not an amount: write digits and a point, such as 0.015
-5 is refused: a payment is above zero
```

`"-5".parse()` reads what is below zero too, a difference between two amounts for instance.

## Hash a file

This prints what `sha256sum` prints for a file, however large, a megabyte in memory at a time. Run it with `cargo run --release -- photo.jpg`:

```rust,no_run
use std::fs::File;
use std::io::{self, Read};

use bitcoin2050_primitives::{Sha256, hex};

fn sha256_of(path: &str) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut piece = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut piece)?;
        if read == 0 {
            return Ok(hex::encode(&hasher.finalize()));
        }
        hasher.update(&piece[..read]);
    }
}

fn main() -> io::Result<()> {
    for path in std::env::args().skip(1) {
        println!("{}  {path}", sha256_of(&path)?);
    }
    Ok(())
}
```

It uses the instructions of the processor for SHA-256, when there are any. For bytes that you have already, `Sha256::digest(bytes)`. For many messages, the pieces of a file, the rows of a table, give them all at once:

```rust
use bitcoin2050_primitives::Sha256;

let rows = ["alice;12", "bob;7", "carol;31"];
let digests = Sha256::digest_many(&rows);
assert_eq!(digests[1], Sha256::digest(b"bob;7"));
```

The processor compresses several of them side by side where it gains from it. On a 64-bit x86 processor with AVX2 and without instructions for SHA-256, eight messages take 3× to 4× less time than one after the other. On ARM, messages of a thousand bytes take 1.2× less, and those under 248 bytes the same time: that processor reads far enough ahead to do it by itself. On an x86 processor with these instructions, it is the same time too. Measure it: `cargo bench --bench many_messages`.

When all of them begin alike, a secret of 64 bytes for instance, hash that beginning once: `digest_many_after` goes on from there with each message, and `digest_after` with one. When it never changes, `state_between_blocks` gives what it leaves, 32 bytes to keep as a constant, and `Sha256::resume` starts from them. Such a digest is no signature: whoever sees that of `user=bob` makes that of a longer message without the secret. To sign, take `HmacSha256`, below.

`Hash256::double_sha256_many` does the same with the hash of Bitcoin, SHA-256 twice. `sha1` and `ripemd160` are there too, for the formats that still ask for them: SHA-1 stops nobody who wants two files with the same hash.

## Know who sent a message

![With a secret that both share, a message that was changed, or comes from somebody else, is refused.](https://bitcoin2050.org/pictures/primitives/hmac.svg)

Two servers share a secret. One sends a code beside each message, and the other computes it again: a message that was changed, or that comes from somebody else, has another code. It is HMAC-SHA-256, what most webhooks call their signature:

```rust
use bitcoin2050_primitives::{HmacSha256, hex};

/// `signature`: what came in the header, in hexadecimal.
fn is_from_our_partner(message: &[u8], signature: &str, secret: &[u8]) -> bool {
    let mut expected = HmacSha256::new(secret);
    expected.update(message);
    hex::decode(signature).is_ok_and(|given| expected.matches(&given))
}

fn main() {
    let secret = b"32 random bytes that both servers have";
    let message = b"order 4242 is paid";
    let signature = hex::encode(&HmacSha256::digest(secret, message)); // what the first one sends beside it

    println!("{signature}");
    println!("as it was sent: {}", is_from_our_partner(message, &signature, secret));
    println!("changed on its way: {}", is_from_our_partner(b"order 4243 is paid", &signature, secret));
}
```

```text
d1888dd111b81f46b73e3fe15c96a2bb52f5dde35244cb9012c9e6e51f2d35ae
as it was sent: true
changed on its way: false
```

Compare with `matches`, and not with `==`, which stops at the first wrong byte: the time that it takes helps a forger.

## Prove that one item is in a batch

![One item and a short proof are enough to check it against the root, 32 bytes for the whole list.](https://bitcoin2050.org/pictures/primitives/merkle.svg)

A Merkle root stands for a whole list, in 32 bytes. Whoever has it can check one item, with some thirty bytes for each doubling of the list, and never sees the others. It is how a wallet checks a payment with the header of a block alone, and it does as well for the files of an archive:

```rust
use bitcoin2050_primitives::{Hash256, MerkleProof, Txid, compute_merkle_root};

/// The words in front matter: without them, two hashes of the tree side by side would pass for a file of 64 bytes.
fn hash_of(content: &str) -> Txid {
    Txid::from_hash(Hash256::double_sha256(format!("a file: {content}").as_bytes()))
}

fn main() {
    let files = ["contract.pdf", "invoice.pdf", "photo.jpg"];
    let hashes = files.map(hash_of);
    let root = compute_merkle_root(&hashes).root(); // print it, publish it, sign it

    // Give the invoice and its proof to somebody who has the root.
    let proof = MerkleProof::for_item(&hashes, 1).unwrap();
    println!("the root: {root}");
    println!("the invoice is in the batch: {}", proof.root_from(&hashes[1]) == root);
    println!("another file: {}", proof.root_from(&hash_of("another.pdf")) == root);
}
```

```text
the root: 0590796ad76159e0d9d16b00b16119a31e763e8e27b78ef79163d4e7575fa98b
the invoice is in the batch: true
another file: false
```

`Txid` is only the name that Bitcoin gives to an item: `Txid::from_hash` takes the hash of anything. To give its proof to everybody, `MerkleProof::for_every_item` makes them all, and computes the tree once.

A root says neither how many items the list has, nor in which place one stands. When that counts, a ticket or a row of an account, hash them with it: `"file 2 of 3: {content}"`.

In a block, the items are the txids, and the root is `block.header.merkle_root`. Hashes are shown with their last byte first, as everywhere in Bitcoin: another program may write the same root the other way round.

## Has this block been changed?

Ask for the hash of the block that you want, then for what it holds:

```rust
use bitcoin2050_primitives::{Block, BlockHash, BlockIntegrity};

/// Whether `block` is the one that `wanted` names, to the last bit.
fn is_intact(block: &Block, wanted: BlockHash) -> bool {
    block.block_hash() == wanted && block.integrity() == BlockIntegrity::Whole
}
```

The Merkle root of the header is not enough: it leaves out the signatures of segwit transactions, which are under another root, that the coinbase holds. `integrity` compares both, and says which one is wrong. Whether the block is valid is another question, for [`bitcoin2050-validation`](https://github.com/bitcoin-2050/validation).

## Read a lot of blocks, fast

To add something up over the whole chain, go through each block without keeping it. `walk_block` shows its pieces one after the other, and asks for no memory:

```rust
use bitcoin2050_primitives::{BlockPiece, DecodeError, walk_block};

/// What the outputs of a block hold, in satoshis, and how many of them are for data (`OP_RETURN`). A block that decodes may
/// still be false, and say any amounts: their sum takes more than 64 bits.
fn outputs_of(block: &[u8]) -> Result<(i128, usize), DecodeError> {
    const OP_RETURN: u8 = 0x6a;
    let mut total_sats = 0;
    let mut data_count = 0;
    walk_block(block, |piece| {
        if let BlockPiece::Output { value, script_pubkey, .. } = piece {
            total_sats += i128::from(value.0);
            if script_pubkey.first() == Some(&OP_RETURN) {
                data_count += 1;
            }
        }
    })?;
    Ok((total_sats, data_count))
}
```

The pieces of a transaction come in the order of its bytes: its inputs, its outputs, the items of its witnesses, then the transaction itself, with its bytes, its version and its `identifiers()`. When the block is bad, `walk_block` gives the error at the end, and what it showed before counts for nothing.

For the txid and the wtxid of every transaction, and nothing else, `identifiers_of_block(bytes)`.

`BlockView` keeps where everything stands, so that you can read it again, in any order. It still copies no script, where `Block` copies them all:

```rust,no_run
use bitcoin2050_primitives::{BlockView, ByteReader, DecodeError};

fn count_inputs(bytes: &[u8]) -> Result<usize, DecodeError> {
    let block = BlockView::decode(&mut ByteReader::new(bytes))?;
    let mut count = 0;
    for transaction in &block.transactions {
        count += transaction.inputs().len();
    }
    Ok(count)
}
```

## When the bytes are bad

Decoding never panics, and never trusts a length it read. You get an error with the position of the fault:

```rust
use bitcoin2050_primitives::Transaction;

let error = Transaction::decode_exact(&[1, 0, 0]).unwrap_err();
println!("{error}");
```

```text
byte 0: input ends early, 4 bytes needed, 3 available
```

## Read a format of your own

What reads the blocks reads any file: a saved game, a message between two machines. `ByteReader` goes forward in the bytes, and refuses to go past the end:

```rust
use bitcoin2050_primitives::{ByteReader, DecodeError, write_compact_size};

struct SavedGame {
    level: u32,
    name: Vec<u8>,
}

fn read(bytes: &[u8]) -> Result<SavedGame, DecodeError> {
    let mut reader = ByteReader::new(bytes);
    let level = reader.read_u32_le()?;
    let name = reader.read_length_prefixed_bytes()?.to_vec();
    reader.expect_end()?; // nothing is left over
    Ok(SavedGame { level, name })
}

/// The numbers as Rust gives them, and `write_compact_size` before what has a length.
fn write(game: &SavedGame) -> Vec<u8> {
    let mut bytes = game.level.to_le_bytes().to_vec();
    write_compact_size(&mut bytes, game.name.len() as u64);
    bytes.extend_from_slice(&game.name);
    bytes
}

fn main() -> Result<(), DecodeError> {
    let bytes = write(&SavedGame { level: 3, name: b"Alice".to_vec() });
    println!("{bytes:?}");

    let game = read(&bytes)?;
    println!("{} is at level {}", String::from_utf8_lossy(&game.name), game.level);

    // A length that lies: 200 bytes are announced, and one is there.
    if let Err(error) = read(&[3, 0, 0, 0, 200, b'A']) {
        println!("refused: {error}");
    }
    Ok(())
}
```

```text
[3, 0, 0, 0, 5, 65, 108, 105, 99, 101]
Alice is at level 3
refused: byte 5: input ends early, 200 bytes needed, 1 available
```

`read_length_prefixed_bytes` takes 32 MiB at most, as nodes do: for larger pieces, read the length as a number of yours, then `read_bytes`. A PNG, and most of what goes over a network, have the largest byte of a number first: `u32::from_be_bytes(reader.read_array()?)`.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play fee-of` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| compute the fee of a transaction | [fee-of](https://bitcoin2050.org/cookbook/primitives/fee-of/) |
| prove that a file was in a batch | [file-in-a-batch](https://bitcoin2050.org/cookbook/primitives/file-in-a-batch/) |
| find the photos that you have twice | [find-duplicates](https://bitcoin2050.org/cookbook/primitives/find-duplicates/) |
| know which files of a folder changed | [folder-fingerprints](https://bitcoin2050.org/cookbook/primitives/folder-fingerprints/) |
| ask for the six digits of a phone | [login-codes](https://bitcoin2050.org/cookbook/primitives/login-codes/) |
| check an address that somebody typed | [payment-form](https://bitcoin2050.org/cookbook/primitives/payment-form/) |
| find the payments to an address, and add them up | [payments-to](https://bitcoin2050.org/cookbook/primitives/payments-to/) |
| see what a transaction spends and whom it pays | [read-transaction](https://bitcoin2050.org/cookbook/primitives/read-transaction/) |
| take messages only from who knows the secret | [signed-webhooks](https://bitcoin2050.org/cookbook/primitives/signed-webhooks/) |

It is also in [archive-new-blocks](https://bitcoin2050.org/cookbook/together/archive-new-blocks/), [safe-backup](https://bitcoin2050.org/cookbook/together/safe-backup/), [shop-watch](https://bitcoin2050.org/cookbook/together/shop-watch/), [weather-stations](https://bitcoin2050.org/cookbook/together/weather-stations/), [bill-to-check](https://bitcoin2050.org/cookbook/trades/bill-to-check/), [branch-ledger](https://bitcoin2050.org/cookbook/trades/branch-ledger/) and others. [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

```sh
git clone https://github.com/bitcoin-2050/primitives && cd primitives
cargo test
```

| Command | What it does |
| --- | --- |
| `cargo test` | every test, in a minute |
| `(cd fuzz && cargo +nightly fuzz run --fuzz-dir . decode_transaction)` | random transactions, until you stop it |
| `cargo test --manifest-path comparison/Cargo.toml` | against the fastest of the other crates |
| `cargo kani` | the proofs, once Kani is installed |
| `RUSTFLAGS="--cfg long_proofs" cargo kani` | the proofs with the two longest: four minutes, 9 GB of memory |

- The valid and invalid transactions that nodes check themselves against, and two real blocks of mainnet.
- `rust-bitcoin` asked the same question on drawn transactions: same verdict, same bytes, same identifiers. Where it departs from the network, `tests/reference_divergences.rs` says so.
- SHA-256 against two other libraries, with and without the instructions of the processor.
- Counts and lengths made to lie: decoding never takes more memory than the bytes received allow.
- Proofs with [Kani](https://github.com/model-checking/kani), in `src/proofs.rs`. A test tries some inputs, a proof covers them all. Every 64-bit count is read back as it was written; one that is longer than it needs to be, or above the limit, is refused. On every input of 16 bytes or less, nothing is read past the end, and no list makes room for more items than there are bytes. An input of 49 bytes or less, an output of 17: whatever the bytes, each is decoded or refused, without a panic. The two longest say it of a witness of 8 bytes, whose items are then read again, and of the whole decoder on 24 bytes.

To read the code, start with `src/transaction.rs`, then `src/reader.rs`: every byte that comes from outside goes through it.

## Limits

It does not check signatures, scripts or any rule of Bitcoin: a block that decodes can still be invalid.

The only `unsafe` code is that of SHA-256, which calls the instructions of the processor: the compiler refuses it everywhere else.

Rust 1.89 or later, on Linux, macOS and Windows. Without the feature `std`, that is there by default, the crate needs `alloc` alone, and SHA-256 uses no other instructions of the processor than those that you compile for.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
