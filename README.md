# symmetric-crypto

Scaled-up symmetric encryption: specifications, reference implementations and test vectors.

The first build is **AES-512** and **AES-1024**: AES with 512-bit and 1024-bit keys, extended from AES-256.

> **Status: experimental.** These ciphers are not NIST standards and have had no public cryptanalysis. [PREMISE.md](PREMISE.md) lists everything that has to hold before a system built on them can be called post-quantum.

## Contents

| Path | What it is |
|---|---|
| [PREMISE.md](PREMISE.md) | The premise of the project and its prerequisites |
| [specs/aes-512-1024.md](specs/aes-512-1024.md) | The specification, written as changes to FIPS 197 |
| [specs/aes-512-1024-hardware.md](specs/aes-512-1024-hardware.md) | How to implement the ciphers with AES round instructions, on other word sizes and in very little memory |
| [crates/scaled-aes](crates/scaled-aes) | Portable Rust implementation: constant-time by construction, `no_std`, no `unsafe` |
| [reference/](reference) | Independent Python reference implementation and the vector generator |
| [vectors/](vectors) | Test vectors: known answers, Monte Carlo and fully worked examples |

## The ciphers

| | Key | Block | Rounds |
|---|---|---|---|
| AES-512 | 512 bits | 128 bits | 22 |
| AES-1024 | 1024 bits | 128 bits | 38 |

The round function is that of AES. The round count follows Rijndael's rule, Nr = Nk + 6. The key expansion is that of FIPS 197 with SubWord applied to every fourth word, which is what AES-256 already does, so that every round key gets one S-box step at any key length.

```
AES-512    key        = 00 01 02 ... 3f
           plaintext  = 00112233445566778899aabbccddeeff
           ciphertext = f704594fcba384dcf1cd98bcb74d0e1f

AES-1024   key        = 00 01 02 ... 7f
           plaintext  = 00112233445566778899aabbccddeeff
           ciphertext = 5eb130e19747e9853294b91d104a36ae
```

## Using the Rust crate

```toml
[dependencies]
scaled-aes = { git = "https://github.com/team-mirae/symmetric-crypto" }
```

```rust
use scaled_aes::Aes512;

// A real key is 64 bytes from a true random source, never a constant.
let key = [0x42; 64];
let cipher = Aes512::new(&key);

let mut block = *b"sixteen byte msg";
cipher.encrypt_block(&mut block);
cipher.decrypt_block(&mut block);
assert_eq!(&block, b"sixteen byte msg");
```

`rekey` replaces the key of an existing cipher in place, which takes less stack than building a new one and leaves no copy of the round keys anywhere else.

Features:

- `zeroize` (on by default) erases round keys when a cipher is dropped.
- `cipher` implements the RustCrypto `cipher` 0.5 traits, so mode crates built on them, such as `ctr`, accept `Aes512` and `Aes1024`.

The crate is portable: it contains no processor-specific code. It evaluates the S-box as a Boolean circuit instead of looking it up in a table, so that nothing depends on secret data in a way that timing can reveal. A cipher is its round keys and nothing more, 368 bytes for AES-512 and 624 for AES-1024, with no heap use. It runs at tens of megabytes per second on a current processor core (`cargo run --release --example throughput`).

Processors with AES round instructions can run these ciphers tens of times faster, because the block and the round function are those of AES. That code is specified here, not shipped: [specs/aes-512-1024-hardware.md](specs/aes-512-1024-hardware.md) gives the procedures for x86, Arm and RISC-V, the adjustments for other word sizes and for devices with very little memory, the way to verify an implementation, and measurements.

## Checking it yourself

```sh
cargo test --all-features                   # Rust: FIPS 197 anchors, RustCrypto comparison, every vector
python3 reference/test_reference.py         # Python reference: FIPS 197 anchors, key expansion
python3 reference/gen_vectors.py --check    # vectors/ matches the generator
```

No official vectors exist for these key lengths, so the vectors are trusted on two grounds. Both implementations run AES-128, AES-192 and AES-256 through the same code as the new sizes, and that code reproduces the official FIPS 197 and AESAVS values. And the two implementations, written separately in different languages with different internal structure, agree on every vector.

## Not in this build

Processor-specific code, which is [specified](specs/aes-512-1024-hardware.md) instead; modes of operation and AEAD wrappers; key derivation and ratcheting; tools for generating and provisioning root keys; and other ciphers.

## License

[CC0 1.0 Universal](LICENSE). To the extent possible under law, the authors have waived all copyright and related rights to this work.
