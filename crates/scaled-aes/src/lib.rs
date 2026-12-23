//! AES-512 and AES-1024: AES extended to 512- and 1024-bit keys.
//!
//! [`Aes512`] and [`Aes1024`] implement the ciphers specified in
//! `specs/aes-512-1024.md` of the repository: the AES of FIPS 197 with its key
//! expansion and round count extended beyond AES-256. The block is still 128
//! bits.
//!
//! **These ciphers are experimental.** They are not NIST standards and have
//! had no public cryptanalysis.
//!
//! # Example
//!
//! ```
//! use scaled_aes::Aes512;
//!
//! // A real key is 64 bytes from a true random source, never a constant.
//! let key = [0x42; 64];
//! let cipher = Aes512::new(&key);
//!
//! let mut block = *b"sixteen byte msg";
//! cipher.encrypt_block(&mut block);
//! assert_ne!(&block, b"sixteen byte msg");
//! cipher.decrypt_block(&mut block);
//! assert_eq!(&block, b"sixteen byte msg");
//! ```
//!
//! A block cipher on its own encrypts one block. Protecting messages takes a
//! mode of operation on top of it; with the `cipher` feature these types plug
//! into the RustCrypto mode crates.
//!
//! # Implementation
//!
//! One portable core serves every key size. It is constant-time by
//! construction: the S-box is evaluated as a Boolean circuit instead of being
//! looked up in a table, and nothing branches on secret data or uses it as an
//! index. That makes it slower than table-driven or hardware AES. The
//! property is argued from the source; the compiled code has not been
//! verified.
//!
//! [`Aes128`], [`Aes192`] and [`Aes256`] run the same core at the FIPS 197 key
//! sizes. They exist so that the shared code can be checked against the
//! official AES vectors, and are not meant to replace an optimized AES.
//!
//! The crate contains no processor-specific code. The repository's
//! `specs/aes-512-1024-hardware.md` specifies how to run the ciphers on AES
//! round instructions, on other word sizes and in very little memory.
//!
//! # Features
//!
//! - `zeroize` (default): round keys are erased when a cipher is dropped, and so
//!   is the scratch space used to expand a key. This cannot reach values the
//!   compiler leaves in registers or elsewhere on the stack, or the bytes left
//!   behind when a cipher is moved.
//! - `cipher`: implements the RustCrypto [`cipher`](https://docs.rs/cipher)
//!   traits. The inherent `new`, `encrypt_block` and `decrypt_block` take
//!   plain arrays and win method resolution, so reach the trait methods of the
//!   same names through generic code or fully qualified syntax.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod gf;
mod rounds;
mod sbox;
mod schedule;

#[cfg(feature = "cipher")]
mod traits;

#[cfg(test)]
mod tests;

/// Block length in bytes of every cipher in this crate.
pub const BLOCK_SIZE: usize = 16;

/// Working space for key expansion, erased on drop when `zeroize` is enabled.
struct Scratch<const N: usize>([u128; N]);

#[cfg(feature = "zeroize")]
impl<const N: usize> Drop for Scratch<N> {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

macro_rules! define_cipher {
    (
        $(#[$attribute:meta])*
        $name:ident, key_bytes = $key_bytes:literal, rounds = $rounds:literal
    ) => {
        $(#[$attribute])*
        #[derive(Clone)]
        pub struct $name {
            round_keys: [u128; $rounds + 1],
        }

        // Nr = Nk + 6, with Nk the key length in 32-bit words.
        const _: () = assert!($rounds == $key_bytes / 4 + 6);

        impl $name {
            /// Key length in bytes.
            pub const KEY_SIZE: usize = $key_bytes;
            /// Block length in bytes.
            pub const BLOCK_SIZE: usize = BLOCK_SIZE;
            /// Number of rounds, Nr.
            pub const ROUNDS: usize = $rounds;

            /// Expands `key` into the round keys.
            #[must_use]
            pub fn new(key: &[u8; $key_bytes]) -> Self {
                // The round keys are worked out in scratch space and copied
                // into the result once. A cipher built in a local variable
                // and then returned can leave a second, unerased copy of them
                // on the stack; the scratch space is erased instead.
                let mut scratch = Scratch([0; $rounds + 1]);
                schedule::expand_key(key, &mut scratch.0);
                Self {
                    round_keys: scratch.0,
                }
            }

            /// Replaces the key, expanding the new one in place.
            ///
            /// This overwrites the old round keys, needs less stack than
            /// building another cipher with [`new`](Self::new), and puts no
            /// copy of the round keys anywhere else.
            pub fn rekey(&mut self, key: &[u8; $key_bytes]) {
                schedule::expand_key(key, &mut self.round_keys);
            }

            /// Encrypts one block in place.
            pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                let state = u128::from_le_bytes(*block);
                *block = rounds::encrypt(&self.round_keys, state).to_le_bytes();
            }

            /// Decrypts one block in place.
            pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
                let state = u128::from_le_bytes(*block);
                *block = rounds::decrypt(&self.round_keys, state).to_le_bytes();
            }
        }

        /// Prints the type name only, never key material.
        impl ::core::fmt::Debug for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                f.write_str(concat!(stringify!($name), " { .. }"))
            }
        }

        #[cfg(feature = "zeroize")]
        impl Drop for $name {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(&mut self.round_keys);
            }
        }

        #[cfg(feature = "zeroize")]
        impl zeroize::ZeroizeOnDrop for $name {}
    };
}

define_cipher! {
    /// AES-512: a 512-bit key, 22 rounds.
    Aes512, key_bytes = 64, rounds = 22
}

define_cipher! {
    /// AES-1024: a 1024-bit key, 38 rounds.
    Aes1024, key_bytes = 128, rounds = 38
}

define_cipher! {
    /// AES-128 as in FIPS 197, on the same core. For validation.
    Aes128, key_bytes = 16, rounds = 10
}

define_cipher! {
    /// AES-192 as in FIPS 197, on the same core. For validation.
    Aes192, key_bytes = 24, rounds = 12
}

define_cipher! {
    /// AES-256 as in FIPS 197, on the same core. For validation.
    Aes256, key_bytes = 32, rounds = 14
}
