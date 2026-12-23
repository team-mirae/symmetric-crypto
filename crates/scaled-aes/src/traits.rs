//! Implementations of the RustCrypto `cipher` traits.

use core::fmt;

use cipher::{
    AlgorithmName, Block, BlockCipherDecBackend, BlockCipherDecClosure, BlockCipherDecrypt,
    BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, InOut, Key,
    KeyInit, KeySizeUser, ParBlocksSizeUser,
    consts::{U1, U16, U24, U32, U64, U128},
};

use crate::{Aes128, Aes192, Aes256, Aes512, Aes1024, rounds};

/// Encrypts blocks one at a time under a set of round keys.
struct Encryptor<'a>(&'a [u128]);

impl BlockSizeUser for Encryptor<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Encryptor<'_> {
    type ParBlocksSize = U1;
}

impl BlockCipherEncBackend for Encryptor<'_> {
    #[inline]
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let state = u128::from_le_bytes(block.get_in().0);
        block.get_out().0 = rounds::encrypt(self.0, state).to_le_bytes();
    }
}

/// Decrypts blocks one at a time under a set of round keys.
struct Decryptor<'a>(&'a [u128]);

impl BlockSizeUser for Decryptor<'_> {
    type BlockSize = U16;
}

impl ParBlocksSizeUser for Decryptor<'_> {
    type ParBlocksSize = U1;
}

impl BlockCipherDecBackend for Decryptor<'_> {
    #[inline]
    fn decrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let state = u128::from_le_bytes(block.get_in().0);
        block.get_out().0 = rounds::decrypt(self.0, state).to_le_bytes();
    }
}

macro_rules! impl_cipher_traits {
    ($name:ident, $key_size:ty) => {
        impl BlockSizeUser for $name {
            type BlockSize = U16;
        }

        impl KeySizeUser for $name {
            type KeySize = $key_size;
        }

        impl KeyInit for $name {
            #[inline]
            fn new(key: &Key<Self>) -> Self {
                // The inherent constructor, which takes a plain array.
                $name::new(&key.0)
            }
        }

        impl BlockCipherEncrypt for $name {
            #[inline]
            fn encrypt_with_backend(&self, f: impl BlockCipherEncClosure<BlockSize = U16>) {
                f.call(&Encryptor(&self.round_keys));
            }
        }

        impl BlockCipherDecrypt for $name {
            #[inline]
            fn decrypt_with_backend(&self, f: impl BlockCipherDecClosure<BlockSize = U16>) {
                f.call(&Decryptor(&self.round_keys));
            }
        }

        impl AlgorithmName for $name {
            fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}

impl_cipher_traits!(Aes128, U16);
impl_cipher_traits!(Aes192, U24);
impl_cipher_traits!(Aes256, U32);
impl_cipher_traits!(Aes512, U64);
impl_cipher_traits!(Aes1024, U128);
