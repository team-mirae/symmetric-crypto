//! The RustCrypto `cipher` trait implementations, and a block mode built on
//! them.

#![cfg(feature = "cipher")]

mod common;

use common::Random;
use ctr::cipher::{
    AlgorithmName, Array, BlockCipherDecrypt, BlockCipherEncrypt, BlockSizeUser, KeyInit,
    KeyIvInit, KeySizeUser, StreamCipher,
};
use scaled_aes::{Aes128, Aes192, Aes256, Aes512, Aes1024};

struct Name<C>(core::marker::PhantomData<C>);

impl<C: AlgorithmName> core::fmt::Display for Name<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        C::write_alg_name(f)
    }
}

fn name<C: AlgorithmName>() -> String {
    Name::<C>(core::marker::PhantomData).to_string()
}

#[test]
fn sizes_and_names() {
    assert_eq!(<Aes128 as KeySizeUser>::key_size(), 16);
    assert_eq!(<Aes192 as KeySizeUser>::key_size(), 24);
    assert_eq!(<Aes256 as KeySizeUser>::key_size(), 32);
    assert_eq!(<Aes512 as KeySizeUser>::key_size(), 64);
    assert_eq!(<Aes1024 as KeySizeUser>::key_size(), 128);
    assert_eq!(<Aes512 as BlockSizeUser>::block_size(), 16);
    assert_eq!(<Aes1024 as BlockSizeUser>::block_size(), 16);
    assert_eq!(name::<Aes512>(), "Aes512");
    assert_eq!(name::<Aes1024>(), "Aes1024");
}

#[test]
fn key_length_is_checked() {
    assert!(<Aes512 as KeyInit>::new_from_slice(&[0; 64]).is_ok());
    assert!(<Aes512 as KeyInit>::new_from_slice(&[0; 63]).is_err());
    assert!(<Aes512 as KeyInit>::new_from_slice(&[0; 128]).is_err());
    assert!(<Aes1024 as KeyInit>::new_from_slice(&[0; 128]).is_ok());
    assert!(<Aes1024 as KeyInit>::new_from_slice(&[0; 64]).is_err());
}

/// The trait methods must agree with the inherent ones.
macro_rules! trait_matches_inherent {
    ($test:ident, $cipher:ident, $seed:literal) => {
        #[test]
        fn $test() {
            let mut random = Random($seed);
            let mut key = [0; $cipher::KEY_SIZE];
            random.fill(&mut key);
            let inherent = $cipher::new(&key);
            let through_trait = <$cipher as KeyInit>::new_from_slice(&key).expect("key length");

            let mut blocks = [[0u8; 16]; 5];
            for block in &mut blocks {
                random.fill(block);
            }
            let mut expected = blocks;
            for block in &mut expected {
                inherent.encrypt_block(block);
            }

            let mut encrypted = blocks.map(Array::from);
            BlockCipherEncrypt::encrypt_blocks(&through_trait, &mut encrypted);
            assert_eq!(encrypted.map(|block| block.0), expected);

            let mut single = Array::from(blocks[0]);
            BlockCipherEncrypt::encrypt_block(&through_trait, &mut single);
            assert_eq!(single.0, expected[0]);

            BlockCipherDecrypt::decrypt_blocks(&through_trait, &mut encrypted);
            assert_eq!(encrypted.map(|block| block.0), blocks);
        }
    };
}

trait_matches_inherent!(aes_512_trait_matches_inherent, Aes512, 512);
trait_matches_inherent!(aes_1024_trait_matches_inherent, Aes1024, 1024);

/// CTR mode from the `ctr` crate over AES-512, against CTR written out by
/// hand with the inherent block function.
#[test]
fn ctr_mode_over_aes_512() {
    let mut random = Random(7);
    let mut key = [0; 64];
    let mut nonce = [0; 16];
    let mut message = [0; 100];
    random.fill(&mut key);
    random.fill(&mut nonce);
    random.fill(&mut message);

    let mut encrypted = message;
    let mut mode = ctr::Ctr128BE::<Aes512>::new(&key.into(), &nonce.into());
    mode.apply_keystream(&mut encrypted);

    let cipher = Aes512::new(&key);
    let mut expected = message;
    for (index, chunk) in expected.chunks_mut(16).enumerate() {
        let counter = u128::from_be_bytes(nonce).wrapping_add(index as u128);
        let mut keystream = counter.to_be_bytes();
        cipher.encrypt_block(&mut keystream);
        for (byte, pad) in chunk.iter_mut().zip(keystream) {
            *byte ^= pad;
        }
    }
    assert_eq!(encrypted, expected);

    let mut mode = ctr::Ctr128BE::<Aes512>::new(&key.into(), &nonce.into());
    mode.apply_keystream(&mut encrypted);
    assert_eq!(encrypted, message);
}
