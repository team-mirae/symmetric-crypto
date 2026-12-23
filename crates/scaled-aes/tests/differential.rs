//! The shared core at the FIPS 197 key sizes, against the RustCrypto `aes`
//! crate on random keys and blocks.

mod common;

use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use common::{Cipher, Random};

const CASES: usize = 5000;

fn compare<C, R>(seed: u64)
where
    C: Cipher,
    R: KeyInit + BlockCipherEncrypt + BlockCipherDecrypt,
{
    let mut random = Random(seed);
    let mut key = vec![0; C::KEY_SIZE];
    for case in 0..CASES {
        let mut block = [0; 16];
        random.fill(&mut key);
        random.fill(&mut block);

        let ours = C::with_key(&key);
        let theirs = R::new_from_slice(&key).expect("key length");

        let mut encrypted = block;
        ours.encrypt(&mut encrypted);
        let mut expected = Array::try_from(&block[..]).expect("block length");
        theirs.encrypt_block(&mut expected);
        assert_eq!(encrypted[..], expected[..], "encrypt, case {case}");

        let mut decrypted = block;
        ours.decrypt(&mut decrypted);
        let mut expected = Array::try_from(&block[..]).expect("block length");
        theirs.decrypt_block(&mut expected);
        assert_eq!(decrypted[..], expected[..], "decrypt, case {case}");
    }
}

#[test]
fn aes_128_matches_rustcrypto() {
    compare::<scaled_aes::Aes128, aes::Aes128>(128);
}

#[test]
fn aes_192_matches_rustcrypto() {
    compare::<scaled_aes::Aes192, aes::Aes192>(192);
}

#[test]
fn aes_256_matches_rustcrypto() {
    compare::<scaled_aes::Aes256, aes::Aes256>(256);
}
