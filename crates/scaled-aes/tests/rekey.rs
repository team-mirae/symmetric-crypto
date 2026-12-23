//! Replacing a key in place with `rekey`.

mod common;

use common::{Random, unhex};
use scaled_aes::{Aes128, Aes512, Aes1024};

#[test]
fn rekeyed_aes_128_matches_fips_197() {
    let key: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
        .try_into()
        .expect("key length");
    let mut block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
        .try_into()
        .expect("block length");

    let mut cipher = Aes128::new(&[0xa5; 16]);
    cipher.rekey(&key);
    cipher.encrypt_block(&mut block);
    assert_eq!(block.to_vec(), unhex("69c4e0d86a7b0430d8cdb78070b4c55a"));
}

/// A rekeyed cipher must behave exactly like one built from the new key.
macro_rules! rekey_matches_new {
    ($test:ident, $cipher:ident, $seed:literal) => {
        #[test]
        fn $test() {
            let mut random = Random($seed);
            let mut first = [0; $cipher::KEY_SIZE];
            let mut second = [0; $cipher::KEY_SIZE];
            random.fill(&mut first);
            random.fill(&mut second);

            let mut rekeyed = $cipher::new(&first);
            rekeyed.rekey(&second);
            let fresh = $cipher::new(&second);

            for _ in 0..20 {
                let mut block = [0; 16];
                random.fill(&mut block);
                let (mut ours, mut theirs) = (block, block);
                rekeyed.encrypt_block(&mut ours);
                fresh.encrypt_block(&mut theirs);
                assert_eq!(ours, theirs);
                rekeyed.decrypt_block(&mut ours);
                assert_eq!(ours, block);
            }
        }
    };
}

rekey_matches_new!(rekeyed_aes_512_matches_new, Aes512, 512);
rekey_matches_new!(rekeyed_aes_1024_matches_new, Aes1024, 1024);
