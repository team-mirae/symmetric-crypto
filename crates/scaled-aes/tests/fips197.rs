//! The shared core at the FIPS 197 key sizes, against official AES values.
//!
//! AES-512 and AES-1024 run exactly this code with a longer key schedule and
//! more rounds, so these vectors pin everything the new ciphers inherit.

mod common;

use common::{Cipher, monte_carlo_step, unhex};
use scaled_aes::{Aes128, Aes192, Aes256};

fn check<C: Cipher>(key: &str, plaintext: &str, ciphertext: &str) {
    let cipher = C::with_key(&unhex(key));
    assert_eq!(cipher.ecb(&unhex(plaintext), false), unhex(ciphertext));
    assert_eq!(cipher.ecb(&unhex(ciphertext), true), unhex(plaintext));
}

#[test]
fn appendix_b_example() {
    check::<Aes128>(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "3243f6a8885a308d313198a2e0370734",
        "3925841d02dc09fbdc118597196a0b32",
    );
}

#[test]
fn appendix_c_examples() {
    let plaintext = "00112233445566778899aabbccddeeff";
    check::<Aes128>(
        "000102030405060708090a0b0c0d0e0f",
        plaintext,
        "69c4e0d86a7b0430d8cdb78070b4c55a",
    );
    check::<Aes192>(
        "000102030405060708090a0b0c0d0e0f1011121314151617",
        plaintext,
        "dda97ca4864cdfe06eaf70a0ec0d7191",
    );
    check::<Aes256>(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        plaintext,
        "8ea2b7ca516745bfeafc49904b496089",
    );
}

/// First entries of the NIST AESAVS known-answer files.
#[test]
fn aesavs_known_answers() {
    let zero_block = "00000000000000000000000000000000";
    let one_bit = "80000000000000000000000000000000";

    // All-zero key and plaintext.
    check::<Aes128>(
        &"00".repeat(16),
        zero_block,
        "66e94bd4ef8a2c3b884cfa59ca342b2e",
    );
    check::<Aes192>(
        &"00".repeat(24),
        zero_block,
        "aae06992acbf52a3e8f4a96ec9300bd7",
    );
    check::<Aes256>(
        &"00".repeat(32),
        zero_block,
        "dc95c078a2408989ad48a21492842087",
    );

    // VarKey, COUNT = 0.
    check::<Aes128>(
        &format!("80{}", "00".repeat(15)),
        zero_block,
        "0edd33d3c621e546455bd8ba1418bec8",
    );
    check::<Aes192>(
        &format!("80{}", "00".repeat(23)),
        zero_block,
        "de885dc87f5a92594082d02cc1e1b42c",
    );
    check::<Aes256>(
        &format!("80{}", "00".repeat(31)),
        zero_block,
        "e35a6dcb19b201a01ebcfa8aa22b5759",
    );

    // VarTxt, COUNT = 0.
    check::<Aes128>(
        &"00".repeat(16),
        one_bit,
        "3ad78e726c1ec02b7ebfe92b23d9ec34",
    );
    check::<Aes192>(
        &"00".repeat(24),
        one_bit,
        "6cd02513e8d4dc986b4afe087a60bd0c",
    );
    check::<Aes256>(
        &"00".repeat(32),
        one_bit,
        "ddc6bf790c15760d8d9aeb6f9a75fd4e",
    );

    // GFSbox, COUNT = 0.
    check::<Aes128>(
        &"00".repeat(16),
        "f34481ec3cc627bacd5dc3fb08f273e6",
        "0336763e966d92595a567cc9ce537f5e",
    );
    check::<Aes256>(
        &"00".repeat(32),
        "014730f80ac625fe84f026c60bfd547d",
        "5c9d844ed46f9885085e5d6a4f94c7d7",
    );
}

/// First checkpoint of the NIST AES-128 Monte Carlo file, and the key it
/// leads to.
#[test]
fn aesavs_monte_carlo_first_checkpoint() {
    let (output, next_key) = monte_carlo_step::<Aes128>(
        &unhex("139a35422f1d61de3c91787fe0507afd"),
        &unhex("b9145a768b7dc489a096b546f43b231f"),
        false,
        1000,
    );
    assert_eq!(output.to_vec(), unhex("d7c3ffac9031238650901e157364c386"));
    assert_eq!(next_key, unhex("c459caeebf2c42586c01666a9334b97b"));
}
