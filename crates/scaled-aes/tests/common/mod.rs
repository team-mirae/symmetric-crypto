//! Helpers shared by the integration tests.

#![allow(dead_code)]

use scaled_aes::{Aes128, Aes192, Aes256, Aes512, Aes1024};

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The ciphers of the crate behind one interface, keyed from a slice.
pub trait Cipher: Sized {
    const KEY_SIZE: usize;
    fn with_key(key: &[u8]) -> Self;
    fn encrypt(&self, block: &mut [u8; 16]);
    fn decrypt(&self, block: &mut [u8; 16]);

    /// Encrypts or decrypts a whole number of blocks, each on its own.
    fn ecb(&self, data: &[u8], decrypt: bool) -> Vec<u8> {
        assert!(data.len() % 16 == 0, "partial block");
        let mut out = data.to_vec();
        for chunk in out.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = chunk.try_into().expect("16 bytes");
            if decrypt {
                self.decrypt(block);
            } else {
                self.encrypt(block);
            }
        }
        out
    }
}

macro_rules! impl_cipher {
    ($($name:ident),*) => {$(
        impl Cipher for $name {
            const KEY_SIZE: usize = $name::KEY_SIZE;

            fn with_key(key: &[u8]) -> Self {
                $name::new(key.try_into().expect("key length"))
            }

            fn encrypt(&self, block: &mut [u8; 16]) {
                self.encrypt_block(block);
            }

            fn decrypt(&self, block: &mut [u8; 16]) {
                self.decrypt_block(block);
            }
        }
    )*};
}

impl_cipher!(Aes128, Aes192, Aes256, Aes512, Aes1024);

/// SplitMix64, for reproducible test inputs.
pub struct Random(pub u64);

impl Random {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn fill(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            *byte = self.next() as u8;
        }
    }
}

/// The AESAVS Monte Carlo chain: `inner` block operations, each output fed
/// back as the next input. Returns the final output and the next key, which
/// is the key XORed with as many trailing bits of the latest outputs as the
/// key is long.
pub fn monte_carlo_step<C: Cipher>(
    key: &[u8],
    start: &[u8],
    decrypt: bool,
    inner: usize,
) -> ([u8; 16], Vec<u8>) {
    let cipher = C::with_key(key);
    let mut block: [u8; 16] = start.try_into().expect("16 bytes");
    let mut recent = Vec::new();
    for _ in 0..inner {
        if decrypt {
            cipher.decrypt(&mut block);
        } else {
            cipher.encrypt(&mut block);
        }
        recent.extend_from_slice(&block);
        if recent.len() > 128 {
            recent.drain(..16);
        }
    }
    let feedback = &recent[recent.len() - key.len()..];
    let next_key = key.iter().zip(feedback).map(|(a, b)| a ^ b).collect();
    (block, next_key)
}
