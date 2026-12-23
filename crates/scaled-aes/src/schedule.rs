//! Key expansion.
//!
//! This is the routine of FIPS 197 with one generalization for keys longer
//! than 256 bits: SubWord is applied to every fourth word, not only to the
//! word in the middle of each run of Nk words. For Nk = 8 the two rules select
//! the same words, so AES-256 is unchanged.

use crate::{gf, rounds};

/// Word `index` of the key schedule. Byte 0 of the word is its low byte.
pub(crate) fn word(round_keys: &[u128], index: usize) -> u32 {
    (round_keys[index / 4] >> (32 * (index % 4))) as u32
}

/// Stores word `index` of the key schedule, which must still be zero.
fn set_word(round_keys: &mut [u128], index: usize, value: u32) {
    round_keys[index / 4] |= u128::from(value) << (32 * (index % 4));
}

/// SubWord: the S-box applied to each byte of a word.
fn sub_word(word: u32) -> u32 {
    rounds::sub_bytes(u128::from(word)) as u32
}

/// Expands a key of 4 * Nk bytes into the Nr + 1 = Nk + 7 round keys.
///
/// Which branch runs depends only on the word index, never on key material.
pub(crate) fn expand_key(key: &[u8], round_keys: &mut [u128]) {
    let nk = key.len() / 4;
    assert!(key.len() % 4 == 0 && round_keys.len() == nk + 7);

    round_keys.fill(0);
    for (i, bytes) in key.chunks_exact(4).enumerate() {
        set_word(
            round_keys,
            i,
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        );
    }

    // Rcon[i / Nk], as the low byte of a word.
    let mut rcon: u32 = 1;
    for i in nk..4 * round_keys.len() {
        let mut temp = word(round_keys, i - 1);
        if i % nk == 0 {
            // RotWord moves byte 1 into byte 0.
            temp = sub_word(temp.rotate_right(8)) ^ rcon;
            rcon = gf::xtime(u128::from(rcon)) as u32;
        } else if nk > 6 && i % 4 == 0 {
            temp = sub_word(temp);
        }
        set_word(round_keys, i, word(round_keys, i - nk) ^ temp);
    }
}
