//! The AES round transformations, cipher and inverse cipher of FIPS 197.
//!
//! The state is a `u128` loaded little-endian from the block, so that byte
//! `r + 4c` of the block, which is row `r` and column `c` of the state, sits in
//! lane `r + 4c`. A column is then a 32-bit group and a row is every fourth
//! lane. Round keys use the same layout.

use crate::gf::{self, lanes, rotate_lanes_left};

/// Row 0 of the state: lanes 0, 4, 8 and 12.
const ROW0: u128 = 0x0000_00ff_0000_00ff_0000_00ff_0000_00ff;

/// The 32-bit pattern `word` in every column.
const fn columns(word: u32) -> u128 {
    0x0000_0001_0000_0001_0000_0001_0000_0001 * word as u128
}

/// SubBytes: the field inverse of every byte, then the affine map.
pub(crate) fn sub_bytes(state: u128) -> u128 {
    let b = gf::invert(state);
    b ^ rotate_lanes_left::<1>(b)
        ^ rotate_lanes_left::<2>(b)
        ^ rotate_lanes_left::<3>(b)
        ^ rotate_lanes_left::<4>(b)
        ^ const { lanes(0x63) }
}

/// InvSubBytes: the inverse affine map, then the field inverse.
pub(crate) fn inv_sub_bytes(state: u128) -> u128 {
    gf::invert(
        rotate_lanes_left::<1>(state)
            ^ rotate_lanes_left::<3>(state)
            ^ rotate_lanes_left::<6>(state)
            ^ const { lanes(0x05) },
    )
}

/// ShiftRows: row r moves left by r columns.
pub(crate) fn shift_rows(state: u128) -> u128 {
    (state & ROW0)
        | (state & (ROW0 << 8)).rotate_right(32)
        | (state & (ROW0 << 16)).rotate_right(64)
        | (state & (ROW0 << 24)).rotate_right(96)
}

/// InvShiftRows: row r moves right by r columns.
pub(crate) fn inv_shift_rows(state: u128) -> u128 {
    (state & ROW0)
        | (state & (ROW0 << 8)).rotate_left(32)
        | (state & (ROW0 << 16)).rotate_left(64)
        | (state & (ROW0 << 24)).rotate_left(96)
}

/// Rotates every column by `N` rows, so that row r receives row r + N.
#[inline(always)]
fn rotate_columns<const N: u32>(state: u128) -> u128 {
    ((state >> (8 * N)) & const { columns(u32::MAX >> (8 * N)) })
        | ((state << (32 - 8 * N)) & const { columns(u32::MAX << (32 - 8 * N)) })
}

/// MixColumns: every column is multiplied by the matrix with first row
/// (02, 03, 01, 01).
pub(crate) fn mix_columns(state: u128) -> u128 {
    let next = rotate_columns::<1>(state);
    gf::xtime(state ^ next) ^ next ^ rotate_columns::<2>(state) ^ rotate_columns::<3>(state)
}

/// InvMixColumns: every column is multiplied by the matrix with first row
/// (0e, 0b, 0d, 09), which factors as the MixColumns matrix times the one
/// with first row (05, 00, 04, 00).
pub(crate) fn inv_mix_columns(state: u128) -> u128 {
    let quadrupled = gf::xtime(gf::xtime(state ^ rotate_columns::<2>(state)));
    mix_columns(state ^ quadrupled)
}

/// The cipher: `round_keys` holds Nr + 1 round keys.
pub(crate) fn encrypt(round_keys: &[u128], block: u128) -> u128 {
    let last = round_keys.len() - 1;
    let mut state = block ^ round_keys[0];
    for round_key in &round_keys[1..last] {
        state = mix_columns(shift_rows(sub_bytes(state))) ^ round_key;
    }
    shift_rows(sub_bytes(state)) ^ round_keys[last]
}

/// The inverse cipher: `round_keys` holds Nr + 1 round keys.
pub(crate) fn decrypt(round_keys: &[u128], block: u128) -> u128 {
    let last = round_keys.len() - 1;
    let mut state = block ^ round_keys[last];
    for round_key in round_keys[1..last].iter().rev() {
        state = inv_mix_columns(inv_sub_bytes(inv_shift_rows(state)) ^ round_key);
    }
    inv_sub_bytes(inv_shift_rows(state)) ^ round_keys[0]
}
