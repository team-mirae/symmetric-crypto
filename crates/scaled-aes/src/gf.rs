//! Byte-lane helpers and multiplication by x in GF(2^8).
//!
//! A `u128` holds sixteen bytes, one per lane. The field is the one AES uses:
//! polynomials over GF(2) modulo x^8 + x^4 + x^3 + x + 1.
//!
//! Every function is a fixed sequence of shifts, ANDs, XORs and subtractions.
//! Nothing branches on the values in the lanes or uses them to index memory.

/// The byte `byte` in every lane.
pub(crate) const fn lanes(byte: u8) -> u128 {
    0x0101_0101_0101_0101_0101_0101_0101_0101 * byte as u128
}

const LSB: u128 = lanes(0x01);
const LOW7: u128 = lanes(0x7f);

/// x^8 reduced modulo the field polynomial.
const X8: u128 = lanes(0x1b);

/// Turns a 0 or 1 in each lane into 0x00 or 0xff.
#[inline(always)]
const fn spread(bits: u128) -> u128 {
    (bits << 8).wrapping_sub(bits)
}

/// Multiplies every lane by x.
#[inline(always)]
pub(crate) const fn xtime(a: u128) -> u128 {
    let carry = (a >> 7) & LSB;
    ((a & LOW7) << 1) ^ (spread(carry) & X8)
}
