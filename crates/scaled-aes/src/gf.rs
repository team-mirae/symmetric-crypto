//! Arithmetic in GF(2^8), on sixteen bytes at once.
//!
//! A `u128` holds sixteen field elements, one per byte lane. The field is the
//! one AES uses: polynomials over GF(2) modulo x^8 + x^4 + x^3 + x + 1.
//!
//! Every function is a fixed sequence of shifts, ANDs, XORs and subtractions.
//! Nothing branches on the values in the lanes or uses them to index memory;
//! loop counts and shift amounts are constants.

/// The byte `byte` in every lane.
pub(crate) const fn lanes(byte: u8) -> u128 {
    0x0101_0101_0101_0101_0101_0101_0101_0101 * byte as u128
}

const LSB: u128 = lanes(0x01);
const LOW7: u128 = lanes(0x7f);

/// x^8, x^10, x^12 and x^14 reduced modulo the field polynomial.
const X8: u128 = lanes(0x1b);
const X10: u128 = lanes(0x6c);
const X12: u128 = lanes(0xab);
const X14: u128 = lanes(0x9a);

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

/// Multiplies `a` and `b` lane by lane.
pub(crate) fn mul(mut a: u128, b: u128) -> u128 {
    let mut product = 0;
    for i in 0..8 {
        product ^= a & spread((b >> i) & LSB);
        a = xtime(a);
    }
    product
}

/// Squares every lane.
///
/// Squaring is linear over GF(2): bit i of a lane contributes x^(2i), and the
/// four powers above x^7 are reduced ahead of time.
pub(crate) fn square(a: u128) -> u128 {
    let bit = |i: u32| (a >> i) & LSB;
    bit(0)
        ^ (bit(1) << 2)
        ^ (bit(2) << 4)
        ^ (bit(3) << 6)
        ^ (spread(bit(4)) & X8)
        ^ (spread(bit(5)) & X10)
        ^ (spread(bit(6)) & X12)
        ^ (spread(bit(7)) & X14)
}

/// Inverts every lane, with 0 mapped to 0, by raising it to the power 254.
pub(crate) fn invert(a: u128) -> u128 {
    let a2 = square(a);
    let a3 = mul(a2, a);
    let a12 = square(square(a3));
    let a15 = mul(a12, a3);
    let a240 = square(square(square(square(a15))));
    let a252 = mul(a240, a12);
    mul(a252, a2)
}

/// Rotates every lane left by `N` bits, for `N` from 1 to 7.
#[inline(always)]
pub(crate) fn rotate_lanes_left<const N: u32>(a: u128) -> u128 {
    ((a << N) & const { lanes(0xff << N) }) | ((a >> (8 - N)) & const { lanes(0xff >> (8 - N)) })
}
