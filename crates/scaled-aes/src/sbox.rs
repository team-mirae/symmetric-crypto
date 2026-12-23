//! SubBytes and InvSubBytes as a Boolean circuit.
//!
//! The S-box is evaluated with the 115-gate circuit of Boyar and Peralta (32
//! AND gates, 83 XOR and XNOR gates) instead of a table lookup, so neither the
//! instructions executed nor the memory touched depend on the data. Each
//! signal of the circuit is one machine word holding the same bit of all
//! sixteen bytes of the state, so the bytes pass through the circuit together.
//!
//! The circuit is from J. Boyar and R. Peralta, "A New Combinational Logic
//! Minimization Technique with Applications to Cryptology", SEA 2010 (also
//! ePrint 2009/191). Signal names follow the paper: `x0` is the most
//! significant bit of a byte and `s0` the most significant bit of its image.
//! The unit tests check the result against the FIPS 197 table and against the
//! definition of the S-box, for every byte value in every lane.

use crate::gf::lanes;

/// The low bit of each of the eight bytes of a `u64`.
const LOW_BITS: u64 = 0x0101_0101_0101_0101;

/// Gathers the state into eight words, one for each bit of a byte, most
/// significant bit first.
///
/// Word i holds bit 7 - i of all sixteen bytes: the bytes of the low half of
/// the state at bit positions 8n, those of the high half at 8n + 1. The other
/// bit positions are unused and may come to hold anything.
#[inline(always)]
fn gather(state: u128) -> [u64; 8] {
    let low = state as u64;
    let high = (state >> 64) as u64;
    core::array::from_fn(|i| {
        let bit = 7 - i as u32;
        ((low >> bit) & LOW_BITS) | (((high >> bit) & LOW_BITS) << 1)
    })
}

/// Rebuilds the state from eight words laid out as by `gather`.
#[inline(always)]
fn scatter(words: [u64; 8]) -> u128 {
    let mut low = 0;
    let mut high = 0;
    for (i, word) in words.into_iter().enumerate() {
        let bit = 7 - i as u32;
        low |= (word & LOW_BITS) << bit;
        high |= ((word >> 1) & LOW_BITS) << bit;
    }
    u128::from(low) | (u128::from(high) << 64)
}

/// SubBytes: the S-box applied to every byte.
pub(crate) fn sub_bytes(state: u128) -> u128 {
    // The four XNOR gates of the paper complement output bits 6, 5, 1 and 0,
    // which is the constant 0x63 of the S-box. It is added here instead.
    scatter(circuit(gather(state))) ^ const { lanes(0x63) }
}

/// The linear part of the inverse of the affine map that ends the S-box: bit
/// i of the result is the XOR of bits i + 2, i + 5 and i + 7 of the input,
/// with the indices taken modulo 8.
#[inline(always)]
fn inv_affine_linear(words: [u64; 8]) -> [u64; 8] {
    // Bit i of a byte is word 7 - i.
    core::array::from_fn(|word| {
        let i = 7 - word;
        words[7 - (i + 2) % 8] ^ words[7 - (i + 5) % 8] ^ words[7 - (i + 7) % 8]
    })
}

/// InvSubBytes: the inverse S-box applied to every byte.
///
/// The S-box is S(x) = L(inv(x)) ^ 63, with inv the field inverse and L the
/// linear part of the affine map; the circuit computes C(x) = L(inv(x)). As
/// inv is its own inverse, inv(z) = L^-1(C(z)). So, with L^-1(63) = 05,
/// S^-1(y) = inv(L^-1(y ^ 63)) = L^-1(C(L^-1(y) ^ 05)): the same circuit
/// between two linear maps.
pub(crate) fn inv_sub_bytes(state: u128) -> u128 {
    let mut words = inv_affine_linear(gather(state));
    // The constant 05 complements bits 2 and 0, which are words 5 and 7.
    words[5] = !words[5];
    words[7] = !words[7];
    scatter(inv_affine_linear(circuit(words)))
}

/// The circuit without its XNOR complements. `x[0]` is the most significant
/// input bit and the first element of the result the most significant output
/// bit; every bit position of the words is an independent instance.
#[inline(always)]
fn circuit([x0, x1, x2, x3, x4, x5, x6, x7]: [u64; 8]) -> [u64; 8] {
    // Top linear transformation.
    let y14 = x3 ^ x5;
    let y13 = x0 ^ x6;
    let y9 = x0 ^ x3;
    let y8 = x0 ^ x5;
    let t0 = x1 ^ x2;
    let y1 = t0 ^ x7;
    let y4 = y1 ^ x3;
    let y12 = y13 ^ y14;
    let y2 = y1 ^ x0;
    let y5 = y1 ^ x6;
    let y3 = y5 ^ y8;
    let t1 = x4 ^ y12;
    let y15 = t1 ^ x5;
    let y20 = t1 ^ x1;
    let y6 = y15 ^ x7;
    let y10 = y15 ^ t0;
    let y11 = y20 ^ y9;
    let y7 = x7 ^ y11;
    let y17 = y10 ^ y11;
    let y19 = y10 ^ y8;
    let y16 = t0 ^ y11;
    let y21 = y13 ^ y16;
    let y18 = x0 ^ y16;

    // Shared nonlinear part.
    let t2 = y12 & y15;
    let t3 = y3 & y6;
    let t4 = t3 ^ t2;
    let t5 = y4 & x7;
    let t6 = t5 ^ t2;
    let t7 = y13 & y16;
    let t8 = y5 & y1;
    let t9 = t8 ^ t7;
    let t10 = y2 & y7;
    let t11 = t10 ^ t7;
    let t12 = y9 & y11;
    let t13 = y14 & y17;
    let t14 = t13 ^ t12;
    let t15 = y8 & y10;
    let t16 = t15 ^ t12;
    let t17 = t4 ^ t14;
    let t18 = t6 ^ t16;
    let t19 = t9 ^ t14;
    let t20 = t11 ^ t16;
    let t21 = t17 ^ y20;
    let t22 = t18 ^ y19;
    let t23 = t19 ^ y21;
    let t24 = t20 ^ y18;

    let t25 = t21 ^ t22;
    let t26 = t21 & t23;
    let t27 = t24 ^ t26;
    let t28 = t25 & t27;
    let t29 = t28 ^ t22;
    let t30 = t23 ^ t24;
    let t31 = t22 ^ t26;
    let t32 = t31 & t30;
    let t33 = t32 ^ t24;
    let t34 = t23 ^ t33;
    let t35 = t27 ^ t33;
    let t36 = t24 & t35;
    let t37 = t36 ^ t34;
    let t38 = t27 ^ t36;
    let t39 = t29 & t38;
    let t40 = t25 ^ t39;

    let t41 = t40 ^ t37;
    let t42 = t29 ^ t33;
    let t43 = t29 ^ t40;
    let t44 = t33 ^ t37;
    let t45 = t42 ^ t41;
    let z0 = t44 & y15;
    let z1 = t37 & y6;
    let z2 = t33 & x7;
    let z3 = t43 & y16;
    let z4 = t40 & y1;
    let z5 = t29 & y7;
    let z6 = t42 & y11;
    let z7 = t45 & y17;
    let z8 = t41 & y10;
    let z9 = t44 & y12;
    let z10 = t37 & y3;
    let z11 = t33 & y4;
    let z12 = t43 & y13;
    let z13 = t40 & y5;
    let z14 = t29 & y2;
    let z15 = t42 & y9;
    let z16 = t45 & y14;
    let z17 = t41 & y8;

    // Bottom linear transformation.
    let t46 = z15 ^ z16;
    let t47 = z10 ^ z11;
    let t48 = z5 ^ z13;
    let t49 = z9 ^ z10;
    let t50 = z2 ^ z12;
    let t51 = z2 ^ z5;
    let t52 = z7 ^ z8;
    let t53 = z0 ^ z3;
    let t54 = z6 ^ z7;
    let t55 = z16 ^ z17;
    let t56 = z12 ^ t48;
    let t57 = t50 ^ t53;
    let t58 = z4 ^ t46;
    let t59 = z3 ^ t54;
    let t60 = t46 ^ t57;
    let t61 = z14 ^ t57;
    let t62 = t52 ^ t58;
    let t63 = t49 ^ t58;
    let t64 = z4 ^ t59;
    let t65 = t61 ^ t62;
    let t66 = z1 ^ t63;
    let s0 = t59 ^ t63;
    let s6 = t56 ^ t62;
    let s7 = t48 ^ t60;
    let t67 = t64 ^ t65;
    let s3 = t53 ^ t66;
    let s4 = t51 ^ t66;
    let s5 = t47 ^ t65;
    let s1 = t64 ^ s3;
    let s2 = t55 ^ t67;

    [s0, s1, s2, s3, s4, s5, s6, s7]
}
