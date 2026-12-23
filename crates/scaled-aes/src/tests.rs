//! Unit tests of the internals against straightforward byte-wise definitions,
//! FIPS 197, and the worked examples in `vectors/`.

extern crate std;

use std::{format, string::String, vec, vec::Vec};

use crate::{Aes512, gf, rounds, sbox, schedule};

/// The S-box of FIPS 197, Figure 7.
const SBOX: &str = "\
    637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0\
    b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275\
    09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf\
    d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2\
    cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb\
    e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08\
    ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e\
    e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16";

const EXAMPLE_512: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/aes-512/Example512.txt"
));
const EXAMPLE_1024: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/aes-1024/Example1024.txt"
));

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len() % 2 == 0, "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex digit"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn state(text: &str) -> u128 {
    u128::from_le_bytes(unhex(text).try_into().expect("16 bytes"))
}

fn state_hex(state: u128) -> String {
    hex(&state.to_le_bytes())
}

/// Sixteen consecutive byte values starting at `first`, one per lane.
fn run(first: u8) -> [u8; 16] {
    core::array::from_fn(|lane| first.wrapping_add(lane as u8))
}

fn round_keys(key: &[u8]) -> Vec<u128> {
    let mut round_keys = vec![0; key.len() / 4 + 7];
    schedule::expand_key(key, &mut round_keys);
    round_keys
}

fn schedule_word(round_keys: &[u128], index: usize) -> String {
    hex(&schedule::word(round_keys, index).to_le_bytes())
}

/// SplitMix64, for reproducible test inputs.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn state(&mut self) -> u128 {
        (u128::from(self.next()) << 64) | u128::from(self.next())
    }

    fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next() as u8).collect()
    }
}

// --- Byte-wise definitions to test against ----------------------------------

fn xtime(a: u8) -> u8 {
    (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 }
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

fn shift_rows(state: [u8; 16], inverse: bool) -> [u8; 16] {
    core::array::from_fn(|i| {
        let (row, column) = (i % 4, i / 4);
        let source = if inverse {
            (column + 4 - row) % 4
        } else {
            (column + row) % 4
        };
        state[row + 4 * source]
    })
}

fn mix_columns(state: [u8; 16], matrix_row: [u8; 4]) -> [u8; 16] {
    core::array::from_fn(|i| {
        let (row, column) = (i % 4, i / 4);
        (0..4).fold(0, |sum, k| {
            sum ^ mul(matrix_row[(k + 4 - row) % 4], state[4 * column + k])
        })
    })
}

// --- Lane helpers -------------------------------------------------------------

#[test]
fn xtime_matches_definition() {
    for first in (0..=255).step_by(16) {
        let input = run(first);
        let output = gf::xtime(u128::from_le_bytes(input)).to_le_bytes();
        assert_eq!(output, input.map(xtime));
    }
}

// --- Round transformations ----------------------------------------------------

/// The S-box from its definition in FIPS 197, section 5.1.1: the field
/// inverse, which is x^254 and maps 0 to 0, then the affine map.
fn sbox_definition(x: u8) -> u8 {
    let inverse = (0..254).fold(1, |power, _| mul(power, x));
    inverse
        ^ inverse.rotate_left(1)
        ^ inverse.rotate_left(2)
        ^ inverse.rotate_left(3)
        ^ inverse.rotate_left(4)
        ^ 0x63
}

#[test]
fn sbox_table_matches_the_definition() {
    let table = unhex(SBOX);
    for x in 0..=255u8 {
        assert_eq!(table[usize::from(x)], sbox_definition(x), "x = {x:#04x}");
    }
}

#[test]
fn sub_bytes_matches_the_table_for_every_byte_in_every_lane() {
    let table = unhex(SBOX);
    for first in (0..=255u8).step_by(16) {
        for shift in 0..16 {
            let input: [u8; 16] = core::array::from_fn(|lane| first + ((lane + shift) % 16) as u8);
            let output = sbox::sub_bytes(u128::from_le_bytes(input));
            assert_eq!(output.to_le_bytes(), input.map(|x| table[usize::from(x)]));
            assert_eq!(sbox::inv_sub_bytes(output).to_le_bytes(), input);
        }
    }
}

#[test]
fn shift_rows_matches_definition() {
    let mut random = Random(1);
    for _ in 0..200 {
        let input = random.state();
        let bytes = input.to_le_bytes();
        let shifted = rounds::shift_rows(input);
        assert_eq!(shifted.to_le_bytes(), shift_rows(bytes, false));
        assert_eq!(
            rounds::inv_shift_rows(input).to_le_bytes(),
            shift_rows(bytes, true)
        );
        assert_eq!(rounds::inv_shift_rows(shifted), input);
    }
}

#[test]
fn mix_columns_matches_definition() {
    let mut random = Random(2);
    for _ in 0..200 {
        let input = random.state();
        let bytes = input.to_le_bytes();
        let mixed = rounds::mix_columns(input);
        assert_eq!(mixed.to_le_bytes(), mix_columns(bytes, [2, 3, 1, 1]));
        assert_eq!(
            rounds::inv_mix_columns(input).to_le_bytes(),
            mix_columns(bytes, [14, 11, 13, 9])
        );
        assert_eq!(rounds::inv_mix_columns(mixed), input);
    }
}

#[test]
fn fips_197_appendix_c1_first_round() {
    let start = state("00102030405060708090a0b0c0d0e0f0");
    let s_box = sbox::sub_bytes(start);
    let s_row = rounds::shift_rows(s_box);
    let m_col = rounds::mix_columns(s_row);
    assert_eq!(state_hex(s_box), "63cab7040953d051cd60e0e7ba70e18c");
    assert_eq!(state_hex(s_row), "6353e08c0960e104cd70b751bacad0e7");
    assert_eq!(state_hex(m_col), "5f72641557f5bc92f7be3b291db9f91a");
}

// --- Key expansion ----------------------------------------------------------------

#[test]
fn key_expansion_matches_fips_197_appendix_a() {
    let cases: [(&str, &[(usize, &str)]); 3] = [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            &[(4, "a0fafe17"), (43, "b6630ca6")],
        ),
        (
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            &[(6, "fe0c91f7"), (51, "01002202")],
        ),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            &[(8, "9ba35411"), (12, "a8b09c1a"), (59, "706c631e")],
        ),
    ];
    for (key, words) in cases {
        let round_keys = round_keys(&unhex(key));
        for &(index, expected) in words {
            assert_eq!(schedule_word(&round_keys, index), expected, "w[{index}]");
        }
    }
}

#[test]
fn key_expansion_matches_the_words_worked_by_hand() {
    // Specification, appendix A.1.
    let key: Vec<u8> = (0..64).collect();
    let round_keys = round_keys(&key);
    assert_eq!(schedule_word(&round_keys, 16), "26b377e8");
    assert_eq!(schedule_word(&round_keys, 17), "22b671ef");
    assert_eq!(schedule_word(&round_keys, 20), "e7268ffa");
    assert_eq!(schedule_word(&round_keys, 24), "48bb7c3d");
}

#[test]
fn key_expansion_follows_the_rule() {
    let table = unhex(SBOX);
    let sub_word = |word: [u8; 4]| word.map(|x| table[usize::from(x)]);
    let mut random = Random(3);
    for nk in [16, 32] {
        let key = random.bytes(4 * nk);
        let round_keys = round_keys(&key);
        let w: Vec<[u8; 4]> = (0..4 * round_keys.len())
            .map(|i| schedule::word(&round_keys, i).to_le_bytes())
            .collect();
        assert_eq!(w.len(), 4 * (nk + 7));
        assert_eq!(w[..nk].concat(), key);
        let mut rcon = 1;
        for i in nk..w.len() {
            let previous = w[i - 1];
            let expected = if i % nk == 0 {
                let [a, b, c, d] = previous;
                let mut word = sub_word([b, c, d, a]);
                word[0] ^= rcon;
                rcon = xtime(rcon);
                word
            } else if i % 4 == 0 {
                sub_word(previous)
            } else {
                previous
            };
            let delta: [u8; 4] = core::array::from_fn(|k| w[i][k] ^ w[i - nk][k]);
            assert_eq!(delta, expected, "Nk = {nk}, w[{i}]");
        }
    }
}

// --- Worked examples ----------------------------------------------------------------

/// Checks every line of a worked example file against the internals.
fn check_example(text: &str) {
    let mut fields = std::collections::HashMap::new();
    let mut words = Vec::new();
    let mut steps: Vec<(usize, String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("w[") {
            let (index, value) = rest.split_once("] = ").expect("w[i] = value");
            assert_eq!(index.trim().parse::<usize>().expect("index"), words.len());
            words.push(String::from(value));
        } else if let Some(rest) = line.strip_prefix("round[") {
            let (round, rest) = rest.split_once("].").expect("round[r].label");
            let mut parts = rest.split_whitespace();
            let label = parts.next().expect("label");
            let value = parts.next().expect("value");
            steps.push((
                round.trim().parse().expect("round"),
                String::from(label),
                String::from(value),
            ));
        } else if let Some((name, value)) = line.split_once(" = ") {
            fields.insert(name, value);
        }
    }

    let key = unhex(fields["KEY"]);
    let round_keys = round_keys(&key);
    let nr = round_keys.len() - 1;

    let expected_words: Vec<String> = (0..4 * round_keys.len())
        .map(|i| schedule_word(&round_keys, i))
        .collect();
    assert_eq!(words, expected_words);

    let mut expected: Vec<(usize, String, String)> = Vec::new();
    let mut emit = |round: usize, label: &str, value: u128| {
        expected.push((round, String::from(label), state_hex(value)));
    };

    let mut s = state(fields["PLAINTEXT"]);
    emit(0, "input", s);
    emit(0, "k_sch", round_keys[0]);
    s ^= round_keys[0];
    for (round, &round_key) in round_keys.iter().enumerate().skip(1) {
        emit(round, "start", s);
        s = sbox::sub_bytes(s);
        emit(round, "s_box", s);
        s = rounds::shift_rows(s);
        emit(round, "s_row", s);
        if round != nr {
            s = rounds::mix_columns(s);
            emit(round, "m_col", s);
        }
        emit(round, "k_sch", round_key);
        s ^= round_key;
    }
    emit(nr, "output", s);
    assert_eq!(state_hex(s), fields["CIPHERTEXT"]);

    emit(0, "iinput", s);
    emit(0, "ik_sch", round_keys[nr]);
    s ^= round_keys[nr];
    for round in 1..=nr {
        emit(round, "istart", s);
        s = rounds::inv_shift_rows(s);
        emit(round, "is_row", s);
        s = sbox::inv_sub_bytes(s);
        emit(round, "is_box", s);
        emit(round, "ik_sch", round_keys[nr - round]);
        s ^= round_keys[nr - round];
        if round != nr {
            emit(round, "ik_add", s);
            s = rounds::inv_mix_columns(s);
        }
    }
    emit(nr, "ioutput", s);
    assert_eq!(state_hex(s), fields["PLAINTEXT"]);

    // The equivalent inverse cipher of FIPS 197, section 5.3.5: its round
    // keys are the round keys in reverse order, with InvMixColumns applied to
    // all but the first and the last.
    let inverse_key = |i: usize| {
        if i == 0 || i == nr {
            round_keys[nr - i]
        } else {
            rounds::inv_mix_columns(round_keys[nr - i])
        }
    };
    s = state(fields["CIPHERTEXT"]);
    emit(0, "iinput", s);
    emit(0, "ik_sch", inverse_key(0));
    s ^= inverse_key(0);
    for round in 1..=nr {
        emit(round, "istart", s);
        s = sbox::inv_sub_bytes(s);
        emit(round, "is_box", s);
        s = rounds::inv_shift_rows(s);
        emit(round, "is_row", s);
        if round != nr {
            s = rounds::inv_mix_columns(s);
            emit(round, "im_col", s);
        }
        emit(round, "ik_sch", inverse_key(round));
        s ^= inverse_key(round);
    }
    emit(nr, "ioutput", s);
    assert_eq!(state_hex(s), fields["PLAINTEXT"]);

    assert_eq!(steps.len(), expected.len());
    for (line, wanted) in steps.iter().zip(&expected) {
        assert_eq!(line, wanted);
    }
}

#[test]
fn aes_512_worked_example() {
    check_example(EXAMPLE_512);
}

#[test]
fn aes_1024_worked_example() {
    check_example(EXAMPLE_1024);
}

// --- Public types -----------------------------------------------------------------

#[test]
fn debug_output_has_no_key_material() {
    assert_eq!(format!("{:?}", Aes512::new(&[0x5a; 64])), "Aes512 { .. }");
}
