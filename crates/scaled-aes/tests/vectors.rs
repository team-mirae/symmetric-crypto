//! Every AES-512 and AES-1024 vector in `vectors/`, which the independent
//! Python reference generated, reproduced by this crate.

mod common;

use std::collections::HashMap;

use common::{Cipher, hex, monte_carlo_step, unhex};
use scaled_aes::{Aes512, Aes1024};

macro_rules! vector_file {
    ($path:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/",
            $path
        ))
    };
}

/// One COUNT entry of a response file.
struct Record {
    decrypt: bool,
    count: usize,
    fields: HashMap<String, Vec<u8>>,
}

impl Record {
    fn field(&self, name: &str) -> &[u8] {
        self.fields
            .get(name)
            .unwrap_or_else(|| panic!("COUNT = {}: no {name}", self.count))
    }
}

/// Parses the AESAVS response-file layout: `[ENCRYPT]` and `[DECRYPT]`
/// sections of blank-line-separated `NAME = value` records.
fn parse(text: &str) -> Vec<Record> {
    let mut records = Vec::new();
    let mut decrypt = false;
    let mut current: Option<Record> = None;
    for line in text.lines().map(str::trim) {
        if line.is_empty() {
            records.extend(current.take());
        } else if line.starts_with('#') {
            continue;
        } else if line.starts_with('[') {
            decrypt = match line {
                "[ENCRYPT]" => false,
                "[DECRYPT]" => true,
                other => panic!("unknown section {other}"),
            };
        } else {
            let (name, value) = line.split_once(" = ").expect("NAME = value");
            let record = current.get_or_insert_with(|| Record {
                decrypt,
                count: 0,
                fields: HashMap::new(),
            });
            if name == "COUNT" {
                record.count = value.parse().expect("count");
            } else {
                record.fields.insert(name.to_string(), unhex(value));
            }
        }
    }
    records.extend(current);
    records
}

/// Splits records into the encrypt and decrypt sections, checking that each
/// has `expected` entries numbered from zero.
fn sections(text: &str, expected: usize) -> [Vec<Record>; 2] {
    let (decrypt, encrypt): (Vec<_>, Vec<_>) = parse(text).into_iter().partition(|r| r.decrypt);
    for section in [&encrypt, &decrypt] {
        assert_eq!(section.len(), expected);
        for (index, record) in section.iter().enumerate() {
            assert_eq!(record.count, index);
        }
    }
    [encrypt, decrypt]
}

/// Known-answer files: every record must hold in the direction of its
/// section, and in the other direction too.
fn known_answers<C: Cipher>(text: &str, expected: usize) {
    for section in sections(text, expected) {
        for record in section {
            let cipher = C::with_key(record.field("KEY"));
            let plaintext = record.field("PLAINTEXT");
            let ciphertext = record.field("CIPHERTEXT");
            assert_eq!(
                hex(&cipher.ecb(plaintext, false)),
                hex(ciphertext),
                "encrypt, COUNT = {}",
                record.count
            );
            assert_eq!(
                hex(&cipher.ecb(ciphertext, true)),
                hex(plaintext),
                "decrypt, COUNT = {}",
                record.count
            );
        }
    }
}

/// Monte Carlo files: every checkpoint must follow from its key and input,
/// and every key and input from the checkpoint before.
fn monte_carlo<C: Cipher>(text: &str) {
    for (section, decrypt) in sections(text, 100).into_iter().zip([false, true]) {
        let (input, output) = if decrypt {
            ("CIPHERTEXT", "PLAINTEXT")
        } else {
            ("PLAINTEXT", "CIPHERTEXT")
        };
        let mut chained: Option<([u8; 16], Vec<u8>)> = None;
        for record in section {
            let key = record.field("KEY");
            let start = record.field(input);
            if let Some((previous_output, next_key)) = &chained {
                assert_eq!(hex(key), hex(next_key), "key, COUNT = {}", record.count);
                assert_eq!(
                    hex(start),
                    hex(previous_output),
                    "input, COUNT = {}",
                    record.count
                );
            }
            let (result, next_key) = monte_carlo_step::<C>(key, start, decrypt, 1000);
            assert_eq!(
                hex(&result),
                hex(record.field(output)),
                "output, COUNT = {}",
                record.count
            );
            chained = Some((result, next_key));
        }
    }
}

/// Worked example files: the headline key, plaintext and ciphertext. The
/// unit tests check the round-by-round values.
fn example<C: Cipher>(text: &str) {
    let fields: HashMap<&str, &str> = text
        .lines()
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once(" = "))
        .collect();
    let key = unhex(fields["KEY"]);
    assert_eq!(key, (0..C::KEY_SIZE).map(|i| i as u8).collect::<Vec<_>>());
    let cipher = C::with_key(&key);
    let plaintext = unhex(fields["PLAINTEXT"]);
    let ciphertext = unhex(fields["CIPHERTEXT"]);
    assert_eq!(hex(&cipher.ecb(&plaintext, false)), hex(&ciphertext));
    assert_eq!(hex(&cipher.ecb(&ciphertext, true)), hex(&plaintext));
}

#[test]
fn aes_512_variable_key() {
    known_answers::<Aes512>(vector_file!("aes-512/ECBVarKey512.rsp"), 512);
}

#[test]
fn aes_512_variable_text() {
    known_answers::<Aes512>(vector_file!("aes-512/ECBVarTxt512.rsp"), 128);
}

#[test]
fn aes_512_multiblock() {
    known_answers::<Aes512>(vector_file!("aes-512/ECBMMT512.rsp"), 10);
}

#[test]
fn aes_512_monte_carlo() {
    monte_carlo::<Aes512>(vector_file!("aes-512/ECBMCT512.rsp"));
}

#[test]
fn aes_512_example() {
    example::<Aes512>(vector_file!("aes-512/Example512.txt"));
}

#[test]
fn aes_1024_variable_key() {
    known_answers::<Aes1024>(vector_file!("aes-1024/ECBVarKey1024.rsp"), 1024);
}

#[test]
fn aes_1024_variable_text() {
    known_answers::<Aes1024>(vector_file!("aes-1024/ECBVarTxt1024.rsp"), 128);
}

#[test]
fn aes_1024_multiblock() {
    known_answers::<Aes1024>(vector_file!("aes-1024/ECBMMT1024.rsp"), 10);
}

#[test]
fn aes_1024_monte_carlo() {
    monte_carlo::<Aes1024>(vector_file!("aes-1024/ECBMCT1024.rsp"));
}

#[test]
fn aes_1024_example() {
    example::<Aes1024>(vector_file!("aes-1024/Example1024.txt"));
}
