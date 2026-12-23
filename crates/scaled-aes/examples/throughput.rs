//! Rough single-thread speed of each cipher on this machine.
//!
//!     cargo run --release --example throughput

use std::hint::black_box;
use std::time::Instant;

use scaled_aes::{Aes256, Aes512, Aes1024};

const BLOCKS: u32 = 50_000;
const SETUPS: u32 = 2_000;

macro_rules! measure {
    ($cipher:ident) => {{
        let key = [0x5a; $cipher::KEY_SIZE];

        let start = Instant::now();
        for _ in 0..SETUPS {
            black_box($cipher::new(black_box(&key)));
        }
        let setup = start.elapsed() / SETUPS;

        let cipher = $cipher::new(&key);
        let megabytes = f64::from(BLOCKS) * 16.0 / 1e6;
        let mut block = [0u8; 16];

        let start = Instant::now();
        for _ in 0..BLOCKS {
            cipher.encrypt_block(black_box(&mut block));
        }
        let encrypt = megabytes / start.elapsed().as_secs_f64();

        let start = Instant::now();
        for _ in 0..BLOCKS {
            cipher.decrypt_block(black_box(&mut block));
        }
        let decrypt = megabytes / start.elapsed().as_secs_f64();

        println!(
            "{:<8} encrypt {encrypt:6.2} MB/s   decrypt {decrypt:6.2} MB/s   key setup {setup:?}",
            stringify!($cipher)
        );
    }};
}

fn main() {
    measure!(Aes256);
    measure!(Aes512);
    measure!(Aes1024);
}
