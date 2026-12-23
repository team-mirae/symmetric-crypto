//! Rough single-thread speed of each cipher on this machine.
//!
//!     cargo run --release --example throughput
//!
//! Each figure is the best of several runs, which filters out most of the
//! noise from other activity on the machine.

use std::hint::black_box;
use std::time::{Duration, Instant};

use scaled_aes::{Aes256, Aes512, Aes1024};

const RUNS: usize = 7;
const BLOCKS: u32 = 20_000;
const SETUPS: u32 = 2_000;

/// The shortest time `work` takes over several runs.
fn best(mut work: impl FnMut()) -> Duration {
    (0..RUNS)
        .map(|_| {
            let start = Instant::now();
            work();
            start.elapsed()
        })
        .min()
        .expect("at least one run")
}

macro_rules! measure {
    ($cipher:ident) => {{
        let key = [0x5a; $cipher::KEY_SIZE];
        let cipher = $cipher::new(&key);
        let megabytes = f64::from(BLOCKS) * 16.0 / 1e6;
        let mut block = [0u8; 16];

        let encrypt = best(|| {
            for _ in 0..BLOCKS {
                cipher.encrypt_block(black_box(&mut block));
            }
        });
        let decrypt = best(|| {
            for _ in 0..BLOCKS {
                cipher.decrypt_block(black_box(&mut block));
            }
        });
        let setup = best(|| {
            for _ in 0..SETUPS {
                black_box($cipher::new(black_box(&key)));
            }
        }) / SETUPS;

        println!(
            "{:<8} encrypt {:6.1} MB/s   decrypt {:6.1} MB/s   key setup {setup:?}",
            stringify!($cipher),
            megabytes / encrypt.as_secs_f64(),
            megabytes / decrypt.as_secs_f64(),
        );
    }};
}

fn main() {
    measure!(Aes256);
    measure!(Aes512);
    measure!(Aes1024);
}
