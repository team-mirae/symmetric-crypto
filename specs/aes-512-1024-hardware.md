# AES-512 and AES-1024 on hardware

Implementation specification, version 1. Companion to [aes-512-1024.md](aes-512-1024.md).

## 1. Purpose

The code in this repository is portable on purpose: nothing in it is specific to a processor. This document specifies what a developer needs in order to adapt the ciphers to particular hardware: AES round instructions, other word sizes, and devices with very little memory.

It defines no cipher behaviour. The ciphers are defined in [aes-512-1024.md](aes-512-1024.md), and an implementation is correct exactly when it reproduces the vectors in `vectors/`. Section 13 says how to check that, and section 14 says which parts of this document have themselves been checked, and on what.

## 2. Which hardware can run these ciphers

The round function is that of AES, on the same 128-bit block. Hardware that performs **one AES round at a time** therefore runs AES-512 and AES-1024 directly: only the number of rounds and the key expansion differ, and both are under the control of software.

| Architecture | Extension | Rounds | Help with key expansion |
|---|---|---|---|
| x86, x86-64 | AES-NI | `AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST` | `AESKEYGENASSIST`, `AESIMC` |
| x86-64 | VAES, with AVX2 or AVX-512 | the same, on 2 or 4 blocks per register | |
| AArch64, AArch32 | Armv8 Cryptographic Extension (FEAT_AES) | `AESE`, `AESMC`, `AESD`, `AESIMC` | `AESE` used as an S-box |
| RISC-V, RV64 | Zkne, Zknd | `aes64es`, `aes64esm`, `aes64ds`, `aes64dsm` | `aes64ks1i`, `aes64ks2`, `aes64im` |
| RISC-V, RV32 | Zkne, Zknd | `aes32esi`, `aes32esmi`, `aes32dsi`, `aes32dsmi` | `aes32esi` used as an S-box |
| RISC-V, vector | Zvkned | `vaesz`, `vaesem`, `vaesef`, `vaesdm`, `vaesdf` | `vaeskf2` |
| Power | ISA 2.07 and later | `vcipher`, `vcipherlast`, `vncipher`, `vncipherlast` | `vsbox` |

Hardware that performs **a whole AES encryption** from a 128-, 192- or 256-bit key cannot be used. Its round count and key expansion are fixed inside it. This covers most microcontroller AES peripherals, the AES commands of smart cards and security modules, and processors that offer AES only as a complete cipher function. On such devices, use portable software (section 11).

## 3. Conventions

**Layout.** A 128-bit register holds a state or a round key with the 16 bytes in memory order: byte i of the register is byte i of the block. Word k of a round key is bytes 4k to 4k + 3. Round key r, written `rk[r]`, is the words `w[4r]` to `w[4r + 3]` of the key schedule, which are bytes 16r to 16r + 15 of the expanded key. AES-NI, the Arm extension and the RISC-V extensions are defined on this layout when a register is loaded with an ordinary unaligned load on a little-endian machine, so no byte swapping is needed there. For Power, and on any big-endian configuration, check the definition of each instruction.

**Notation.** SB, SR and MC are SubBytes, ShiftRows and MixColumns; ISB, ISR and IMC are their inverses. SB commutes with SR, and ISB with ISR. Nr is the number of rounds. The letter q stands for Nk / 4, the number of round keys that the key itself fills:

| | Nr | q | Round keys | Expanded key |
|---|---|---|---|---|
| AES-512 | 22 | 4 | 23 | 368 bytes |
| AES-1024 | 38 | 8 | 39 | 624 bytes |

**Round shapes.** Hardware offers a round in one of a few shapes, which differ in where the round key is added. The rest of this document is written in terms of these shapes; section 7 maps each instruction set onto them.

| Shape | Definition | Found in |
|---|---|---|
| Key-last encryption | `ENC(s, k) = MC(SR(SB(s))) xor k` and `ENCLAST(s, k) = SR(SB(s)) xor k` | AES-NI, RISC-V vector |
| Key-first encryption | `E(s, k) = SR(SB(s xor k))` and `M(s) = MC(s)` | Arm |
| Keyless encryption | `R(s) = MC(SR(SB(s)))` and `RLAST(s) = SR(SB(s))` | RISC-V scalar |
| Key-last decryption | `DEC(s, k) = IMC(ISR(ISB(s))) xor k` and `DECLAST(s, k) = ISR(ISB(s)) xor k` | AES-NI |
| Key-first decryption | `D(s, k) = ISB(ISR(s xor k))` and `IM(s) = IMC(s)` | Arm |
| Keyless decryption | `RD(s) = IMC(ISR(ISB(s)))` and `RDLAST(s) = ISR(ISB(s))` | RISC-V scalar |
| Straight decryption | `DS(s, k) = IMC(ISR(ISB(s)) xor k)` and `DSLAST(s, k) = ISR(ISB(s)) xor k` | RISC-V vector |

## 4. Key expansion by round key

The word-by-word routine of the cipher specification works everywhere. With 128-bit registers it is simpler to produce one round key at a time:

```
rk[0 .. q - 1] = the key, 16 bytes each
for r = q to Nr:
    last = word 3 of rk[r - 1]
    if r mod q = 0:
        t = SubWord(RotWord(last)) xor Rcon[r / q]
    else:
        t = SubWord(last)
    old = rk[r - q]
    rk[r] = old xor (old << 32) xor (old << 64) xor (old << 96) xor [t, t, t, t]
```

Here `<<` moves the words of the register to higher positions and fills with zeros (a shift by 4, 8 and 12 bytes), and `[t, t, t, t]` is the word t in all four positions. Word by word, the last line is `w0 = old0 xor t`, `w1 = old1 xor w0`, `w2 = old2 xor w1`, `w3 = old3 xor w2`.

The first branch is taken at r = 4, 8, 12, 16, 20 for AES-512, with `Rcon[1]` to `Rcon[5]` (first bytes 01, 02, 04, 08, 10), and at r = 8, 16, 24, 32 for AES-1024, with `Rcon[1]` to `Rcon[4]`. Every other r takes the second branch. In all, 19 round keys are computed for AES-512 and 31 for AES-1024, each with one SubWord.

**SubWord on hardware.** RotWord and SubWord commute, so only an S-box on four bytes is needed. There are two ways to get one:

- Any last-round primitive applied to a state whose four columns are all the word v. ShiftRows leaves such a state unchanged, so word 0 of `SR(SB([v, v, v, v]))` is SubWord(v). With key-first hardware this is `E([v, v, v, v], 0)`; with key-last hardware, `ENCLAST([v, v, v, v], 0)`.
- A dedicated instruction where there is one (section 7).

Never use a lookup table for this on a processor with a data cache: the key expansion handles the key itself.

**Check values.** The worked examples list every word. For the AES-512 example (key `00 01 02 ... 3f`), `rk[4] = 26b377e822b671ef2abf7be426b275eb`, which takes the first branch, and `rk[5] = e7268ffaf33399edeb2a83f6f7379de9`, which takes the second.

## 5. Encryption

Key-last rounds:

```
s = in xor rk[0]
for r = 1 to Nr - 1:
    s = ENC(s, rk[r])
out = ENCLAST(s, rk[Nr])
```

Key-first rounds:

```
s = in
for r = 0 to Nr - 2:
    s = M(E(s, rk[r]))
s = E(s, rk[Nr - 1])
out = s xor rk[Nr]
```

Keyless rounds:

```
s = in xor rk[0]
for r = 1 to Nr - 1:
    s = R(s) xor rk[r]
out = RLAST(s) xor rk[Nr]
```

## 6. Decryption

Counter-based modes such as CTR and GCM use the cipher in the encryption direction only. An implementation that serves only those needs nothing from this section.

Hardware decryption rounds, except the straight shape, follow the equivalent inverse cipher of FIPS 197, section 5.3.5. It uses the round keys in reverse order, with InvMixColumns applied to all but the first and last:

```
dk[0]  = rk[Nr]
dk[i]  = IMC(rk[Nr - i])      for i = 1 to Nr - 1
dk[Nr] = rk[0]
```

Key-last rounds:

```
s = in xor dk[0]
for i = 1 to Nr - 1:
    s = DEC(s, dk[i])
out = DECLAST(s, dk[Nr])
```

Key-first rounds:

```
s = in
for i = 0 to Nr - 2:
    s = IM(D(s, dk[i]))
s = D(s, dk[Nr - 1])
out = s xor dk[Nr]
```

Keyless rounds:

```
s = in xor dk[0]
for i = 1 to Nr - 1:
    s = RD(s) xor dk[i]
out = RDLAST(s) xor dk[Nr]
```

Straight rounds use the encryption round keys as they are, and need no `dk`:

```
s = in xor rk[Nr]
for r = Nr - 1 down to 1:
    s = DS(s, rk[r])
out = DSLAST(s, rk[0])
```

Keeping both `rk` and `dk` doubles the key material held in memory, to 736 bytes for AES-512 and 1248 for AES-1024. `dk` is as secret as `rk`.

**Check values.** The `[EQUIVALENT INVERSE CIPHER]` section of each worked example lists `dk` as its `ik_sch` lines, with every round value. For the AES-512 example `dk[1] = 6d2b20e7034d1868eea6945c74a2d2c3`, and for the AES-1024 example `dk[1] = 856b2ed55f8148fb0dbb2711e594cc72`.

## 7. Instruction sets

### 7.1 x86 and x86-64: AES-NI

The shapes are key-last in both directions.

| Primitive | Instruction |
|---|---|
| `ENC`, `ENCLAST` | `AESENC`, `AESENCLAST` |
| `DEC`, `DECLAST` | `AESDEC`, `AESDECLAST` |
| `IMC`, for `dk` | `AESIMC` |

For key expansion, `AESKEYGENASSIST` with `rk[r - 1]` as its source and the immediate c returns, in word 3, `SubWord(RotWord(last)) xor c` and, in word 2, `SubWord(last)`. So:

- when r mod q = 0, use the immediate `Rcon[r / q]` (its first byte) and take word 3;
- otherwise use the immediate 0 and take word 2.

Copy the chosen word to all four positions with `PSHUFD` (selector `0xFF` for word 3, `0xAA` for word 2), and form the shifted copies of `old` with `PSLLDQ` by 4, 8 and 12 bytes. This is the familiar AES-256 key expansion with `old` taken q round keys back instead of two.

With VAES the round instructions act on each 128-bit lane of a 256- or 512-bit register, so one instruction advances 2 or 4 blocks. Put the same round key in every lane.

### 7.2 Arm: Armv8 Cryptographic Extension

The shapes are key-first in both directions.

| Primitive | Instruction |
|---|---|
| `E`, `M` | `AESE`, `AESMC` |
| `D`, `IM` | `AESD`, `AESIMC` |
| `IMC`, for `dk` | `AESIMC` |

There is no key expansion instruction. Take SubWord from `AESE` with a zero key on a register holding `last` in all four words, and read word 0 of the result. RotWord and the round constant are ordinary integer operations on that word.

Keep each `AESE` next to its `AESMC`, and each `AESD` next to its `AESIMC`, on the same register. Many cores execute such a pair as one operation.

### 7.3 RISC-V, RV64: Zkne and Zknd

The shapes are keyless, and each instruction produces half of the state. Hold the state in two registers: `lo` is bytes 0 to 7 and `hi` is bytes 8 to 15, each loaded little-endian. A round is two instructions with the operands exchanged:

```
lo' = aes64esm(lo, hi)        hi' = aes64esm(hi, lo)        # R
lo' = aes64es(lo, hi)         hi' = aes64es(hi, lo)         # RLAST
lo' = aes64dsm(lo, hi)        hi' = aes64dsm(hi, lo)        # RD
lo' = aes64ds(lo, hi)         hi' = aes64ds(hi, lo)         # RDLAST
```

Round keys are added with ordinary XOR instructions. For `dk`, apply `aes64im` to each half of a round key.

One round key of the key expansion takes three instructions:

```
t  = aes64ks1i(hi half of rk[r - 1], rnum)
lo = aes64ks2(t, lo half of rk[r - q])
hi = aes64ks2(lo, hi half of rk[r - q])
```

with `rnum = r / q - 1` when r mod q = 0, which selects RotWord and the round constant, and `rnum = 0xA` otherwise, which selects SubWord alone.

### 7.4 RISC-V, RV32: Zkne and Zknd

Each instruction handles one byte: it takes byte `bs` of a source word through the S-box, expands it to its MixColumns contribution, rotates that into place and XORs it into the destination. A round is sixteen instructions and absorbs ShiftRows in the choice of source words. With the state in four little-endian column words `c0` to `c3`, and the round key words `k0` to `k3`, the next columns `n0` to `n3` are:

```
for j = 0 to 3:
    nj = kj
    for b = 0 to 3:
        nj = aes32esmi(nj, c[(j + b) mod 4], b)
```

The last round uses `aes32esi` in the same pattern. Decryption uses `aes32dsmi` and `aes32dsi` with the keys `dk` and the source column `c[(j - b) mod 4]`. SubWord for the key expansion is four `aes32esi` instructions on a zero destination, one for each byte.

### 7.5 RISC-V, vector: Zvkned

Encryption is key-last and decryption is straight, so no `dk` is needed.

| Primitive | Instruction |
|---|---|
| adding `rk[0]` or `rk[Nr]` before the rounds | `vaesz.vs` |
| `ENC`, `ENCLAST` | `vaesem`, `vaesef` |
| `DS`, `DSLAST` | `vaesdm`, `vaesdf` |

`vaeskf2.vi` computes a whole round key. It is defined for AES-256, where its two inputs are the round key before last and the last one. Here, pass `rk[r - q]` in the destination register and `rk[r - 1]` as the source: an odd round-number operand, such as 3, selects SubWord alone, and the even operand `2 * (r / q)` selects RotWord with `Rcon[r / q]`. `vaeskf1` is specific to AES-128 and has no use here.

### 7.6 Power

The Power instructions also perform single rounds. They are not profiled here. Establish from the Power ISA where each instruction adds the round key, and how the bytes of a block are ordered in a vector register, before mapping them onto the shapes of section 3.

## 8. Detecting the instructions

| Architecture | Indication |
|---|---|
| x86 | CPUID leaf 1, ECX bit 25 for AES-NI. VAES is CPUID leaf 7, subleaf 0, ECX bit 9, and also needs AVX2 or AVX-512F with operating-system support for the wider registers. |
| AArch64 | Field AES of `ID_AA64ISAR0_EL1`, bits 7 to 4, not zero. User programs ask the operating system: `HWCAP_AES` in `AT_HWCAP` on Linux, `hw.optional.arm.FEAT_AES` through `sysctl` on macOS, `PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE` on Windows. |
| RISC-V | The ISA string of the platform; on Linux, the `riscv_hwprobe` system call reports Zkne, Zknd and Zvkned. |

Choose the path once, at start-up or key setup, never according to secret data. Keep the portable implementation as the fallback. Before first use, run a known-answer test on the chosen path (section 13): a path selected at run time is a path that the build machine's tests may never have executed.

In Rust, `is_x86_feature_detected!("aes")` and `is_aarch64_feature_detected!("aes")` do the detection where the standard library is available, and the intrinsics live in `core::arch`. Calling code compiled for a feature that the processor may lack is `unsafe`, so such a path cannot live in a crate that forbids `unsafe`, as the one in this repository does.

## 9. Several blocks at once

An AES round instruction takes a few cycles to finish, but a processor can start another one every cycle or faster. Encrypting one block at a time leaves that capacity idle. Where blocks are independent, carry 4 to 8 of them side by side, applying each round to all of them before moving to the next round.

Blocks are independent in ECB, CTR and the modes built on CTR such as GCM, in CBC decryption, and in XTS. They are not in CBC encryption or in CMAC, where each block needs the result of the one before.

Cost scales with the number of rounds. On the same hardware and with the same code structure, expect AES-512 to take about 22/14 of the time of AES-256 for each block, and AES-1024 about 38/14.

## 10. Timing and key handling

The round instructions are designed to run in time that does not depend on their operands, and they involve no table lookups. Two qualifications:

- Recent processors make this a guarantee only in a data-independent timing mode: DIT on Arm (`PSTATE.DIT`, which a user program can set) and DOITM on Intel (set by the operating system). Enable it where it exists.
- Power analysis, electromagnetic emission and fault injection are outside what an instruction set addresses. A device exposed to an attacker with physical access needs countermeasures of its own.

Round keys pass through vector registers. After use, clear the registers that held them, as well as any copies in memory; `rk` and `dk` alike. The operating system saves vector registers when it switches tasks, which a program cannot control.

## 11. Portable software on other word sizes

The Rust crate evaluates the S-box as a Boolean circuit of 115 gates (see `crates/scaled-aes/src/sbox.rs` for the circuit and its source). The circuit is bit-sliced: each of its signals is a machine word, and bit position p of the eight input words together forms one byte. A word of W bits therefore carries W S-boxes through one pass of the circuit, at the cost of 115 word operations however many of them are used.

How the 16 bytes of a block are placed in the words is a free choice, and the right one depends on the processor:

- **64-bit words, one block, as in the crate.** Byte n of the low half of the state sits at bit position 8n and byte n of the high half at 8n + 1. Gathering and scattering are then a shift and a mask for each bit. Only 16 of the 64 positions are used.
- **32-bit processors.** The crate's layout works unchanged, each word operation costing two instructions. To use single instructions, put the byte of row m and column c at bit position 8m + c of a 32-bit word.
- **More blocks in one pass.** A 64-bit word has room for four blocks: the eight half-states at positions 8n + k for k = 0 to 7. Registers of 128, 256 or 512 bits hold proportionally more. The cost of the circuit is then shared, but gathering and scattering are still paid for every block and every round.
- **State kept bit-sliced.** To remove that cost, keep the state as eight words throughout, and express the other steps on words. ShiftRows becomes a fixed permutation of bit positions, the same in all eight words. For MixColumns, write `rot1(x)` for the word x with every bit moved from row m + 1 to row m of its column (rows taken modulo 4), and `rot2` for two such steps. With `a[i]` the word for bit i of the state and `u[i] = a[i] xor rot1(a[i])`, the output words are `x[i] xor rot1(a[i]) xor rot2(u[i])`, where x is u multiplied by the polynomial x: `x[0] = u[7]`, `x[1] = u[0] xor u[7]`, `x[2] = u[1]`, `x[3] = u[2] xor u[7]`, `x[4] = u[3] xor u[7]`, `x[5] = u[4]`, `x[6] = u[5]`, `x[7] = u[6]`.
- **8-bit and 16-bit processors.** The circuit still costs 115 operations for each pass, and a pass carries as many S-boxes as the word has bits: two passes for a block with 8-bit words.

A table of 256 bytes is the smallest and fastest S-box, and it is safe only where the time of a memory access cannot depend on its address: no data cache and no paging. Anywhere else, use the circuit.

## 12. Round keys on the fly

A cipher normally keeps its expanded key: 368 bytes for AES-512 and 624 for AES-1024. Where that is too much, keep only q round keys, which is as many bytes as the key, and compute each round key at the moment it is used.

**Encryption** runs the recurrence of section 4 forwards. Start with `rk[0 .. q - 1]`, the key. Each time round r needs `rk[r]` with r >= q, compute it from `rk[r - q]` and `rk[r - 1]`, both of which are among the q most recent round keys, and drop `rk[r - q]`.

**Decryption** runs it backwards from the last q round keys, `rk[Nr - q + 1 .. Nr]`. These are found by one forward expansion and can be stored in place of the key. From any q consecutive round keys ending at `rk[r]`, the one before them is:

```
t = as in section 4, from word 3 of rk[r - 1] and the position r
new = rk[r]
rk[r - q] = [new0 xor t, new1 xor new0, new2 xor new1, new3 xor new2]
```

Decryption then uses the round keys in the order `rk[Nr]`, `rk[Nr - 1]`, ..., `rk[0]`, either with straight rounds or by applying IMC to each as it is produced.

The price is one more S-box evaluation for every round key and every block: 19 for AES-512 and 31 for AES-1024. With the bit-sliced circuit that roughly doubles the work for each block. With hardware rounds it adds about one round instruction to every round.

## 13. Verifying an implementation

Work through these in order. Each step narrows down where a fault is.

1. **Key expansion.** Compare every `rk[r]` with the `w[i]` lines of `vectors/aes-512/Example512.txt` and `vectors/aes-1024/Example1024.txt`.
2. **Encryption, round by round**, against the `[CIPHER]` section. With key-last rounds, the state after `ENC(s, rk[r])` is the line `round[r + 1].start`. With key-first rounds, the state after `M(E(s, rk[r]))` is the line `round[r + 1].m_col`.
3. **Decryption, round by round**, against the `[EQUIVALENT INVERSE CIPHER]` section, whose `ik_sch` lines are `dk`. With key-last rounds, the state after `DEC(s, dk[i])` is `round[i + 1].istart`. With key-first rounds, the state after `IM(D(s, dk[i]))` is `round[i + 1].im_col`. Straight rounds follow the `[INVERSE CIPHER]` section instead.
4. **Every response file** in `vectors/`, in both directions. The Monte Carlo files alone run 100 keys and 100,000 blocks in each direction.
5. **Comparison with a portable implementation** on random keys and blocks. For code that handles several blocks at once, cover every count from zero to at least twice the batch size, so that every tail is exercised.
6. **Every path the code can select.** Force each one in turn; do not rely on what the test machine happens to choose.
7. **At run time**, a known-answer test on the selected path before first use, for example the two vectors of the cipher specification, appendix A.2, in both directions.

## 14. What has been checked

The repository carries no processor-specific code, so the procedures in this document are not exercised by its test suite. They were checked once, by programs that are not part of the repository, as follows.

| Subject | How it was checked |
|---|---|
| Sections 4, 5, 6 and 12 in every shape, and the correspondences of section 13 | Run on a software model of each shape, against the reference implementation, for 128-, 256-, 512- and 1024-bit keys. |
| Arm, section 7.2 | Run with the real instructions on an Apple M6 processor: key expansion, encryption and decryption, for 128-, 256-, 512- and 1024-bit keys, 2000 random keys each, against the Rust crate and the worked examples. |
| x86-64 AES-NI, section 7.1 | The same test, with the AES-NI instructions as emulated by Rosetta 2 on that machine. Not run on an x86 processor. VAES was not run. |
| RISC-V, sections 7.3 to 7.5 | Derived from the ratified RISC-V cryptography specifications and run only on a software model written from them. Not run on a RISC-V processor or emulator. Confirm the register layout first. |
| Power, section 7.6 | Not examined. |
| The MixColumns formula of section 11 | Checked against the definition on random states. |

Whatever the table says, an implementation is trusted because it passes section 13 on the hardware it will run on.

## 15. Reference measurements

These figures describe one build on one machine. They are here to give the orders of magnitude and to show what to measure; measure again on the target.

Machine: an Apple M6 processor, one core, Rust 1.100.

| | AES-512 | AES-1024 |
|---|---|---|
| Portable crate, encryption | about 35 to 40 MB/s | about 21 to 24 MB/s |
| Portable crate, decryption | about 25 to 32 MB/s | about 13 to 18 MB/s |
| Portable crate, key setup | about 0.5 µs | about 1 µs |
| Arm AES instructions as in section 7.2, one block at a time | about 1260 MB/s | about 790 MB/s |
| Arm AES instructions, key expansion | about 0.16 µs | about 0.24 µs |

The same Arm code ran AES-256 at about 1900 MB/s, which matches the ratios of section 9.

The portable figures come from `cargo run --release --example throughput`.

Memory of the portable crate, for a 32-bit Arm build (target `thumbv7em-none-eabihf`, optimized for speed, `zeroize` on):

| | AES-512 | AES-1024 |
|---|---|---|
| Cipher object, no heap use | 368 bytes | 624 bytes |
| Stack to encrypt or decrypt a block | 308 or 336 bytes | 308 or 336 bytes |
| Stack for `rekey`, in place | 460 bytes | 460 bytes |
| Stack for `new`, besides the cipher it returns | 836 bytes | 1092 bytes |

Code for all five key sizes of the crate together is about 9.3 kilobytes. The stack figures are the frame sizes along the deepest call path, read from the disassembly.

## References

- NIST, FIPS 197, "Advanced Encryption Standard (AES)", sections 5.3 and 5.3.5 and Appendix C.
- Intel, "Intel 64 and IA-32 Architectures Software Developer's Manual", volume 2: `AESENC`, `AESDEC`, `AESIMC`, `AESKEYGENASSIST`.
- S. Gueron, "Intel Advanced Encryption Standard (AES) New Instructions Set", Intel white paper.
- Arm, "Arm Architecture Reference Manual for A-profile architecture": `AESE`, `AESD`, `AESMC`, `AESIMC`, FEAT_DIT.
- RISC-V International, "The RISC-V Instruction Set Manual, Volume I: Unprivileged Architecture": the scalar and vector cryptography chapters.
- IBM, "Power ISA", version 2.07 and later: `vcipher`, `vncipher`.
