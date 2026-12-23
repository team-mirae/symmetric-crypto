# Premise

This system is post-quantum by construction rather than by a new hardness assumption. It uses symmetric cryptography only, keyed with truly random root keys that are handed over physically. Nothing in it rests on a problem that a quantum computer is known to solve efficiently.

"Root key" means the root private key: a symmetric secret shared by the communicating parties, from which every working key is derived. It is as long as the cipher key, 512 or 1024 bits.

## The premise

1. **Public-key cryptography is what quantum computers break.** Shor's algorithm solves factoring and discrete logarithms in polynomial time, which breaks RSA, Diffie-Hellman and elliptic-curve schemes. Traffic recorded today can be decrypted once such a machine exists.
2. **Symmetric ciphers lose only a square root.** The best generic quantum attack on a k-bit key is Grover's search, at about 2^(k/2) cipher evaluations, and that speedup is proven optimal for unstructured search. Key length compensates for it directly.
3. **So the system has no public-key cryptography at all.** No key exchange, no KEM, no signatures, no certificates. The only secrets are symmetric keys, and they reach the parties physically.
4. **The keys are scaled for margin.** Generic quantum key search costs about 2^256 evaluations against AES-512 and 2^512 against AES-1024.

The claim holds only while every prerequisite below holds. Each one names a way the claim fails if it is skipped.

## Prerequisites

### 1. Root key generation: true random, never pseudorandom

- **Physical entropy.** Every bit of a root key comes from a physical random process: a hardware random number generator built on electronic noise, photon detection or radioactive decay, or a manual method such as dice or coin flips.
- **No pseudorandom generator in the path.** No PRNG, DRBG or CSPRNG, including the operating system's (`/dev/urandom`, `getrandom`) and CPU instructions such as `RDRAND`. A generator's output holds only the entropy of its internal state, typically 256 bits or less, so a 512- or 1024-bit key drawn from one is only as strong as that state. A generator whose state is predicted, captured or backdoored also gives away every key it produced.
- **Full entropy.** A root key carries at least as many bits of min-entropy as it has bits. Collect surplus raw samples, and debias or condition them only in ways that never pass the material through a state narrower than the key.
- **Tested source.** The entropy source is health-tested for bias and failure before and during generation. A stuck or biased source produces a guessable key.
- **Offline generation.** Keys are generated on an air-gapped device with no network interface, under the key owners' control, and its working storage is wiped afterwards.
- **Independence.** Each root key is generated separately. None is derived from another key, a password or a shared seed.

### 2. Root key delivery: never by electronic means

- **No electronic channel, encrypted or not.** A root key never travels over a network, the internet, email, messaging, telephone, fax, radio, or cloud storage and sync. Whatever protects such a channel would become the real guard of the key: public-key encryption falls to Shor's algorithm, a post-quantum KEM adds an unproven assumption that this system exists to avoid, and a symmetric channel key would itself need physical delivery.
- **Physical delivery only.** Good options are an in-person handover between identified key holders, a trusted courier, or secure physical mail with tracking, recorded delivery and tamper-evident packaging.
- **Verified recipient.** A key goes only to a holder whose identity has been checked. A key handed to the wrong party is a compromised key.
- **Tamper evidence.** Media travel sealed. The recipient checks the seals and confirms a short check value of the key (never the key itself) with the sender before activating it. A key that shows any sign of tampering, or goes missing in transit, is retired unused.
- **Split transport (recommended).** The key is split into shares that are XORed together on arrival and sent by separate routes or at separate times. All shares are needed, so one interception reveals nothing.
- **No stray copies.** Transport media are destroyed or securely erased once the key is in its permanent store.

### 3. Multiple root keys and rotation

- **Several keys per delivery (recommended).** Each delivery carries a numbered set of independent root keys: one becomes active and the rest are held in reserve.
- **Reserves kept apart.** Reserve keys stay sealed and offline, stored separately from the active key, so that a breach of the active key does not expose them.
- **Rotate on breach or suspicion.** Both sides retire the active key and move to the next. The instruction to rotate may be sent electronically, because it carries only the key number and is authenticated under the new key.
- **Rotate on a schedule as well**, so that an unnoticed breach has a bounded life.
- **Retired means destroyed.** A retired key is erased everywhere and never reused.
- **Replenish physically.** A new set is delivered, under the same rules, before the last reserve key is activated.
- **Ratchet (recommended).** At intervals the stored key is replaced by a one-way function of itself and the old value is erased. A later breach then exposes nothing older than the last step.

A symmetric-only system cannot negotiate its way out of a compromise. Security returns only with key material the attacker has never seen, and that material has to be in place already. Rotation protects traffic from that point on; traffic recorded under the breached key stays exposed.

### 4. Cryptographic design

- **No public-key cryptography anywhere** in the confidentiality or authentication path: not for bootstrapping, not as a hybrid, not for convenience.
- **Sound ciphers.** The ciphers must admit no attack, classical or quantum, faster than generic key search. This is an assumption, not a theorem, and AES-512 and AES-1024 as specified here have had no public cryptanalysis.
- **No weak link.** Key derivation, authentication and every other component must match the strength of the cipher key. A 512-bit key passed through a 256-bit-strength function is a 256-bit key.
- **Key hierarchy.** Root keys only derive working keys, through a one-way function with a distinct label for each purpose, direction and session. Keys are never related to each other by simple operations such as XOR or increment.
- **Symmetric authentication.** All data is authenticated with a symmetric MAC or AEAD mode, with nonces that never repeat under one key.
- **Data limits follow the block, not the key.** The block is still 128 bits, so each working key is replaced long before it has encrypted 2^64 blocks.
- **Classical access only.** Keyed operations run on classical hardware and answer classical queries. Several modes that are secure classically, including CBC-MAC, GMAC and GCM, break in polynomial time if an attacker can query them in quantum superposition.

### 5. Implementation and operations

- **No side channels.** Implementations run in constant time and do not leak keys through timing, cache, power or fault behavior. Keys are erased from memory after use.
- **Key storage.** Root keys rest offline or in tamper-resistant hardware, never in backups, logs, cloud sync or source control. Copies are few and inventoried.
- **Trusted endpoints.** A device that holds keys or plaintext must itself be uncompromised. No cipher protects data on a machine the attacker controls.
- **One key set per relationship.** Every pair or group of parties that communicates needs its own physically delivered root keys.

## What the premise does not claim

- It is not a proof. Post-quantum here means that no known quantum attack beats Grover's search while the prerequisites hold.
- It is not information-theoretic security. Only a one-time pad gives that.
- Longer keys do not repair a weak entropy source, a leaked key, a careless implementation or a compromised endpoint.
- AES-256 already meets NIST's highest post-quantum security category against Grover's search. The 512- and 1024-bit sizes are margin against advances beyond Grover and for long secrecy lifetimes, not a requirement under present knowledge.

## References

- P. Shor, "Algorithms for quantum computation: discrete logarithms and factoring", FOCS 1994.
- L. Grover, "A fast quantum mechanical algorithm for database search", STOC 1996.
- C. Bennett, E. Bernstein, G. Brassard, U. Vazirani, "Strengths and weaknesses of quantum computing", SIAM Journal on Computing 26(5), 1997.
- M. Kaplan, G. Leurent, A. Leverrier, M. Naya-Plasencia, "Breaking symmetric cryptosystems using quantum period finding", CRYPTO 2016.
- NIST FIPS 197 (AES), SP 800-90A (deterministic random bit generators) and SP 800-90B (entropy sources).
