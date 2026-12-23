#!/usr/bin/env python3
"""Reference implementation of AES-512 and AES-1024.

This module follows specs/aes-512-1024.md step by step. It runs the three
FIPS 197 key sizes through the same code, so the shared logic can be checked
against the official AES vectors.

It exists to pin down the specification and to generate test vectors. It is
byte-oriented, table-driven and not constant-time: never use it with real
keys.
"""

import argparse

NB = 4  # columns in the state: a block is 4 * NB = 16 bytes
BLOCK_BYTES = 4 * NB

# Key length in bits -> (Nk, Nr). Nr = Nk + 6 throughout.
PARAMETERS = {
    128: (4, 10),
    192: (6, 12),
    256: (8, 14),
    512: (16, 22),
    1024: (32, 38),
}

# The S-box of FIPS 197, Figure 7.
SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
    "04c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f84"
    "53d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa8"
    "51a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d1973"
    "60814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479"
    "e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a"
    "703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df"
    "8ca1890dbfe6426841992d0fb054bb16"
)
INV_SBOX = bytes(SBOX.index(x) for x in range(256))


# --- Arithmetic in GF(2^8) -------------------------------------------------


def xtime(a):
    """Multiply by x modulo x^8 + x^4 + x^3 + x + 1."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a


def gf_mul(a, b):
    """Multiply two elements of GF(2^8)."""
    product = 0
    while b:
        if b & 1:
            product ^= a
        a = xtime(a)
        b >>= 1
    return product


def _mul_table(constant):
    return bytes(gf_mul(x, constant) for x in range(256))


MUL2, MUL3 = _mul_table(2), _mul_table(3)
MUL9, MUL11, MUL13, MUL14 = (_mul_table(c) for c in (9, 11, 13, 14))


def sbox_from_definition():
    """Build the S-box from its definition: field inverse, then affine map.

    Used by the self-tests to confirm the table above.
    """
    table = []
    for x in range(256):
        inverse = next((y for y in range(256) if gf_mul(x, y) == 1), 0)
        value = 0x63
        for shift in range(5):
            value ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        table.append(value)
    return bytes(table)


# --- Key expansion (specification section 4) --------------------------------


def key_parameters(key):
    """Return (Nk, Nr) for a key, or raise ValueError for an unsupported length."""
    try:
        return PARAMETERS[8 * len(key)]
    except KeyError:
        raise ValueError(f"unsupported key length: {8 * len(key)} bits") from None


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def rot_word(word):
    return word[1:] + word[:1]


def sub_word(word):
    return word.translate(SBOX)


def rcon(j):
    """The round constant word Rcon[j] = [x^(j-1), 00, 00, 00]."""
    value = 1
    for _ in range(j - 1):
        value = xtime(value)
    return bytes([value, 0, 0, 0])


def expand_key(key):
    """Return the key schedule words w[0], ..., w[4 * (Nr + 1) - 1]."""
    key = bytes(key)
    nk, nr = key_parameters(key)
    w = [key[4 * i : 4 * i + 4] for i in range(nk)]
    for i in range(nk, NB * (nr + 1)):
        temp = w[i - 1]
        if i % nk == 0:
            temp = xor(sub_word(rot_word(temp)), rcon(i // nk))
        elif nk > 6 and i % 4 == 0:
            temp = sub_word(temp)
        w.append(xor(w[i - nk], temp))
    return w


# --- Round transformations (FIPS 197 section 5, unchanged) -------------------

# The state is 16 bytes in input order: byte r + 4c is row r, column c.
SHIFT_ROWS = tuple((i + 4 * (i % 4)) % 16 for i in range(16))
INV_SHIFT_ROWS = tuple((i - 4 * (i % 4)) % 16 for i in range(16))


def sub_bytes(state):
    return state.translate(SBOX)


def inv_sub_bytes(state):
    return state.translate(INV_SBOX)


def shift_rows(state):
    return bytes(state[i] for i in SHIFT_ROWS)


def inv_shift_rows(state):
    return bytes(state[i] for i in INV_SHIFT_ROWS)


def mix_columns(state):
    out = bytearray(16)
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = state[c : c + 4]
        out[c + 0] = MUL2[a0] ^ MUL3[a1] ^ a2 ^ a3
        out[c + 1] = a0 ^ MUL2[a1] ^ MUL3[a2] ^ a3
        out[c + 2] = a0 ^ a1 ^ MUL2[a2] ^ MUL3[a3]
        out[c + 3] = MUL3[a0] ^ a1 ^ a2 ^ MUL2[a3]
    return bytes(out)


def inv_mix_columns(state):
    out = bytearray(16)
    for c in range(0, 16, 4):
        a0, a1, a2, a3 = state[c : c + 4]
        out[c + 0] = MUL14[a0] ^ MUL11[a1] ^ MUL13[a2] ^ MUL9[a3]
        out[c + 1] = MUL9[a0] ^ MUL14[a1] ^ MUL11[a2] ^ MUL13[a3]
        out[c + 2] = MUL13[a0] ^ MUL9[a1] ^ MUL14[a2] ^ MUL11[a3]
        out[c + 3] = MUL11[a0] ^ MUL13[a1] ^ MUL9[a2] ^ MUL14[a3]
    return bytes(out)


# --- Cipher and inverse cipher (specification section 5) ---------------------


def _block(block):
    block = bytes(block)
    if len(block) != BLOCK_BYTES:
        raise ValueError("a block is 16 bytes")
    return block


def _blocks(data):
    data = bytes(data)
    if len(data) % BLOCK_BYTES:
        raise ValueError("data must be a whole number of 16-byte blocks")
    return [data[i : i + BLOCK_BYTES] for i in range(0, len(data), BLOCK_BYTES)]


def _no_trace(_round, _label, _value):
    pass


class AES:
    """AES with a 128-, 192-, 256-, 512- or 1024-bit key.

    The optional trace argument of encrypt_block and decrypt_block is called
    as trace(round, label, value) with the intermediate values, using the
    labels of FIPS 197 Appendix C.
    """

    def __init__(self, key):
        key = bytes(key)
        self.nk, self.nr = key_parameters(key)
        self.words = expand_key(key)
        self.round_keys = [
            b"".join(self.words[4 * r : 4 * r + 4]) for r in range(self.nr + 1)
        ]

    def encrypt_block(self, block, trace=None):
        emit = trace or _no_trace
        nr, round_keys = self.nr, self.round_keys
        state = _block(block)
        emit(0, "input", state)
        emit(0, "k_sch", round_keys[0])
        state = xor(state, round_keys[0])
        for rnd in range(1, nr + 1):
            emit(rnd, "start", state)
            state = sub_bytes(state)
            emit(rnd, "s_box", state)
            state = shift_rows(state)
            emit(rnd, "s_row", state)
            if rnd != nr:
                state = mix_columns(state)
                emit(rnd, "m_col", state)
            emit(rnd, "k_sch", round_keys[rnd])
            state = xor(state, round_keys[rnd])
        emit(nr, "output", state)
        return state

    def decrypt_block(self, block, trace=None):
        emit = trace or _no_trace
        nr, round_keys = self.nr, self.round_keys
        state = _block(block)
        emit(0, "iinput", state)
        emit(0, "ik_sch", round_keys[nr])
        state = xor(state, round_keys[nr])
        for rnd in range(1, nr + 1):
            emit(rnd, "istart", state)
            state = inv_shift_rows(state)
            emit(rnd, "is_row", state)
            state = inv_sub_bytes(state)
            emit(rnd, "is_box", state)
            emit(rnd, "ik_sch", round_keys[nr - rnd])
            state = xor(state, round_keys[nr - rnd])
            if rnd != nr:
                emit(rnd, "ik_add", state)
                state = inv_mix_columns(state)
        emit(nr, "ioutput", state)
        return state

    def equivalent_inverse_round_keys(self):
        """Round keys of the equivalent inverse cipher (FIPS 197, section 5.3.5).

        They are the round keys in reverse order, with InvMixColumns applied
        to all but the first and the last.
        """
        nr, round_keys = self.nr, self.round_keys
        middle = [inv_mix_columns(round_keys[nr - i]) for i in range(1, nr)]
        return [round_keys[nr]] + middle + [round_keys[0]]

    def decrypt_block_equivalent(self, block, trace=None):
        """The equivalent inverse cipher (FIPS 197, section 5.3.5).

        It gives the same result as decrypt_block with the transformations in
        the order of the cipher, which is the order that hardware AES
        decryption rounds follow.
        """
        emit = trace or _no_trace
        nr, keys = self.nr, self.equivalent_inverse_round_keys()
        state = _block(block)
        emit(0, "iinput", state)
        emit(0, "ik_sch", keys[0])
        state = xor(state, keys[0])
        for rnd in range(1, nr + 1):
            emit(rnd, "istart", state)
            state = inv_sub_bytes(state)
            emit(rnd, "is_box", state)
            state = inv_shift_rows(state)
            emit(rnd, "is_row", state)
            if rnd != nr:
                state = inv_mix_columns(state)
                emit(rnd, "im_col", state)
            emit(rnd, "ik_sch", keys[rnd])
            state = xor(state, keys[rnd])
        emit(nr, "ioutput", state)
        return state

    def encrypt_ecb(self, data):
        """Encrypt a whole number of blocks, each on its own (ECB)."""
        return b"".join(self.encrypt_block(block) for block in _blocks(data))

    def decrypt_ecb(self, data):
        """Decrypt a whole number of blocks, each on its own (ECB)."""
        return b"".join(self.decrypt_block(block) for block in _blocks(data))


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Encrypt or decrypt one block with the reference implementation."
    )
    parser.add_argument("key", help="key in hex: 128, 192, 256, 512 or 1024 bits")
    parser.add_argument("block", help="16-byte block in hex")
    parser.add_argument("-d", "--decrypt", action="store_true", help="decrypt instead")
    parser.add_argument("-t", "--trace", action="store_true", help="print round values")
    args = parser.parse_args(argv)

    def show(rnd, label, value):
        print(f"round[{rnd:2d}].{label:<7} {value.hex()}")

    cipher = AES(bytes.fromhex(args.key))
    operation = cipher.decrypt_block if args.decrypt else cipher.encrypt_block
    result = operation(bytes.fromhex(args.block), show if args.trace else None)
    if not args.trace:
        print(result.hex())


if __name__ == "__main__":
    main()
