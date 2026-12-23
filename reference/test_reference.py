#!/usr/bin/env python3
"""Self-tests for the reference implementation.

    python3 reference/test_reference.py

The FIPS 197 and AESAVS values pin the code shared by every key size to the
official AES. The AES-512 and AES-1024 checks then cover what is new: the
parameters and the key expansion rule.
"""

import pathlib
import unittest

import aes_scaled
import gen_vectors
from aes_scaled import AES, expand_key

REPOSITORY = pathlib.Path(__file__).resolve().parent.parent
h = bytes.fromhex


class SboxTest(unittest.TestCase):
    def test_table_matches_definition(self):
        self.assertEqual(aes_scaled.SBOX, aes_scaled.sbox_from_definition())

    def test_inverse_table(self):
        for x in range(256):
            self.assertEqual(aes_scaled.INV_SBOX[aes_scaled.SBOX[x]], x)


class Fips197Test(unittest.TestCase):
    """Example vectors from FIPS 197, Appendices A, B and C."""

    PLAINTEXT = h("00112233445566778899aabbccddeeff")
    APPENDIX_C = [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (
            "000102030405060708090a0b0c0d0e0f1011121314151617",
            "dda97ca4864cdfe06eaf70a0ec0d7191",
        ),
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
    ]

    def test_appendix_c_examples(self):
        for key, ciphertext in self.APPENDIX_C:
            cipher = AES(h(key))
            self.assertEqual(cipher.encrypt_block(self.PLAINTEXT), h(ciphertext))
            self.assertEqual(cipher.decrypt_block(h(ciphertext)), self.PLAINTEXT)

    def test_appendix_b_example(self):
        cipher = AES(h("2b7e151628aed2a6abf7158809cf4f3c"))
        block = h("3243f6a8885a308d313198a2e0370734")
        self.assertEqual(
            cipher.encrypt_block(block), h("3925841d02dc09fbdc118597196a0b32")
        )

    def test_appendix_a_key_expansion(self):
        cases = [
            ("2b7e151628aed2a6abf7158809cf4f3c", {4: "a0fafe17", 43: "b6630ca6"}),
            (
                "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
                {6: "fe0c91f7", 51: "01002202"},
            ),
            (
                "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
                {8: "9ba35411", 12: "a8b09c1a", 59: "706c631e"},
            ),
        ]
        for key, words in cases:
            w = expand_key(h(key))
            for index, value in words.items():
                self.assertEqual(w[index], h(value), (key, index))

    def test_appendix_c1_round_values(self):
        cipher = AES(h("000102030405060708090a0b0c0d0e0f"))
        seen = {}
        ciphertext = cipher.encrypt_block(
            self.PLAINTEXT, lambda rnd, label, value: seen.update({(rnd, label): value})
        )
        cipher.decrypt_block(
            ciphertext, lambda rnd, label, value: seen.update({(rnd, label): value})
        )
        expected = {
            (1, "start"): "00102030405060708090a0b0c0d0e0f0",
            (1, "s_box"): "63cab7040953d051cd60e0e7ba70e18c",
            (1, "s_row"): "6353e08c0960e104cd70b751bacad0e7",
            (1, "m_col"): "5f72641557f5bc92f7be3b291db9f91a",
            (1, "k_sch"): "d6aa74fdd2af72fadaa678f1d6ab76fe",
            (10, "output"): "69c4e0d86a7b0430d8cdb78070b4c55a",
            (0, "ik_sch"): "13111d7fe3944a17f307a78b4d2b30c5",
            (1, "istart"): "7ad5fda789ef4e272bca100b3d9ff59f",
            (1, "is_row"): "7a9f102789d5f50b2beffd9f3dca4ea7",
            (1, "is_box"): "bd6e7c3df2b5779e0b61216e8b10b689",
            (1, "ik_sch"): "549932d1f08557681093ed9cbe2c974e",
            (1, "ik_add"): "e9f74eec023020f61bf2ccf2353c21c7",
            (2, "istart"): "54d990a16ba09ab596bbf40ea111702f",
            (10, "ioutput"): "00112233445566778899aabbccddeeff",
        }
        for step, value in expected.items():
            self.assertEqual(seen[step], h(value), step)


class EquivalentInverseCipherTest(unittest.TestCase):
    """The equivalent inverse cipher of FIPS 197, section 5.3.5."""

    def test_appendix_c1_round_values(self):
        cipher = AES(h("000102030405060708090a0b0c0d0e0f"))
        seen = {}
        plaintext = cipher.decrypt_block_equivalent(
            h("69c4e0d86a7b0430d8cdb78070b4c55a"),
            lambda rnd, label, value: seen.update({(rnd, label): value}),
        )
        self.assertEqual(plaintext, h("00112233445566778899aabbccddeeff"))
        expected = {
            (0, "ik_sch"): "13111d7fe3944a17f307a78b4d2b30c5",
            (1, "istart"): "7ad5fda789ef4e272bca100b3d9ff59f",
            (1, "is_box"): "bdb52189f261b63d0b107c9e8b6e776e",
            (1, "is_row"): "bd6e7c3df2b5779e0b61216e8b10b689",
            (1, "im_col"): "4773b91ff72f354361cb018ea1e6cf2c",
            (1, "ik_sch"): "13aa29be9c8faff6f770f58000f7bf03",
            (2, "istart"): "54d990a16ba09ab596bbf40ea111702f",
            (10, "ik_sch"): "000102030405060708090a0b0c0d0e0f",
        }
        for step, value in expected.items():
            self.assertEqual(seen[step], h(value), step)

    def test_matches_the_inverse_cipher(self):
        for bits in (128, 192, 256, 512, 1024):
            for count in range(10):
                key = gen_vectors.seeded("equivalent key %d/%d" % (bits, count), bits // 8)
                block = gen_vectors.seeded("equivalent block %d/%d" % (bits, count), 16)
                cipher = AES(key)
                self.assertEqual(
                    cipher.decrypt_block_equivalent(block), cipher.decrypt_block(block)
                )

    def test_round_keys(self):
        for bits in (128, 192, 256, 512, 1024):
            cipher = AES(gen_vectors.seeded("equivalent keys %d" % bits, bits // 8))
            keys = cipher.equivalent_inverse_round_keys()
            self.assertEqual(len(keys), cipher.nr + 1)
            self.assertEqual(keys[0], cipher.round_keys[cipher.nr])
            self.assertEqual(keys[cipher.nr], cipher.round_keys[0])
            for i in range(1, cipher.nr):
                self.assertEqual(
                    aes_scaled.mix_columns(keys[i]), cipher.round_keys[cipher.nr - i]
                )


class AesavsTest(unittest.TestCase):
    """First entries of the NIST AESAVS known-answer and Monte Carlo files."""

    KNOWN_ANSWERS = [
        # (key, plaintext, ciphertext)
        ("00" * 16, "00" * 16, "66e94bd4ef8a2c3b884cfa59ca342b2e"),
        ("00" * 24, "00" * 16, "aae06992acbf52a3e8f4a96ec9300bd7"),
        ("00" * 32, "00" * 16, "dc95c078a2408989ad48a21492842087"),
        ("80" + "00" * 15, "00" * 16, "0edd33d3c621e546455bd8ba1418bec8"),
        ("80" + "00" * 23, "00" * 16, "de885dc87f5a92594082d02cc1e1b42c"),
        ("80" + "00" * 31, "00" * 16, "e35a6dcb19b201a01ebcfa8aa22b5759"),
        ("00" * 16, "80" + "00" * 15, "3ad78e726c1ec02b7ebfe92b23d9ec34"),
        ("00" * 24, "80" + "00" * 15, "6cd02513e8d4dc986b4afe087a60bd0c"),
        ("00" * 32, "80" + "00" * 15, "ddc6bf790c15760d8d9aeb6f9a75fd4e"),
        ("00" * 16, "f34481ec3cc627bacd5dc3fb08f273e6", "0336763e966d92595a567cc9ce537f5e"),
        ("00" * 32, "014730f80ac625fe84f026c60bfd547d", "5c9d844ed46f9885085e5d6a4f94c7d7"),
    ]

    def test_known_answers(self):
        for key, plaintext, ciphertext in self.KNOWN_ANSWERS:
            cipher = AES(h(key))
            self.assertEqual(cipher.encrypt_block(h(plaintext)), h(ciphertext))
            self.assertEqual(cipher.decrypt_block(h(ciphertext)), h(plaintext))

    def test_monte_carlo_first_checkpoints(self):
        rows = gen_vectors.monte_carlo_rows(
            h("139a35422f1d61de3c91787fe0507afd"),
            h("b9145a768b7dc489a096b546f43b231f"),
            decrypt=False,
            checkpoints=2,
        )
        first, second = (dict(row) for row in rows)
        self.assertEqual(first["CIPHERTEXT"], h("d7c3ffac9031238650901e157364c386"))
        self.assertEqual(second["KEY"], h("c459caeebf2c42586c01666a9334b97b"))
        self.assertEqual(second["PLAINTEXT"], first["CIPHERTEXT"])


class ScaledTest(unittest.TestCase):
    """What AES-512 and AES-1024 add to FIPS 197."""

    PLAINTEXT = h("00112233445566778899aabbccddeeff")
    EXAMPLES = {
        512: "f704594fcba384dcf1cd98bcb74d0e1f",
        1024: "5eb130e19747e9853294b91d104a36ae",
    }

    def test_parameters(self):
        for bits, nk, nr in ((512, 16, 22), (1024, 32, 38)):
            cipher = AES(bytes(bits // 8))
            self.assertEqual((cipher.nk, cipher.nr), (nk, nr))
            self.assertEqual(len(cipher.words), 4 * (nr + 1))
            self.assertEqual(len(cipher.round_keys), nr + 1)

    def test_rejects_other_key_lengths(self):
        for length in (0, 15, 17, 48, 96, 127, 129, 256):
            with self.assertRaises(ValueError):
                AES(bytes(length))

    def test_schedule_starts_with_the_key(self):
        for bits in (512, 1024):
            key = bytes(range(bits // 8))
            self.assertEqual(b"".join(expand_key(key)[: bits // 32]), key)

    def test_key_expansion_worked_by_hand(self):
        # Specification, appendix A.1: derived by hand from the S-box table.
        w = expand_key(bytes(range(64)))
        self.assertEqual(w[16], h("26b377e8"))  # RotWord, SubWord, Rcon[1]
        self.assertEqual(w[17], h("22b671ef"))  # plain XOR
        self.assertEqual(w[20], h("e7268ffa"))  # SubWord, i mod 16 = 4
        self.assertEqual(w[24], h("48bb7c3d"))  # SubWord, i mod 16 = 8

    def test_key_expansion_rule(self):
        for bits in (512, 1024):
            nk = bits // 32
            w = expand_key(gen_vectors.seeded("key expansion rule %d" % bits, bits // 8))
            for i in range(nk, len(w)):
                delta = aes_scaled.xor(w[i], w[i - nk])
                if i % nk == 0:
                    rotated = aes_scaled.rot_word(w[i - 1])
                    expected = aes_scaled.xor(
                        aes_scaled.sub_word(rotated), aes_scaled.rcon(i // nk)
                    )
                elif i % 4 == 0:
                    expected = aes_scaled.sub_word(w[i - 1])
                else:
                    expected = w[i - 1]
                self.assertEqual(delta, expected, (bits, i))

    def test_examples(self):
        for bits, ciphertext in self.EXAMPLES.items():
            cipher = AES(bytes(range(bits // 8)))
            self.assertEqual(cipher.encrypt_block(self.PLAINTEXT), h(ciphertext))
            self.assertEqual(cipher.decrypt_block(h(ciphertext)), self.PLAINTEXT)

    def test_round_trip(self):
        for bits in (512, 1024):
            for count in range(20):
                key = gen_vectors.seeded("round trip key %d/%d" % (bits, count), bits // 8)
                data = gen_vectors.seeded("round trip data %d/%d" % (bits, count), 64)
                cipher = AES(key)
                encrypted = cipher.encrypt_ecb(data)
                self.assertNotEqual(encrypted, data)
                self.assertEqual(cipher.decrypt_ecb(encrypted), data)

    def test_every_key_bit_matters(self):
        for bits in (512, 1024):
            key = bytes(bits // 8)
            base = AES(key).encrypt_block(self.PLAINTEXT)
            for bit in range(bits):
                flipped = bytearray(key)
                flipped[bit // 8] ^= 0x80 >> (bit % 8)
                self.assertNotEqual(AES(flipped).encrypt_block(self.PLAINTEXT), base, bit)

    def test_specification_quotes_the_examples(self):
        text = (REPOSITORY / "specs" / "aes-512-1024.md").read_text(encoding="utf-8")
        for ciphertext in self.EXAMPLES.values():
            self.assertIn(ciphertext, text)
        for word in ("26b377e8", "22b671ef", "e7268ffa", "48bb7c3d"):
            self.assertIn(word, text)

    def test_hardware_specification_quotes_check_values(self):
        text = (REPOSITORY / "specs" / "aes-512-1024-hardware.md").read_text(
            encoding="utf-8"
        )
        small, large = AES(bytes(range(64))), AES(bytes(range(128)))
        self.assertIn(small.round_keys[4].hex(), text)
        self.assertIn(small.round_keys[5].hex(), text)
        self.assertIn(small.equivalent_inverse_round_keys()[1].hex(), text)
        self.assertIn(large.equivalent_inverse_round_keys()[1].hex(), text)


class LeadingOnesTest(unittest.TestCase):
    def test_patterns(self):
        self.assertEqual(gen_vectors.leading_ones(1, 2), h("8000"))
        self.assertEqual(gen_vectors.leading_ones(3, 2), h("e000"))
        self.assertEqual(gen_vectors.leading_ones(9, 2), h("ff80"))
        self.assertEqual(gen_vectors.leading_ones(16, 2), h("ffff"))


if __name__ == "__main__":
    unittest.main()
