"""Standard-library unit tests for the PCC-MLWE research implementation."""

import hashlib
import json
import math
import unittest
from pathlib import Path

from ppc_mlwe import (
    Coins,
    Params,
    PROFILES,
    PublicKey,
    SecretKey,
    center,
    decaps,
    decrypt,
    encaps,
    encrypt,
    keygen,
    max_noise,
    pack_fields,
    pcc_pair,
    pcc_unpair,
    poly_mul,
    scalar_quantize,
    scalar_reconstruct,
    snake_pack,
    snake_unpack,
    unpack_fields,
)


class ParameterTests(unittest.TestCase):
    def test_reference_sizes(self):
        expected = {
            "poc": (44, 43),
            "paper512": (768, 752),
            "paper768": (1088, 1072),
            "paper1024": (1568, 1552),
        }
        for name, sizes in expected.items():
            with self.subTest(profile=name):
                p = PROFILES[name]
                self.assertEqual((p.ciphertext_bytes(pcc=False), p.ciphertext_bytes(pcc=True)), sizes)
                self.assertEqual(p.ciphertext_bits(pcc=False) - p.ciphertext_bits(pcc=True), p.n // 2)

    def test_invalid_parameters(self):
        for values in ({"n": 15}, {"k": 0}, {"q": 3328}, {"dv": 0}, {"eta": 0}):
            with self.subTest(values=values), self.assertRaises(ValueError):
                Params(**values)


class AlgebraTests(unittest.TestCase):
    def test_negacyclic_wrap(self):
        p = Params(n=16)
        one = [1] + [0] * (p.n - 1)
        x = [0, 1] + [0] * (p.n - 2)
        self.assertEqual(poly_mul(x, one, p), x)
        high = [0] * (p.n - 1) + [1]
        self.assertEqual(poly_mul(x, high, p), [p.q - 1] + [0] * (p.n - 1))

    def test_snake_bijection(self):
        for d in (1, 2, 4):
            L = 1 << d
            for i in range(L):
                for j in range(L):
                    self.assertEqual(snake_unpack(snake_pack(i, j, d), d), (i, j))
                    decoded_i, decoded_j = pcc_unpair(pcc_pair(i, j, d), d)
                    self.assertEqual(decoded_j, j)
                    self.assertLessEqual(abs(decoded_i - i), 1)

    def test_pcc_quantizer_error(self):
        q = 3329
        for d in (1, 4, 5, 10):
            with self.subTest(d=d):
                max_error = math.ceil(2 * q / (1 << d))
                for x in range(0, q, 29):
                    for y in (0, 1, q // 2, q - 2, q - 1):
                        i, j = scalar_quantize(x, d, q), scalar_quantize(y, d, q)
                        a, b = pcc_unpair(pcc_pair(i, j, d), d)
                        self.assertLessEqual(abs(center(scalar_reconstruct(a, d, q) - x, q)), max_error)
                        self.assertLessEqual(abs(center(scalar_reconstruct(b, d, q) - y, q)), max_error)

    def test_scalar_full_width_roundtrip(self):
        q = 3329
        for x in range(q):
            self.assertEqual(scalar_reconstruct(scalar_quantize(x, 12, q), 12, q), x)

    def test_bit_serialization_canonical(self):
        self.assertEqual(pack_fields([3, 5, 1], [2, 3, 1]), bytes([0x37]))
        self.assertEqual(unpack_fields(bytes([0x37]), [2, 3, 1]), [3, 5, 1])
        with self.assertRaises(ValueError):
            unpack_fields(bytes([0xF7]), [2, 3, 1])
        with self.assertRaises(ValueError):
            pack_fields([4], [2])


class PkeTests(unittest.TestCase):
    def test_pke_roundtrip_multiple_ranks(self):
        for n, k in ((16, 1), (32, 2), (64, 3), (256, 2), (256, 4)):
            with self.subTest(n=n, k=k):
                p = Params(n=n, k=k, du=10 if n != 16 else 12, dv=4 if n != 16 else 10)
                pk, sk = keygen(p, seed=bytes([k]) * 32)
                m = [(i * 3 + 1) % 2 for i in range(n)]
                for mode in (False, True):
                    ct = encrypt(pk, m, seed=b"E" * 32, pcc=mode)
                    self.assertEqual(len(ct), p.ciphertext_bytes(pcc=mode))
                    self.assertEqual(decrypt(sk, ct, pcc=mode), m)

    def test_same_coins_give_repeatable_encryption(self):
        pk, sk = keygen(seed=b"K" * 32)
        m = [1] * pk.params.n
        c = encrypt(pk, m, seed=b"R" * 32)
        self.assertEqual(c, encrypt(pk, m, seed=b"R" * 32))
        self.assertEqual(decrypt(sk, c), m)
        self.assertNotEqual(c, encrypt(pk, m, seed=b"S" * 32))

    def test_keys_roundtrip_and_reject_noncanonical(self):
        pk, sk = keygen(seed=b"K" * 32)
        self.assertEqual(PublicKey.from_bytes(pk.to_bytes()), pk)
        self.assertEqual(SecretKey.from_bytes(sk.to_bytes()), sk)
        corrupt = bytearray(pk.to_bytes())
        corrupt[-1] = 0xff
        corrupt[-2] = 0xff
        with self.assertRaises(ValueError):
            PublicKey.from_bytes(bytes(corrupt))
        with self.assertRaises(ValueError):
            SecretKey.from_bytes(sk.to_bytes()[:-1])

    def test_invalid_ciphertext_and_message(self):
        pk, sk = keygen()
        with self.assertRaises(ValueError):
            encrypt(pk, [0])
        with self.assertRaises(ValueError):
            decrypt(sk, b"short")
        p = Params(n=8, k=1, du=10, dv=4)
        pk2, sk2 = keygen(p, seed=b"Z" * 32)
        ct = bytearray(encrypt(pk2, [0] * 8, seed=b"C" * 32))
        ct[-1] |= 0x80  # This example has four padding bits.
        with self.assertRaises(ValueError):
            decrypt(sk2, bytes(ct))

    def test_max_noise_diagnostic(self):
        pk, sk = keygen(seed=b"K" * 32)
        m = [0] * pk.params.n
        c = encrypt(pk, m, seed=b"E" * 32)
        self.assertTrue(0 <= max_noise(sk, c, m) < pk.params.q // 4)


class KemTests(unittest.TestCase):
    def test_tiny_kem_requires_explicit_override(self):
        pk, _ = keygen()
        with self.assertRaises(ValueError):
            encaps(pk)

    def test_fo_kem_roundtrip_and_implicit_rejection(self):
        for name in ("poc", "paper512", "paper768"):
            with self.subTest(profile=name):
                pk, sk = keygen(PROFILES[name], seed=b"K" * 32)
                c, shared = encaps(pk, seed=b"M" * 32, allow_insecure_research=(name == "poc"))
                self.assertEqual(len(shared), 32)
                self.assertEqual(decaps(sk, c), shared)
                mutated = bytearray(c)
                mutated[0] ^= 0x01
                self.assertNotEqual(decaps(sk, bytes(mutated)), shared)
                self.assertEqual(decaps(sk, c[:-1]), decaps(sk, c[:-1]))
                self.assertNotEqual(decaps(sk, c[:-1]), shared)

    def test_distinct_seed_changes_encapsulation(self):
        pk, sk = keygen(PROFILES["poc"], seed=b"K" * 32)
        c1, s1 = encaps(pk, b"1" * 32, allow_insecure_research=True)
        c2, s2 = encaps(pk, b"2" * 32, allow_insecure_research=True)
        self.assertNotEqual(c1, c2)
        self.assertNotEqual(s1, s2)
        self.assertEqual(decaps(sk, c1), s1)

    def test_invalid_seed(self):
        with self.assertRaises(ValueError):
            Coins(b"short")


class KnownAnswerTests(unittest.TestCase):
    def test_seeded_known_answer_digests(self):
        vectors = json.loads((Path(__file__).resolve().parents[1] / "test_vectors.json").read_text())
        digest = lambda value: hashlib.sha256(value).hexdigest()
        for name, vector in vectors.items():
            with self.subTest(profile=name):
                pk, sk = keygen(PROFILES[name], seed=bytes.fromhex(vector["seed_keygen"]))
                message = [(i // 3) % 2 for i in range(pk.params.n)]
                self.assertEqual(digest(pk.to_bytes()), vector["pk_sha256"])
                self.assertEqual(digest(sk.to_bytes()), vector["sk_sha256"])
                self.assertEqual(digest(encrypt(pk, message, bytes.fromhex(vector["seed_encrypt"]), pcc=False)), vector["scalar_ciphertext_sha256"])
                self.assertEqual(digest(encrypt(pk, message, bytes.fromhex(vector["seed_encrypt"]), pcc=True)), vector["pcc_ciphertext_sha256"])
                ct, shared = encaps(pk, bytes.fromhex(vector["seed_encaps"]), allow_insecure_research=(name == "poc"))
                self.assertEqual(digest(ct), vector["kem_ciphertext_sha256"])
                self.assertEqual(shared.hex(), vector["kem_shared_key_hex"])
                self.assertEqual(decaps(sk, ct), shared)


if __name__ == "__main__":
    unittest.main()
