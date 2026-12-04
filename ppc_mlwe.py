#!/usr/bin/env python3
"""Experimental Pairwise Checkerboard Compression (PCC) Module-LWE PKE/KEM.

Reference: S. Minasyan, *Pairwise Checkerboard Compression for Module-LWE
Encryption* (2026), Sections 2--3 and 4.3.

This is pure-Python research code, NOT ML-KEM, NOT FIPS 203 compliant, and
NOT independently audited. Do not use it to protect real secrets.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct
from dataclasses import dataclass
from typing import Optional, Sequence

KEY_BYTES = 32
_VERSION = 1
_PK_HEADER = struct.Struct("<4sB6H")
_SK_HEADER = struct.Struct("<5sI")


@dataclass(frozen=True)
class Params:
    """PCC-MLWE parameters (n is the NEGACYCLIC polynomial degree).

    All noise is centered-binomial with the same eta, as in the paper.
    du is the scalar rounding width for U; dv is the width BEFORE PCC for V.
    """

    n: int = 16
    k: int = 1
    q: int = 3329
    eta: int = 2
    du: int = 12
    dv: int = 10

    def __post_init__(self) -> None:
        if not (8 <= self.n <= 2048 and self.n & (self.n - 1) == 0):
            raise ValueError("n must be a power of two in [8, 2048]")
        if not (1 <= self.k <= 4):
            raise ValueError("k must be in [1, 4]")
        if not (3 <= self.q <= 65535 and self.q % 2 == 1):
            raise ValueError("q must be an odd integer between 3 and 65535")
        if not (1 <= self.eta <= 8 and 2 * self.eta < self.q):
            raise ValueError("eta must be in [1, 8] and 2*eta < q")
        if not (1 <= self.du <= 16 and 1 <= self.dv <= 16):
            raise ValueError("du and dv must each be between 1 and 16")

    def ciphertext_bits(self, *, pcc: bool = True) -> int:
        return self.k * self.n * self.du + self.n * self.dv - (self.n // 2 if pcc else 0)

    def ciphertext_bytes(self, *, pcc: bool = True) -> int:
        return (self.ciphertext_bits(pcc=pcc) + 7) // 8


# The 256-coefficient entries use the DIMENSIONS / rounding widths of the
# paper's Table 1, but are NOT implementations of standardized ML-KEM.
PROFILES = {
    "poc": Params(),
    "paper512": Params(n=256, k=2, q=3329, eta=2, du=10, dv=4),
    "paper768": Params(n=256, k=3, q=3329, eta=2, du=10, dv=4),
    "paper1024": Params(n=256, k=4, q=3329, eta=2, du=11, dv=5),
}


def _hash_parts(tag: bytes, *parts: bytes, size: int = KEY_BYTES) -> bytes:
    """SHAKE-256 with unambiguous length-delimited, domain-separated input."""
    chunks = [b"PCC-MLWE/experimental/v1", len(tag).to_bytes(4, "little"), tag]
    for item in parts:
        chunks += [len(item).to_bytes(8, "little"), item]
    return hashlib.shake_256(b"".join(chunks)).digest(size)


class Coins:
    """Deterministic SHAKE-256 stream for reproducible sampling (32-byte seed).

    For non-test invocations, a fresh cryptographically secure seed is taken
    from secrets.token_bytes. This is not a validated DRBG.
    """

    def __init__(self, seed: Optional[bytes] = None, *, domain: bytes = b"coins") -> None:
        if seed is None:
            seed = secrets.token_bytes(KEY_BYTES)
        if not isinstance(seed, bytes) or len(seed) != KEY_BYTES:
            raise ValueError("seed must be exactly 32 bytes")
        self._seed = _hash_parts(b"coins-init", domain, seed)
        self._counter = 0

    def randbelow(self, upper: int) -> int:
        if upper <= 0:
            raise ValueError("upper must be positive")
        count = max(1, (upper.bit_length() + 7) // 8)
        max_acceptable = (1 << (count * 8)) // upper * upper
        while True:
            value = int.from_bytes(
                hashlib.shake_256(
                    self._seed + self._counter.to_bytes(16, "little")
                ).digest(count),
                "little",
            )
            self._counter += 1
            if value < max_acceptable:
                return value % upper


def center(value: int, q: int) -> int:
    value %= q
    return value - q if value > q // 2 else value


def poly_add(a: Sequence[int], b: Sequence[int], p: Params) -> list[int]:
    if len(a) != p.n or len(b) != p.n:
        raise ValueError("polynomial length mismatch")
    return [(x + y) % p.q for x, y in zip(a, b)]


def poly_sub(a: Sequence[int], b: Sequence[int], p: Params) -> list[int]:
    if len(a) != p.n or len(b) != p.n:
        raise ValueError("polynomial length mismatch")
    return [(x - y) % p.q for x, y in zip(a, b)]


def poly_mul(a: Sequence[int], b: Sequence[int], p: Params) -> list[int]:
    """Exact schoolbook multiplication in Z_q[X]/(X^n + 1). O(n^2)."""
    n = p.n
    if len(a) != n or len(b) != n:
        raise ValueError("polynomial length mismatch")
    result = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j in range(n - i):
            result[i + j] += ai * b[j]
        for j in range(n - i, n):
            result[i + j - n] -= ai * b[j]
    return [x % p.q for x in result]


def poly_dot(a: Sequence[Sequence[int]], b: Sequence[Sequence[int]], p: Params) -> list[int]:
    if len(a) != len(b):
        raise ValueError("vector length mismatch")
    result = [0] * p.n
    for x, y in zip(a, b):
        result = poly_add(result, poly_mul(x, y, p), p)
    return result


def _small_poly(p: Params, rng: Coins) -> list[int]:
    # CBD_eta = sum(eta independent bits) - sum(eta independent bits).
    return [
        sum(rng.randbelow(2) - rng.randbelow(2) for _ in range(p.eta))
        for _ in range(p.n)
    ]


def scalar_quantize(x: int, d: int, q: int) -> int:
    """Q(x) = floor(2^d * x/q + 1/2) mod 2^d; integer arithmetic."""
    alphabet = 1 << d
    return ((2 * (x % q) * alphabet + q) // (2 * q)) % alphabet


def scalar_reconstruct(index: int, d: int, q: int) -> int:
    alphabet = 1 << d
    if not 0 <= index < alphabet:
        raise ValueError("quantization index out of range")
    return ((2 * index * q + alphabet) // (2 * alphabet)) % q


def snake_pack(i: int, j: int, d: int) -> int:
    alphabet = 1 << d
    if not (0 <= i < alphabet and 0 <= j < alphabet):
        raise ValueError("snake indices out of range")
    return j * alphabet + (i if j % 2 == 0 else alphabet - 1 - i)


def snake_unpack(z: int, d: int) -> tuple[int, int]:
    alphabet = 1 << d
    if not 0 <= z < alphabet * alphabet:
        raise ValueError("snake index out of range")
    j, pos = divmod(z, alphabet)
    return (pos if j % 2 == 0 else alphabet - 1 - pos), j


def pcc_pair(i: int, j: int, d: int) -> int:
    """Discard parity of the serpentine index; 2*d-1 output bits."""
    return snake_pack(i, j, d) // 2


def pcc_unpair(code: int, d: int) -> tuple[int, int]:
    if not 0 <= code < 1 << (2 * d - 1):
        raise ValueError("compressed pair out of range")
    return snake_unpack(2 * code, d)


def pack_fields(values: Sequence[int], widths: Sequence[int]) -> bytes:
    """Canonical little-endian BIT packing, zero padding in final byte."""
    if len(values) != len(widths):
        raise ValueError("number of values and widths differs")
    acc = 0
    offset = 0
    for value, width in zip(values, widths):
        if width < 1 or not 0 <= value < (1 << width):
            raise ValueError("out-of-range packed field")
        acc |= value << offset
        offset += width
    return acc.to_bytes((offset + 7) // 8, "little")


def unpack_fields(data: bytes, widths: Sequence[int]) -> list[int]:
    bit_count = sum(widths)
    if len(data) != (bit_count + 7) // 8:
        raise ValueError("incorrect ciphertext length")
    acc = int.from_bytes(data, "little")
    if acc >> bit_count:
        raise ValueError("nonzero padding bits in ciphertext")
    result = []
    for width in widths:
        if width < 1:
            raise ValueError("invalid field width")
        result.append(acc & ((1 << width) - 1))
        acc >>= width
    return result


def _ciphertext_widths(p: Params, *, pcc: bool) -> list[int]:
    return [p.du] * (p.k * p.n) + ([2 * p.dv - 1] * (p.n // 2) if pcc else [p.dv] * p.n)


@dataclass
class PublicKey:
    params: Params
    A: list[list[list[int]]]
    T: list[list[int]]

    def to_bytes(self) -> bytes:
        p = self.params
        if (
            len(self.A) != p.k
            or any(len(row) != p.k or any(len(poly) != p.n for poly in row) for row in self.A)
            or len(self.T) != p.k
            or any(len(poly) != p.n for poly in self.T)
        ):
            raise ValueError("incorrect public-key matrix shape")
        coefficients = [x for row in self.A for poly in row for x in poly]
        coefficients += [x for poly in self.T for x in poly]
        if len(coefficients) != (p.k * p.k + p.k) * p.n or any(not 0 <= x < p.q for x in coefficients):
            raise ValueError("invalid public-key coefficients")
        return _PK_HEADER.pack(b"PCCP", _VERSION, p.n, p.k, p.q, p.eta, p.du, p.dv) + struct.pack(
            "<" + "H" * len(coefficients), *coefficients
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "PublicKey":
        if len(data) < _PK_HEADER.size:
            raise ValueError("truncated public key")
        magic, version, n, k, q, eta, du, dv = _PK_HEADER.unpack_from(data)
        if (magic, version) != (b"PCCP", _VERSION):
            raise ValueError("unknown public-key version")
        p = Params(n=n, k=k, q=q, eta=eta, du=du, dv=dv)
        count = (k * k + k) * n
        if len(data) != _PK_HEADER.size + count * 2:
            raise ValueError("incorrect public-key length")
        coefficients = list(struct.unpack_from("<" + "H" * count, data, _PK_HEADER.size))
        if any(x >= q for x in coefficients):
            raise ValueError("noncanonical public-key coefficient")
        offset = 0
        A = []
        for _ in range(k):
            row = []
            for _ in range(k):
                row.append(coefficients[offset : offset + n])
                offset += n
            A.append(row)
        T = []
        for _ in range(k):
            T.append(coefficients[offset : offset + n])
            offset += n
        return cls(p, A, T)


@dataclass
class SecretKey:
    pk: PublicKey
    S: list[list[int]]
    z: bytes

    def to_bytes(self) -> bytes:
        p = self.pk.params
        coefficients = [x for poly in self.S for x in poly]
        if len(self.S) != p.k or any(len(poly) != p.n for poly in self.S):
            raise ValueError("incorrect secret-key vector shape")
        if any(not -p.eta <= x <= p.eta for x in coefficients):
            raise ValueError("secret coefficient outside CBD support")
        if len(self.z) != KEY_BYTES:
            raise ValueError("rejection key z must be 32 bytes")
        public_bytes = self.pk.to_bytes()
        return (
            _SK_HEADER.pack(b"PCCS\x01", len(public_bytes))
            + public_bytes
            + struct.pack("<" + "h" * len(coefficients), *coefficients)
            + self.z
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "SecretKey":
        if len(data) < _SK_HEADER.size:
            raise ValueError("truncated secret key")
        magic, pk_length = _SK_HEADER.unpack_from(data)
        if magic != b"PCCS\x01":
            raise ValueError("unknown secret-key version")
        pk_end = _SK_HEADER.size + pk_length
        pk = PublicKey.from_bytes(data[_SK_HEADER.size : pk_end])
        p = pk.params
        count = p.n * p.k
        if len(data) != pk_end + count * 2 + KEY_BYTES:
            raise ValueError("incorrect secret-key length")
        coeffs = list(struct.unpack_from("<" + "h" * count, data, pk_end))
        if any(not -p.eta <= x <= p.eta for x in coeffs):
            raise ValueError("noncanonical secret-key coefficient")
        S = [coeffs[i : i + p.n] for i in range(0, count, p.n)]
        return cls(pk, S, data[-KEY_BYTES:])


def keygen(p: Params = PROFILES["poc"], seed: Optional[bytes] = None) -> tuple[PublicKey, SecretKey]:
    """A <- U(R_q^{k*k}), S,E <- CBD_eta; T = A*S + E."""
    rng = Coins(seed, domain=b"keygen")
    A = [
        [[rng.randbelow(p.q) for _ in range(p.n)] for _ in range(p.k)]
        for _ in range(p.k)
    ]
    S = [_small_poly(p, rng) for _ in range(p.k)]
    T = [poly_add(poly_dot(row, S, p), _small_poly(p, rng), p) for row in A]
    z = bytes(rng.randbelow(256) for _ in range(KEY_BYTES))
    pk = PublicKey(p, A, T)
    return pk, SecretKey(pk, S, z)


def encrypt(
    pk: PublicKey,
    message: Sequence[int],
    seed: Optional[bytes] = None,
    *,
    pcc: bool = True,
) -> bytes:
    """U = A^T R + E1; V = T^T R + e2 + floor(q/2)*m.

    Message length is n bits, because V is ONE polynomial. Despite the
    paper's M={0,1}^{kn} notation, its encryption formulas encode only n bits.
    """
    p = pk.params
    if len(message) != p.n or any(bit not in (0, 1) for bit in message):
        raise ValueError(f"message must be exactly {p.n} bits (0 or 1)")
    rng = Coins(seed, domain=b"encryption")
    R = [_small_poly(p, rng) for _ in range(p.k)]
    U = [
        poly_add(poly_dot([pk.A[row][col] for row in range(p.k)], R, p), _small_poly(p, rng), p)
        for col in range(p.k)
    ]
    v = poly_add(
        poly_add(poly_dot(pk.T, R, p), _small_poly(p, rng), p),
        [(p.q // 2) * bit for bit in message],
        p,
    )
    u_indices = [scalar_quantize(x, p.du, p.q) for poly in U for x in poly]
    v_indices = [scalar_quantize(x, p.dv, p.q) for x in v]
    if pcc:
        v_indices = [pcc_pair(v_indices[i], v_indices[i + 1], p.dv) for i in range(0, p.n, 2)]
    return pack_fields(u_indices + v_indices, _ciphertext_widths(p, pcc=pcc))


def _residual(sk: SecretKey, ciphertext: bytes, *, pcc: bool = True) -> list[int]:
    p = sk.pk.params
    values = unpack_fields(ciphertext, _ciphertext_widths(p, pcc=pcc))
    u_count = p.k * p.n
    U = [
        [scalar_reconstruct(x, p.du, p.q) for x in values[i : i + p.n]]
        for i in range(0, u_count, p.n)
    ]
    v_indices = values[u_count:]
    if pcc:
        v_indices = [x for code in v_indices for x in pcc_unpair(code, p.dv)]
    V = [scalar_reconstruct(x, p.dv, p.q) for x in v_indices]
    return poly_sub(V, poly_dot(sk.S, U, p), p)


def decrypt(sk: SecretKey, ciphertext: bytes, *, pcc: bool = True) -> list[int]:
    """Decode nearest 0 vs floor(q/2); raise ValueError on malformed bytes."""
    p = sk.pk.params
    return [scalar_quantize(x, 1, p.q) for x in _residual(sk, ciphertext, pcc=pcc)]


def max_noise(sk: SecretKey, ciphertext: bytes, message: Sequence[int], *, pcc: bool = True) -> int:
    """Maximum centered decryption error (diagnostic, not a security test)."""
    p = sk.pk.params
    if len(message) != p.n:
        raise ValueError("wrong message length")
    return max(
        abs(center(x - (p.q // 2) * bit, p.q))
        for x, bit in zip(_residual(sk, ciphertext, pcc=pcc), message)
    )


def _message_bytes(message: Sequence[int]) -> bytes:
    return pack_fields(message, [1] * len(message))


def encaps(
    pk: PublicKey,
    seed: Optional[bytes] = None,
    *,
    allow_insecure_research: bool = False,
) -> tuple[bytes, bytes]:
    """Experimental FO-style encapsulation with deterministic re-encryption.

    KEM messages have n bits of entropy. For n<256, use only with an explicit
    research override. n=256 is NOT sufficient to establish scheme security.
    """
    if pk.params.n < 256 and not allow_insecure_research:
        raise ValueError("n<256 KEM has inadequate message entropy; pass allow_insecure_research=True for tests only")
    rng = Coins(seed, domain=b"encaps-message")
    m = [rng.randbelow(2) for _ in range(pk.params.n)]
    m_bytes = _message_bytes(m)
    coins = _hash_parts(b"FO-G", m_bytes, pk.to_bytes())
    c = encrypt(pk, m, seed=coins, pcc=True)
    shared_key = _hash_parts(b"FO-H", m_bytes, c)
    return c, shared_key


def decaps(sk: SecretKey, ciphertext: bytes) -> bytes:
    """Implicit rejection: if re-encryption mismatches, output H'(z,c).

    Not constant-time. Python timing/side channels are NOT mitigated.
    """
    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")
    ok = False
    candidate_message = [0] * sk.pk.params.n
    try:
        candidate_message = decrypt(sk, ciphertext, pcc=True)
        candidate_bytes = _message_bytes(candidate_message)
        coins = _hash_parts(b"FO-G", candidate_bytes, sk.pk.to_bytes())
        expected = encrypt(sk.pk, candidate_message, seed=coins, pcc=True)
        ok = hmac.compare_digest(expected, ciphertext)
    except ValueError:
        candidate_bytes = _message_bytes(candidate_message)
    accept_key = _hash_parts(b"FO-H", candidate_bytes, ciphertext)
    reject_key = _hash_parts(b"FO-J", sk.z, ciphertext)
    return accept_key if ok else reject_key


if __name__ == "__main__":
    import json

    pk, sk = keygen()
    m = [i % 2 for i in range(pk.params.n)]
    c = encrypt(pk, m)
    assert decrypt(sk, c) == m
    print(json.dumps({
        "profile": "poc",
        "pke_roundtrip": True,
        "ciphertext_bytes": len(c),
        "warning": "Experimental research code; NOT safe for production use.",
    }, indent=2))
