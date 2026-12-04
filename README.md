# PCC-MLWE: Pairwise Checkerboard Compression for Module-LWE

**Experimental Python reference implementation of a compact, lattice-based public-key encryption (PKE) scheme and an FO-style key encapsulation mechanism (KEM).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)

> **RESEARCH ONLY — DO NOT USE FOR PRODUCTION CRYPTOGRAPHY.** This project is *not* NIST ML-KEM, does not implement FIPS 203, has not been independently audited, does not run in constant time, and has no validated security-level or decryption-failure guarantee. A successful test suite or FO-style re-encryption check is not a proof of IND-CCA2 security. Use an audited, standards-compliant ML-KEM implementation for real systems.

## Author and reference

**Sergey Minasyan**  
Independent Researcher  
Email: **portsidelearn@gmail.com**

Based on the research manuscript:

> Sergey Minasyan, *Pairwise Checkerboard Compression for Module-LWE Encryption* (2026), supplied as the accompanying `pcc_mlwe_2026.pdf` source document (not redistributed in the software archive).

This repository is licensed under the **MIT License**, copyright **2026 Sergey Minasyan**; see [`LICENSE`](LICENSE).

## What PCC does

The construction works in the ring \(R_q = \mathbb{Z}_q[X]/(X^n+1)\). The PKE core follows the paper's matrices and products:

- **Key generation:** sample \(A \in R_q^{k\times k}\) uniformly and \(S,E\) using centered-binomial noise, then set \(T=AS+E\).
- **Encryption:** sample \(R,E_1,e_2\), compute \(U=A^\mathsf{T}R+E_1\) and \(V=T^\mathsf{T}R+e_2+\lfloor q/2\rfloor m\).
- **Compression:** round each coefficient of \(U\) to `du` bits; scalar-round each coefficient of \(V\) to `dv` bits, then map adjacent index pairs through a **serpentine (checkerboard) order** and drop one parity bit per pair.
- **Decryption:** reconstruct \(\hat U,\hat V\), compute \(\hat V-S^\mathsf{T}\hat U\), and decode each bit by the closest message representative.

For indices \((i,j)\in\{0,\ldots,2^{d_v}-1\}^2\), let \(L=2^{d_v}\):

```text
snake(i,j) = j*L + (i if j is even else L-1-i)
PCC(i,j)   = snake(i,j) // 2
unPCC(w)   = inverse_snake(2*w)
```

This uses **`2*dv - 1` bits per adjacent pair** rather than `2*dv` bits, saving **`n/2` bits per ciphertext**, independently of module rank `k`.

A separate public **scalar-rounding baseline** is provided for paired comparisons. The ciphertext is a canonical, little-endian bit string; unused high padding bits must be zero. Both modes use the same algebra, differing only in compression of `V`.

### FO-style KEM (experimental)

`encaps(pk)` generates a uniformly sampled `n`-bit message `m`, deterministically re-encrypts under coins `G(m, pk)` derived with domain-separated SHAKE-256, and returns `(ciphertext, H(m, ciphertext))`. `decaps(sk, ciphertext)` recomputes the ciphertext and returns the same 32-byte key only if the re-encryption check succeeds; otherwise it returns a pseudorandom-looking rejection key derived from the secret `z` and ciphertext.

This follows the **high-level wrapper described in Section 4.3** of the manuscript, but is **not the byte-compatible Fujisaki–Okamoto transform used by NIST ML-KEM**. The security of the exact instantiation has not been established.

## Parameter profiles and ciphertext sizes

| Research profile | `n` | `k` | `q` | `eta` | `du` | `dv` | Scalar ciphertext | PCC ciphertext | Savings |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| `poc` | 16 | 1 | 3329 | 2 | 12 | 10 | 44 B | 43 B | 1 B |
| `paper512` | 256 | 2 | 3329 | 2 | 10 | 4 | 768 B | 752 B | 16 B |
| `paper768` | 256 | 3 | 3329 | 2 | 10 | 4 | 1088 B | 1072 B | 16 B |
| `paper1024` | 256 | 4 | 3329 | 2 | 11 | 5 | 1568 B | 1552 B | 16 B |

**Important distinction:** The full-size profiles reproduce the paper's **ciphertext dimensions and rounding widths**, not standardized ML-KEM's entire construction. For example, FIPS 203 uses different noise parameters for ML-KEM-512, specifies seed-expanded matrices and NTT encoding, and defines its own KEM transformation. Do not assign NIST security categories to these experimental profiles.

The `poc` profile has just **16 bits of message entropy**, which makes it categorically unsafe for key encapsulation. Accordingly, `encaps()` refuses `n < 256` unless the caller explicitly passes `allow_insecure_research=True` for tests.

## Installation and quick start

Requires **Python 3.10 or later**. No third-party runtime dependencies. From the project root:

```bash
python ppc_mlwe.py
python -m unittest discover -s tests -v
```

Public-key encryption with the fast proof-of-concept profile:

```python
from ppc_mlwe import PROFILES, keygen, encrypt, decrypt

pk, sk = keygen(PROFILES["poc"])
message = [0, 1] * 8                       # n = 16 message bits
ciphertext = encrypt(pk, message, pcc=True)
assert decrypt(sk, ciphertext, pcc=True) == message
print(len(ciphertext))                     # 43 bytes

# Same inputs, but ordinary scalar compression of V:
scalar_ct = encrypt(pk, message, pcc=False)
assert decrypt(sk, scalar_ct, pcc=False) == message
print(len(scalar_ct))                      # 44 bytes
```

Experimental FO-style KEM with a 256-bit message (still **not production safe**):

```python
from ppc_mlwe import PROFILES, keygen, encaps, decaps

pk, sk = keygen(PROFILES["paper512"])
ciphertext, alice_key = encaps(pk)
bob_key = decaps(sk, ciphertext)
assert alice_key == bob_key
assert len(alice_key) == 32
```

Keys have custom, portable `to_bytes()`/`from_bytes()` formats. Treat serialized secret keys as highly sensitive, and do **not** assume interoperability with ML-KEM or Kyber.

You can supply explicit **32-byte seeds** to `keygen()`, `encrypt()` and `encaps()` to reproduce tests; normally omit the seed, which uses OS entropy through the Python `secrets` module. Test seeds are **not suitable for real key generation**.

## Benchmarks

Reproduce the included results (default seed `20261204`):

```bash
python benchmark.py --trials-poc 1200 --trials-full 10
```

This writes `benchmarks.json` (exact machine-readable samples/statistics) and `BENCHMARKS.md` (human-readable comparison). You can increase sample counts, e.g. `--trials-full 100`; full-size polynomial multiplication is quadratic in `n` and will be slow in pure Python.

**Observed measurements** on the machine used to generate this release (Python 3.13.5, AMD EPYC 9V74):

| Profile | Trials per mode | Scalar | PCC | Savings | Scalar failures | PCC failures | KEM failures |
|:--|--:|--:|--:|--:|--:|--:|--:|
| `poc` | 1200 | 44 B | 43 B | 1 B | 0 | 0 | 0 |
| `paper512` | 10 | 768 B | 752 B | 16 B | 0 | 0 | 0 |
| `paper768` | 10 | 1088 B | 1072 B | 16 B | 0 | 0 | 0 |
| `paper1024` | 10 | 1568 B | 1552 B | 16 B | 0 | 0 | 0 |

For detailed **median/mean/p95 latency for KeyGen, Encrypt, Decrypt, Encaps and Decaps**, as well as `max_noise`, `p99_noise` and the environment, see [`BENCHMARKS.md`](BENCHMARKS.md) and [`benchmarks.json`](benchmarks.json). Benchmark timings may change significantly between computers and interpreter versions.

**Zero observed failures do not imply negligible failure probability.** With no failures in 1200 trials, the one-sided 95% upper bound is about **0.249%**, not \(2^{-128}\). For 10 trials, the corresponding bound is about **25.9%**. Security and correctness at large dimensions require substantially stronger analysis and testing.

## Potential applications — after validation and engineering

PCC investigates a simple **bandwidth-reduction technique** for the *ciphertext* of a lattice-based public-key scheme. A validated and cryptographically audited derivative **could be investigated** for:

1. **Hybrid post-quantum key exchange** in communication protocols (for example TLS, VPN tunnels, SSH-style handshakes) where ciphertext size matters.
2. **Bandwidth-constrained IoT and telemetry**, including device bootstrapping over expensive or low-throughput links.
3. **Secure messaging and end-to-end session establishment**, where KEM output would be passed to a secure symmetric-key derivation / AEAD construction.
4. **Firmware or device-management channels** that need repeated short key establishment messages.
5. **Research, teaching and reproducible evaluation** of joint scalar/vector quantization, compression-induced noise, and lattice-KEM design trade-offs.

**This particular implementation is only suitable for item 5.** It does not directly encrypt files, streams or chat messages: like other KEMs, it *derives a shared key*, which a separate, properly designed symmetric encryption protocol would use. The 16-byte ciphertext reduction is real **for the encoded structure**, but it is not automatically a net protocol savings after headers and key sizes are considered.

## Security limitations and specification notes

- The manuscript's message space is written as \(\{0,1\}^{kn}\), while its actual ciphertext has **one** message-bearing polynomial `V` of degree `n`; this implementation therefore encrypts **`n` bits**, following the executable formulas, not `k*n` bits.
- The manuscript's worst-case and statistical correctness arguments require further work at `k > 1`: in particular, the noise contribution has a `k` dependence, and the effects of scalar rounding of `U` must be included explicitly. Its full-size failure probability and security estimates are **not validated by this code**.
- Domain-separated SHAKE-256 and rejection sampling are used in a deterministic testable sampler; this is **not a NIST-validated DRBG**.
- Secret-dependent operations, key generation, decryption, re-encryption and rejection paths are **not constant-time**. Python cannot provide the side-channel protections required for production cryptography.
- The exact source manuscript's security reductions (IND-CPA, IND-CCA2) have **not** been independently verified here. Finite tests, pack/unpack checks and FO-like re-encryption are not a replacement for a formal security proof or external cryptanalysis.
- Custom key and ciphertext encodings are **not** FIPS 203 encodings; no interoperability is claimed. This research version uses schoolbook polynomial multiplication instead of a secure optimized NTT implementation.

For more mathematical detail, see [`docs/IMPLEMENTATION_NOTES.md`](docs/IMPLEMENTATION_NOTES.md).

## Project contents

```text
ppc_mlwe.py                    PKE, PCC quantizer, serialization, experimental FO-KEM
benchmark.py                   Paired microbenchmarks (scalar versus PCC)
benchmarks.json                Measured results, timing distributions and environment
BENCHMARKS.md                  Human-readable benchmark table
README.md                      This project guide
LICENSE                        MIT License
pyproject.toml                 Package metadata
CITATION.cff                   Academic software citation metadata
test_vectors.json              Deterministic known-answer vectors (SHA-256 digests)
tests/test_ppc_mlwe.py         Unit and integration tests
docs/IMPLEMENTATION_NOTES.md   Spec reconciliation and limitations
```

## License

**MIT License**, © **2026 Sergey Minasyan**. See [`LICENSE`](LICENSE).

## Кратко по-русски

**PCC-MLWE** — исследовательская схема постквантового шифрования на Module-LWE, сокращающая второй компонент шифротекста на **1 бит на пару коэффициентов** (то есть на **16 байт** при `n = 256`). В репозитории есть PKE, экспериментальная FO-KEM, тесты, воспроизводимые бенчмарки и MIT License. **Автор: Sergey Minasyan.** Код предназначен **для исследований и сравнения квантователей**, а не для защиты реальных данных; для промышленного применения следует выбирать проверенные реализации стандартизованного ML-KEM.
