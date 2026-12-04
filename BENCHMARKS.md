# PCC-MLWE benchmark results

- Run (UTC): 2026-12-04T01:41:16+00:00
- Python: 3.13.5 (CPython)
- CPU: AMD EPYC 9V74 80-Core Processor
- OS: Linux-6.18.64-x86_64-with-glibc2.41
- Seed: `20261204`
- Times: microseconds (us), wall-clock `perf_counter_ns`, no warmup
- Same message, keypair and encryption seed are used for each scalar/PCC pair.
- Profiles correspond to the **paper's dimension/width table**, NOT NIST-approved ML-KEM implementations.

## Ciphertext sizes and correctness

| Profile | Trials per mode | Scalar | PCC | Saved | Scalar failures | PCC failures | KEM failures | Max noise scalar / PCC |
|:--|--:|--:|--:|--:|--:|--:|--:|--:|
| poc | 1200 | 44 B | 43 B | 1 B | 0 | 0 | 0 | 25 / 25 |
| paper512 | 10 | 768 B | 752 B | 16 B | 0 | 0 | 0 | 228 / 436 |
| paper768 | 10 | 1088 B | 1072 B | 16 B | 0 | 0 | 0 | 230 / 424 |
| paper1024 | 10 | 1568 B | 1552 B | 16 B | 0 | 0 | 0 | 214 / 278 |

## Runtime: median (mean), microseconds

| Profile | KeyGen | Encrypt scalar | Decrypt scalar | Encrypt PCC | Decrypt PCC | Encaps PCC | Decaps PCC |
|:--|--:|--:|--:|--:|--:|--:|--:|
| poc | 227.7 (241.7) | 285.4 (306.5) | 33.1 (34.9) | 286.3 (304.2) | 34.5 (38.0) | 320.0 (342.5) | 336.6 (356.4) |
| paper512 | 22,912.0 (23,761.0) | 31,527.8 (31,928.2) | 5,955.8 (6,002.0) | 31,532.7 (31,875.1) | 5,873.4 (5,916.6) | 32,506.1 (32,620.8) | 37,653.4 (38,251.5) |
| paper768 | 48,430.0 (48,127.3) | 60,600.2 (61,223.3) | 8,421.1 (8,569.7) | 61,037.2 (61,048.8) | 8,482.2 (8,537.5) | 61,115.1 (61,684.5) | 69,673.2 (69,539.0) |
| paper1024 | 85,798.7 (85,838.5) | 100,120.8 (100,786.6) | 11,722.3 (12,240.2) | 100,644.6 (102,689.1) | 11,432.3 (11,500.3) | 99,030.0 (101,622.4) | 110,471.7 (111,442.2) |

## Interpreting the numbers

The bytes represent the **ciphertext only**, not the much larger public/secret key formats.
For n=256 the PCC savings are 128 bits = 16 bytes, by construction.
No failures in a finite experiment do **not** establish negligible failure probability or IND-CCA2 security.
With zero failures in N independent trials, the one-sided 95% upper confidence bound is
`1 - 0.05**(1/N)`; this is far too weak to imply e.g. a 2^-128 failure rate.
The n=16 KEM benchmark is explicitly unsafe and exists only to exercise the API.
Pure Python, schoolbook O(n^2) multiplication, and no constant-time behavior make these
timings unsuitable for comparing production cryptography implementations.
See `benchmarks.json` for p95 and p99 noise and detailed timing statistics.
