# Implementation notes and correspondence to the paper

Source: Sergey Minasyan, *Pairwise Checkerboard Compression for Module-LWE Encryption* (2026), Sections 2–5. These notes describe **implementation choices and unresolved security questions**, not an independent security proof.

## Algebraic correspondence

We implement `R_q = Z_q[X]/(X^n + 1)` with exact, schoolbook negacyclic multiplication. For a `k x k` polynomial matrix `A`, vectors `S`, `E`, `R`, `E1` in `R_q^k` and single polynomial `e2`:

```text
KeyGen:  T = A*S + E
Encrypt: U = transpose(A)*R + E1
         V = transpose(T)*R + e2 + floor(q/2)*m
Decrypt: W = decompress(V) - transpose(S)*decompress(U)
         m[i] = nearest of 0, floor(q/2) for W[i] mod q
```

Both `U` and `V` are compressed as specified in Definition 3.1. `U` is rounded coefficient-wise to `du` bits; `V` is first rounded to `dv` bits and then compressed pairwise. The baseline uses scalar `dv`-bit rounding of every `V` coefficient. Pairwise packing uses `j*L+i` on even rows, `j*L+(L-1-i)` on odd rows, and transmits its quotient by two. Reconstruction multiplies the quotient by two and reverses the serpentine order. All arithmetic is integer-only to avoid floating-point tie inconsistencies.

For a degree-`n` single-polynomial `V`, there are `n/2` pairs, and the **exact serialized ciphertext length** is:

```text
baseline bits = k*n*du + n*dv
PCC bits      = k*n*du + n*dv - n/2
```

The public key stores the full explicit `A` matrix instead of using ML-KEM's seed-based key layout; only ciphertexts are comparable in size to Table 1, **not public keys**.

## Clarification: message space `n` versus `k*n`

Definition 3.1 uses `M = {0,1}^{kn}` and calls `m` "k polynomials", but the encryption equation `V = T^T R + e2 + mu` yields **one polynomial V with n coefficients**, while the correction term `S^T U` is also one polynomial. Therefore the written construction cannot directly encode `k*n` bits in this `V`. Our implementation encodes **exactly n bits** in `V`, matching the original `ppc_mlwe.py` and the executable algebra. A genuine `k*n`-bit message interface would need a different PKE construction and a fresh security analysis.

## Error decomposition and proof status

For uncompressed components, using `T=AS+E`:

```text
V - S^T U - mu = e2 + E^T R - S^T E1
```

After applying round/decompress operations, a more complete decomposition is:

```text
V_hat - S^T U_hat - mu
 = e2 + E^T R - S^T E1
   + (V_hat - V) - S^T (U_hat - U)
```

Thus correctness bounds for `k>1` must account for **sums of k products** as well as the **error amplified by the secret `S` when rounding the vector U**. The paper's displayed worst-case `2*n*eta^2 + eta + 2*Delta` does not explicitly account for these terms. In particular, treating scalar rounding of `U` as already "absorbed" is not by itself a rigorous uniform bound. A correct tight failure probability requires an analysis of the actual dependency structure of the errors, their convolution/tails, and the complete parameter set.

The paper's IND-CPA/IND-CCA2 arguments rely on additional smoothing and decryption-failure conditions. **Neither the numerical security estimates nor these reductions are re-proved or validated by this repository.** Deterministic public post-processing cannot increase statistical distance once a suitable security hybrid is established, but it does not in isolation establish the security of an inadequately analyzed encryption core. The experimental FO-style wrapper also needs a careful KEM-specific proof and implementation security review.

## Differences from standard ML-KEM (FIPS 203)

This project is neither a Kyber implementation nor a conformant ML-KEM implementation. In particular:

- `paper512` has `eta=2` following the manuscript, while standardized ML-KEM-512 uses distinct noise parameters `eta1=3`, `eta2=2`.
- The matrix `A` is stored explicitly and generated with our SHAKE-based sampling; standardized ML-KEM uses seed-generated NTT-domain matrices with a prescribed sampling/encoding procedure.
- The ciphertext-compression operation is **PCC**, not FIPS 203's prescribed scalar compression of `V`.
- The shared-key computation and FO-like rejection use a research-specific, length-prefixed SHAKE-256 domain separation; NIST has its own specified KEM algorithms.
- All arithmetic is schoolbook Python, not constant-time, not optimized, and not hardened against side channels.
- The prototype `n=16` is **not remotely comparable to a post-quantum security level**. It exists to test the quantizer and algebra.

See the [official FIPS 203 publication](https://csrc.nist.gov/pubs/fips/203/final) for approved ML-KEM and parameter requirements.

## Wire formats

`PublicKey.to_bytes()`:

```text
"PCCP" (4 bytes) | version=1 (1 byte)
| n,k,q,eta,du,dv (six unsigned little-endian 16-bit integers)
| coefficients of A in row-major order (uint16 LE, k*k*n terms)
| coefficients of T (uint16 LE, k*n terms)
```

`SecretKey.to_bytes()`:

```text
"PCCS\x01" (5 bytes) | public-key byte length (uint32 LE)
| public-key bytes | coefficients of S (int16 LE, k*n terms)
| rejection seed z (32 bytes)
```

Ciphertexts are packed by concatenating, **least-significant bit first**, the scalar-rounded `U` indices, followed by either scalar-rounded `V` indices (`dv` bits each) or `n/2` PCC pair indices (`2*dv-1` bits each). Padding bits in the last byte must be zero. The ciphertext does **not** contain a mode identifier: callers must supply the `pcc` flag for PKE. The KEM always uses PCC. These formats are custom and should not be used as independent interoperability specifications without a versioned protocol design and cryptographic review.

## Benchmark meaning

The generated benchmark uses **new seeded key pairs for each trial**, with the **same key, same message and same encryption coins** in the scalar and PCC arms. This is intentionally a different random sequence from the legacy single-key 1,200-trial script. `max_noise` and `p99_noise` are diagnostics on observed decrypt residuals, not measures of IND-CPA/CCA security. Finite observations provide no negligible-failure proof.
