#!/usr/bin/env python3
"""Reproducible, fair-ish paired microbenchmarks for experimental PCC-MLWE.

Each mode uses the SAME per-trial key, message and encryption seed. Timings
are wall-clock and include reference Python arithmetic and seeded sampling.
Measurements are not constant-time or production performance claims.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
import platform
import statistics
import time
from typing import Callable

from ppc_mlwe import (
    Coins,
    PROFILES,
    Params,
    decaps,
    decrypt,
    encaps,
    encrypt,
    keygen,
    max_noise,
)


def _seed(root_seed: int, profile: str, trial: int, purpose: str) -> bytes:
    data = f"PCC-BENCH-v1/{root_seed}/{profile}/{trial}/{purpose}".encode("ascii")
    return hashlib.shake_256(data).digest(32)


def _timed(storage: dict[str, list[float]], label: str, fn: Callable, *args, **kwargs):
    before = time.perf_counter_ns()
    answer = fn(*args, **kwargs)
    storage.setdefault(label, []).append((time.perf_counter_ns() - before) / 1000)
    return answer


def _quantiles(values: list[float]) -> dict[str, float]:
    sorted_values = sorted(values)
    n = len(values)
    return {
        "mean": round(statistics.mean(values), 2),
        "median": round(statistics.median(values), 2),
        "p95": round(sorted_values[math.ceil(0.95 * n) - 1], 2),
        "min": round(sorted_values[0], 2),
        "max": round(sorted_values[-1], 2),
    }


def run_profile(name: str, p: Params, trials: int, seed: int) -> dict:
    if trials < 1:
        raise ValueError("trials must be >= 1")
    stats = {
        mode: {"timings": {}, "failures": 0, "noises": []}
        for mode in ("scalar", "pcc")
    }
    keygen_times: dict[str, list[float]] = {}
    kem_times: dict[str, list[float]] = {}
    kem_failures = 0

    for i in range(trials):
        pk, sk = _timed(keygen_times, "keygen", keygen, p, _seed(seed, name, i, "keygen"))
        rng = Coins(_seed(seed, name, i, "message"), domain=b"benchmark-message")
        message = [rng.randbelow(2) for _ in range(p.n)]
        encryption_seed = _seed(seed, name, i, "pke-coins")
        for mode in ("scalar", "pcc"):
            pcc = mode == "pcc"
            record = stats[mode]
            ct = _timed(record["timings"], "encrypt", encrypt, pk, message, encryption_seed, pcc=pcc)
            recovered = _timed(record["timings"], "decrypt", decrypt, sk, ct, pcc=pcc)
            record["failures"] += int(recovered != message)
            record["noises"].append(max_noise(sk, ct, message, pcc=pcc))
            assert len(ct) == p.ciphertext_bytes(pcc=pcc)
        ciphertext, shared = _timed(
            kem_times, "encaps", encaps, pk, _seed(seed, name, i, "encap-seed"),
            allow_insecure_research=(p.n < 256),
        )
        recovered_shared = _timed(kem_times, "decaps", decaps, sk, ciphertext)
        kem_failures += int(shared != recovered_shared)

    def _mode_summary(mode: str) -> dict:
        record = stats[mode]
        noises = sorted(record["noises"])
        fails = record["failures"]
        return {
            "trials": trials,
            "failures": fails,
            "observed_failure_rate": fails / trials,
            "zero_failure_upper_95": round(1 - 0.05 ** (1 / trials), 8) if fails == 0 else None,
            "max_noise": noises[-1],
            "p99_noise": noises[math.ceil(trials * 0.99) - 1],
            "ciphertext_bits": p.ciphertext_bits(pcc=(mode == "pcc")),
            "ciphertext_bytes": p.ciphertext_bytes(pcc=(mode == "pcc")),
            "timing_us": {k: _quantiles(v) for k, v in record["timings"].items()},
        }

    return {
        "parameters": {"n": p.n, "k": p.k, "q": p.q, "eta": p.eta, "du": p.du, "dv": p.dv},
        "scalar": _mode_summary("scalar"),
        "pcc": _mode_summary("pcc"),
        "saved_bits": p.n // 2,
        "saved_bytes": p.ciphertext_bytes(pcc=False) - p.ciphertext_bytes(pcc=True),
        "keygen_timing_us": _quantiles(keygen_times["keygen"]),
        "kem": {
            "trials": trials,
            "failures": kem_failures,
            "observed_failure_rate": kem_failures / trials,
            "encaps_timing_us": _quantiles(kem_times["encaps"]),
            "decaps_timing_us": _quantiles(kem_times["decaps"]),
            "shared_secret_bytes": 32,
            "warning": "n<256: KEM is explicitly forced for research only" if p.n < 256 else
                       "experimental, unaudited; IND-CCA2 security has not been demonstrated",
        },
    }


def _cpu_model() -> str:
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def run_all(*, trials_poc: int = 1200, trials_full: int = 20, seed: int = 20261204, profiles=None) -> dict:
    selected = list(PROFILES) if profiles is None else profiles
    return {
        "description": "PCC-MLWE experimental Python microbenchmark; no security claims",
        "generated_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "environment": {
            "python": platform.python_version(),
            "python_implementation": platform.python_implementation(),
            "machine": platform.machine(),
            "platform": platform.platform(),
            "cpu": _cpu_model(),
            "cpu_count_reported": os.cpu_count(),
            "time_source": "time.perf_counter_ns",
        },
        "root_seed": seed,
        "method": "fresh keypair per trial; paired PKE seed/message for scalar/PCC; no warmup; wall-clock microbenchmarks",
        "profiles": {
            name: run_profile(name, PROFILES[name], trials_poc if name == "poc" else trials_full, seed)
            for name in selected
        },
    }


def render_markdown(data: dict) -> str:
    environment = data["environment"]
    lines = [
        "# PCC-MLWE benchmark results",
        "",
        f"- Run (UTC): {data['generated_utc']}",
        f"- Python: {environment['python']} ({environment['python_implementation']})",
        f"- CPU: {environment['cpu']}",
        f"- OS: {environment['platform']}",
        f"- Seed: `{data['root_seed']}`",
        "- Times: microseconds (us), wall-clock `perf_counter_ns`, no warmup",
        "- Same message, keypair and encryption seed are used for each scalar/PCC pair.",
        "- Profiles correspond to the **paper's dimension/width table**, NOT NIST-approved ML-KEM implementations.",
        "",
        "## Ciphertext sizes and correctness",
        "",
        "| Profile | Trials per mode | Scalar | PCC | Saved | Scalar failures | PCC failures | KEM failures | Max noise scalar / PCC |",
        "|:--|--:|--:|--:|--:|--:|--:|--:|--:|",
    ]
    for name, result in data["profiles"].items():
        a, b = result["scalar"], result["pcc"]
        lines.append(
            f"| {name} | {a['trials']} | {a['ciphertext_bytes']} B | {b['ciphertext_bytes']} B | "
            f"{result['saved_bytes']} B | {a['failures']} | {b['failures']} | "
            f"{result['kem']['failures']} | {a['max_noise']} / {b['max_noise']} |"
        )
    lines.extend([
        "",
        "## Runtime: median (mean), microseconds",
        "",
        "| Profile | KeyGen | Encrypt scalar | Decrypt scalar | Encrypt PCC | Decrypt PCC | Encaps PCC | Decaps PCC |",
        "|:--|--:|--:|--:|--:|--:|--:|--:|",
    ])
    for name, result in data["profiles"].items():
        def fmt(stat):
            return f"{stat['median']:,.1f} ({stat['mean']:,.1f})"
        a, b, kem = result["scalar"], result["pcc"], result["kem"]
        lines.append(
            f"| {name} | {fmt(result['keygen_timing_us'])} | "
            f"{fmt(a['timing_us']['encrypt'])} | {fmt(a['timing_us']['decrypt'])} | "
            f"{fmt(b['timing_us']['encrypt'])} | {fmt(b['timing_us']['decrypt'])} | "
            f"{fmt(kem['encaps_timing_us'])} | {fmt(kem['decaps_timing_us'])} |"
        )
    lines.extend([
        "",
        "## Interpreting the numbers",
        "",
        "The bytes represent the **ciphertext only**, not the much larger public/secret key formats.",
        "For n=256 the PCC savings are 128 bits = 16 bytes, by construction.",
        "No failures in a finite experiment do **not** establish negligible failure probability or IND-CCA2 security.",
        "With zero failures in N independent trials, the one-sided 95% upper confidence bound is",
        "`1 - 0.05**(1/N)`; this is far too weak to imply e.g. a 2^-128 failure rate.",
        "The n=16 KEM benchmark is explicitly unsafe and exists only to exercise the API.",
        "Pure Python, schoolbook O(n^2) multiplication, and no constant-time behavior make these",
        "timings unsuitable for comparing production cryptography implementations.",
        "See `benchmarks.json` for p95 and p99 noise and detailed timing statistics.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials-poc", type=int, default=1200)
    parser.add_argument("--trials-full", type=int, default=20)
    parser.add_argument("--seed", type=int, default=20261204)
    parser.add_argument("--profiles", nargs="+", choices=sorted(PROFILES), default=list(PROFILES))
    parser.add_argument("--json", default="benchmarks.json", help="JSON output path")
    parser.add_argument("--markdown", default="BENCHMARKS.md", help="Markdown output path")
    args = parser.parse_args()
    result = run_all(trials_poc=args.trials_poc, trials_full=args.trials_full, seed=args.seed, profiles=args.profiles)
    with open(args.json, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    with open(args.markdown, "w", encoding="utf-8") as handle:
        handle.write(render_markdown(result))
    print(render_markdown(result))


if __name__ == "__main__":
    main()
