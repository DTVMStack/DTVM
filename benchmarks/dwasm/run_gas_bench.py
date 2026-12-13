#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""ABBA benchmark runner for gas-metered dWasm loop batching benchmarks."""

import argparse
import json
import random
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

BENCH_DIR = Path(__file__).resolve().parent

CASES = [
    {"id": "gas_hash_acc", "wat": "gas_hash_acc.wat", "fn": "bench", "args": ["20000000"]},
    {"id": "gas_array_dot", "wat": "gas_array_dot.wat", "fn": "bench", "args": ["4000"]},
    {"id": "gas_memcpy_fwd", "wat": "gas_memcpy_fwd.wat", "fn": "bench", "args": ["3000"]},
    {"id": "gas_memcpy_bwd", "wat": "gas_memcpy_bwd.wat", "fn": "bench", "args": ["3000"]},
    {"id": "gas_fib_iter", "wat": "gas_fib_iter.wat", "fn": "bench", "args": ["5000"]},
]


def run_once(cmd):
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stderr: {proc.stderr.decode('utf-8', 'replace')[:400]}"
        )
    return dt_ms, proc.stdout.strip()


def paired_ci_pct(base_vals, cand_vals, seed=42):
    assert len(base_vals) == len(cand_vals)
    n = len(base_vals)
    rng = random.Random(seed)
    ratios = []
    for _ in range(4000):
        idx = [rng.randrange(n) for _ in range(n)]
        bm = statistics.median(base_vals[i] for i in idx)
        cm = statistics.median(cand_vals[i] for i in idx)
        ratios.append((cm - bm) / bm * 100.0)
    ratios.sort()
    return ratios[int(0.025 * len(ratios))], ratios[int(0.975 * len(ratios))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--cand", required=True)
    ap.add_argument("--mode-flags", default="-m multipass --disable-multipass-multithread")
    ap.add_argument("--rounds", type=int, default=11)
    ap.add_argument("--gas-limit", default="100000000000")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    mode_flags = args.mode_flags.split()
    results = []

    with tempfile.TemporaryDirectory(prefix="dwasm-gas-bench-") as tmpdir:
        tmp = Path(tmpdir)
        for case in CASES:
            wat = BENCH_DIR / case["wat"]
            wasm = tmp / f"{case['id']}.wasm"
            subprocess.check_call(["wat2wasm", str(wat), "-o", str(wasm)])

            def make_cmd(dtvm_bin):
                return [
                    "taskset", "-c", "0", str(dtvm_bin), *mode_flags,
                    "--gas-limit", str(args.gas_limit),
                    "-f", case["fn"], str(wasm),
                    "--args", *case["args"],
                ]

            base_cmd = make_cmd(args.base)
            cand_cmd = make_cmd(args.cand)

            # Warmup + output equality check
            _, out_b = run_once(base_cmd)
            _, out_c = run_once(cand_cmd)
            match = (out_b == out_c)

            base_samples = []
            cand_samples = []
            for _ in range(args.rounds):
                b1, ob1 = run_once(base_cmd)
                c1, oc1 = run_once(cand_cmd)
                c2, oc2 = run_once(cand_cmd)
                b2, ob2 = run_once(base_cmd)
                if ob1 != out_b or oc1 != out_b or oc2 != out_b or ob2 != out_b:
                    match = False
                base_samples.extend([b1, b2])
                cand_samples.extend([c1, c2])

            b_med = statistics.median(base_samples)
            c_med = statistics.median(cand_samples)
            delta_pct = (c_med - b_med) / b_med * 100.0
            ci_lo, ci_hi = paired_ci_pct(base_samples, cand_samples)
            res = {
                "case": case["id"],
                "rounds": args.rounds,
                "samples": len(base_samples),
                "match": match,
                "output": out_b.decode("utf-8", "replace"),
                "base_median_ms": round(b_med, 3),
                "base_min_ms": round(min(base_samples), 3),
                "base_max_ms": round(max(base_samples), 3),
                "cand_median_ms": round(c_med, 3),
                "cand_min_ms": round(min(cand_samples), 3),
                "cand_max_ms": round(max(cand_samples), 3),
                "delta_pct": round(delta_pct, 2),
                "speedup": round(b_med / c_med, 3),
                "ci95_pct": [round(ci_lo, 2), round(ci_hi, 2)],
            }
            results.append(res)
            print(
                f"{case['id']:18s} base={res['base_median_ms']:7.2f}ms "
                f"[{res['base_min_ms']:.2f}..{res['base_max_ms']:.2f}] "
                f"cand={res['cand_median_ms']:7.2f}ms "
                f"[{res['cand_min_ms']:.2f}..{res['cand_max_ms']:.2f}] "
                f"delta={res['delta_pct']:+6.2f}% ({res['speedup']:.3f}x) "
                f"CI=[{res['ci95_pct'][0]:+.2f}%, {res['ci95_pct'][1]:+.2f}%] "
                f"match={res['match']}",
                flush=True,
            )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps({
        "base": args.base,
        "cand": args.cand,
        "mode_flags": mode_flags,
        "results": results,
    }, indent=2))
    print(f"Wrote {out_path}")


if __name__ == "__main__":
    main()
