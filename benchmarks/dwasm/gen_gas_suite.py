#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic generator for extended dWasm gas-metered loop & memory benchmarks.

Emits pure-WAT modules using the `__instrumented_use_gas(i64)` convention so no
binary `.wasm` blobs need to be committed. Covers both:
  - DwasmGasBatch-eligible loops (constant gas, call-free, counted, provable bounds)
  - DwasmGasBatch-ineligible loops (non-uniform gas, helper calls, dynamic gas,
    early exits, small/tail-heavy iterations) as metering-overhead baselines.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List

EXTENDED_CASES: List[Dict[str, object]] = [
    # --- Eligible patterns ---
    {
        "id": "gas_byte_xor",
        "eligible": True,
        "category": "memory-i8",
        "fn": "bench",
        "args": ["4000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible: bottom-tested byte-wise XOR transform + checksum with stepped pointer.
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i32)
    (local $r i32)
    (local $p i32)
    (local $rem i32)
    (local $acc i32)
    (local $v i32)
    (local.set $p (i32.const 0))
    (local.set $rem (i32.const 4096))
    (loop $init
      (call $gas (i64.const 9))
      (i32.store8 (local.get $p) (i32.and (local.get $p) (i32.const 255)))
      (local.set $p (i32.add (local.get $p) (i32.const 1)))
      (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
      (br_if $init (i32.gt_u (local.get $rem) (i32.const 0))))

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $p (i32.const 0))
        (local.set $rem (i32.const 4096))
        (loop $inner
          (call $gas (i64.const 13))
          (local.set $v (i32.xor (i32.load8_u (local.get $p)) (i32.const 0xa5)))
          (i32.store8 (local.get $p) (local.get $v))
          (local.set $acc (i32.add (local.get $acc) (local.get $v)))
          (local.set $p (i32.add (local.get $p) (i32.const 1)))
          (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
          (br_if $inner (i32.gt_u (local.get $rem) (i32.const 0))))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $acc))
)
""",
    },
    {
        "id": "gas_strided_sum",
        "eligible": True,
        "category": "memory-strided",
        "fn": "bench",
        "args": ["4000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible: top-tested strided i32 memory reduction (stride 16 bytes, 2048 elems).
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i64)
    (local $r i32)
    (local $i i32)
    (local $n i32)
    (local $sum i64)
    (local.set $n (i32.const 2048))
    (block $init_done
      (loop $init
        (br_if $init_done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 11))
        (i32.store
          (i32.shl (local.get $i) (i32.const 4))
          (i32.add (i32.mul (local.get $i) (i32.const 7)) (i32.const 3)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $init)))

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 15))
            (br_if $inner_done (i32.ge_u (local.get $i) (local.get $n)))
            (local.set $sum
              (i64.add
                (local.get $sum)
                (i64.extend_i32_s
                  (i32.load (i32.shl (local.get $i) (i32.const 4))))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $sum))
)
""",
    },
    {
        "id": "gas_prefix_scan",
        "eligible": True,
        "category": "memory-dep",
        "fn": "bench",
        "args": ["3000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible: in-place running prefix sum (loop-carried accumulator + i32 load/store).
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i32)
    (local $r i32)
    (local $i i32)
    (local $n i32)
    (local $addr i32)
    (local $run i32)
    (local.set $n (i32.const 4096))
    (local.set $i (i32.const 0))
    (block $init_done
      (loop $init
        (br_if $init_done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 9))
        (i32.store
          (i32.shl (local.get $i) (i32.const 2))
          (i32.and (local.get $i) (i32.const 31)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $init)))

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 17))
            (br_if $inner_done (i32.ge_u (local.get $i) (local.get $n)))
            (local.set $addr (i32.shl (local.get $i) (i32.const 2)))
            (local.set $run (i32.add (local.get $run) (i32.load (local.get $addr))))
            (i32.store (local.get $addr) (local.get $run))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $run))
)
""",
    },
    {
        "id": "gas_popcount_fold",
        "eligible": True,
        "category": "alu-only",
        "fn": "bench",
        "args": ["15000000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible: pure-ALU bottom-tested loop with i32.popcnt / i32.clz and constant gas.
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (local.set $acc (i32.const 1))
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 13))
          (local.set $acc
            (i32.add
              (local.get $acc)
              (i32.xor
                (i32.popcnt (i32.add (local.get $i) (local.get $acc)))
                (i32.clz (i32.or (local.get $i) (i32.const 1))))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
)
""",
    },
    {
        "id": "gas_saxpy_f64",
        "eligible": True,
        "category": "memory-f64",
        "fn": "bench",
        "args": ["4000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible: f64 SAXPY (y[i] = a * x[i] + y[i]) over 2048 elements, scaled index i << 3.
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i64)
    (local $r i32)
    (local $i i32)
    (local $n i32)
    (local $base_y i32)
    (local $off i32)
    (local $a f64)
    (local.set $n (i32.const 2048))
    (local.set $base_y (i32.const 16384))
    (local.set $a (f64.const 1.0001))

    (block $init_done
      (loop $init
        (br_if $init_done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 11))
        (local.set $off (i32.shl (local.get $i) (i32.const 3)))
        (f64.store (local.get $off) (f64.convert_i32_u (i32.and (local.get $i) (i32.const 63))))
        (f64.store (i32.add (local.get $base_y) (local.get $off)) (f64.const 1.0))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $init)))

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 21))
            (br_if $inner_done (i32.ge_u (local.get $i) (local.get $n)))
            (local.set $off (i32.shl (local.get $i) (i32.const 3)))
            (f64.store
              (i32.add (local.get $base_y) (local.get $off))
              (f64.add
                (f64.mul (local.get $a) (f64.load (local.get $off)))
                (f64.load (i32.add (local.get $base_y) (local.get $off)))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (i64.reinterpret_f64 (f64.load (local.get $base_y))))
)
""",
    },
    # --- Ineligible patterns (DwasmGasBatch must reject; overhead baselines) ---
    {
        "id": "gas_branchy_filter",
        "eligible": False,
        "category": "ineligible-multi-gas",
        "fn": "bench",
        "args": ["5000000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Ineligible: conditional branch with two distinct per-iteration gas charges.
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (if (i32.and (local.get $i) (i32.const 1))
            (then
              (call $gas (i64.const 19))
              (local.set $acc (i32.add (local.get $acc) (i32.mul (local.get $i) (i32.const 3)))))
            (else
              (call $gas (i64.const 11))
              (local.set $acc (i32.xor (local.get $acc) (local.get $i)))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
)
""",
    },
    {
        "id": "gas_helper_call",
        "eligible": False,
        "category": "ineligible-call",
        "fn": "bench",
        "args": ["3000000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Ineligible: loop body calls a separate helper function with its own gas charge.
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func $mix (param $a i32) (param $b i32) (result i32)
    (call $gas (i64.const 7))
    (i32.add (i32.rotl (i32.xor (local.get $a) (local.get $b)) (i32.const 5)) (i32.const 17)))

  (func (export "bench") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 11))
          (local.set $acc (call $mix (local.get $acc) (local.get $i)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
)
""",
    },
    {
        "id": "gas_dynamic_cost",
        "eligible": False,
        "category": "ineligible-dynamic-gas",
        "fn": "bench",
        "args": ["5000000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Ineligible: gas argument depends on loop induction variable (non-constant cost).
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.extend_i32_u (i32.add (i32.and (local.get $i) (i32.const 7)) (i32.const 1))))
          (local.set $acc (i32.add (local.get $acc) (local.get $i)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
)
""",
    },
    {
        "id": "gas_early_exit",
        "eligible": False,
        "category": "ineligible-early-exit",
        "fn": "bench",
        "args": ["4000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Ineligible: linear search with conditional early exit before loop bound.
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i32)
    (local $r i32)
    (local $i i32)
    (local $n i32)
    (local $found i32)
    (local $target i32)
    (local.set $n (i32.const 4096))
    (local.set $target (i32.const 3500))
    (block $init_done
      (loop $init
        (br_if $init_done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 9))
        (i32.store (i32.shl (local.get $i) (i32.const 2)) (local.get $i))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $init)))

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 13))
            (br_if $inner_done (i32.ge_u (local.get $i) (local.get $n)))
            (if (i32.eq (i32.load (i32.shl (local.get $i) (i32.const 2))) (local.get $target))
              (then
                (local.set $found (i32.add (local.get $found) (local.get $i)))
                (br $inner_done)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $found))
)
""",
    },
    {
        "id": "gas_short_tail",
        "eligible": True,
        "category": "tail-heavy-short-trip",
        "fn": "bench",
        "args": ["400000"],
        "gas_limit": "100000000000",
        "wat": """\
;; Eligible shape but short trip count (31 < batch factor 64), stressing scalar tail dispatch.
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i32)
    (local $r i32)
    (local $i i32)
    (local $acc i32)
    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 11))
            (br_if $inner_done (i32.ge_u (local.get $i) (i32.const 31)))
            (local.set $acc (i32.add (local.get $acc) (i32.xor (local.get $i) (local.get $r))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $acc))
)
""",
    },
]


def emit_all(out_dir: Path) -> List[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    for case in EXTENDED_CASES:
        p = out_dir / f"{case['id']}.wat"
        p.write_text(str(case["wat"]), encoding="utf-8")
        written.append(p)
    return written


def verify_all() -> int:
    with tempfile.TemporaryDirectory(prefix="dwasm-gas-verify-") as tmpdir:
        tmp = Path(tmpdir)
        for case in EXTENDED_CASES:
            wat = tmp / f"{case['id']}.wat"
            w1 = tmp / f"{case['id']}.1.wasm"
            w2 = tmp / f"{case['id']}.2.wasm"
            wat.write_text(str(case["wat"]), encoding="utf-8")
            subprocess.check_call(["wat2wasm", str(wat), "-o", str(w1)])
            subprocess.check_call(["wat2wasm", str(wat), "-o", str(w2)])
            h1 = hashlib.sha256(w1.read_bytes()).hexdigest()
            h2 = hashlib.sha256(w2.read_bytes()).hexdigest()
            if h1 != h2:
                raise RuntimeError(f"non-deterministic wasm for {case['id']}")
            elig = "eligible" if case["eligible"] else "ineligible"
            print(f"ok {case['id']:22s} ({elig:10s}, {case['category']:22s}) sha256={h1[:12]}")
    print(f"Verified {len(EXTENDED_CASES)} generated dWasm gas benchmarks.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate or verify extended dWasm gas-metered WAT suite.")
    ap.add_argument("--out-dir", default=None, help="write generated .wat files to this directory")
    ap.add_argument("--verify", action="store_true", help="compile every generated WAT with wat2wasm and check determinism")
    ap.add_argument("--list", action="store_true", help="list all extended cases")
    args = ap.parse_args()

    if args.list:
        for c in EXTENDED_CASES:
            elig = "eligible" if c["eligible"] else "ineligible"
            print(f"{c['id']:22s} {elig:10s} {c['category']}")
        return 0
    if args.out_dir:
        paths = emit_all(Path(args.out_dir))
        print(f"Wrote {len(paths)} .wat files to {args.out_dir}")
    if args.verify:
        return verify_all()
    if not args.out_dir and not args.verify:
        ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
