#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic ABBA Wasm performance regression & output equivalence checker.

Compares a baseline dtvm binary against a candidate dtvm binary across core
Wasm workloads (echo, figlet, cowsay, atax, fib_iter_dev, wide_compare_dev)
using an ABBA round schedule, verifying exact exit-code and output equivalence
and flagging regressions beyond a configurable threshold (with a sub-millisecond
jitter floor).
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import run as harness  # noqa: E402

DEFAULT_CASES = [
    "echo",
    "figlet",
    "cowsay",
    "atax",
    "fib_iter_dev",
    "wide_compare_dev",
]


def compare_abba_binaries(
    base_dtvm: Path,
    cand_dtvm: Path,
    cases: Sequence[Dict[str, Any]],
    modes: Sequence[str],
    warmup: int,
    repeats: int,
    timeout: float,
    cpu: Optional[int],
    threshold: float,
    min_diff_ms: float,
    dry_run: bool = False,
) -> Dict[str, Any]:
    prefix = harness.pin_prefix(cpu)
    rows: List[Dict[str, Any]] = []
    any_fail = False

    for case in cases:
        if not dry_run:
            harness.require_wasm(harness.paper_join(case["wasm"]))
        cwd = harness.case_cwd(case)
        stdin = case.get("stdin")
        expected_exits = harness.expected_exits_for_case(case)
        kind = case.get("kind", "wasi-main")

        for mode in modes:
            base_cmd = prefix + harness.dtvm_cmd(base_dtvm, case, mode, stats=False)
            cand_cmd = prefix + harness.dtvm_cmd(cand_dtvm, case, mode, stats=False)

            if dry_run:
                rows.append(
                    {
                        "bench": case["id"],
                        "mode": mode,
                        "base_cmd": base_cmd,
                        "cand_cmd": cand_cmd,
                        "ok": True,
                        "status": "dry-run",
                    }
                )
                continue

            base_samples: List[float] = []
            cand_samples: List[float] = []
            ref_stdout: Optional[str] = None
            equiv_ok = True
            exec_ok = True
            err_msg = ""

            for _ in range(warmup):
                rb = harness._invoke_time_once(base_cmd, cwd, stdin, timeout, None, expected_exits)
                rc = harness._invoke_time_once(cand_cmd, cwd, stdin, timeout, None, expected_exits)
                if not harness._sample_is_ok(rb, expected_exits) or not harness._sample_is_ok(rc, expected_exits):
                    exec_ok = False
                    err_msg = f"warmup failed: base_exit={rb.get('exit')} cand_exit={rc.get('exit')}"
                    break
                if case.get("deterministic_output", True) and not harness.outputs_equivalent(
                    rb.get("stdout", ""), rc.get("stdout", ""), kind
                ):
                    equiv_ok = False
                    err_msg = "warmup output mismatch"
                    break

            if exec_ok and equiv_ok:
                # ABBA schedule: each round runs Base, Cand, Cand, Base
                for _ in range(repeats):
                    seq = [
                        ("base", base_cmd, base_samples),
                        ("cand", cand_cmd, cand_samples),
                        ("cand", cand_cmd, cand_samples),
                        ("base", base_cmd, base_samples),
                    ]
                    for tag, cmd, sink in seq:
                        r = harness._invoke_time_once(cmd, cwd, stdin, timeout, None, expected_exits)
                        if not harness._sample_is_ok(r, expected_exits):
                            exec_ok = False
                            err_msg = f"{tag} sample failed: exit={r.get('exit')}"
                            break
                        out = r.get("stdout", "")
                        if ref_stdout is None:
                            ref_stdout = out
                        elif case.get("deterministic_output", True) and not harness.outputs_equivalent(
                            ref_stdout, out, kind
                        ):
                            equiv_ok = False
                            err_msg = f"{tag} output mismatch"
                            break
                        sink.append(float(r["wall_s"]) * 1000.0)
                    if not exec_ok or not equiv_ok:
                        break

            if exec_ok and equiv_ok and base_samples and cand_samples:
                base_med = float(statistics.median(base_samples))
                cand_med = float(statistics.median(cand_samples))
                diff_ms = cand_med - base_med
                delta_pct = (diff_ms / base_med * 100.0) if base_med > 0.0 else 0.0
                regressed = (
                    base_med > 0.0
                    and (diff_ms / base_med) > threshold
                    and diff_ms > min_diff_ms
                )
                status = "REGRESSED" if regressed else "PASS"
                if regressed:
                    any_fail = True
                rows.append(
                    {
                        "bench": case["id"],
                        "mode": mode,
                        "ok": not regressed,
                        "equiv": True,
                        "status": status,
                        "base_median_ms": round(base_med, 3),
                        "cand_median_ms": round(cand_med, 3),
                        "diff_ms": round(diff_ms, 3),
                        "delta_pct": round(delta_pct, 2),
                        "speedup": round(base_med / cand_med, 3) if cand_med > 0.0 else None,
                    }
                )
            else:
                any_fail = True
                rows.append(
                    {
                        "bench": case["id"],
                        "mode": mode,
                        "ok": False,
                        "equiv": equiv_ok,
                        "status": "MISMATCH" if not equiv_ok else "FAIL",
                        "error": err_msg,
                    }
                )

    return {
        "schema": "ci-wasm-perf-v1",
        "base": str(base_dtvm),
        "cand": str(cand_dtvm),
        "threshold_pct": round(threshold * 100.0, 2),
        "min_diff_ms": min_diff_ms,
        "ok": not any_fail,
        "rows": rows,
    }


def format_markdown_summary(report: Dict[str, Any]) -> str:
    lines = [
        "| bench | mode | base_ms | cand_ms | delta_% | speedup | status |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for r in report["rows"]:
        if r.get("status") == "dry-run":
            lines.append(f"| {r['bench']} | {r['mode']} | — | — | — | — | dry-run |")
        elif "base_median_ms" in r:
            lines.append(
                f"| {r['bench']} | {r['mode']} | {r['base_median_ms']:.3f} | "
                f"{r['cand_median_ms']:.3f} | {r['delta_pct']:+.2f}% | "
                f"{r['speedup']:.3f}x | {r['status']} |"
            )
        else:
            lines.append(
                f"| {r['bench']} | {r['mode']} | fail | fail | — | — | {r['status']} |"
            )
    return "\n".join(lines) + "\n"


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Deterministic ABBA quick Wasm perf & equivalence regression checker"
    )
    p.add_argument("--base", required=True, help="baseline dtvm binary")
    p.add_argument("--cand", required=True, help="candidate dtvm binary")
    p.add_argument(
        "--preset",
        default=None,
        help="optional catalog preset (e.g. polybench_fast, smoke); overrides --cases default",
    )
    p.add_argument(
        "--cases",
        default=None,
        help="comma-separated catalog case ids (default: core smoke list)",
    )
    p.add_argument(
        "--modes",
        default="multipass-G-MT",
        help="comma-separated canonical dtvm modes (e.g. multipass-G-MT,lazy-priv)",
    )
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--repeats", type=int, default=3, help="ABBA rounds (2 samples per round)")
    p.add_argument("--threshold", type=float, default=0.15, help="max allowed slowdown ratio (0.15 = 15%%)")
    p.add_argument("--min-diff-ms", type=float, default=2.0, help="ignore noise diffs <= this ms floor")
    p.add_argument("--cpu", type=int, default=-1, help="taskset CPU index; -1 disables")
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--out-json", help="optional JSON report output path")
    p.add_argument("--out-summary", help="optional Markdown summary output path")
    p.add_argument("--dry-run", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_argparser().parse_args(argv)
    catalog = harness.read_json(harness.CATALOG_PATH)
    all_cases = harness.load_cases(catalog)
    if args.cases:
        wanted = [s.strip() for s in args.cases.split(",") if s.strip()]
        preset = args.preset or "all"
        selected = harness.select_cases(all_cases, preset, catalog, wanted, "dev", None)
    elif args.preset:
        selected = harness.select_cases(all_cases, args.preset, catalog, None, "dev", None)
    else:
        selected = harness.select_cases(all_cases, "all", catalog, DEFAULT_CASES, "dev", None)
    modes = [harness.canonicalize_mode(s.strip()) for s in args.modes.split(",") if s.strip()]
    cpu = None if args.cpu < 0 else args.cpu

    base_path = Path(args.base) if args.dry_run else Path(args.base).resolve()
    cand_path = Path(args.cand) if args.dry_run else Path(args.cand).resolve()

    report = compare_abba_binaries(
        base_path,
        cand_path,
        selected,
        modes,
        args.warmup,
        args.repeats,
        args.timeout,
        cpu,
        args.threshold,
        args.min_diff_ms,
        dry_run=args.dry_run,
    )
    md = format_markdown_summary(report)
    print(md)
    if args.out_json:
        harness.write_json(Path(args.out_json), report)
    if args.out_summary:
        p = Path(args.out_summary)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
