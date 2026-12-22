#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Side-by-side comparison helper for DTVM vs Wasmtime 45/49/51.

Runs selected catalog workloads across DTVM modes (default: singlepass,
multipass-G-MT, lazy-G-MT, lazy-priv) and any available Wasmtime binaries
(cranelift-nocache, winch-nocache), emitting a clean Markdown matrix and
optional JSON report. Missing Wasmtime binaries are explicitly marked `skip`
without inventing numbers.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HARNESS_DIR = Path(__file__).resolve().parent
if str(HARNESS_DIR) not in sys.path:
    sys.path.insert(0, str(HARNESS_DIR))

import run as harness  # noqa: E402

DEFAULT_DTVM_MODES = ["singlepass", "multipass-G-MT", "lazy-G-MT", "lazy-priv"]
DEFAULT_WASMTIME_MODES = ["cranelift-nocache", "winch-nocache"]


def parse_wasmtime_spec(spec: str) -> Tuple[str, Path]:
    """Parse 'label=/path/to/wasmtime' or '/path/to/wasmtime'."""
    if "=" in spec:
        label, path_str = spec.split("=", 1)
        return label.strip(), Path(path_str.strip())
    p = Path(spec.strip())
    return p.parent.parent.name if p.parent.name == "out" else "wasmtime", p


def discover_wasmtime_binaries(explicit: Optional[Sequence[str]] = None) -> List[Tuple[str, Optional[Path]]]:
    """Return list of (label, executable_path_or_None) for Wasmtime versions."""
    if explicit:
        out: List[Tuple[str, Optional[Path]]] = []
        for spec in explicit:
            label, path = parse_wasmtime_spec(spec)
            resolved = path.resolve() if path.is_file() else None
            out.append((label, resolved))
        return out

    found: List[Tuple[str, Optional[Path]]] = []
    for ver in harness.SUPPORTED_WASMTIME_VERSIONS:
        candidate = harness.PAPER_ROOT / "runtimes" / f"wasmtime-{ver}" / "out" / "wasmtime"
        found.append((f"wt-{ver}", candidate.resolve() if candidate.is_file() else None))
    return found


def run_comparison(
    dtvm_bin: Optional[Path],
    dtvm_modes: Sequence[str],
    wasmtimes: Sequence[Tuple[str, Optional[Path]]],
    wasmtime_modes: Sequence[str],
    cases: Sequence[Dict[str, Any]],
    warmup: int,
    repeats: int,
    timeout: float,
    cpu: Optional[int],
    dry_run: bool = False,
) -> Dict[str, Any]:
    prefix = harness.pin_prefix(cpu)
    columns: List[Dict[str, Any]] = []
    if dtvm_bin is not None:
        for m in dtvm_modes:
            columns.append({"id": f"dtvm:{m}", "runtime": "dtvm", "mode": m, "bin": str(dtvm_bin), "available": True})
    for label, wt_path in wasmtimes:
        for wm in wasmtime_modes:
            short = wm.replace("-nocache", "")
            columns.append({
                "id": f"{label}:{short}",
                "runtime": "wasmtime",
                "label": label,
                "mode": wm,
                "bin": str(wt_path) if wt_path is not None else None,
                "available": wt_path is not None,
            })

    rows: List[Dict[str, Any]] = []
    for case in cases:
        if not dry_run:
            harness.require_wasm(harness.paper_join(case["wasm"]))
        cwd = harness.case_cwd(case)
        stdin = case.get("stdin")
        expected_exits = harness.expected_exits_for_case(case)
        allowed_runtimes = set(case.get("runtimes", ["dtvm", "wasmtime"]))
        cells: Dict[str, Dict[str, Any]] = {}

        for col in columns:
            cid = col["id"]
            if col["runtime"] not in allowed_runtimes:
                cells[cid] = {"status": "n/a"}
                continue
            if not col["available"]:
                cells[cid] = {"status": "skip", "reason": "binary not found"}
                continue

            if col["runtime"] == "dtvm":
                cmd = prefix + harness.dtvm_cmd(Path(col["bin"]), case, col["mode"], stats=False)
                env = None
            else:
                cmd = prefix + harness.wasmtime_cmd(Path(col["bin"]), case, col["mode"])
                env = harness.wasmtime_env()

            if dry_run:
                cells[cid] = {"status": "dry-run", "cmd": cmd}
                continue

            cell = harness.run_cell(cmd, cwd, stdin, warmup, repeats, timeout, env, False, expected_exits)
            if cell["ok"] and cell["samples_s"]:
                med_ms = float(statistics.median(cell["samples_s"])) * 1000.0
                cells[cid] = {
                    "status": "ok",
                    "median_ms": round(med_ms, 3),
                    "min_ms": round(min(cell["samples_s"]) * 1000.0, 3),
                    "max_ms": round(max(cell["samples_s"]) * 1000.0, 3),
                    "samples_ms": [round(x * 1000.0, 3) for x in cell["samples_s"]],
                }
            else:
                cells[cid] = {
                    "status": "fail",
                    "sample_exits": cell.get("sample_exits", []),
                    "timeout": cell.get("timeout", False),
                    "output_tail": cell.get("output_tail", ""),
                }

        rows.append({
            "bench": case["id"],
            "suite": case.get("suite", ""),
            "fairness": case.get("fairness", "same-wasm"),
            "cells": cells,
        })

    return {
        "schema": "compare-runtimes-v1",
        "cpu": cpu,
        "warmup": warmup,
        "repeats": repeats,
        "columns": [c["id"] for c in columns],
        "rows": rows,
    }


def format_markdown(report: Dict[str, Any]) -> str:
    cols = report["columns"]
    header = "| bench | fairness | " + " | ".join(cols) + " |"
    sep = "|---|---|" + "|".join(["---:"] * len(cols)) + "|"
    lines = [header, sep]
    for r in report["rows"]:
        vals: List[str] = []
        for cid in cols:
            c = r["cells"].get(cid, {})
            st = c.get("status", "skip")
            if st == "ok":
                vals.append(f"{c['median_ms']:.2f} ms")
            elif st == "dry-run":
                vals.append("dry-run")
            elif st == "n/a":
                vals.append("n/a")
            elif st == "fail":
                vals.append("fail")
            else:
                vals.append("skip")
        lines.append(f"| {r['bench']} | {r['fairness']} | " + " | ".join(vals) + " |")
    return "\n".join(lines) + "\n"


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Compare DTVM modes vs Wasmtime 45/49/51 (cranelift & winch) side-by-side."
    )
    p.add_argument("--preset", default="polybench_fast", help="catalog preset (default: polybench_fast)")
    p.add_argument("--cases", default=None, help="comma-separated catalog case ids")
    p.add_argument("--scale", default="dev", choices=["dev", "paper"])
    p.add_argument("--dtvm", default=None, help="path to dtvm binary (auto-detected if omitted)")
    p.add_argument(
        "--dtvm-modes",
        default=",".join(DEFAULT_DTVM_MODES),
        help="comma-separated DTVM modes",
    )
    p.add_argument(
        "--wasmtime",
        action="append",
        default=None,
        help="optional label=/path/to/wasmtime (repeatable); auto-discovers 45/49/51 if omitted",
    )
    p.add_argument(
        "--wasmtime-modes",
        default=",".join(DEFAULT_WASMTIME_MODES),
        help="comma-separated Wasmtime modes (cranelift-nocache,winch-nocache)",
    )
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument("--timeout", type=float, default=120.0)
    p.add_argument("--cpu", type=int, default=0, help="taskset CPU index; -1 disables")
    p.add_argument("--out-json", default=None)
    p.add_argument("--out-md", default=None)
    p.add_argument("--dry-run", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_argparser().parse_args(argv)
    catalog = harness.read_json(harness.CATALOG_PATH)
    all_cases = harness.load_cases(catalog)
    wanted = [s.strip() for s in args.cases.split(",") if s.strip()] if args.cases else None
    preset = "all" if wanted else args.preset
    selected = harness.select_cases(all_cases, preset, catalog, wanted, args.scale, None)
    if not selected:
        print("no cases selected", file=sys.stderr)
        return 1

    dtvm_modes = [harness.canonicalize_mode(s.strip()) for s in args.dtvm_modes.split(",") if s.strip()]
    wt_modes = [harness.canonicalize_mode(s.strip()) for s in args.wasmtime_modes.split(",") if s.strip()]
    dtvm_bin = Path(args.dtvm).resolve() if args.dtvm else harness.find_dtvm()
    wasmtimes = discover_wasmtime_binaries(args.wasmtime)
    cpu = None if args.cpu < 0 else args.cpu

    report = run_comparison(
        dtvm_bin,
        dtvm_modes,
        wasmtimes,
        wt_modes,
        selected,
        args.warmup,
        args.repeats,
        args.timeout,
        cpu,
        dry_run=args.dry_run,
    )
    md = format_markdown(report)
    print(md, end="")
    if args.out_json:
        harness.write_json(Path(args.out_json), report)
    if args.out_md:
        p = Path(args.out_md)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
