#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fair interleaved ABBA cold TTFT & warm steady-state comparison matrix.

Compares DTVM execution modes against optional external Wasmtime binaries
without compile caches, reporting median, IQR, cand/base - 1, and paired 95%
bootstrap confidence intervals in Markdown and JSON.

Supported DTVM mode presets:
  interp, singlepass-guard, singlepass-soft, mp-G, mp-G-soft, mp-F,
  mp-lazy-1t, mp-lazy-2t

External Wasmtime binaries are supplied via repeatable `--wasmtime label=path`;
compile caching is disabled automatically using `-C cache=n` (modern Wasmtime)
or `--cache=n` (legacy Wasmtime), and `wasmtime --version` is recorded.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import math
import os
from pathlib import Path
import random
import stat
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence, Tuple

DTVM_MODES: Dict[str, List[str]] = {
    "interp": ["-m", "interpreter"],
    "singlepass-guard": ["-m", "singlepass"],
    "singlepass-soft": ["-m", "singlepass", "--disable-wasm-memory-map"],
    "mp-G": ["-m", "multipass", "--disable-multipass-multithread"],
    "mp-G-soft": [
        "-m",
        "multipass",
        "--disable-multipass-multithread",
        "--disable-wasm-memory-map",
    ],
    "mp-F": [
        "-m",
        "multipass",
        "--disable-multipass-multithread",
        "--disable-multipass-greedyra",
    ],
    "mp-lazy-1t": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--num-multipass-threads",
        "1",
    ],
    "mp-lazy-2t": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--num-multipass-threads",
        "2",
    ],
}


@dataclass(frozen=True)
class RuntimeTarget:
    label: str
    kind: str  # "dtvm" or "wasmtime"
    binary: str
    mode: str = ""
    extra_flags: Tuple[str, ...] = ()
    version: str = ""
    cache_disable_flags: Tuple[str, ...] = ()


@dataclass
class PhaseSummary:
    label: str
    phase: str
    warm_method: str
    samples_ms: List[float]
    round_means_ms: List[float]
    median_ms: float
    iqr_ms: float
    pct_vs_base: Optional[float] = None
    ci95_low: Optional[float] = None
    ci95_high: Optional[float] = None
    sample_stdout: str = ""
    extra: Dict[str, str] = field(default_factory=dict)


def _quantile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        raise ValueError("Cannot compute quantile of empty sample list")
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def compute_median_iqr(samples: Sequence[float]) -> Tuple[float, float]:
    """Return (median, IQR = Q75 - Q25) using linear interpolation."""
    if not samples:
        raise ValueError("Cannot compute stats for empty samples")
    s = sorted(float(x) for x in samples)
    return (_quantile(s, 0.5), _quantile(s, 0.75) - _quantile(s, 0.25))


def paired_ratio_bootstrap_ci(
    base_rounds: Sequence[float],
    cand_rounds: Sequence[float],
    bootstrap_iters: int = 2000,
    seed: int = 20261224,
) -> Tuple[float, float, float]:
    """Return (pct_change, ci95_low, ci95_high) for cand/base - 1.

    Uses paired resampling over ABBA round aggregates to preserve blocking
    against thermal and frequency drift.
    """
    if len(base_rounds) != len(cand_rounds):
        raise ValueError("base_rounds and cand_rounds must have equal length")
    n = len(base_rounds)
    if n == 0:
        raise ValueError("Cannot compute paired CI with 0 rounds")
    base_med, _ = compute_median_iqr(base_rounds)
    cand_med, _ = compute_median_iqr(cand_rounds)
    if base_med <= 0.0:
        raise ValueError("Baseline median must be strictly positive")
    point = (cand_med / base_med) - 1.0
    if n == 1 or bootstrap_iters <= 0:
        return (point, point, point)

    rng = random.Random(seed)
    boot: List[float] = []
    for _ in range(bootstrap_iters):
        idxs = [rng.randrange(n) for _ in range(n)]
        b_sample = [base_rounds[i] for i in idxs]
        c_sample = [cand_rounds[i] for i in idxs]
        bm, _ = compute_median_iqr(b_sample)
        cm, _ = compute_median_iqr(c_sample)
        if bm > 0.0:
            boot.append((cm / bm) - 1.0)
    if not boot:
        return (point, point, point)
    boot.sort()
    return (point, _quantile(boot, 0.025), _quantile(boot, 0.975))


def build_abba_schedule(labels: Sequence[str], rounds: int) -> List[Tuple[int, str]]:
    """Build drift-canceling interleaved ABBA schedule.

    For two targets [A, B], each round yields A, B, B, A.
    For M targets, each round yields forward + reverse palindrome order.
    """
    if not labels:
        raise ValueError("labels must be non-empty")
    if rounds <= 0:
        raise ValueError("rounds must be positive")
    pattern = list(labels) + list(reversed(labels))
    schedule: List[Tuple[int, str]] = []
    for r in range(rounds):
        for label in pattern:
            schedule.append((r, label))
    return schedule


def detect_wasmtime_cache_disable_flags(binary: str) -> List[str]:
    """Detect `-C cache=n` (modern) vs `--cache=n` (legacy) from help output."""
    for subcmd in ([binary, "run", "--help"], [binary, "--help"]):
        try:
            proc = subprocess.run(
                subcmd,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        combined = f"{proc.stdout}\n{proc.stderr}"
        if "--codegen" in combined or "-C " in combined or "cache=" in combined:
            if "--codegen" in combined or "-C <" in combined or "-C " in combined:
                return ["-C", "cache=n"]
        if "--cache" in combined or "--disable-cache" in combined:
            if "--cache" in combined:
                return ["--cache=n"]
            return ["--disable-cache"]
    return ["-C", "cache=n"]


def query_wasmtime_version(binary: str) -> str:
    try:
        proc = subprocess.run(
            [binary, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[0] if out else "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def parse_wasmtime_spec(spec: str) -> Tuple[str, str]:
    if "=" not in spec:
        raise ValueError(f"Expected label=path for --wasmtime, got: {spec!r}")
    label, path = spec.split("=", 1)
    label, path = label.strip(), path.strip()
    if not label or not path:
        raise ValueError(f"Invalid --wasmtime spec: {spec!r}")
    return (label, path)


def build_command(
    target: RuntimeTarget,
    wasm_path: str,
    func: Optional[str],
    args: Sequence[str],
    dtvm_extra_execs: int = 0,
    dtvm_benchmark: bool = False,
) -> List[str]:
    if target.kind == "dtvm":
        cmd = [target.binary, *DTVM_MODES[target.mode]]
        if dtvm_benchmark:
            cmd.append("--benchmark")
        if dtvm_extra_execs > 0:
            cmd.extend(["--num-extra-executions", str(dtvm_extra_execs)])
        if func:
            cmd.extend(["-f", func])
        if args:
            cmd.extend(["--args", *args])
        cmd.extend(target.extra_flags)
        cmd.append(wasm_path)
        return cmd
    if target.kind == "wasmtime":
        cmd = [target.binary, "run", *target.cache_disable_flags]
        if func:
            cmd.extend(["--invoke", func])
        cmd.extend(target.extra_flags)
        cmd.append(wasm_path)
        if args:
            cmd.extend(args)
        return cmd
    raise ValueError(f"Unknown runtime kind: {target.kind}")


def _run_once_ms(
    cmd: Sequence[str], timeout_sec: float
) -> Tuple[float, str]:
    t0 = time.perf_counter_ns()
    proc = subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    elapsed_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout={proc.stdout!r}\nstderr={proc.stderr!r}"
        )
    return (elapsed_ms, proc.stdout.strip())


def run_phase(
    targets: Sequence[RuntimeTarget],
    baseline_label: str,
    phase: str,
    wasm_path: str,
    func: Optional[str],
    args: Sequence[str],
    rounds: int,
    warmup: int,
    warm_extra_execs: int,
    warm_method: str,
    bootstrap_iters: int,
    seed: int,
    timeout_sec: float,
    verify_output: bool,
) -> List[PhaseSummary]:
    target_map = {t.label: t for t in targets}
    if baseline_label not in target_map:
        raise ValueError(f"Baseline label {baseline_label!r} not in targets")

    # Warmup (discarded) to stabilize filesystem cache and CPU P-state.
    for _ in range(warmup):
        for t in targets:
            cmd = build_command(t, wasm_path, func, args)
            _run_once_ms(cmd, timeout_sec)

    per_label_samples: Dict[str, List[float]] = {t.label: [] for t in targets}
    per_label_rounds: Dict[str, List[List[float]]] = {
        t.label: [[] for _ in range(rounds)] for t in targets
    }
    first_stdout: Dict[str, str] = {}

    schedule = build_abba_schedule([t.label for t in targets], rounds)
    for round_idx, label in schedule:
        t = target_map[label]
        if phase == "warm" and warm_method == "extra-exec" and t.kind == "dtvm":
            base_cmd = build_command(t, wasm_path, func, args, dtvm_extra_execs=0)
            bulk_cmd = build_command(
                t, wasm_path, func, args, dtvm_extra_execs=warm_extra_execs
            )
            t_base_ms, out_str = _run_once_ms(base_cmd, timeout_sec)
            t_bulk_ms, _ = _run_once_ms(bulk_cmd, timeout_sec)
            ms = max(0.0, (t_bulk_ms - t_base_ms) / float(warm_extra_execs))
        else:
            cmd = build_command(t, wasm_path, func, args)
            ms, out_str = _run_once_ms(cmd, timeout_sec)
        per_label_samples[label].append(ms)
        per_label_rounds[label][round_idx].append(ms)
        if label not in first_stdout:
            first_stdout[label] = out_str

    if verify_output:
        ref = first_stdout[baseline_label]
        for label, out_str in first_stdout.items():
            if out_str != ref:
                raise AssertionError(
                    f"Output mismatch in phase={phase}: {label}={out_str!r} "
                    f"!= {baseline_label}={ref!r}"
                )

    round_means: Dict[str, List[float]] = {
        label: [sum(vals) / len(vals) for vals in rlists]
        for label, rlists in per_label_rounds.items()
    }
    base_rounds = round_means[baseline_label]
    summaries: List[PhaseSummary] = []
    for t in targets:
        samples = per_label_samples[t.label]
        med, iqr = compute_median_iqr(samples)
        pct: Optional[float] = None
        ci_lo: Optional[float] = None
        ci_hi: Optional[float] = None
        if t.label == baseline_label:
            pct, ci_lo, ci_hi = (0.0, 0.0, 0.0)
        elif compute_median_iqr(base_rounds)[0] > 0.0:
            pct, ci_lo, ci_hi = paired_ratio_bootstrap_ci(
                base_rounds,
                round_means[t.label],
                bootstrap_iters=bootstrap_iters,
                seed=seed,
            )
        method_tag = (
            f"dtvm-extra-exec({warm_extra_execs})"
            if (phase == "warm" and warm_method == "extra-exec" and t.kind == "dtvm")
            else ("subprocess-warm-args" if phase == "warm" else "subprocess-cold-ttft")
        )
        extra_meta: Dict[str, str] = {"kind": t.kind}
        if t.version:
            extra_meta["version"] = t.version
        if t.cache_disable_flags:
            extra_meta["cache_disable"] = " ".join(t.cache_disable_flags)
        summaries.append(
            PhaseSummary(
                label=t.label,
                phase=phase,
                warm_method=method_tag,
                samples_ms=[round(x, 4) for x in samples],
                round_means_ms=[round(x, 4) for x in round_means[t.label]],
                median_ms=med,
                iqr_ms=iqr,
                pct_vs_base=pct,
                ci95_low=ci_lo,
                ci95_high=ci_hi,
                sample_stdout=first_stdout.get(t.label, ""),
                extra=extra_meta,
            )
        )
    return summaries


def render_markdown(
    baseline_label: str,
    rounds: int,
    summaries: Sequence[PhaseSummary],
    metadata: Dict[str, object],
) -> str:
    lines: List[str] = [
        "### DTVM / Wasmtime Interleaved ABBA Comparison",
        "",
        f"- Baseline: `{baseline_label}` | Rounds: `{rounds}` | "
        f"Workload: `{metadata.get('wasm', '')}`",
    ]
    versions = metadata.get("runtime_versions")
    if isinstance(versions, dict) and versions:
        ver_str = ", ".join(f"{k}: `{v}`" for k, v in versions.items())
        lines.append(f"- Versions: {ver_str}")
    lines.extend(
        [
            "",
            "| Phase | Runtime | Method | Median (ms) | IQR (ms) | cand/base - 1 | Paired 95% CI |",
            "|---|---|---|---:|---:|---:|---:|",
        ]
    )
    for s in summaries:
        if s.pct_vs_base is None:
            pct_str = "n/a"
            ci_str = "n/a"
        else:
            pct_str = f"{s.pct_vs_base * 100:+.2f}%"
            ci_str = f"[{s.ci95_low * 100:+.2f}%, {s.ci95_high * 100:+.2f}%]"
        lines.append(
            f"| {s.phase} | `{s.label}` | `{s.warm_method}` | "
            f"{s.median_ms:.3f} | {s.iqr_ms:.3f} | {pct_str} | {ci_str} |"
        )
    return "\n".join(lines) + "\n"


def _write_exec_script(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    mode = path.stat().st_mode
    path.chmod(mode | stat.S_IXUSR)


def run_selftest() -> int:
    """Self-test using synthetic stub binaries (no external Wasmtime required)."""
    with tempfile.TemporaryDirectory(prefix="dtvm-matrix-selftest-") as td:
        tmp = Path(td)
        fake_wasm = tmp / "dummy.wasm"
        fake_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")

        fake_dtvm = tmp / "fake_dtvm"
        _write_exec_script(
            fake_dtvm,
            "#!/usr/bin/env python3\n"
            "import sys, time\n"
            "args = sys.argv[1:]\n"
            "if 'interpreter' in args:\n"
            "    delay = 0.012\n"
            "elif '--disable-multipass-greedyra' in args:\n"
            "    delay = 0.008\n"
            "else:\n"
            "    delay = 0.005\n"
            "extra = 0\n"
            "if '--num-extra-executions' in args:\n"
            "    extra = int(args[args.index('--num-extra-executions') + 1])\n"
            "time.sleep(delay + extra * 0.0005)\n"
            "print('0x2a:i32')\n",
        )

        fake_wt = tmp / "fake_wasmtime"
        _write_exec_script(
            fake_wt,
            "#!/usr/bin/env python3\n"
            "import sys, time\n"
            "args = sys.argv[1:]\n"
            "if args == ['--version']:\n"
            "    print('wasmtime-cli 29.0.0-selftest')\n"
            "    sys.exit(0)\n"
            "if '--help' in args:\n"
            "    print('  -C, --codegen <KEY=VAL>  Codegen options (cache=y|n)')\n"
            "    sys.exit(0)\n"
            "assert '-C' in args and 'cache=n' in args, f'cache not disabled: {args}'\n"
            "time.sleep(0.006)\n"
            "print('0x2a:i32')\n",
        )

        wt_flags = detect_wasmtime_cache_disable_flags(str(fake_wt))
        assert wt_flags == ["-C", "cache=n"], f"unexpected flags: {wt_flags}"
        wt_ver = query_wasmtime_version(str(fake_wt))
        assert "29.0.0-selftest" in wt_ver

        targets = [
            RuntimeTarget("interp", "dtvm", str(fake_dtvm), mode="interp"),
            RuntimeTarget("mp-G", "dtvm", str(fake_dtvm), mode="mp-G"),
            RuntimeTarget("mp-F", "dtvm", str(fake_dtvm), mode="mp-F"),
            RuntimeTarget(
                "wt-stub",
                "wasmtime",
                str(fake_wt),
                version=wt_ver,
                cache_disable_flags=tuple(wt_flags),
            ),
        ]
        sched2 = build_abba_schedule(["A", "B"], 2)
        assert [x[1] for x in sched2] == ["A", "B", "B", "A", "A", "B", "B", "A"]

        cold = run_phase(
            targets=targets,
            baseline_label="interp",
            phase="cold",
            wasm_path=str(fake_wasm),
            func="run",
            args=["1"],
            rounds=2,
            warmup=0,
            warm_extra_execs=0,
            warm_method="args",
            bootstrap_iters=500,
            seed=42,
            timeout_sec=10.0,
            verify_output=True,
        )
        warm = run_phase(
            targets=targets,
            baseline_label="interp",
            phase="warm",
            wasm_path=str(fake_wasm),
            func="run",
            args=["1"],
            rounds=2,
            warmup=0,
            warm_extra_execs=4,
            warm_method="extra-exec",
            bootstrap_iters=500,
            seed=42,
            timeout_sec=10.0,
            verify_output=True,
        )
        assert len(cold) == 4 and len(warm) == 4
        md = render_markdown(
            "interp",
            2,
            cold + warm,
            {"wasm": str(fake_wasm), "runtime_versions": {"wt-stub": wt_ver}},
        )
        assert "| cold | `wt-stub`" in md
        assert "| warm | `mp-G`" in md
        payload = json.dumps([asdict(s) for s in cold + warm])
        assert json.loads(payload)[0]["label"] == "interp"
        print("SELFTEST PASS: ABBA schedule, cache-disable probe, stats, MD & JSON verified")
    return 0


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true", help="Run built-in selftest")
    parser.add_argument("--dtvm", help="Path to dtvm CLI binary")
    parser.add_argument(
        "--modes",
        default=",".join(DTVM_MODES.keys()),
        help=f"Comma-separated DTVM modes (default: all {len(DTVM_MODES)})",
    )
    parser.add_argument(
        "--wasmtime",
        action="append",
        default=[],
        help="External Wasmtime binary as label=path (repeatable)",
    )
    parser.add_argument("--wasm", help="Path to .wasm workload file")
    parser.add_argument("--func", help="Exported entry function name")
    parser.add_argument("--args", nargs="*", default=[], help="Cold invocation args")
    parser.add_argument("--warm-wasm", help="Optional separate .wasm for warm phase")
    parser.add_argument(
        "--warm-args",
        nargs="*",
        default=None,
        help="Optional args for warm phase (implies --warm-method=args)",
    )
    parser.add_argument(
        "--warm-method",
        choices=("auto", "args", "extra-exec"),
        default="auto",
        help="Warm measurement strategy",
    )
    parser.add_argument(
        "--warm-extra-execs",
        type=int,
        default=10,
        help="Extra executions for DTVM extra-exec warm delta",
    )
    parser.add_argument(
        "--phase", choices=("cold", "warm", "both"), default="both"
    )
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--baseline", help="Baseline runtime label (default: first)")
    parser.add_argument("--bootstrap-iters", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=20261224)
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--verify-output", action="store_true")
    parser.add_argument("--format", choices=("md", "json", "both"), default="both")
    parser.add_argument("--out-json", type=Path)
    parser.add_argument("--out-md", type=Path)
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ns = parse_args(argv)
    if ns.selftest:
        return run_selftest()
    if not ns.wasm:
        print("Error: --wasm is required unless --selftest is used", file=sys.stderr)
        return 2

    targets: List[RuntimeTarget] = []
    versions: Dict[str, str] = {}
    if ns.dtvm:
        mode_names = [m.strip() for m in ns.modes.split(",") if m.strip()]
        for m in mode_names:
            if m not in DTVM_MODES:
                print(
                    f"Error: unknown DTVM mode {m!r}; valid: {sorted(DTVM_MODES)}",
                    file=sys.stderr,
                )
                return 2
            targets.append(RuntimeTarget(m, "dtvm", ns.dtvm, mode=m))
    for spec in ns.wasmtime:
        label, path = parse_wasmtime_spec(spec)
        ver = query_wasmtime_version(path)
        cache_flags = tuple(detect_wasmtime_cache_disable_flags(path))
        versions[label] = ver
        targets.append(
            RuntimeTarget(
                label=label,
                kind="wasmtime",
                binary=path,
                version=ver,
                cache_disable_flags=cache_flags,
            )
        )
    if not targets:
        print("Error: specify --dtvm and/or --wasmtime label=path", file=sys.stderr)
        return 2

    baseline = ns.baseline or targets[0].label
    all_summaries: List[PhaseSummary] = []

    if ns.phase in ("cold", "both"):
        all_summaries.extend(
            run_phase(
                targets=targets,
                baseline_label=baseline,
                phase="cold",
                wasm_path=ns.wasm,
                func=ns.func,
                args=ns.args,
                rounds=ns.rounds,
                warmup=ns.warmup,
                warm_extra_execs=0,
                warm_method="args",
                bootstrap_iters=ns.bootstrap_iters,
                seed=ns.seed,
                timeout_sec=ns.timeout,
                verify_output=ns.verify_output,
            )
        )
    if ns.phase in ("warm", "both"):
        warm_wasm = ns.warm_wasm or ns.wasm
        warm_args = ns.warm_args if ns.warm_args is not None else ns.args
        warm_method = ns.warm_method
        if warm_method == "auto":
            warm_method = (
                "args"
                if (ns.warm_wasm is not None or ns.warm_args is not None)
                else "extra-exec"
            )
        all_summaries.extend(
            run_phase(
                targets=targets,
                baseline_label=baseline,
                phase="warm",
                wasm_path=warm_wasm,
                func=ns.func,
                args=warm_args,
                rounds=ns.rounds,
                warmup=ns.warmup,
                warm_extra_execs=ns.warm_extra_execs,
                warm_method=warm_method,
                bootstrap_iters=ns.bootstrap_iters,
                seed=ns.seed + 1,
                timeout_sec=ns.timeout,
                verify_output=ns.verify_output,
            )
        )

    metadata: Dict[str, object] = {
        "wasm": ns.wasm,
        "func": ns.func,
        "baseline": baseline,
        "rounds": ns.rounds,
        "warmup": ns.warmup,
        "bootstrap_iters": ns.bootstrap_iters,
        "seed": ns.seed,
        "runtime_versions": versions,
    }
    md_text = render_markdown(baseline, ns.rounds, all_summaries, metadata)
    json_payload = json.dumps(
        {"metadata": metadata, "results": [asdict(s) for s in all_summaries]},
        indent=2,
    )
    if ns.out_md:
        ns.out_md.write_text(md_text, encoding="utf-8")
    if ns.out_json:
        ns.out_json.write_text(json_payload + "\n", encoding="utf-8")
    if ns.format in ("md", "both"):
        print(md_text, end="")
    if ns.format in ("json", "both"):
        print(json_payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
