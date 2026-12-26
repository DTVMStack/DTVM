"""Compare two nativePerf binaries on this host. Run from the candidate tree."""
import argparse
import hashlib
import json
import math
import platform
import re
import subprocess
import tempfile
from pathlib import Path
from statistics import median

ROOT = Path(__file__).resolve().parents[1] / "paper/benchmarks"
METRICS = ("compile_ms", "foreground_ms", "ms_per_body", "first_us", "calls_s", "rss_kib", "code_bytes")


def parse(output, case, mode):
    fields = dict(re.findall(r"^(\w+)=(.+)$", output, re.M))
    required = ["first_us", "calls_s", "rss_kib"]
    if case == "merkle":
        required.append("gas")
    if mode != "interp":
        required.append("code_bytes")
    phases = {}
    if mode == "eager":
        phases["compile_ms"] = "JIT Compilation"
    elif mode in ("lazy", "paired"):
        required.append("bodies")
        phases["compile_ms"] = "JIT Lazy Precompilation"
        phases["foreground_ms"] = "JIT Lazy Compilation(Fg)"
    for key, label in phases.items():
        match = re.search(re.escape(label) + r":\s+(\d+) times, .*total ([\d.]+)ms", output)
        if not match or (key == "foreground_ms" and match[1] != fields["bodies"]):
            raise ValueError(output)
        fields[key] = match[2]
    result = {key: float(fields[key]) for key in required + list(phases)}
    if not all(math.isfinite(v) and v > 0 for v in result.values()):
        raise ValueError(output)
    if "bodies" in result:
        result["ms_per_body"] = result["foreground_ms"] / result["bodies"]
    return result


def sample(binary, case, mode, path):
    process = subprocess.run(
        [binary.resolve(), case, mode, path], text=True, timeout=90, stdout=subprocess.PIPE)
    if process.returncode:
        raise RuntimeError(f"{binary} {case}/{mode}: exit {process.returncode}\n{process.stdout}")
    return parse(process.stdout, case, mode)


def summarize(rows):
    for key in ("gas", "bodies"):
        if len({r[key] for r in rows if key in r}) > 1:
            raise ValueError(f"inconsistent {key}")
    groups = {}
    for row in rows:
        groups.setdefault((row["case"], row["mode"], row["revision"]), []).append(row)
    values = {k: {m: median(r[m] for r in group) for m in METRICS if m in group[0]}
              for k, group in groups.items()}
    alerts = []
    print("| Case | Mode | Metric | Base | Candidate | Change |")
    print("|---|---|---|---:|---:|---:|")
    for (case, mode, revision), current in values.items():
        if revision != "candidate":
            continue
        base = values[case, mode, "base"]
        for metric, value in current.items():
            delta = value / base[metric] - 1
            print(f"| {case} | {mode} | {metric} | {base[metric]:.5g} | {value:.5g} | {delta:+.1%} |")
            loss = -delta if metric == "calls_s" else delta
            if loss > 0.25:
                alerts.append(f"{case}/{mode} {metric}: {delta:+.1%}")
        if mode == "interp":
            continue
        speed = current["calls_s"] / values[case, "interp", revision]["calls_s"]
        print(f"| {case} | {mode} | vs interp | "
              f"{base['calls_s'] / values[case, 'interp', 'base']['calls_s']:.2f}x | {speed:.2f}x | |")
    return alerts


def run(args, temp):
    swap = ROOT / "overflow/perf_test_swap_pool_non_dtvm_O2.wasm"
    creation = bytes.fromhex((ROOT / "contracts/bench_bytecode/merkle_evm.hex").read_text())
    # Constructor copies 0x36c bytes from offset 0x1c.
    if creation[16:28].hex() != "61036c8061001c5f395ff3fe" or len(creation) != 28 + 0x36c:
        raise ValueError("unexpected Merkle creation code")
    merkle = temp / "merkle.bin"
    merkle.write_bytes(creation[28:])
    inputs = {"swap": swap, "merkle": merkle}
    rows = []
    binaries = [("base", args.base), ("candidate", args.candidate)]
    for case, path in inputs.items():
        modes = ["interp", "eager"]
        if case == "swap":
            modes.append("lazy")
            if platform.machine() in ("arm64", "aarch64"):
                modes.append("paired")
        for mode in modes:
            for i in range(args.samples):
                for rev, binary in binaries[::(-1 if i % 2 else 1)]:
                    rows.append(dict(case=case, mode=mode, revision=rev, pair=i,
                                     **sample(binary, case, mode, path)))
    data = dict(host=platform.platform(), arch=platform.machine(), base=args.base_sha,
                candidate=args.candidate_sha, samples=rows,
                inputs={k: hashlib.sha256(p.read_bytes()).hexdigest() for k, p in inputs.items()})
    Path("native.json").write_text(json.dumps(data, indent=2) + "\n")
    return summarize(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--base-sha")
    parser.add_argument("--candidate-sha")
    parser.add_argument("--strict", action="store_true")
    args = parser.parse_args()
    if args.samples < 3:
        parser.error("need at least three pairs")
    with tempfile.TemporaryDirectory() as directory:
        alerts = run(args, Path(directory))
    for alert in alerts:
        print(f"::warning::{alert}")
    if alerts and args.strict:
        raise SystemExit(1)
