# SPDX-License-Identifier: Apache-2.0
"""Fresh processes; no warm code, same executable and workloads."""
import random
import re
import statistics as st
import subprocess
import sys
import time
from pathlib import Path

rng = random.Random(776)
binary = sys.argv[1]
rounds = int(sys.argv[2])
for app, n in [
    ("pi", 1),
    ("pi", 100),
    ("pi", 1000),
    ("coremark_mix", 200),
    ("json_scanner", 1500),
    ("lz4_roundtrip", 250),
]:
    wasm = Path(
        "benchmarks/paper/benchmarks/wapm/pi.wasm"
        if app == "pi"
        else f"benchmarks/workloads/{app}.wasm"
    )
    assert wasm.read_bytes()[:4] == b"\0asm"
    args = ([] if app == "pi" else ["-f", "run"]) + [str(wasm), "--args", str(n)]
    samples = {"off": [], "budgeted": [], "loops": [], "calls": []}
    expected = None
    for pair in range(-1, rounds):
        order = list(samples)
        rng.shuffle(order)
        for mode in order:
            flags = (
                []
                if mode == "off"
                else ["--enable-lazy-private-tiering", "--lazy-tier-policy", mode]
            )
            cmd = (
                [
                    binary,
                    "-m",
                    "multipass",
                    "--enable-multipass-lazy",
                    "--enable-statistics",
                ]
                + flags
                + args
            )
            start = time.perf_counter_ns()
            output = subprocess.check_output(cmd, timeout=60, text=True)
            wall = (time.perf_counter_ns() - start) / 1e6
            result = output.splitlines()[0]
            if expected is None:
                expected = result
            assert result == expected and (
                "Decimal digits" in result or ":i64" in result
            ), output
            assert "JIT Lazy Compilation(Fg)" in output, output
            m = re.search(
                r"Private tiering: admitted=(\d+) bytes=\d+ compile_ms=([\d.]+) profiles=(\d+) greedy=(\d+)",
                output,
            )
            assert bool(m) == (mode != "off"), output
            row = [wall] + (list(map(float, m.groups())) if m else [0] * 4)
            if pair >= 0:
                samples[mode].append(row)
                print("sample", app, n, pair, mode, *row)
    for mode, rows in samples.items():
        wall, admitted, bg, profiles, promoted = zip(*rows)
        delta = [100 * (r[0] / b[0] - 1) for r, b in zip(rows, samples["off"])]
        print(
            f"RESULT {app} {n} {mode}: ms={st.median(wall):.3f} paired_delta={st.median(delta):+.2f}% faster={sum(d<0 for d in delta)}/{rounds} admitted={int(sum(admitted))} bg_ms={st.median(bg):.3f} profiles={int(sum(profiles))} promoted={int(sum(promoted))} output={expected}",
            flush=True,
        )
