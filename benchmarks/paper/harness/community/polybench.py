#!/usr/bin/env python3
"""Paired process-wall comparisons of PolyBench/C kernels from the same C source."""

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import statistics
import subprocess
import time
import urllib.request
from pathlib import Path

REVISION = "3e872547cef7e5c9909422ef1e6af03cf4e56072"
BASE = f"https://raw.githubusercontent.com/MatthiasJReisinger/PolyBenchC-4.2.1/{REVISION}"
# Upstream directory, source SHA-256, header SHA-256, driver body.
CASES = {
    "gemm": (
        "linear-algebra/blas",
        "1568eec3636bbca13d576643eb9d44b280fb37409679a747ae89123e5f310acc",
        "69147d88e4d87e4e5e0be1fdfa0e766863072bc23aa73739a9d3fc378304ba52",
        """
        static DATA_TYPE A[NI][NK], B[NK][NJ], C[NI][NJ];
        DATA_TYPE alpha, beta;
        init_array(NI, NJ, NK, &alpha, &beta, C, A, B);
        kernel_gemm(NI, NJ, NK, alpha, beta, C, A, B);
        return digest(1, &C, sizeof C);
        """,
    ),
    "bicg": (
        "linear-algebra/kernels",
        "540a0f5864bc443857a5fa5ac473c7302980f32294a33c8dc10f49ddf8612115",
        "489f6d8c2f28fa6d4ef68625a1dc272acb4eade671ba8dcd2ccd8b5457573ecb",
        """
        static DATA_TYPE A[N][M], s[M], q[N], p[M], r[N];
        init_array(M, N, A, r, p);
        kernel_bicg(M, N, A, s, q, p, r);
        return digest(digest(1, &s, sizeof s), &q, sizeof q);
        """,
    ),
    "floyd-warshall": (
        "medley",
        "53cc5292bca21e379b31e6a6daaee1e30b7180675cad0b0d0acc8e7975262b12",
        "af409f8e3e9fe878d9ecada09155dc01b198144c730007bbdce9b27e941f42f1",
        """
        static DATA_TYPE path[N][N];
        init_array(N, path);
        kernel_floyd_warshall(N, path);
        return digest(1, &path, sizeof path);
        """,
    ),
}

DRIVER = """
#define MEDIUM_DATASET
#define POLYBENCH_LOOP_BOUND(c, d) (d)
#define POLYBENCH_1D(a, c, d) a[c]
#define POLYBENCH_2D(a, c, e, d, f) a[c][e]
@HEADER@
@INIT@
@KERNEL@

static unsigned digest(unsigned h, const void *array, unsigned size) {
    const unsigned char *bytes = array;
    for (unsigned i = 0; i < size; ++i)
        h = (h ^ bytes[i]) * 16777619u;
    return h;
}

unsigned run(void) {
    @BODY@
}

#ifndef __wasm__
#include <stdio.h>
int main(void) {
    printf("%u\\n", run());
    return 0;
}
#endif
"""


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prepare(folder, case):
    directory, c_hash, h_hash, body = CASES[case]

    def fetch(ext, expected):
        path = folder / f"{case}.{ext}"
        if not path.exists():
            with urllib.request.urlopen(f"{BASE}/{directory}/{case}/{path.name}", timeout=30) as src:
                path.write_bytes(src.read())
        if sha(path) != expected:
            raise ValueError(f"SHA-256 mismatch for {path}")
        return path.read_text()

    source = fetch("c", c_hash)
    header = fetch("h", h_hash)
    init = source[source.index("/* Array initialization."):source.index("/* DCE code.")]
    kernel = source[source.index("/* Main computational kernel."):source.index("int main(")]
    out = folder / f"{case}-driver.c"
    out.write_text(DRIVER.replace("@HEADER@", header).replace("@INIT@", init)
                   .replace("@KERNEL@", kernel).replace("@BODY@", body))
    return out


def build(folder, case, clang):
    source = prepare(folder, case)
    native = folder / f"{case}.native"
    wasm = folder / f"{case}.wasm"
    common = [clang, "-O3", "-ffp-contract=off", "-ffreestanding", str(source)]
    jobs = [common + ["-o", str(native)],
            common + ["--target=wasm32", "-nostdlib", "-Wl,--no-entry",
                      "-Wl,--export=run", "-o", str(wasm)]]
    for job in jobs:
        subprocess.run(job, check=True)
    return native, wasm, {"build": jobs, "sha256": {p.name: sha(p) for p in (source, native, wasm)}}


def commands(args, native, wasm):
    result = {"clang-native": [str(native)]}
    for label, exe in (("main", args.baseline), ("candidate", args.candidate)):
        result[label] = [exe, "-m", "multipass", "--enable-multipass-lazy",
                         "-f", "run", str(wasm)]
    for backend in ("llvm", "cranelift"):
        result["wasmer-" + backend] = [args.wasmer, "run", "--disable-cache",
                                       "--" + backend, "--invoke", "run", str(wasm)]
    if args.wasmtime:
        result["wasmtime"] = [args.wasmtime, "run", "-C", "cache=n", "--invoke", "run", str(wasm)]
    return result


def measure(cmd):
    start = time.perf_counter_ns()
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    elapsed = time.perf_counter_ns() - start
    if proc.returncode:
        raise RuntimeError(f"{cmd} failed: {proc.stdout} {proc.stderr}")
    # DTVM prints typed hexadecimal. Wasmer and Wasmtime print signed i32.
    value = int(proc.stdout.strip().removesuffix(":i32"), 0)
    if not -(1 << 31) <= value < (1 << 32):
        raise ValueError(f"unexpected i32 for {cmd}: {value}")
    return value & 0xffffffff, elapsed


def run_suite(description, upstream, cases, builder, *, defaults=None, required_results=None):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--wasmer", required=True)
    parser.add_argument("--wasmtime")
    parser.add_argument("--rounds", type=int, default=11)
    parser.add_argument("--cases", nargs="+", choices=cases, default=defaults or list(cases),
                        help="select kernels from this suite")
    args = parser.parse_args()
    if len(set(args.cases)) != len(args.cases):
        parser.error("duplicate benchmark case")
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    folder = args.out.resolve()
    folder.mkdir(parents=True, exist_ok=True)
    report = {
        "upstream": upstream,
        "host": platform.platform(),
        "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
        "tools": {},
        "cases": {},
    }
    for exe in (args.clang, args.baseline, args.candidate, args.wasmer, args.wasmtime):
        if exe:
            located = shutil.which(exe)
            if not located:
                parser.error(f"executable not found: {exe}")
            path = Path(located).resolve()
            report["tools"][exe] = {"path": str(path), "sha256": sha(path)}
            if exe in (args.clang, args.wasmer, args.wasmtime):
                version = subprocess.check_output([exe, "--version"], text=True)
                report["tools"][exe]["version"] = version.strip()
    rng = random.Random(0)
    for case in args.cases:
        native, wasm, data = builder(folder, case, args.clang)
        cmds = commands(args, native, wasm)
        # Verify every engine once outside the timed rounds to warm file caches.
        expected, _ = measure(cmds["clang-native"])
        if required_results is not None and expected != required_results[case]:
            raise ValueError(f"{case} failed native verification with {expected}")
        for label in list(cmds)[1:]:
            value, _ = measure(cmds[label])
            if value != expected:
                raise ValueError(f"{case} {label} returned {value}, expected {expected}")
        samples = []
        for _ in range(args.rounds):
            order = list(cmds)
            rng.shuffle(order)
            times = {}
            for label in order:
                value, times[label] = measure(cmds[label])
                if value != expected:
                    raise ValueError(f"{case} {label} returned {value}, expected {expected}")
            samples.append(times)
        medians = {k: statistics.median(s[k] for s in samples) / 1e6 for k in cmds}
        data.update(commands=cmds, digest=expected, samples_ns=samples, median_ms=medians)
        report["cases"][case] = data
        print(case, expected, medians, flush=True)
    (folder / "results.json").write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    run_suite(__doc__, BASE, CASES, build)
