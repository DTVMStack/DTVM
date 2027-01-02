#!/usr/bin/env python3
# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Differential interpreter checks, not a proposal or performance score."""

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
WORKLOADS = HERE.parents[1] / "benchmarks/workloads"


@dataclass(frozen=True)
class Case:
    name: str
    kind: str = "extension"
    export: str = "run"
    args: tuple = ()
    bits: int = 32
    stdin: str = ""
    trap: bool = False


def cases():
    for name in ("coremark_mix", "lz4_roundtrip", "json_scanner", "wasm2_bulk_ops"):
        kind = "extension" if name == "wasm2_bulk_ops" else "mvp"
        yield Case(name, kind, args=("37",), bits=64)
    yield Case("gcd", "mvp", "gcd", ("1071", "462"))
    yield Case("memory", "mvp", "load", ("4099",))
    yield Case("memory", "mvp", "load", ("131072",), trap=True)
    for name in ("bulk", "select", "table", "relaxed", "memory64"):
        yield Case(name)
    for name in ("lift", "forward"):
        yield Case(name, "scalar")
    for name in ("timer", "timer-patch", "p2_cli_exit_default", "p2_cli_hello_stdout"):
        yield Case(name, "command")
    yield Case("p2_cli_args", "command", args=(
        "hello", "this", "", "is an argument", "with \U0001f6a9 emoji"))
    yield Case("p2_cli_stdin", "command", stdin="So rested he by the Tumtum tree")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(sources, out):
    for line in (HERE / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split()
        if digest(sources / name) != expected:
            raise ValueError(f"unexpected upstream source: {name}")
        if name.endswith(".rs"):
            subprocess.run(["rustc", "--edition=2024", "--target=wasm32-wasip2",
                            "-O", name, "-o", out / Path(name).with_suffix(".wasm")],
                           cwd=sources, check=True)
    patch = out / "timer-patch.wat"
    timer = (HERE / "timer.wat").read_text()
    patch.write_text(re.sub(r'(import "wasi:[^"]+)@0\.2\.0', r'\1@0.2.12', timer))
    for path in [*HERE.glob("*.wat"), sources / "gcd.wat", sources / "memory.wat", patch]:
        subprocess.run(["wasm-tools", "parse", path, "-o", out / (path.stem + ".wasm")],
                       check=True)


def run(argv, stdin):
    argv = list(map(str, argv))
    try:
        proc = subprocess.run(argv, input=stdin.encode(), capture_output=True, timeout=15)
    except subprocess.TimeoutExpired:
        return dict(argv=argv, status="timeout", stdout="", stderr="")
    return dict(argv=argv, status=proc.returncode,
                stdout=proc.stdout.decode(errors="backslashreplace"),
                stderr=proc.stderr.decode(errors="backslashreplace"))


def result(case, proc, oracle=False):
    status, out, err = proc["status"], proc["stdout"], proc["stderr"]
    if case.trap:
        if oracle:
            return status == 134 and "wasm trap: out of bounds memory access" in err
        return (status == 1 and "failed to call function" in out + err and
                ("out of bounds memory access" in out + err or "OutOfBoundsMemory" in out + err))
    if status != 0:
        return None
    if case.kind == "command":
        return out, err
    if oracle or case.kind == "scalar":
        if re.fullmatch(r"-?\d+\n?", out):
            return int(out) % (1 << case.bits)
    else:
        match = re.fullmatch(rf"0x([0-9a-fA-F]+):i{case.bits}\n?", out)
        if match:
            return int(match[1], 16)
    return None


def rejected(proc, override):
    msg = proc["stdout"] + proc["stderr"]
    return proc["status"] == 1 and (
        "failed to load module:" in msg or
        (override and ("dWasm requires strict deterministic" in msg or
                       "cannot enable community features with a strict Wasm profile" in msg)))


def compare(case, path, build, dwasm):
    core = case.kind in ("mvp", "extension")
    invoke = [] if case.kind == "command" else [
        "--invoke", case.export if core else "run()"]
    ref = run(["wasmtime", "run", *invoke, path, *case.args], case.stdin)
    expected = result(case, ref, oracle=True)
    valid = expected is not None and (not case.trap or expected)
    row = dict(name=case.name, sha256=digest(path), kind=case.kind, trap=case.trap,
               stdin=case.stdin, reference=ref, reference_ok=valid, checks={})

    def check(label, cmd, reject=False, override=False):
        runs = [run(cmd, case.stdin) for _ in range(2)]
        ok = valid and all(rejected(p, override) if reject else
                           result(case, p) == expected for p in runs)
        row["checks"][label] = dict(ok=ok, expect_rejection=reject, runs=runs)
        if not ok:
            print(case.name, label, "mismatch" if valid else "invalid reference")

    args = ["--args", *case.args] if core and case.args else []
    call = ["-m", "interpreter", "-f", case.export, path, *args]
    if core:
        check("community", [build / "dtvm", *call])
    else:
        check("embedding", [build / "componentProbe", case.kind, path, *case.args])
    for profile in ("wasm-1.0", "dwasm-strict", "dedicated"):
        cmd = ([dwasm / "dtvm"] if profile == "dedicated" else
               [build / "dtvm", "--wasm-profile", profile])
        check(profile, [*cmd, *call], reject=case.kind != "mvp")
        if case.name == "bulk":
            check(profile + "+override", [*cmd, "--enable-bulk-memory", *call],
                  reject=True, override=True)
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    for key in ("build", "dwasm", "sources", "output"):
        parser.add_argument("--" + key, required=True, type=Path)
    args = parser.parse_args()
    versions = {tool: subprocess.check_output([tool, "--version"], text=True).strip()
                for tool in ("wasmtime", "wasm-tools", "rustc")}
    if versions["wasmtime"].split()[:2] != ["wasmtime", "52.0.1"]:
        parser.error("requires Wasmtime 52.0.1")
    for directory, mode in ((args.build, "OFF"), (args.dwasm, "ON")):
        cache = (directory / "CMakeCache.txt").read_text().splitlines()
        if f"ZEN_ENABLE_DWASM:BOOL={mode}" not in cache:
            parser.error(f"expected ZEN_ENABLE_DWASM={mode} in {directory}")
        if mode == "OFF" and "ZEN_ENABLE_WASM_SIMD:BOOL=ON" not in cache:
            parser.error("community build requires ZEN_ENABLE_WASM_SIMD=ON")
    binaries = [args.build / "dtvm", args.build / "componentProbe", args.dwasm / "dtvm"]
    report = dict(label=args.label, versions=versions,
                  binaries={str(p): digest(p) for p in binaries}, cases=[])
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        prepare(args.sources, out)
        for case in cases():
            path = out / (case.name + ".wasm")
            if not path.exists():
                path = WORKLOADS / path.name
            if not path.read_bytes().startswith(b"\0asm"):
                raise ValueError(f"not a wasm binary: {path}")
            report["cases"].append(compare(case, path, args.build, args.dwasm))
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return int(any(not check["ok"] for row in report["cases"]
                   for check in row["checks"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
