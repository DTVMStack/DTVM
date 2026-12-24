#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Build, validate (strict Wasm 1.0 MVP), and verify benchmarks/workloads.

Usage:
  python3 benchmarks/workloads/build_workloads.py
  python3 benchmarks/workloads/build_workloads.py --verify
  python3 benchmarks/workloads/build_workloads.py --verify --dtvm /path/to/dtvm
  python3 benchmarks/workloads/build_workloads.py --verify --dtvm /path/to/dtvm --modes interp,singlepass,multipass-G,lazy-G-MT
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

WORKLOADS_DIR = Path(__file__).resolve().parent
if str(WORKLOADS_DIR) not in sys.path:
    sys.path.insert(0, str(WORKLOADS_DIR))

from ref_algos import WORKLOAD_REFS, verify_spec_vectors  # noqa: E402
from wat_gen import WORKLOAD_GENERATORS  # noqa: E402

MVP_FLAGS = [
    "--disable-mutable-globals",
    "--disable-saturating-float-to-int",
    "--disable-sign-extension",
    "--disable-simd",
    "--disable-multi-value",
    "--disable-bulk-memory",
    "--disable-reference-types",
]

WASM2_WORKLOADS = {"wasm2_bulk_ops"}

# In WABT 1.0.34+, bulk-memory and saturating-float-to-int are enabled by
# default (only --disable-* flags exist); other post-MVP extensions stay off.
WASM2_FLAGS = [
    "--disable-mutable-globals",
    "--disable-sign-extension",
    "--disable-simd",
    "--disable-multi-value",
    "--disable-reference-types",
]

REQUIRED_WASM2_MNEMONICS = (
    "memory.copy",
    "memory.fill",
    "memory.init",
    "data.drop",
    "i32.trunc_sat_f64_s",
    "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f64_s",
    "i64.trunc_sat_f64_u",
)

FORBIDDEN_WASM2_PREFIXES = (0xFD, 0xFE)
FORBIDDEN_WASM2_MNEMONICS = (
    "v128.",
    "i8x16.",
    "i16x8.",
    "i32x4.",
    "i64x2.",
    "atomic.",
    "ref.",
)

# Default iteration counts balanced for deterministic CI & cross-runtime runs
# (fast enough for interpreter verification, heavy enough for JIT timing).
DEFAULT_ITERS: Dict[str, int] = {
    "sha256": 5000,
    "keccak256": 4000,
    "blake3_compress": 3000,
    "u256_mulmod": 5000,
    "lz4_roundtrip": 250,
    "json_scanner": 1500,
    "coremark_mix": 200,
    "chacha20_stream": 4000,
    "fe25519_arith": 1000,
    "wasm2_bulk_ops": 2000,
}

MODE_FLAGS: Dict[str, List[str]] = {
    "interp": ["-m", "interpreter"],
    "singlepass": ["-m", "singlepass"],
    "multipass": ["-m", "multipass"],
    "multipass-G": ["-m", "multipass", "--disable-multipass-multithread"],
    "multipass-G-MT": ["-m", "multipass"],
    "lazy-G-MT": ["-m", "multipass", "--enable-multipass-lazy"],
}

FORBIDDEN_OP_PREFIXES = (0xFC, 0xFD, 0xFE)
FORBIDDEN_SIGN_EXT_OPS = (0xC0, 0xC1, 0xC2, 0xC3, 0xC4)
FORBIDDEN_MNEMONICS = (
    "memory.copy",
    "memory.fill",
    "memory.init",
    "data.drop",
    "table.copy",
    "table.init",
    "elem.drop",
    "trunc_sat",
    "extend8_s",
    "extend16_s",
    "extend32_s",
    "v128.",
    "i8x16.",
    "i16x8.",
    "i32x4.",
    "i64x2.",
    "atomic.",
    "ref.",
)

TYPED_HEX_RE = re.compile(r"^(0x[0-9a-fA-F]+):(i32|i64)$")
INT_RE = re.compile(r"^[+-]?\d+$")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_u32_leb(data: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    raise ValueError("truncated LEB128")


def _skip_sleb(data: bytes, pos: int) -> int:
    while pos < len(data):
        b = data[pos]
        pos += 1
        if (b & 0x80) == 0:
            return pos
    raise ValueError("truncated SLEB128")


def scan_wasm_mvp_opcodes(wasm_path: Path) -> List[str]:
    """Validate Code section opcodes contain zero 0xFC/0xFD/0xFE/sign-ext ops.

    Uses both binary section parsing (via wasm-objdump -d when available) and
    a strict mnemonic scan so constants inside data segments never trigger
    false positives.
    """
    violations: List[str] = []
    data = wasm_path.read_bytes()
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        return [f"{wasm_path.name}: bad Wasm 1.0 magic/version header"]

    objdump = shutil.which("wasm-objdump")
    if objdump:
        proc = subprocess.run(
            [objdump, "-d", str(wasm_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        for line in proc.stdout.splitlines():
            m = re.match(r"\s*[0-9a-f]+:\s+([0-9a-f ]+?)\s+\|\s+(.*)$", line)
            if not m:
                continue
            raw_bytes = [int(tok, 16) for tok in m.group(1).split()]
            asm_text = m.group(2).strip()
            if raw_bytes:
                op = raw_bytes[0]
                if op in FORBIDDEN_OP_PREFIXES:
                    violations.append(f"{wasm_path.name}: forbidden prefix 0x{op:02x} ({asm_text})")
                if op in FORBIDDEN_SIGN_EXT_OPS:
                    violations.append(f"{wasm_path.name}: forbidden sign-ext 0x{op:02x} ({asm_text})")
            for bad in FORBIDDEN_MNEMONICS:
                if bad in asm_text:
                    violations.append(f"{wasm_path.name}: forbidden mnemonic {bad!r} ({asm_text})")
    else:
        # Fallback: verify no post-MVP feature sections exist and scan raw opcodes only via wasm-validate.
        pos = 8
        while pos < len(data):
            sec_id = data[pos]
            pos += 1
            sec_size, pos = _read_u32_leb(data, pos)
            if sec_id not in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
                violations.append(f"{wasm_path.name}: unexpected section id {sec_id}")
            pos += sec_size
    return violations


def scan_wasm2_opcodes(wasm_path: Path) -> List[str]:
    """Validate Wasm 2.0 bulk-memory/trunc_sat workload contains required 0xFC ops
    and excludes SIMD/atomics/reference-types."""
    violations: List[str] = []
    data = wasm_path.read_bytes()
    if data[:8] != b"\x00asm\x01\x00\x00\x00":
        return [f"{wasm_path.name}: bad Wasm magic/version header"]

    objdump = shutil.which("wasm-objdump")
    if not objdump:
        return [f"{wasm_path.name}: wasm-objdump required to verify Wasm 2.0 0xFC opcodes"]

    proc = subprocess.run(
        [objdump, "-d", str(wasm_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    seen_fc = False
    found_mnemonics = set()
    for line in proc.stdout.splitlines():
        m = re.match(r"\s*[0-9a-f]+:\s+([0-9a-f ]+?)\s+\|\s+(.*)$", line)
        if not m:
            continue
        raw_bytes = [int(tok, 16) for tok in m.group(1).split()]
        asm_text = m.group(2).strip()
        if raw_bytes:
            op = raw_bytes[0]
            if op == 0xFC:
                seen_fc = True
            if op in FORBIDDEN_WASM2_PREFIXES:
                violations.append(f"{wasm_path.name}: forbidden Wasm2+ prefix 0x{op:02x} ({asm_text})")
        for bad in FORBIDDEN_WASM2_MNEMONICS:
            if bad in asm_text:
                violations.append(f"{wasm_path.name}: forbidden mnemonic {bad!r} ({asm_text})")
        for req in REQUIRED_WASM2_MNEMONICS:
            if asm_text == req or asm_text.startswith(req + " "):
                found_mnemonics.add(req)
    if not seen_fc:
        violations.append(f"{wasm_path.name}: expected Wasm 2.0 0xFC opcodes, found none")
    missing = [req for req in REQUIRED_WASM2_MNEMONICS if req not in found_mnemonics]
    if missing:
        violations.append(f"{wasm_path.name}: missing required Wasm 2.0 opcodes: {missing}")
    return violations


def compile_and_validate_wat(wat_path: Path, wasm_path: Path, is_wasm2: bool = False) -> None:
    wat2wasm = shutil.which("wat2wasm")
    if not wat2wasm:
        raise RuntimeError("wat2wasm not found in PATH")
    flags = WASM2_FLAGS if is_wasm2 else MVP_FLAGS
    subprocess.run(
        [wat2wasm, *flags, str(wat_path), "-o", str(wasm_path)],
        check=True,
    )
    wasm_validate = shutil.which("wasm-validate")
    if wasm_validate:
        subprocess.run([wasm_validate, *flags, str(wasm_path)], check=True)
    violations = scan_wasm2_opcodes(wasm_path) if is_wasm2 else scan_wasm_mvp_opcodes(wasm_path)
    if violations:
        label = "Wasm 2.0" if is_wasm2 else "MVP"
        raise RuntimeError(f"{label} violation(s):\n" + "\n".join(violations))


def parse_u64_output(stdout: str) -> int:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        raise ValueError(f"empty runtime stdout: {stdout!r}")
    last = lines[-1]
    m = TYPED_HEX_RE.match(last)
    if m:
        return int(m.group(1), 16) & 0xFFFFFFFFFFFFFFFF
    if INT_RE.match(last):
        return int(last, 10) & 0xFFFFFFFFFFFFFFFF
    raise ValueError(f"unrecognized reactor output line: {last!r}")


def find_default_dtvm() -> Optional[Path]:
    env = os.environ.get("DTVM")
    if env and Path(env).is_file() and os.access(env, os.X_OK):
        return Path(env)
    for cand in (
        Path("/tmp/dtvm-w10-base/dtvm"),
        Path("/tmp/dtvm-w9-base/dtvm"),
        WORKLOADS_DIR.parents[1] / "build" / "dtvm",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def verify_runtime_outputs(
    dtvm_path: Optional[Path],
    wasmtime_path: Optional[Path],
    modes: Sequence[str],
    check_iters: Sequence[int],
) -> None:
    for name, ref_fn in WORKLOAD_REFS.items():
        wasm_path = WORKLOADS_DIR / f"{name}.wasm"
        iters_list = list(check_iters) + [DEFAULT_ITERS[name]]
        for iters in iters_list:
            expected = ref_fn(iters)
            if dtvm_path:
                for mode in modes:
                    flags = MODE_FLAGS.get(mode)
                    if flags is None:
                        raise ValueError(f"unknown mode {mode!r}; known: {sorted(MODE_FLAGS)}")
                    cmd = [str(dtvm_path), *flags, "-f", "run", str(wasm_path), "--args", str(iters)]
                    proc = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
                    got = parse_u64_output(proc.stdout)
                    if got != expected:
                        raise AssertionError(
                            f"{name}({iters}) dtvm/{mode}: expected 0x{expected:016x}, got 0x{got:016x}"
                        )
            if wasmtime_path:
                cmd = [str(wasmtime_path), "run", "-C", "cache=n", "--invoke", "run", str(wasm_path), str(iters)]
                proc = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=60)
                got = parse_u64_output(proc.stdout)
                if got != expected:
                    raise AssertionError(
                        f"{name}({iters}) wasmtime: expected 0x{expected:016x}, got 0x{got:016x}"
                    )
        print(f"verified {name}: iters={iters_list} default=0x{ref_fn(DEFAULT_ITERS[name]):016x}")


def build_all(out_dir: Path) -> Dict[str, int]:
    out_dir.mkdir(parents=True, exist_ok=True)
    sizes: Dict[str, int] = {}
    for name, gen_fn in WORKLOAD_GENERATORS.items():
        wat_path = out_dir / f"{name}.wat"
        wasm_path = out_dir / f"{name}.wasm"
        wat_path.write_text(gen_fn(), encoding="utf-8")
        compile_and_validate_wat(wat_path, wasm_path, is_wasm2=(name in WASM2_WORKLOADS))
        sizes[name] = wasm_path.stat().st_size
    return sizes


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build and verify real-world Wasm 1.0 MVP and Wasm 2.0 workloads"
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify spec vectors, reproducible rebuild, strict MVP/Wasm2 opcodes, and bit-exact runtime outputs",
    )
    parser.add_argument("--dtvm", default=None, help="Path to dtvm binary for --verify")
    parser.add_argument("--wasmtime", default=None, help="Optional path to wasmtime binary for --verify")
    parser.add_argument(
        "--modes",
        default="interp,singlepass,multipass-G,lazy-G-MT",
        help="Comma-separated dtvm modes for --verify",
    )
    parser.add_argument(
        "--require-runtime",
        action="store_true",
        help="Fail if no dtvm binary is found during --verify",
    )
    args = parser.parse_args(argv)

    if not args.verify:
        verify_spec_vectors()
        sizes = build_all(WORKLOADS_DIR)
        for name, sz in sizes.items():
            tier = "wasm2" if name in WASM2_WORKLOADS else "mvp"
            print(f"built {name}.wasm ({sz} bytes, tier={tier}, default_iters={DEFAULT_ITERS[name]})")
        return 0

    verify_spec_vectors()
    print(
        "spec vectors: PASS (SHA-256, Keccak-256, BLAKE3, u256 CIOS, LZ4, JSON, "
        "CRC-16, ChaCha20, fe25519, Wasm2 trunc_sat)"
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        sizes = build_all(tmp_dir)
        for name in WORKLOAD_GENERATORS:
            for ext in (".wat", ".wasm"):
                committed = WORKLOADS_DIR / f"{name}{ext}"
                rebuilt = tmp_dir / f"{name}{ext}"
                if not committed.is_file():
                    raise SystemExit(f"missing committed file: {committed}")
                if sha256_file(committed) != sha256_file(rebuilt):
                    raise SystemExit(f"reproducibility mismatch: {committed} differs from regenerated output")
            is_wasm2 = name in WASM2_WORKLOADS
            violations = (
                scan_wasm2_opcodes(WORKLOADS_DIR / f"{name}.wasm")
                if is_wasm2
                else scan_wasm_mvp_opcodes(WORKLOADS_DIR / f"{name}.wasm")
            )
            if violations:
                raise SystemExit("\n".join(violations))
            tier = "wasm2" if is_wasm2 else "mvp"
            print(f"{tier}+repro {name}.wasm: OK ({sizes[name]} bytes)")

    dtvm_path = Path(args.dtvm) if args.dtvm else find_default_dtvm()
    wasmtime_path = Path(args.wasmtime) if args.wasmtime else (Path(w) if (w := shutil.which("wasmtime")) else None)
    if args.require_runtime and (dtvm_path is None or not dtvm_path.is_file()):
        raise SystemExit("error: --require-runtime set but dtvm binary not found")
    if dtvm_path or wasmtime_path:
        modes = [m.strip() for m in args.modes.split(",") if m.strip()]
        verify_runtime_outputs(dtvm_path, wasmtime_path, modes, check_iters=(1, 7))
    else:
        print("note: no dtvm/wasmtime binary found; skipped live runtime execution check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
