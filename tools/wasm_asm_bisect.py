#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Stage, mode/flag ablation, and WAT/x86-64 loop-hotspot bisect tool for DTVM.

Features:
  1. Stage breakdown via ``dtvm --enable-statistics`` (Load / Compile /
     Instantiate / Execute) executed on a separate pass from wall timings.
  2. Multi-mode & single-factor flag ablation sweep with ``taskset -c <cpu>``,
     output equivalence checks, paired median deltas, and deterministic
     bootstrap 95% confidence intervals.
  3. WAT and optional x86-64 ``objdump`` / ``gdb`` batch disassembly loop
     hotspot analyzer counting per-loop loads, stores, calls, branches, and
     code bytes.
  4. Clean Markdown and JSON report emission plus ``--dry-run`` support.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
HARNESS_DIR = REPO_ROOT / "benchmarks" / "paper" / "harness"
CATALOG_PATH = HARNESS_DIR / "catalog.json"

SCHEMA_VERSION = "wasm-asm-bisect-v1"

MODE_SPECS: Dict[str, List[str]] = {
    "interp": ["-m", "interpreter"],
    "singlepass": ["-m", "singlepass"],
    "multipass-FastRA": [
        "-m",
        "multipass",
        "--disable-multipass-greedyra",
        "--disable-multipass-multithread",
    ],
    "multipass-G": ["-m", "multipass", "--disable-multipass-multithread"],
    "multipass-G-MT": ["-m", "multipass"],
    "lazy-G-MT": ["-m", "multipass", "--enable-multipass-lazy"],
}

DEFAULT_MODES = ["singlepass", "multipass-FastRA", "multipass-G", "lazy-G-MT"]


@dataclass(frozen=True)
class AblationSpec:
    name: str
    base_mode: str
    extra_flags: Tuple[str, ...]
    description: str


DEFAULT_ABLATIONS: Tuple[AblationSpec, ...] = (
    AblationSpec(
        "multipass-G+no-avx",
        "multipass-G",
        ("--disable-auto-greedy-scalar-avx",),
        "Disable auto scalar AVX selection on Greedy multipass",
    ),
    AblationSpec(
        "multipass-G+softmem",
        "multipass-G",
        ("--disable-wasm-memory-map",),
        "Force software bounds checks (SoftMemCheck) on Greedy multipass",
    ),
    AblationSpec(
        "singlepass+softmem",
        "singlepass",
        ("--disable-wasm-memory-map",),
        "Force software bounds checks (SoftMemCheck) on Singlepass",
    ),
    AblationSpec(
        "lazy-G-MT+no-auto-greedy",
        "lazy-G-MT",
        ("--disable-lazy-auto-greedy",),
        "Disable automatic initial Greedy selection in lazy MT",
    ),
    AblationSpec(
        "lazy-G-MT+softmem",
        "lazy-G-MT",
        ("--disable-wasm-memory-map",),
        "Force software bounds checks (SoftMemCheck) in lazy MT",
    ),
    AblationSpec(
        "lazy-G-MT+no-osr",
        "lazy-G-MT",
        ("--disable-lazy-loop-osr",),
        "Disable continuation-based loop OSR (skipped if binary lacks flag)",
    ),
    AblationSpec(
        "lazy-G-MT+priv-tier",
        "lazy-G-MT",
        ("--enable-lazy-private-tiering",),
        "Enable lazy private helper tiering",
    ),
)

STAT_PATTERNS: Dict[str, re.Pattern[str]] = {
    "load_ms": re.compile(r"Load:\s+\d+ times,.*?total ([\d.]+)ms"),
    "jit_eager_ms": re.compile(r"JIT Compilation:\s+\d+ times,.*?total ([\d.]+)ms"),
    "jit_lazy_precompile_ms": re.compile(
        r"JIT Lazy Precompilation:\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "jit_lazy_fg_ms": re.compile(
        r"JIT Lazy Compilation\(Fg\):\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "jit_lazy_bg_ms": re.compile(
        r"JIT Lazy Compilation\(Bg\):\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "jit_lazy_release_delay_ms": re.compile(
        r"JIT Lazy Release Delay:\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "memory_bucket_map_ms": re.compile(
        r"Memory Bucket Map:\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "instantiation_ms": re.compile(
        r"Instantiation:\s+\d+ times,.*?total ([\d.]+)ms"
    ),
    "exec_ms": re.compile(r"Execution:\s+\d+ times,.*?total ([\d.]+)ms"),
    "total_ms": re.compile(r"Total:\s+([\d.]+)ms"),
}
STAT_INT_PATTERNS: Dict[str, re.Pattern[str]] = {
    "jit_functions_eager": re.compile(r"JIT functions compiled \(eager\):\s+(\d+)"),
    "jit_lazy_stubs_precompiled": re.compile(
        r"JIT lazy stubs precompiled:\s+(\d+)"
    ),
    "jit_lazy_fg_count": re.compile(r"JIT Lazy Compilation\(Fg\):\s+(\d+) times"),
}

TYPED_HEX_RE = re.compile(r"^(0x[0-9a-fA-F]+):(i32|i64|f32|f64)$")
DEC_INT_RE = re.compile(r"^[+-]?\d+$")
FLAG_RE = re.compile(r"--[a-z0-9][a-z0-9-]*")

# x86-64 disassembly line regexes (objdump & gdb).
OBJDUMP_RE = re.compile(
    r"^\s*([0-9a-fA-F]+):\s+(?:([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)\s+)?([a-z][a-z0-9]*)(?:\s+(.*))?$"
)
GDB_RE = re.compile(
    r"^(?:=>)?\s*(0x[0-9a-fA-F]+)(?:\s+<[^>]+>)?:\s+([a-z][a-z0-9]*)(?:\s+(.*))?$"
)
HEX_TARGET_RE = re.compile(r"(?:0x)?([0-9a-fA-F]+)")
FUNC_HDR_RE = re.compile(r"^\s*\(func\s+(\$[A-Za-z0-9_.\-]+|\(;(\d+);\))?")
WAT_OP_RE = re.compile(r"^\(?([a-z][a-z0-9_.]*)\b")


def parse_dtvm_statistics(text: str) -> Optional[Dict[str, Any]]:
    """Parse ZetaEngine Statistics output into structured stage timings."""
    if "ZetaEngine Statistics" not in text and "JIT Compilation:" not in text:
        return None
    out: Dict[str, Any] = {}
    for key, cre in STAT_PATTERNS.items():
        m = cre.search(text)
        if m:
            out[key] = float(m.group(1))
    for key, cre in STAT_INT_PATTERNS.items():
        m = cre.search(text)
        if m:
            out[key] = int(m.group(1))
    if not out:
        return None
    load_ms = float(out.get("load_ms", 0.0))
    compile_ms = (
        float(out.get("jit_eager_ms", 0.0))
        + float(out.get("jit_lazy_precompile_ms", 0.0))
        + float(out.get("jit_lazy_fg_ms", 0.0))
    )
    inst_ms = float(out.get("instantiation_ms", 0.0))
    exec_ms = float(out.get("exec_ms", 0.0))
    total_ms = float(
        out.get(
            "total_ms",
            load_ms
            + compile_ms
            + inst_ms
            + exec_ms
            + float(out.get("jit_lazy_release_delay_ms", 0.0))
            + float(out.get("memory_bucket_map_ms", 0.0)),
        )
    )
    out.update(
        {
            "load_ms": round(load_ms, 4),
            "compile_ms": round(compile_ms, 4),
            "instantiation_ms": round(inst_ms, 4),
            "exec_ms": round(exec_ms, 4),
            "total_ms": round(total_ms, 4),
        }
    )
    if total_ms > 0.0:
        out["load_pct"] = round(load_ms / total_ms * 100.0, 2)
        out["compile_pct"] = round(compile_ms / total_ms * 100.0, 2)
        out["instantiation_pct"] = round(inst_ms / total_ms * 100.0, 2)
        out["exec_pct"] = round(exec_ms / total_ms * 100.0, 2)
    return out


def probe_supported_flags(dtvm_bin: Path) -> Set[str]:
    """Query ``dtvm --help`` to determine which CLI flags the binary supports."""
    try:
        proc = subprocess.run(
            [str(dtvm_bin), "--help"],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10.0,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    return set(FLAG_RE.findall((proc.stdout or "") + "\n" + (proc.stderr or "")))


def bootstrap_paired_ci(
    base_ms: Sequence[float],
    cand_ms: Sequence[float],
    resamples: int = 2000,
    seed: int = 20261223,
) -> Dict[str, Optional[float]]:
    """Compute paired median delta and deterministic bootstrap 95% CIs."""
    n = min(len(base_ms), len(cand_ms))
    if n == 0:
        return {
            "base_median_ms": None,
            "cand_median_ms": None,
            "diff_ms": None,
            "delta_pct": None,
            "speedup": None,
            "speedup_ci95_lo": None,
            "speedup_ci95_hi": None,
            "diff_ci95_lo_ms": None,
            "diff_ci95_hi_ms": None,
        }
    b = [float(x) for x in base_ms[:n]]
    c = [float(x) for x in cand_ms[:n]]
    b_med = float(statistics.median(b))
    c_med = float(statistics.median(c))
    diff_ms = c_med - b_med
    delta_pct = (diff_ms / b_med * 100.0) if b_med > 0.0 else 0.0
    speedup = (b_med / c_med) if c_med > 0.0 else None

    rng = random.Random(seed)
    diffs: List[float] = []
    ratios: List[float] = []
    if n == 1:
        diffs = [diff_ms]
        if speedup is not None:
            ratios = [speedup]
    else:
        for _ in range(resamples):
            idxs = [rng.randrange(n) for _ in range(n)]
            bm = float(statistics.median(b[i] for i in idxs))
            cm = float(statistics.median(c[i] for i in idxs))
            diffs.append(cm - bm)
            if cm > 0.0:
                ratios.append(bm / cm)
        diffs.sort()
        ratios.sort()

    def _pct(vals: Sequence[float], q: float) -> Optional[float]:
        if not vals:
            return None
        pos = q * (len(vals) - 1)
        lo = int(pos)
        hi = min(lo + 1, len(vals) - 1)
        frac = pos - lo
        return round(vals[lo] * (1.0 - frac) + vals[hi] * frac, 4)

    return {
        "base_median_ms": round(b_med, 3),
        "cand_median_ms": round(c_med, 3),
        "diff_ms": round(diff_ms, 3),
        "delta_pct": round(delta_pct, 2),
        "speedup": round(speedup, 4) if speedup is not None else None,
        "speedup_ci95_lo": _pct(ratios, 0.025),
        "speedup_ci95_hi": _pct(ratios, 0.975),
        "diff_ci95_lo_ms": _pct(diffs, 0.025),
        "diff_ci95_hi_ms": _pct(diffs, 0.975),
    }


def normalize_output(stdout: str, kind: str) -> str:
    if kind != "reactor":
        return stdout
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return ""
    last = lines[-1]
    m = TYPED_HEX_RE.match(last)
    if m:
        val = int(m.group(1), 16)
        if m.group(2) == "i32":
            return f"i32:0x{val & 0xFFFFFFFF:08x}"
        if m.group(2) == "i64":
            return f"i64:0x{val & 0xFFFFFFFFFFFFFFFF:016x}"
        return f"{m.group(2)}:0x{val:x}"
    if DEC_INT_RE.match(last):
        return f"int:{int(last, 10)}"
    return last


def outputs_match(a: str, b: str, kind: str) -> bool:
    if kind != "reactor":
        return a == b
    na = normalize_output(a, kind)
    nb = normalize_output(b, kind)
    if na == nb:
        return True
    if ":" in na and ":" in nb:
        ka, va = na.split(":", 1)
        kb, vb = nb.split(":", 1)
        try:
            ia = int(va, 16) if va.startswith("0x") else int(va)
            ib = int(vb, 16) if vb.startswith("0x") else int(vb)
        except ValueError:
            return False
        if {ka, kb} == {"i32", "int"}:
            return (ia & 0xFFFFFFFF) == (ib & 0xFFFFFFFF)
        if {ka, kb} == {"i64", "int"}:
            return (ia & 0xFFFFFFFFFFFFFFFF) == (ib & 0xFFFFFFFFFFFFFFFF)
    return False


def _strip_wat_comment(line: str) -> str:
    idx = line.find(";;")
    return line[:idx] if idx >= 0 else line


def _tokenize_wat_line(line: str) -> List[str]:
    cleaned = _strip_wat_comment(line)
    # Ignore string literals inside data segments.
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', ' "" ', cleaned)
    return re.findall(r"\(|\)|[^\s()]+", cleaned)


def analyze_wat_loops(wat_text: str, top_k: int = 10) -> Dict[str, Any]:
    """Count per-loop loads, stores, calls, and branches across a WAT module."""
    funcs: List[Dict[str, Any]] = []
    loops: List[Dict[str, Any]] = []
    tokens = []
    for line in wat_text.splitlines():
        tokens.extend(_tokenize_wat_line(line))

    i = 0
    n = len(tokens)
    cur_func: Optional[str] = None
    func_idx = 0
    stack: List[Dict[str, Any]] = []
    # Track '(' depth for s-expression vs folded syntax safely via keyword scan.
    func_paren_depth = 0
    paren_depth = 0
    loop_id = 0

    def _new_counter(kind: str, name: str, depth: int) -> Dict[str, Any]:
        nonlocal loop_id
        rec: Dict[str, Any] = {
            "id": loop_id,
            "kind": kind,
            "function": cur_func or f"func_{func_idx}",
            "label": name,
            "depth": depth,
            "insts": 0,
            "loads": 0,
            "stores": 0,
            "calls": 0,
            "direct_calls": 0,
            "indirect_calls": 0,
            "branches": 0,
            "br_tables": 0,
            "alu_ops": 0,
            "local_ops": 0,
            "const_ops": 0,
            "nested_loops": 0,
        }
        if kind == "loop":
            loop_id += 1
        return rec

    def _bump(field: str, inc: int = 1) -> None:
        for frame in stack:
            if frame["kind"] == "loop":
                frame[field] += inc

    def _close_frame() -> None:
        if not stack:
            return
        frame = stack.pop()
        if frame["kind"] == "loop":
            insts = max(frame["insts"], 1)
            mem_ops = frame["loads"] + frame["stores"]
            hints: List[str] = []
            if mem_ops / insts >= 0.25:
                hints.append("high-mem-density")
            if frame["br_tables"] > 0:
                hints.append("br_table-fsm")
            if frame["calls"] > 0:
                hints.append("call-in-loop")
            if frame["depth"] >= 2:
                hints.append("nested-loop")
            if frame["insts"] >= 80:
                hints.append("large-loop-body")
            if frame["branches"] / insts >= 0.18:
                hints.append("branch-heavy")
            score = (
                frame["insts"]
                + mem_ops * 2
                + frame["calls"] * 5
                + frame["br_tables"] * 6
                + frame["depth"] * 10
            )
            frame["mem_ratio"] = round(mem_ops / insts, 3)
            frame["branch_ratio"] = round(frame["branches"] / insts, 3)
            frame["score"] = score
            frame["hints"] = hints
            loops.append(frame)

    while i < n:
        tok = tokens[i]
        if tok == "(":
            paren_depth += 1
            if i + 1 < n and tokens[i + 1] == "func" and cur_func is None:
                name = f"func_{func_idx}"
                if i + 2 < n and tokens[i + 2].startswith("$"):
                    name = tokens[i + 2]
                cur_func = name
                func_paren_depth = paren_depth
                func_idx += 1
                funcs.append({"name": name})
                i += 2
                continue
            if i + 1 < n and tokens[i + 1] in ("loop", "block", "if") and cur_func is not None:
                kw = tokens[i + 1]
                label = tokens[i + 2] if (i + 2 < n and tokens[i + 2].startswith("$")) else ""
                if kw == "loop":
                    _bump("nested_loops")
                    depth = sum(1 for f in stack if f["kind"] == "loop") + 1
                else:
                    depth = sum(1 for f in stack if f["kind"] == "loop")
                rec = _new_counter(kw, label, depth)
                rec["open_paren"] = paren_depth
                stack.append(rec)
                i += 2
                continue
            i += 1
            continue
        if tok == ")":
            while stack and stack[-1].get("open_paren") == paren_depth:
                _close_frame()
            if cur_func is not None and paren_depth == func_paren_depth:
                while stack:
                    _close_frame()
                cur_func = None
                func_paren_depth = 0
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue

        if cur_func is not None:
            if tok in ("loop", "block", "if"):
                label = tokens[i + 1] if (i + 1 < n and tokens[i + 1].startswith("$")) else ""
                if tok == "loop":
                    _bump("nested_loops")
                    depth = sum(1 for f in stack if f["kind"] == "loop") + 1
                else:
                    depth = sum(1 for f in stack if f["kind"] == "loop")
                rec = _new_counter(tok, label, depth)
                rec["open_paren"] = None
                stack.append(rec)
            elif tok == "end":
                _close_frame()
            elif ".load" in tok:
                _bump("insts")
                _bump("loads")
            elif ".store" in tok:
                _bump("insts")
                _bump("stores")
            elif tok == "call":
                _bump("insts")
                _bump("calls")
                _bump("direct_calls")
            elif tok == "call_indirect":
                _bump("insts")
                _bump("calls")
                _bump("indirect_calls")
            elif tok == "br_table":
                _bump("insts")
                _bump("branches")
                _bump("br_tables")
            elif tok in ("br", "br_if"):
                _bump("insts")
                _bump("branches")
            elif tok.startswith("local."):
                _bump("insts")
                _bump("local_ops")
            elif tok.endswith(".const"):
                _bump("insts")
                _bump("const_ops")
            elif tok.startswith(("i32.", "i64.", "f32.", "f64.")):
                _bump("insts")
                _bump("alu_ops")
        i += 1

    while stack:
        _close_frame()
    loops.sort(key=lambda r: (r["score"], r["insts"]), reverse=True)
    for rec in loops:
        rec.pop("open_paren", None)
    return {
        "source": "wat",
        "function_count": len(funcs),
        "loop_count": len(loops),
        "top_loops": loops[:top_k],
    }


def _parse_asm_lines(asm_text: str) -> List[Dict[str, Any]]:
    insns: List[Dict[str, Any]] = []
    for raw in asm_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        m = GDB_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            mnemonic = m.group(2).lower()
            operands = (m.group(3) or "").split("#", 1)[0].split(";", 1)[0].strip()
            insns.append(
                {
                    "addr": addr,
                    "size": None,
                    "mnemonic": mnemonic,
                    "operands": operands,
                }
            )
            continue
        m = OBJDUMP_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            byte_toks = m.group(2).split() if m.group(2) else []
            mnemonic = m.group(3).lower()
            operands = (m.group(4) or "").split("#", 1)[0].split(";", 1)[0].strip()
            insns.append(
                {
                    "addr": addr,
                    "size": len(byte_toks) if byte_toks else None,
                    "mnemonic": mnemonic,
                    "operands": operands,
                }
            )
    # Deduplicate by address while keeping disassembly order.
    insns.sort(key=lambda r: r["addr"])
    return insns


def _split_top_operands(operands: str) -> List[str]:
    parts: List[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(operands):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(operands[start:idx].strip())
            start = idx + 1
    tail = operands[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _is_mem_operand(op: str) -> bool:
    return "[" in op or ("(" in op and op.endswith(")"))


def _is_store_mnemonic(mnemonic: str) -> bool:
    return mnemonic.startswith(
        (
            "mov",
            "add",
            "sub",
            "and",
            "or",
            "xor",
            "inc",
            "dec",
            "stos",
            "vmov",
        )
    )


def analyze_x86_disasm(asm_text: str, top_k: int = 10) -> Dict[str, Any]:
    """Detect natural backward-edge loops and count per-loop machine metrics."""
    insns = _parse_asm_lines(asm_text)
    if not insns:
        return {"source": "x86-64", "insn_count": 0, "loop_count": 0, "top_loops": []}

    addr_to_idx = {ins["addr"]: idx for idx, ins in enumerate(insns)}
    intervals: Set[Tuple[int, int]] = set()

    for idx, ins in enumerate(insns):
        mn = ins["mnemonic"]
        if (mn.startswith("j") or mn.startswith("loop")) and mn != "jmp":
            target_match = HEX_TARGET_RE.search(ins["operands"])
            if target_match:
                target = int(target_match.group(1), 16)
                if target < ins["addr"] and target in addr_to_idx:
                    intervals.add((addr_to_idx[target], idx))
        elif mn == "jmp":
            target_match = HEX_TARGET_RE.search(ins["operands"])
            if target_match and not _is_mem_operand(ins["operands"]) and not ins["operands"].startswith(("%", "r", "e")):
                target = int(target_match.group(1), 16)
                if target < ins["addr"] and target in addr_to_idx:
                    intervals.add((addr_to_idx[target], idx))

    loops: List[Dict[str, Any]] = []
    for start_i, end_i in sorted(intervals):
        body = insns[start_i : end_i + 1]
        loads = 0
        stores = 0
        calls = 0
        branches = 0
        indirect_branches = 0
        nops = 0
        moves = 0
        for item in body:
            mn = item["mnemonic"]
            ops_str = item["operands"]
            ops = _split_top_operands(ops_str) if ops_str else []
            if mn.startswith("nop") or mn == "endbr64":
                nops += 1
            elif mn.startswith("call"):
                calls += 1
                if ops and (_is_mem_operand(ops[0]) or ops[0].startswith(("*", "%r", "r", "e"))):
                    indirect_branches += 1
            elif mn.startswith("j") or mn.startswith("loop"):
                branches += 1
                if mn == "jmp" and ops and (_is_mem_operand(ops[0]) or ops[0].startswith(("*", "%r", "r", "e"))):
                    indirect_branches += 1
            if mn.startswith("mov"):
                moves += 1
            # Detect AT&T vs Intel operand order: AT&T uses '%' registers.
            is_att = "%" in ops_str
            if len(ops) >= 2:
                dst, src = (ops[1], ops[0]) if is_att else (ops[0], ops[1])
                if _is_mem_operand(src) and mn != "lea":
                    loads += 1
                if _is_mem_operand(dst) and _is_store_mnemonic(mn):
                    stores += 1
            elif len(ops) == 1 and _is_mem_operand(ops[0]) and mn != "lea":
                if mn.startswith(("inc", "dec", "neg", "not", "push")):
                    stores += 1
                elif not mn.startswith(("jmp", "call")):
                    loads += 1

        start_addr = body[0]["addr"]
        last = body[-1]
        last_size = last["size"]
        if last_size is None:
            if end_i + 1 < len(insns):
                last_size = max(1, insns[end_i + 1]["addr"] - last["addr"])
            else:
                last_size = 2
        code_bytes = (last["addr"] + last_size) - start_addr
        n_insns = len(body)
        hints: List[str] = []
        if (loads + stores) / max(n_insns, 1) >= 0.30:
            hints.append("high-mem-traffic")
        if calls > 0:
            hints.append("call-in-loop")
        if indirect_branches > 0:
            hints.append("indirect-branch")
        if code_bytes >= 512:
            hints.append("large-loop-bytes")
        if branches / max(n_insns, 1) >= 0.15:
            hints.append("branch-heavy")
        loops.append(
            {
                "start_addr": f"0x{start_addr:x}",
                "end_addr": f"0x{last['addr']:x}",
                "code_bytes": code_bytes,
                "insts": n_insns,
                "loads": loads,
                "stores": stores,
                "calls": calls,
                "branches": branches,
                "indirect_branches": indirect_branches,
                "moves": moves,
                "nops": nops,
                "hints": hints,
                "score": n_insns + (loads + stores) * 2 + calls * 6 + indirect_branches * 5,
            }
        )

    loops.sort(key=lambda r: (r["score"], r["code_bytes"]), reverse=True)
    return {
        "source": "x86-64",
        "insn_count": len(insns),
        "loop_count": len(loops),
        "top_loops": loops[:top_k],
    }


def extract_wat_from_wasm(wasm_path: Path) -> Optional[str]:
    wasm2wat = shutil.which("wasm2wat")
    if not wasm2wat:
        return None
    proc = subprocess.run(
        [wasm2wat, str(wasm_path)],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=30.0,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def select_jit_mapping(mappings_text: str) -> Optional[Tuple[int, int]]:
    """Select the largest anonymous executable mapping from GDB ``info proc mappings``."""
    perms_idx = 3
    for ln in mappings_text.splitlines():
        if "Start Addr" in ln and "Perms" in ln:
            hdr = ln.split()
            # "Start Addr" and "End Addr" each occupy two whitespace tokens.
            col = 0
            i = 0
            while i < len(hdr):
                tok = hdr[i]
                if tok in ("Start", "End") and i + 1 < len(hdr) and hdr[i + 1] == "Addr":
                    i += 2
                    col += 1
                    continue
                if tok == "Perms":
                    perms_idx = col
                    break
                i += 1
                col += 1
            break

    candidates: List[Tuple[int, int, int, int]] = []
    for ln in mappings_text.splitlines():
        parts = ln.split()
        if len(parts) <= perms_idx:
            continue
        if not (parts[0].startswith("0x") and parts[1].startswith("0x")):
            continue
        perms = parts[perms_idx]
        objfile = " ".join(parts[perms_idx + 1 :]).strip()
        if objfile != "":
            continue
        if "x" not in perms or perms.startswith("0x"):
            continue
        start = int(parts[0], 16)
        end = int(parts[1], 16)
        size = end - start
        if 0 < size <= 64 * 1024 * 1024:
            # Prefer writable+executable (rwx) JIT pools over read+exec stubs.
            rw_pref = 1 if "w" in perms else 0
            candidates.append((rw_pref, size, start, end))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][2], candidates[0][3]


def capture_gdb_jit_disasm(
    dtvm_bin: Path,
    dtvm_args: Sequence[str],
    timeout: float = 30.0,
) -> Tuple[Optional[str], Optional[str]]:
    """Capture executable anonymous JIT mappings at exit via ``gdb -batch``."""
    gdb = shutil.which("gdb")
    if not gdb:
        return None, "gdb not found"
    objdump = shutil.which("objdump")
    if not objdump:
        return None, "objdump not found"
    with tempfile.TemporaryDirectory() as tmp:
        dump_bin = Path(tmp) / "jit.bin"
        map_txt = Path(tmp) / "maps.txt"
        py_helper = (
            "python\n"
            "import gdb\n"
            f"out_map = open({str(map_txt)!r}, 'w')\n"
            "info = gdb.execute('info proc mappings', to_string=True)\n"
            "out_map.write(info)\n"
            "out_map.close()\n"
            "perms_idx = 4\n"
            "for ln in info.splitlines():\n"
            "    if 'Start Addr' in ln and 'Perms' in ln:\n"
            "        hdr, col, i = ln.split(), 0, 0\n"
            "        while i < len(hdr):\n"
            "            if hdr[i] in ('Start', 'End') and i + 1 < len(hdr) and hdr[i + 1] == 'Addr':\n"
            "                i += 2; col += 1; continue\n"
            "            if hdr[i] == 'Perms':\n"
            "                perms_idx = col; break\n"
            "            i += 1; col += 1\n"
            "        break\n"
            "cands = []\n"
            "for ln in info.splitlines():\n"
            "    parts = ln.split()\n"
            "    if len(parts) <= perms_idx or not parts[0].startswith('0x') or not parts[1].startswith('0x'):\n"
            "        continue\n"
            "    perms = parts[perms_idx]\n"
            "    obj = ' '.join(parts[perms_idx + 1:]).strip()\n"
            "    if obj != '' or 'x' not in perms or perms.startswith('0x'):\n"
            "        continue\n"
            "    s, e = int(parts[0], 16), int(parts[1], 16)\n"
            "    if 0 < e - s <= 64 * 1024 * 1024:\n"
            "        cands.append((1 if 'w' in perms else 0, e - s, s, e))\n"
            "if cands:\n"
            "    cands.sort(reverse=True)\n"
            "    _, _, s, e = cands[0]\n"
            f"    gdb.execute(f'dump binary memory {str(dump_bin)} 0x{{s:x}} 0x{{e:x}}')\n"
            "end\n"
        )
        cmd = [
            gdb,
            "-batch",
            "-ex",
            "set pagination off",
            "-ex",
            "set breakpoint pending on",
            "-ex",
            "b exit",
            "-ex",
            "b _exit",
            "-ex",
            f"run {' '.join(dtvm_args)}",
            "-ex",
            py_helper,
            "-ex",
            "quit",
            str(dtvm_bin),
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                errors="replace",
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"gdb failed: {exc}"
        if not dump_bin.is_file() or dump_bin.stat().st_size == 0:
            note = "no anonymous executable JIT mapping captured"
            if proc.returncode != 0:
                note += f" (gdb rc={proc.returncode})"
            return None, note
        # Trim trailing zero pages from mmap'd code pool for cleaner disassembly.
        raw = dump_bin.read_bytes().rstrip(b"\x00")
        if not raw:
            return None, "JIT mapping was all zeroes"
        dump_bin.write_bytes(raw)
        od = subprocess.run(
            [objdump, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", str(dump_bin)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=30.0,
        )
        if od.returncode != 0:
            return None, f"objdump failed rc={od.returncode}"
        return od.stdout, None


def run_once(
    cmd: Sequence[str],
    cwd: Path,
    stdin: Optional[str],
    timeout: float,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            list(cmd),
            cwd=str(cwd),
            input=stdin,
            text=True,
            errors="replace",
            capture_output=True,
            timeout=timeout,
        )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "ok": proc.returncode == 0,
            "exit": proc.returncode,
            "wall_ms": wall_ms,
            "stdout": proc.stdout or "",
            "stderr": proc.stderr or "",
            "output": (proc.stdout or "") + (proc.stderr or ""),
        }
    except subprocess.TimeoutExpired:
        return {
            "ok": False,
            "exit": None,
            "wall_ms": (time.perf_counter() - t0) * 1000.0,
            "stdout": "",
            "stderr": "timeout",
            "output": "timeout",
        }
    except OSError as exc:
        return {
            "ok": False,
            "exit": None,
            "wall_ms": (time.perf_counter() - t0) * 1000.0,
            "stdout": "",
            "stderr": str(exc),
            "output": str(exc),
        }


def build_dtvm_args(
    case: Dict[str, Any],
    mode_flags: Sequence[str],
    extra_flags: Sequence[str],
    stats: bool = False,
) -> List[str]:
    args: List[str] = list(mode_flags) + list(extra_flags)
    if stats:
        args.append("--enable-statistics")
    if case.get("kind", "reactor") == "reactor" and case.get("function"):
        args.extend(["-f", case["function"]])
    args.append(str(case["wasm_path"]))
    for d in case.get("dirs") or []:
        args.append(f"--dir={d}")
    if case.get("args"):
        args.append("--args")
        args.extend(str(a) for a in case["args"])
    return args


def load_cases_from_args(args: argparse.Namespace) -> List[Dict[str, Any]]:
    if args.wasm:
        wasm_path = Path(args.wasm).resolve()
        return [
            {
                "id": wasm_path.stem,
                "wasm_path": wasm_path,
                "kind": "reactor" if args.function else "wasi-main",
                "function": args.function,
                "args": list(args.args or []),
                "cwd": REPO_ROOT,
                "stdin": None,
                "dirs": [],
            }
        ]
    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    paper_root = HARNESS_DIR.parent
    by_id: Dict[str, Dict[str, Any]] = {}
    for entry in catalog.get("cases", []):
        by_id[entry["id"]] = entry
    # Also support polybench auto-discovery.
    pb = catalog.get("polybench")
    if pb:
        for p in sorted((paper_root / pb["dir"]).glob("*.wasm")):
            by_id[p.stem] = {
                "id": p.stem,
                "suite": "polybench",
                "wasm": str(Path(pb["dir"]) / p.name),
                "kind": pb["kind"],
            }
    if args.cases:
        wanted = [s.strip() for s in args.cases.split(",") if s.strip()]
    else:
        preset = args.preset or "realworld"
        spec = catalog["presets"].get(preset)
        if spec is None:
            raise SystemExit(f"error: unknown preset {preset!r}")
        if isinstance(spec, list):
            wanted = list(spec)
        elif spec == "polybench":
            wanted = [k for k, v in by_id.items() if v.get("suite") == "polybench"]
        elif spec == "wapm":
            wanted = [k for k, v in by_id.items() if v.get("suite") == "wapm"]
        else:
            wanted = list(by_id.keys())
    cases: List[Dict[str, Any]] = []
    for cid in wanted:
        if cid not in by_id:
            raise SystemExit(f"error: unknown case id {cid!r}")
        entry = by_id[cid]
        cases.append(
            {
                "id": cid,
                "wasm_path": (paper_root / entry["wasm"]).resolve(),
                "kind": entry.get("kind", "wasi-main"),
                "function": entry.get("function"),
                "args": list(entry.get("args") or []),
                "cwd": (paper_root / entry["cwd"]).resolve() if entry.get("cwd") else REPO_ROOT,
                "stdin": entry.get("stdin"),
                "dirs": list(entry.get("dirs") or []),
                "expected_exit": entry.get("expected_exit", 0),
                "deterministic_output": entry.get("deterministic_output", True),
            }
        )
    return cases


COMPARE_SCHEMA_VERSION = "wasm-asm-bisect-compare-v1"
STAGE_KEYS = ("load_ms", "compile_ms", "instantiation_ms", "exec_ms", "total_ms")


def _expected_exit_ok(exit_code: Optional[int], expected_exit: Any) -> bool:
    if exit_code is None:
        return False
    if isinstance(expected_exit, (list, tuple, set)):
        return exit_code in expected_exit
    return exit_code == int(expected_exit)


def compute_stage_deltas(
    base_stats: Optional[Dict[str, Any]],
    cand_stats: Optional[Dict[str, Any]],
) -> Dict[str, Dict[str, Optional[float]]]:
    """Compute per-stage Load/Compile/Inst/Exec/Total deltas from two stats dicts."""
    if not base_stats or not cand_stats:
        return {}
    deltas: Dict[str, Dict[str, Optional[float]]] = {}
    for key in STAGE_KEYS:
        if key not in base_stats or key not in cand_stats:
            continue
        b_val = float(base_stats[key])
        c_val = float(cand_stats[key])
        diff = c_val - b_val
        pct = (diff / b_val * 100.0) if b_val > 0.0 else None
        deltas[key] = {
            "base_ms": round(b_val, 4),
            "cand_ms": round(c_val, 4),
            "diff_ms": round(diff, 4),
            "delta_pct": round(pct, 2) if pct is not None else None,
        }
    return deltas


def compare_binaries_abba(
    base_bin: Path,
    cand_bin: Path,
    cases: Sequence[Dict[str, Any]],
    modes: Sequence[str],
    taskset_prefix: Sequence[str],
    warmup: int,
    repeats: int,
    timeout: float,
    bootstrap_resamples: int,
    bootstrap_seed: int,
    cpu: int,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Compare two dtvm binaries using interleaved ABBA rounds (A, B, B, A).

    Wall timings run without ``--enable-statistics``; stage breakdown deltas
    are collected in a separate pass afterward.
    """
    rows: List[Dict[str, Any]] = []
    for case in cases:
        cwd = case["cwd"]
        stdin = case.get("stdin")
        expected_exit = case.get("expected_exit", 0)
        det_out = case.get("deterministic_output", True)
        for mode in modes:
            mode_flags = MODE_SPECS[mode]
            base_cmd = list(taskset_prefix) + [str(base_bin)] + build_dtvm_args(case, mode_flags, [], stats=False)
            cand_cmd = list(taskset_prefix) + [str(cand_bin)] + build_dtvm_args(case, mode_flags, [], stats=False)
            base_stats_cmd = list(taskset_prefix) + [str(base_bin)] + build_dtvm_args(case, mode_flags, [], stats=True)
            cand_stats_cmd = list(taskset_prefix) + [str(cand_bin)] + build_dtvm_args(case, mode_flags, [], stats=True)

            if dry_run:
                rows.append(
                    {
                        "id": case["id"],
                        "wasm": str(case["wasm_path"]),
                        "mode": mode,
                        "status": "dry-run",
                        "base_cmd": base_cmd,
                        "cand_cmd": cand_cmd,
                        "base_stats_cmd": base_stats_cmd,
                        "cand_stats_cmd": cand_stats_cmd,
                        "base_samples_ms": [],
                        "cand_samples_ms": [],
                        "ci": None,
                        "match": None,
                        "base_stats": None,
                        "cand_stats": None,
                        "stage_deltas": {},
                    }
                )
                continue

            ok = True
            err = ""
            match_ok: Optional[bool] = True
            ref_stdout: Optional[str] = None
            base_samples: List[float] = []
            cand_samples: List[float] = []
            mismatch_detail: Optional[Dict[str, str]] = None

            for _ in range(warmup):
                rb = run_once(base_cmd, cwd, stdin, timeout)
                rc = run_once(cand_cmd, cwd, stdin, timeout)
                if not _expected_exit_ok(rb["exit"], expected_exit) or not _expected_exit_ok(rc["exit"], expected_exit):
                    ok = False
                    err = f"warmup base_rc={rb['exit']} cand_rc={rc['exit']}"
                    break
                if det_out and rb["stdout"] != rc["stdout"]:
                    match_ok = False
                    mismatch_detail = {
                        "phase": "warmup",
                        "base_tail": rb["stdout"][-120:],
                        "cand_tail": rc["stdout"][-120:],
                    }
                    break

            if ok and match_ok:
                # Interleaved ABBA schedule: each round measures (A, B, B, A).
                for rnd in range(repeats):
                    schedule = (
                        ("base", base_cmd, base_samples),
                        ("cand", cand_cmd, cand_samples),
                        ("cand", cand_cmd, cand_samples),
                        ("base", base_cmd, base_samples),
                    )
                    for tag, cmd, sink in schedule:
                        r = run_once(cmd, cwd, stdin, timeout)
                        if not _expected_exit_ok(r["exit"], expected_exit):
                            ok = False
                            err = f"round={rnd} {tag} rc={r['exit']}"
                            break
                        if ref_stdout is None:
                            ref_stdout = r["stdout"]
                        elif det_out and r["stdout"] != ref_stdout:
                            match_ok = False
                            mismatch_detail = {
                                "phase": f"round={rnd}/{tag}",
                                "base_tail": ref_stdout[-120:],
                                "cand_tail": r["stdout"][-120:],
                            }
                            break
                        sink.append(r["wall_ms"])
                    if not ok or not match_ok:
                        break

            base_stats = None
            cand_stats = None
            stage_deltas: Dict[str, Dict[str, Optional[float]]] = {}
            if ok and match_ok:
                bsr = run_once(base_stats_cmd, cwd, stdin, timeout)
                csr = run_once(cand_stats_cmd, cwd, stdin, timeout)
                if _expected_exit_ok(bsr["exit"], expected_exit):
                    base_stats = parse_dtvm_statistics(bsr["output"])
                if _expected_exit_ok(csr["exit"], expected_exit):
                    cand_stats = parse_dtvm_statistics(csr["output"])
                stage_deltas = compute_stage_deltas(base_stats, cand_stats)

            ci = (
                bootstrap_paired_ci(
                    base_samples,
                    cand_samples,
                    resamples=bootstrap_resamples,
                    seed=bootstrap_seed,
                )
                if (ok and match_ok and base_samples and cand_samples)
                else None
            )
            status = "ok" if (ok and match_ok) else ("mismatch" if ok else f"fail:{err}")
            row: Dict[str, Any] = {
                "id": case["id"],
                "wasm": str(case["wasm_path"]),
                "mode": mode,
                "status": status,
                "base_cmd": base_cmd,
                "cand_cmd": cand_cmd,
                "base_samples_ms": [round(x, 4) for x in base_samples],
                "cand_samples_ms": [round(x, 4) for x in cand_samples],
                "ci": ci,
                "match": match_ok if ok else False,
                "base_stats": base_stats,
                "cand_stats": cand_stats,
                "stage_deltas": stage_deltas,
            }
            if mismatch_detail is not None:
                row["mismatch_detail"] = mismatch_detail
            rows.append(row)

    return {
        "schema": COMPARE_SCHEMA_VERSION,
        "schedule": "abba",
        "base_bin": str(base_bin),
        "cand_bin": str(cand_bin),
        "cpu": cpu,
        "warmup": warmup,
        "rounds": repeats,
        "samples_per_binary": repeats * 2,
        "bootstrap_resamples": bootstrap_resamples,
        "bootstrap_seed": bootstrap_seed,
        "rows": rows,
    }


def _fmt_stage_cell(entry: Optional[Dict[str, Optional[float]]]) -> str:
    if not entry:
        return "—"
    b_ms = entry["base_ms"]
    c_ms = entry["cand_ms"]
    diff = entry["diff_ms"]
    pct = entry["delta_pct"]
    if b_ms is None or c_ms is None or diff is None:
        return "—"
    pct_s = f" ({pct:+.1f}%)" if pct is not None else ""
    return f"{b_ms:.3f}->{c_ms:.3f} ({diff:+.3f}{pct_s})"


def format_compare_markdown(report: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# Binary ABBA Comparison Report",
        "",
        f"- **Base binary**: `{report['base_bin']}`",
        f"- **Cand binary**: `{report['cand_bin']}`",
        f"- **Schedule**: `ABBA` (interleaved `A, B, B, A` × `{report['rounds']}` rounds = `{report['samples_per_binary']}` samples/binary)",
        f"- **CPU pin**: `{report['cpu']}`",
        f"- **Warmup**: `{report['warmup']}`",
        f"- **Bootstrap**: `{report['bootstrap_resamples']}` resamples (seed `{report['bootstrap_seed']}`)",
        "",
        "## Wall Time (no `--enable-statistics`)",
        "",
        "| case | mode | base_ms | cand_ms | diff_ms | delta | speedup (95% CI) | match | status |",
        "|---|---|---:|---:|---:|---:|---|---|---|",
    ]
    for r in report["rows"]:
        ci = r.get("ci") or {}
        b_s = f"{ci['base_median_ms']:.3f}" if ci.get("base_median_ms") is not None else "—"
        c_s = f"{ci['cand_median_ms']:.3f}" if ci.get("cand_median_ms") is not None else "—"
        d_s = f"{ci['diff_ms']:+.3f}" if ci.get("diff_ms") is not None else "—"
        p_s = f"{ci['delta_pct']:+.2f}%" if ci.get("delta_pct") is not None else "—"
        if ci.get("speedup") is not None:
            sp = f"{ci['speedup']:.3f}x"
            if ci.get("speedup_ci95_lo") is not None and ci.get("speedup_ci95_hi") is not None:
                sp += f" [{ci['speedup_ci95_lo']:.3f}, {ci['speedup_ci95_hi']:.3f}]"
        else:
            sp = "—"
        match_s = "—" if r.get("match") is None else str(r["match"])
        lines.append(
            f"| {r['id']} | {r['mode']} | {b_s} | {c_s} | {d_s} | {p_s} | {sp} | {match_s} | {r['status']} |"
        )

    lines.extend(
        [
            "",
            "## Stage Breakdown Delta (`--enable-statistics`, separate pass)",
            "",
            "| case | mode | load_ms | compile_ms | inst_ms | exec_ms | total_ms |",
            "|---|---|---|---|---|---|---|",
        ]
    )
    for r in report["rows"]:
        sd = r.get("stage_deltas") or {}
        lines.append(
            f"| {r['id']} | {r['mode']} | {_fmt_stage_cell(sd.get('load_ms'))} | "
            f"{_fmt_stage_cell(sd.get('compile_ms'))} | {_fmt_stage_cell(sd.get('instantiation_ms'))} | "
            f"{_fmt_stage_cell(sd.get('exec_ms'))} | {_fmt_stage_cell(sd.get('total_ms'))} |"
        )
    lines.append("")
    return "\n".join(lines)


def format_markdown_report(report: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# Wasm & JIT Bisect Report",
        "",
        f"- **Binary**: `{report['dtvm']}`",
        f"- **CPU pin**: `{report['cpu']}`",
        f"- **Warmup / Repeats**: `{report['warmup']} / {report['repeats']}`",
        f"- **Bootstrap**: `{report['bootstrap_resamples']}` resamples (seed `{report['bootstrap_seed']}`)",
        "",
    ]
    for case_rep in report["cases"]:
        lines.append(f"## Case: `{case_rep['id']}`")
        lines.append("")
        lines.append("| variant | base | wall_ms | vs_base | speedup (95% CI) | load_ms | compile_ms | inst_ms | exec_ms | match | status |")
        lines.append("|---|---|---:|---:|---|---:|---:|---:|---:|---|---|")
        for v in case_rep["variants"]:
            st = v.get("stats") or {}
            ci = v.get("ci") or {}
            wall = f"{v['median_ms']:.3f}" if v.get("median_ms") is not None else "—"
            delta = f"{ci['delta_pct']:+.2f}%" if ci.get("delta_pct") is not None else "—"
            if ci.get("speedup") is not None:
                sp = f"{ci['speedup']:.3f}x"
                if ci.get("speedup_ci95_lo") is not None and ci.get("speedup_ci95_hi") is not None:
                    sp += f" [{ci['speedup_ci95_lo']:.3f}, {ci['speedup_ci95_hi']:.3f}]"
            else:
                sp = "—"
            load_s = f"{st['load_ms']:.3f}" if "load_ms" in st else "—"
            comp_s = f"{st['compile_ms']:.3f}" if "compile_ms" in st else "—"
            inst_s = f"{st['instantiation_ms']:.3f}" if "instantiation_ms" in st else "—"
            exec_s = f"{st['exec_ms']:.3f}" if "exec_ms" in st else "—"
            match_s = "—" if v.get("match") is None else str(v["match"])
            lines.append(
                f"| {v['name']} | {v['base_mode']} | {wall} | {delta} | {sp} | "
                f"{load_s} | {comp_s} | {inst_s} | {exec_s} | {match_s} | {v['status']} |"
            )
        wat = case_rep.get("wat_hotspots")
        if wat and wat.get("top_loops"):
            lines.append("")
            lines.append(f"### WAT Loop Hotspots ({wat['loop_count']} loops in {wat['function_count']} funcs)")
            lines.append("")
            lines.append("| func | label | depth | insts | loads | stores | calls | br | br_tbl | score | hints |")
            lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
            for lp in wat["top_loops"][:5]:
                hints = ", ".join(lp["hints"]) or "—"
                lines.append(
                    f"| {lp['function']} | {lp['label'] or '—'} | {lp['depth']} | {lp['insts']} | "
                    f"{lp['loads']} | {lp['stores']} | {lp['calls']} | {lp['branches']} | "
                    f"{lp['br_tables']} | {lp['score']} | {hints} |"
                )
        asm = case_rep.get("asm_hotspots")
        if asm and asm.get("top_loops"):
            lines.append("")
            lines.append(f"### x86-64 Disassembly Loop Hotspots ({asm['loop_count']} loops in {asm['insn_count']} insns)")
            lines.append("")
            lines.append("| range | bytes | insts | loads | stores | calls | br | ind_br | score | hints |")
            lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
            for lp in asm["top_loops"][:5]:
                hints = ", ".join(lp["hints"]) or "—"
                lines.append(
                    f"| `{lp['start_addr']}..{lp['end_addr']}` | {lp['code_bytes']} | {lp['insts']} | "
                    f"{lp['loads']} | {lp['stores']} | {lp['calls']} | {lp['branches']} | "
                    f"{lp['indirect_branches']} | {lp['score']} | {hints} |"
                )
        elif case_rep.get("asm_note"):
            lines.append("")
            lines.append(f"_Disassembly note: {case_rep['asm_note']}_")
        lines.append("")
    return "\n".join(lines)


def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Automated DTVM stage breakdown, flag ablation, and loop-hotspot bisect tool"
    )
    p.add_argument("--dtvm", default="/tmp/dtvm-w9-base/dtvm", help="Path to dtvm binary")
    p.add_argument(
        "--compare-binaries",
        nargs=2,
        metavar=("BASE_BIN", "CAND_BIN"),
        default=None,
        help="Compare two dtvm binaries using interleaved ABBA rounds and separate --enable-statistics stage deltas",
    )
    p.add_argument("--preset", default=None, help="Catalog preset (e.g. realworld, smoke)")
    p.add_argument("--cases", default=None, help="Comma-separated catalog case ids")
    p.add_argument("--wasm", default=None, help="Single .wasm path (overrides --preset/--cases)")
    p.add_argument("--function", default=None, help="Exported function for --wasm reactor mode")
    p.add_argument("--args", nargs="*", default=None, help="Arguments for --wasm")
    p.add_argument(
        "--modes",
        default=",".join(DEFAULT_MODES),
        help="Comma-separated modes: " + ",".join(MODE_SPECS),
    )
    p.add_argument("--baseline-mode", default="multipass-G", help="Reference mode for mode comparisons")
    p.add_argument("--no-ablations", action="store_true", help="Skip default single-factor flag ablations")
    p.add_argument("--cpu", type=int, default=0, help="taskset CPU core index (-1 disables)")
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--bootstrap-resamples", type=int, default=2000)
    p.add_argument("--bootstrap-seed", type=int, default=20261223)
    p.add_argument("--no-wat", action="store_true", help="Skip WAT loop-hotspot analysis")
    p.add_argument("--wat-file", default=None, help="Optional .wat file for loop analysis")
    p.add_argument("--asm-file", default=None, help="Optional saved objdump/gdb disassembly text")
    p.add_argument("--objdump-bin", default=None, help="Optional ELF binary to inspect with objdump -d")
    p.add_argument("--gdb-disasm", action="store_true", help="Capture live JIT code via gdb -batch")
    p.add_argument("--gdb-mode", default="multipass-G", help="Mode used when capturing --gdb-disasm")
    p.add_argument("--top-loops", type=int, default=10)
    p.add_argument("--out-json", default=None)
    p.add_argument("--out-md", default=None)
    p.add_argument("--dry-run", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_argparser().parse_args(argv)
    cases = load_cases_from_args(args)
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    for m in modes:
        if m not in MODE_SPECS:
            raise SystemExit(f"error: unknown mode {m!r}; known: {sorted(MODE_SPECS)}")

    taskset_prefix: List[str] = []
    if args.cpu >= 0:
        ts = shutil.which("taskset")
        if ts:
            taskset_prefix = [ts, "-c", str(args.cpu)]

    if args.compare_binaries is not None:
        base_bin = Path(args.compare_binaries[0])
        cand_bin = Path(args.compare_binaries[1])
        if not args.dry_run:
            if not base_bin.is_file():
                raise SystemExit(f"error: base dtvm binary not found: {base_bin}")
            if not cand_bin.is_file():
                raise SystemExit(f"error: candidate dtvm binary not found: {cand_bin}")
        report = compare_binaries_abba(
            base_bin=base_bin,
            cand_bin=cand_bin,
            cases=cases,
            modes=modes,
            taskset_prefix=taskset_prefix,
            warmup=args.warmup,
            repeats=args.repeats,
            timeout=args.timeout,
            bootstrap_resamples=args.bootstrap_resamples,
            bootstrap_seed=args.bootstrap_seed,
            cpu=args.cpu,
            dry_run=args.dry_run,
        )
        md = format_compare_markdown(report)
        if args.out_json:
            out_p = Path(args.out_json)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        if args.out_md:
            out_m = Path(args.out_md)
            out_m.parent.mkdir(parents=True, exist_ok=True)
            out_m.write_text(md, encoding="utf-8")
        print(md, end="")
        if not args.dry_run:
            for r in report["rows"]:
                if r["status"].startswith("fail:") or r["status"] == "mismatch":
                    return 1
        return 0

    dtvm_bin = Path(args.dtvm)
    supported_flags: Set[str] = set()
    if not args.dry_run:
        if not dtvm_bin.is_file():
            raise SystemExit(f"error: dtvm binary not found: {dtvm_bin}")
        supported_flags = probe_supported_flags(dtvm_bin)

    ablations: List[AblationSpec] = []
    if not args.no_ablations:
        for ab in DEFAULT_ABLATIONS:
            if ab.base_mode in modes:
                ablations.append(ab)

    external_asm_text: Optional[str] = None
    if args.asm_file:
        external_asm_text = Path(args.asm_file).read_text(encoding="utf-8", errors="replace")
    elif args.objdump_bin:
        od = shutil.which("objdump")
        if od:
            proc = subprocess.run(
                [od, "-d", "-M", "intel", args.objdump_bin],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=30.0,
            )
            if proc.returncode == 0:
                external_asm_text = proc.stdout

    report_cases: List[Dict[str, Any]] = []
    for case in cases:
        variants_plan: List[Tuple[str, str, List[str], List[str], str]] = []
        for m in modes:
            base = args.baseline_mode if args.baseline_mode in modes else modes[0]
            variants_plan.append((m, base, MODE_SPECS[m], [], f"mode:{m}"))
        for ab in ablations:
            variants_plan.append(
                (ab.name, ab.base_mode, MODE_SPECS[ab.base_mode], list(ab.extra_flags), ab.description)
            )

        variant_results: List[Dict[str, Any]] = []
        samples_by_name: Dict[str, List[float]] = {}
        ref_stdout: Optional[str] = None

        for vname, base_name, mode_flags, extra_flags, desc in variants_plan:
            wall_dtvm_args = build_dtvm_args(case, mode_flags, extra_flags, stats=False)
            stats_dtvm_args = build_dtvm_args(case, mode_flags, extra_flags, stats=True)
            wall_cmd = taskset_prefix + [str(dtvm_bin)] + wall_dtvm_args
            stats_cmd = taskset_prefix + [str(dtvm_bin)] + stats_dtvm_args

            if args.dry_run:
                variant_results.append(
                    {
                        "name": vname,
                        "base_mode": base_name,
                        "description": desc,
                        "command": wall_cmd,
                        "stats_command": stats_cmd,
                        "status": "dry-run",
                        "median_ms": None,
                        "samples_ms": [],
                        "stats": None,
                        "match": None,
                        "ci": None,
                    }
                )
                continue

            missing = [f for f in extra_flags if f.startswith("--") and supported_flags and f not in supported_flags]
            if missing:
                variant_results.append(
                    {
                        "name": vname,
                        "base_mode": base_name,
                        "description": desc,
                        "command": wall_cmd,
                        "status": f"skip:unsupported-flag({','.join(missing)})",
                        "median_ms": None,
                        "samples_ms": [],
                        "stats": None,
                        "match": None,
                        "ci": None,
                    }
                )
                continue

            ok = True
            err = ""
            match_ok: Optional[bool] = True
            for _ in range(args.warmup):
                wr = run_once(wall_cmd, case["cwd"], case.get("stdin"), args.timeout)
                if not wr["ok"]:
                    ok = False
                    err = f"warmup rc={wr['exit']}"
                    break
            samples: List[float] = []
            if ok:
                for _ in range(args.repeats):
                    r = run_once(wall_cmd, case["cwd"], case.get("stdin"), args.timeout)
                    if not r["ok"]:
                        ok = False
                        err = f"rc={r['exit']}"
                        break
                    if ref_stdout is None:
                        ref_stdout = r["stdout"]
                    elif not outputs_match(ref_stdout, r["stdout"], case["kind"]):
                        match_ok = False
                    samples.append(r["wall_ms"])

            stats_parsed = None
            if ok:
                sr = run_once(stats_cmd, case["cwd"], case.get("stdin"), args.timeout)
                if sr["ok"]:
                    stats_parsed = parse_dtvm_statistics(sr["output"])

            med = round(float(statistics.median(samples)), 3) if samples else None
            if ok and match_ok:
                samples_by_name[vname] = samples
            variant_results.append(
                {
                    "name": vname,
                    "base_mode": base_name,
                    "description": desc,
                    "command": wall_cmd,
                    "status": "ok" if (ok and match_ok) else ("mismatch" if ok else f"fail:{err}"),
                    "median_ms": med,
                    "samples_ms": [round(x, 4) for x in samples],
                    "stats": stats_parsed,
                    "match": match_ok if ok else False,
                    "ci": None,
                }
            )

        if not args.dry_run:
            for v in variant_results:
                base_name = v["base_mode"]
                if v["name"] == base_name:
                    continue
                if v["name"] in samples_by_name and base_name in samples_by_name:
                    v["ci"] = bootstrap_paired_ci(
                        samples_by_name[base_name],
                        samples_by_name[v["name"]],
                        resamples=args.bootstrap_resamples,
                        seed=args.bootstrap_seed,
                    )

        wat_hotspots = None
        if not args.no_wat and not args.dry_run:
            wat_text = None
            if args.wat_file:
                wat_text = Path(args.wat_file).read_text(encoding="utf-8", errors="replace")
            elif case["wasm_path"].is_file():
                wat_text = extract_wat_from_wasm(case["wasm_path"])
            if wat_text:
                wat_hotspots = analyze_wat_loops(wat_text, top_k=args.top_loops)

        asm_hotspots = None
        asm_note = None
        if external_asm_text:
            asm_hotspots = analyze_x86_disasm(external_asm_text, top_k=args.top_loops)
        elif args.gdb_disasm and not args.dry_run:
            gmode = args.gdb_mode if args.gdb_mode in MODE_SPECS else modes[0]
            gargs = build_dtvm_args(case, MODE_SPECS[gmode], [], stats=False)
            asm_text, asm_note = capture_gdb_jit_disasm(dtvm_bin, gargs, timeout=args.timeout)
            if asm_text:
                asm_hotspots = analyze_x86_disasm(asm_text, top_k=args.top_loops)

        report_cases.append(
            {
                "id": case["id"],
                "wasm": str(case["wasm_path"]),
                "variants": variant_results,
                "wat_hotspots": wat_hotspots,
                "asm_hotspots": asm_hotspots,
                "asm_note": asm_note,
            }
        )

    report = {
        "schema": SCHEMA_VERSION,
        "dtvm": str(dtvm_bin),
        "cpu": args.cpu,
        "warmup": args.warmup,
        "repeats": args.repeats,
        "bootstrap_resamples": args.bootstrap_resamples,
        "bootstrap_seed": args.bootstrap_seed,
        "supported_flags_count": len(supported_flags),
        "cases": report_cases,
    }
    md = format_markdown_report(report)
    if args.out_json:
        out_p = Path(args.out_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.out_md:
        out_m = Path(args.out_md)
        out_m.parent.mkdir(parents=True, exist_ok=True)
        out_m.write_text(md, encoding="utf-8")
    print(md, end="")
    if not args.dry_run:
        for c in report_cases:
            for v in c["variants"]:
                if v["status"].startswith("fail:") or v["status"] == "mismatch":
                    return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
