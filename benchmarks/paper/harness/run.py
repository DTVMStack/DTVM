#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reproducible paper-bench harness: PolyBench / fib / overflow / WAPM vs Wasmtime.

Wall time is one process invocation (startup + compile + execute + teardown),
matching Phase 1.5 notes. Wasmtime comparisons use the same .wasm where fair
and disable the module cache. See SCHEMA.md and README.md in this directory.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

HARNESS_DIR = Path(__file__).resolve().parent
PAPER_ROOT = HARNESS_DIR.parent
REPO_ROOT = PAPER_ROOT.parent.parent
CATALOG_PATH = HARNESS_DIR / "catalog.json"
SCHEMA_VERSION = "paper-bench-v1"

DTVM_MODE_FLAGS = {
    # Phase 1.5 names. GreedyRA is the dtvm default; FastRA is --disable-multipass-greedyra.
    "interp": ["-m", "interpreter"],
    "singlepass": ["-m", "singlepass"],
    "multipass-G-ST": ["-m", "multipass", "--disable-multipass-multithread"],
    "lazy-F-ST": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--disable-multipass-greedyra",
        "--disable-multipass-multithread",
    ],
    # Paper xlsx "dtvm multipass" inferred CLI (FastRA, serial, eager).
    "multipass-F-ST": [
        "-m",
        "multipass",
        "--disable-multipass-greedyra",
        "--disable-multipass-multithread",
    ],
    "lazy-G-ST": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--disable-multipass-multithread",
    ],
    # TTFI scripts' "greedy RA + multithread fully on" (not Phase 1.5 serial).
    "multipass-G-MT": ["-m", "multipass"],
    "lazy-G-MT": ["-m", "multipass", "--enable-multipass-lazy"],
    "lazy-priv": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--enable-lazy-private-tiering",
    ],
}

DEFAULT_DTVM_MODES = ["interp", "singlepass", "multipass-G-ST", "lazy-F-ST"]
PAPER_DTVM_MODES = ["multipass-F-ST", "lazy-F-ST"]
WASMTIME_MODE = "cranelift-nocache"
WASMTIME_MODE_FLAGS = {
    "cranelift-nocache": ["-C", "cache=n"],
    "winch-nocache": ["-C", "cache=n", "-C", "compiler=winch"],
}
SUPPORTED_WASMTIME_VERSIONS = ("45.0.0", "49.0.7", "51.0.1")
GIT_LFS_POINTER_PREFIX = b"version https://git-lfs.github.com/spec/v1"

# Older CSV/TTFI script profile names → canonical schema modes.
MODE_ALIASES = {
    "interpreter": "interp",
    "interp": "interp",
    "sp": "singlepass",
    "singlepass": "singlepass",
    "lazy": "lazy-F-ST",
    "dtvm multipass + lazy": "lazy-F-ST",
    "lazy-f-st": "lazy-F-ST",
    "multipass": "multipass-F-ST",
    "multipass-f-st": "multipass-F-ST",
    "multipass-g-st": "multipass-G-ST",
    "multipass_greedy_mt": "multipass-G-MT",
    "lazy_greedy_mt": "lazy-G-MT",
    "lazy-priv": "lazy-priv",
    "lazy_priv": "lazy-priv",
    "lazy-private": "lazy-priv",
    "lazy_private": "lazy-priv",
    "lazy-private-tiering": "lazy-priv",
    "default": WASMTIME_MODE,
    "wasmtime": WASMTIME_MODE,
    "cranelift": WASMTIME_MODE,
    "cranelift-nocache": WASMTIME_MODE,
    "nocache": WASMTIME_MODE,
    "winch": "winch-nocache",
    "winch-nocache": "winch-nocache",
}

TTFI_COMPILE_RE = re.compile(
    r"Total compilation time:\s*(\d+)\s*ms\s*\((\d+)\s*[μµ]s\)"
)
TTFI_EXEC_RE = re.compile(r"Execution\s+\d+:\s*([\d.]+)\s*ms")
STAT_COUNT_TOTAL_RE = re.compile(
    r"JIT Lazy Compilation\(Fg\):\s+(\d+) times,.*?total ([\d.]+)ms"
)

STAT_FIELDS = {
    "load_ms": re.compile(r"Load:\s+\d+ times,.*?total ([\d.]+)ms"),
    "jit_compilation_ms": re.compile(
        r"JIT Compilation:\s+\d+ times,.*?total ([\d.]+)ms"
    ),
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
    "execution_ms": re.compile(r"Execution:\s+\d+ times,.*?total ([\d.]+)ms"),
    "total_ms": re.compile(r"Total:\s+([\d.]+)ms"),
}

STAT_EXTRA_INTS = {
    "jit_functions_eager": re.compile(r"JIT functions compiled \(eager\):\s+(\d+)"),
    "jit_lazy_stubs_precompiled": re.compile(r"JIT lazy stubs precompiled:\s+(\d+)"),
}


def die(msg: str, code: int = 2) -> None:
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def read_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=False)
        fh.write("\n")


def median(xs: Sequence[float]) -> Optional[float]:
    if not xs:
        return None
    return float(statistics.median(xs))


def canonicalize_mode(name: str) -> str:
    key = name.strip()
    mapped = MODE_ALIASES.get(key) or MODE_ALIASES.get(key.lower())
    if mapped:
        return mapped
    if key in DTVM_MODE_FLAGS or key in WASMTIME_MODE_FLAGS:
        return key
    die(
        f"unknown mode {name!r}; canonical: "
        f"{sorted(set(DTVM_MODE_FLAGS) | set(WASMTIME_MODE_FLAGS))}"
    )
    raise AssertionError("unreachable")


def parse_dtvm_stats(text: str) -> Optional[Dict[str, float]]:
    if "ZetaEngine Statistics" not in text and "JIT Compilation:" not in text:
        return None
    out: Dict[str, float] = {}
    for key, cre in STAT_FIELDS.items():
        m = cre.search(text)
        if m:
            out[key] = float(m.group(1))
    for key, cre in STAT_EXTRA_INTS.items():
        m = cre.search(text)
        if m:
            out[key] = float(int(m.group(1)))
    fg = STAT_COUNT_TOTAL_RE.search(text)
    if fg:
        out["jit_lazy_fg_count"] = float(fg.group(1))
        out["jit_lazy_fg_ms"] = float(fg.group(2))
        count = int(fg.group(1))
        if count > 0 and all(
            key in out for key in ("load_ms", "jit_lazy_precompile_ms", "instantiation_ms")
        ):
            out["ttfi_est_ms"] = (
                out["load_ms"]
                + out["jit_lazy_precompile_ms"]
                + out["instantiation_ms"]
                + (out["jit_lazy_fg_ms"] / count)
            )
    return out or None


def build_stats_breakdown(stats: Optional[Dict[str, float]]) -> Optional[Dict[str, Any]]:
    if not stats:
        return None
    load_ms = float(stats.get("load_ms", 0.0))
    eager_ms = float(stats.get("jit_compilation_ms", 0.0))
    precompile_ms = float(stats.get("jit_lazy_precompile_ms", 0.0))
    fg_ms = float(stats.get("jit_lazy_fg_ms", 0.0))
    bg_ms = float(stats.get("jit_lazy_bg_ms", 0.0))
    release_delay_ms = float(stats.get("jit_lazy_release_delay_ms", 0.0))
    mem_bucket_ms = float(stats.get("memory_bucket_map_ms", 0.0))
    inst_ms = float(stats.get("instantiation_ms", 0.0))
    exec_ms = float(stats.get("execution_ms", 0.0))
    compile_ms = eager_ms + precompile_ms + fg_ms
    total_ms = float(
        stats.get("total_ms", load_ms + compile_ms + release_delay_ms + mem_bucket_ms + inst_ms + exec_ms)
    )
    breakdown: Dict[str, Any] = {
        "load_ms": round(load_ms, 4),
        "compile_ms": round(compile_ms, 4),
        "jit_eager_ms": round(eager_ms, 4),
        "jit_lazy_precompile_ms": round(precompile_ms, 4),
        "jit_lazy_fg_ms": round(fg_ms, 4),
        "jit_lazy_bg_ms": round(bg_ms, 4),
        "jit_lazy_release_delay_ms": round(release_delay_ms, 4),
        "memory_bucket_map_ms": round(mem_bucket_ms, 4),
        "instantiation_ms": round(inst_ms, 4),
        "exec_ms": round(exec_ms, 4),
        "total_ms": round(total_ms, 4),
    }
    if total_ms > 0.0:
        breakdown["compile_pct"] = round(compile_ms / total_ms * 100.0, 2)
        breakdown["exec_pct"] = round(exec_ms / total_ms * 100.0, 2)
    if "jit_functions_eager" in stats:
        breakdown["jit_functions_eager"] = int(stats["jit_functions_eager"])
    if "jit_lazy_stubs_precompiled" in stats:
        breakdown["jit_lazy_stubs_precompiled"] = int(stats["jit_lazy_stubs_precompiled"])
    return breakdown


def empty_ttfi(reason: str) -> Dict[str, Any]:
    return {
        "ttfi_ms": None,
        "ttfi_source": None,
        "compile_ms": None,
        "ttfi_est_ms": None,
        "execution_ms": None,
        "ttfi_unavailable": reason,
    }


def parse_ttfi(text: str, stats: Optional[Dict[str, float]]) -> Dict[str, Any]:
    """Keep compilation time and the legacy lazy estimate separate from TTFI.

    Neither total compilation nor average foreground JIT measures the interval
    to the first invocation. No currently supported report measures that
    interval, so ttfi_ms remains null, even when diagnostics are available.
    """
    rec = empty_ttfi("not-instrumented")
    cm = TTFI_COMPILE_RE.search(text)
    if cm:
        rec["compile_ms"] = int(cm.group(2)) / 1000.0
    em = TTFI_EXEC_RE.search(text)
    if em:
        rec["execution_ms"] = float(em.group(1))
    if stats and stats.get("ttfi_est_ms") is not None:
        rec["ttfi_est_ms"] = float(stats["ttfi_est_ms"])
    if rec["compile_ms"] is not None or rec["ttfi_est_ms"] is not None:
        rec["ttfi_unavailable"] = "not-measured"
    return rec


def host_info() -> Dict[str, str]:
    info = {
        "uname": " ".join(os.uname()),
        "cpu_model": "",
        "cpu_mhz": "",
        "governor": "",
        "no_turbo": "",
    }
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        text = cpuinfo.read_text(encoding="utf-8", errors="replace")
        for line in text.splitlines():
            if line.startswith("model name") and not info["cpu_model"]:
                info["cpu_model"] = line.split(":", 1)[1].strip()
            if line.startswith("cpu MHz") and not info["cpu_mhz"]:
                info["cpu_mhz"] = line.split(":", 1)[1].strip()
    gov = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    turbo = Path("/sys/devices/system/cpu/intel_pstate/no_turbo")
    if gov.is_file():
        info["governor"] = gov.read_text(encoding="utf-8").strip()
    if turbo.is_file():
        info["no_turbo"] = turbo.read_text(encoding="utf-8").strip()
    return info


def warn_if_debug_dtvm(dtvm: Path) -> None:
    cache = dtvm.parent / "CMakeCache.txt"
    if cache.is_file():
        for line in cache.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("CMAKE_BUILD_TYPE"):
                bt = line.split("=", 1)[-1].strip()
                if bt != "Release":
                    print(
                        f"warning: {dtvm} CMAKE_BUILD_TYPE={bt!r}; "
                        "paper timings used Release",
                        file=sys.stderr,
                    )
                return


def resolve_dtvm(explicit: Optional[str]) -> Path:
    chosen = explicit or os.environ.get("DTVM")
    if chosen:
        path = Path(chosen)
        if path.is_file() and os.access(path, os.X_OK):
            return path.resolve()
        die(f"requested dtvm binary is missing or not executable: {chosen}")
    candidates = []
    candidates.extend(
        [
            REPO_ROOT / "build-paper-bench" / "dtvm",
            REPO_ROOT / "build" / "dtvm",
            PAPER_ROOT / "runtimes" / "dtvm_main" / "dtvm",
            PAPER_ROOT / "runtimes" / "dtvm" / "dtvm",
        ]
    )
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    die(
        "dtvm binary not found. Build with harness/build_dtvm.sh or set --dtvm / $DTVM"
    )
    raise AssertionError("unreachable")


def find_executable(explicit: Optional[str], extra: Sequence[Path]) -> Optional[Path]:
    candidates: List[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    for c in extra:
        candidates.append(c)
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return c.resolve()
    return None


_WASMTIME_VERSION_CACHE: Dict[str, Optional[Tuple[int, int, int]]] = {}
_WASI_UNSTABLE_CACHE: Dict[str, bool] = {}
VERSION_RE = re.compile(r"(?:wasmtime[\s-]+v?|v)?(\d+)\.(\d+)\.(\d+)")


def parse_version_tuple(text: str) -> Optional[Tuple[int, int, int]]:
    m = VERSION_RE.search(text)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def detect_wasmtime_version(wt: Optional[Path]) -> Optional[Tuple[int, int, int]]:
    if wt is None:
        return None
    key = str(wt)
    if key in _WASMTIME_VERSION_CACHE:
        return _WASMTIME_VERSION_CACHE[key]
    ver: Optional[Tuple[int, int, int]] = None
    if wt.is_file() and os.access(wt, os.X_OK):
        try:
            proc = subprocess.run(
                [str(wt), "--version"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5.0,
            )
            ver = parse_version_tuple((proc.stdout or "") + "\n" + (proc.stderr or ""))
        except (OSError, subprocess.SubprocessError):
            ver = None
    if ver is None:
        m = re.search(r"wasmtime-v?(\d+)\.(\d+)\.(\d+)", key)
        if m:
            ver = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    _WASMTIME_VERSION_CACHE[key] = ver
    return ver


def _installed_wasmtime_candidates() -> List[Tuple[Tuple[int, int, int], Path]]:
    runtimes_dir = PAPER_ROOT / "runtimes"
    if not runtimes_dir.is_dir():
        return []
    found: List[Tuple[Tuple[int, int, int], Path]] = []
    for entry in runtimes_dir.glob("wasmtime-*/out/wasmtime"):
        if entry.is_file() and os.access(entry, os.X_OK):
            ver = parse_version_tuple(entry.parent.parent.name) or (0, 0, 0)
            found.append((ver, entry))
    found.sort(key=lambda item: item[0], reverse=True)
    return found


def find_wasmtime(
    explicit: Optional[str], version: Optional[str] = None
) -> Optional[Path]:
    # An explicit, version-pinned, or env path that is not executable is a miss
    # (skip, do not silently pick another binary or invent timings).
    if explicit:
        return find_executable(explicit, [])
    if version:
        req = version.strip().lstrip("v")
        exact = PAPER_ROOT / "runtimes" / f"wasmtime-{req}" / "out" / "wasmtime"
        if exact.is_file() and os.access(exact, os.X_OK):
            return exact.resolve()
        prefix = req + "."
        matches = [
            path
            for _ver, path in _installed_wasmtime_candidates()
            if path.parent.parent.name == f"wasmtime-{req}"
            or path.parent.parent.name.startswith(f"wasmtime-{prefix}")
        ]
        return matches[0].resolve() if matches else None
    env = os.environ.get("WASMTIME")
    if env:
        return find_executable(env, [])
    extra: List[Path] = []
    which = shutil.which("wasmtime")
    if which:
        extra.append(Path(which))
    # Prefer the paper pin (45.0.0) first, then any newer installed version (e.g. 51.0.1, 49.0.7).
    extra.append(PAPER_ROOT / "runtimes" / "wasmtime-45.0.0" / "out" / "wasmtime")
    for _ver, path in _installed_wasmtime_candidates():
        if path not in extra:
            extra.append(path)
    return find_executable(None, extra)


def find_wasmer(explicit: Optional[str] = None) -> Optional[Path]:
    if explicit:
        return find_executable(explicit, [])
    env = os.environ.get("WASMER")
    if env:
        return find_executable(env, [])
    extra: List[Path] = []
    which = shutil.which("wasmer")
    if which:
        extra.append(Path(which))
    extra.extend(
        [
            PAPER_ROOT / "runtimes" / "wasmer-7.1.0" / "out" / "bin" / "wasmer",
            PAPER_ROOT / "runtimes" / "wasmer-7.1.0" / "out" / "wasmer",
        ]
    )
    return find_executable(None, extra)


def paper_join(rel: str) -> Path:
    return PAPER_ROOT / rel


def is_git_lfs_pointer(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            head = fh.read(128)
    except OSError:
        return False
    return head.startswith(GIT_LFS_POINTER_PREFIX)


def wasm_looks_valid(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            magic = fh.read(4)
    except OSError:
        return False
    return magic == b"\x00asm"


def require_wasm(path: Path) -> None:
    if wasm_looks_valid(path):
        return
    if is_git_lfs_pointer(path):
        die(
            f"{path} is a Git LFS pointer ({GIT_LFS_POINTER_PREFIX.decode()}), "
            "not a Wasm binary. "
            "Run: git lfs pull --include 'benchmarks/paper/benchmarks/**'"
        )
    die(f"{path} is missing or not a Wasm module (expected \\0asm magic)")


def _read_u32_leb128(data: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, pos
        shift += 7
        if shift > 35:
            raise ValueError("invalid LEB128")
    raise ValueError("truncated LEB128")


def _skip_wasm_limits(data: bytes, pos: int) -> int:
    flags = data[pos]
    pos += 1
    _min, pos = _read_u32_leb128(data, pos)
    if flags & 0x01:
        _max, pos = _read_u32_leb128(data, pos)
    return pos


def wasm_imports_wasi_unstable(path: Path) -> bool:
    """Return True if the Wasm module's Import section imports from `wasi_unstable`."""
    key = str(path)
    if key in _WASI_UNSTABLE_CACHE:
        return _WASI_UNSTABLE_CACHE[key]
    found = False
    if wasm_looks_valid(path):
        try:
            with path.open("rb") as fh:
                data = fh.read()
            if len(data) >= 8 and data[:4] == b"\x00asm":
                pos = 8
                while pos < len(data):
                    sec_id = data[pos]
                    pos += 1
                    sec_size, pos = _read_u32_leb128(data, pos)
                    sec_end = pos + sec_size
                    if sec_end > len(data):
                        break
                    if sec_id == 2:
                        count, ipos = _read_u32_leb128(data, pos)
                        for _ in range(count):
                            mod_len, ipos = _read_u32_leb128(data, ipos)
                            mod_bytes = data[ipos : ipos + mod_len]
                            ipos += mod_len
                            if mod_bytes == b"wasi_unstable":
                                found = True
                                break
                            name_len, ipos = _read_u32_leb128(data, ipos)
                            ipos += name_len
                            kind = data[ipos]
                            ipos += 1
                            if kind == 0x00:  # func typeidx
                                _idx, ipos = _read_u32_leb128(data, ipos)
                            elif kind == 0x01:  # table: reftype + limits
                                ipos += 1
                                ipos = _skip_wasm_limits(data, ipos)
                            elif kind == 0x02:  # mem: limits
                                ipos = _skip_wasm_limits(data, ipos)
                            elif kind == 0x03:  # global: valtype + mut
                                ipos += 2
                            elif kind == 0x04:  # tag: attr + typeidx
                                ipos += 1
                                _idx, ipos = _read_u32_leb128(data, ipos)
                            else:
                                break
                        break
                    if sec_id > 2:
                        break
                    pos = sec_end
        except (OSError, IndexError, ValueError):
            found = False
    _WASI_UNSTABLE_CACHE[key] = found
    return found


def expand_polybench(catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    meta = catalog["polybench"]
    pdir = paper_join(meta["dir"])
    skip = set(meta.get("skip_interp") or [])
    cases = []
    for wasm in sorted(pdir.glob("*.wasm")):
        cid = wasm.stem
        cases.append(
            {
                "id": cid,
                "suite": "polybench",
                "wasm": str(Path(meta["dir"]) / wasm.name),
                "kind": meta["kind"],
                "fairness": meta["fairness"],
                "skip_interp": cid in skip,
            }
        )
    return cases


def load_cases(catalog: Dict[str, Any]) -> List[Dict[str, Any]]:
    cases = expand_polybench(catalog)
    cases.extend(catalog["cases"])
    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        die(f"duplicate catalog ids: {sorted({i for i in ids if ids.count(i) > 1})}")
    return cases


def select_cases(
    cases: Sequence[Dict[str, Any]],
    preset: str,
    catalog: Dict[str, Any],
    only: Optional[Sequence[str]],
    scale: str,
    suites: Optional[Sequence[str]],
) -> List[Dict[str, Any]]:
    by_id = {c["id"]: c for c in cases}
    wanted: List[str]
    spec = catalog["presets"].get(preset, preset)
    if only:
        wanted = list(only)
    elif spec == "polybench":
        wanted = [c["id"] for c in cases if c["suite"] == "polybench"]
    elif spec == "wapm":
        wanted = [c["id"] for c in cases if c["suite"] == "wapm"]
    elif spec == "all":
        wanted = [c["id"] for c in cases]
    elif isinstance(spec, list):
        wanted = list(spec)
    else:
        die(f"unknown preset {preset!r}")

    if scale == "paper" and preset in ("fib", "overflow") and not only:
        # Rewrite before filtering: these presets name the dev cases.
        wanted = [cid.replace("_dev", "_paper") for cid in wanted]

    out = []
    for cid in wanted:
        if cid not in by_id:
            die(f"unknown case id {cid!r}")
        case = by_id[cid]
        case_scale = case.get("scale")
        if (
            case_scale
            and case_scale != scale
            and not only
            and preset not in ("smoke", "phase15")
        ):
            # scale-tagged cases are included only when --scale matches, except
            # smoke/phase15 which name explicit *_dev ids.
            continue
        if suites and case["suite"] not in suites:
            continue
        out.append(case)
    return out


def dtvm_cmd(
    dtvm: Path,
    case: Dict[str, Any],
    mode: str,
    stats: bool,
) -> List[str]:
    if mode not in DTVM_MODE_FLAGS:
        die(f"unknown dtvm mode {mode!r}")
    wasm = str(paper_join(case["wasm"]))
    cmd = [str(dtvm)]
    cmd.extend(DTVM_MODE_FLAGS[mode])
    if stats:
        cmd.append("--enable-statistics")
    kind = case.get("kind", "wasi-main")
    if kind == "reactor":
        cmd.extend(["-f", case["function"]])
    if case.get("gas_limit") is not None:
        cmd.extend(["--gas-limit", str(case["gas_limit"])])
    # INPUT_FILE must precede --dir: CLI11 treats --dir as a vector and will
    # otherwise swallow the wasm path ("INPUT_FILE is required").
    cmd.append(wasm)
    for d in case.get("dirs") or []:
        cmd.append(f"--dir={d}")
    args = case.get("args") or []
    if args:
        cmd.append("--args")
        cmd.extend(str(a) for a in args)
    return cmd


def wasmtime_cmd(
    wt: Path,
    case: Dict[str, Any],
    mode: str = WASMTIME_MODE,
    wt_version: Optional[Tuple[int, int, int]] = None,
) -> List[str]:
    if mode not in WASMTIME_MODE_FLAGS:
        die(f"unknown wasmtime mode {mode!r}; known: {sorted(WASMTIME_MODE_FLAGS)}")
    wasm_path = paper_join(case["wasm"])
    wasm = str(wasm_path)
    cmd = [str(wt), "run"]
    cmd.extend(WASMTIME_MODE_FLAGS[mode])
    ver = wt_version if wt_version is not None else detect_wasmtime_version(wt)
    needs_preview0 = (
        bool(case["wasi_unstable"])
        if "wasi_unstable" in case
        else wasm_imports_wasi_unstable(wasm_path)
    )
    if needs_preview0 and ver is not None and ver >= (51, 0, 0):
        cmd.extend(["-S", "preview0"])
    for d in case.get("dirs") or []:
        cmd.extend(["--dir", d])
    kind = case.get("kind", "wasi-main")
    # Never insert "--" after <wasm>: Wasmtime forwards every trailing token
    # after the module path directly to guest argv, so "--" would become argv[1].
    if kind == "reactor":
        cmd.extend(["--invoke", case["function"]])
        cmd.append(wasm)
        cmd.extend(str(a) for a in (case.get("args") or []))
    else:
        invoke = case.get("wasmtime_invoke")
        if invoke:
            cmd.extend(["--invoke", invoke])
        cmd.append(wasm)
        cmd.extend(str(a) for a in (case.get("args") or []))
    return cmd


def pin_prefix(cpu: Optional[int]) -> List[str]:
    if cpu is None:
        return []
    taskset = shutil.which("taskset")
    if not taskset:
        print("warning: taskset not found; running unpinned", file=sys.stderr)
        return []
    return [taskset, "-c", str(cpu)]


def case_cwd(case: Dict[str, Any]) -> Path:
    rel = case.get("cwd")
    return paper_join(rel) if rel else REPO_ROOT


def runtime_family(runtime: str) -> str:
    if runtime.startswith("wasmtime"):
        return "wasmtime"
    return runtime


def allowed_runtime(case: Dict[str, Any], runtime: str) -> bool:
    fam = runtime_family(runtime)
    allowed = case.get("runtimes")
    if allowed:
        return runtime in allowed or fam in allowed
    if case.get("fairness") == "dtvm-hostapi-only" and fam != "dtvm":
        return False
    return True


def expected_exits_for_case(case: Dict[str, Any]) -> Tuple[int, ...]:
    if "allowed_exits" in case and case["allowed_exits"] is not None:
        return tuple(int(x) for x in case["allowed_exits"])
    if "expected_exit" in case and case["expected_exit"] is not None:
        return (int(case["expected_exit"]),)
    return (0,)


def time_once(
    cmd: Sequence[str],
    cwd: Path,
    stdin: Optional[str],
    timeout: float,
    env: Optional[Dict[str, str]] = None,
    expected_exits: Sequence[int] = (0,),
) -> Dict[str, Any]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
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
            env=merged_env,
        )
        elapsed = time.perf_counter() - t0
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        combined = stdout + stderr
        return {
            "ok": proc.returncode in expected_exits,
            "exit": proc.returncode,
            "wall_s": elapsed,
            "stdout": stdout,
            "stderr": stderr,
            "output": combined,
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = time.perf_counter() - t0
        stdout = ""
        stderr = ""
        if exc.stdout:
            stdout = exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode(
                "utf-8", "replace"
            )
        if exc.stderr:
            stderr = exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode(
                "utf-8", "replace"
            )
        return {
            "ok": False,
            "exit": None,
            "wall_s": elapsed,
            "stdout": stdout,
            "stderr": stderr,
            "output": stdout + stderr,
            "timeout": True,
        }
    except OSError as exc:
        msg = f"{type(exc).__name__}: {exc}"
        return {
            "ok": False,
            "exit": None,
            "wall_s": time.perf_counter() - t0,
            "stdout": "",
            "stderr": msg,
            "output": msg,
            "timeout": False,
        }


def _invoke_time_once(
    cmd: Sequence[str],
    cwd: Path,
    stdin: Optional[str],
    timeout: float,
    env: Optional[Dict[str, str]],
    expected_exits: Tuple[int, ...],
) -> Dict[str, Any]:
    if expected_exits == (0,):
        return time_once(cmd, cwd, stdin, timeout, env)
    return time_once(cmd, cwd, stdin, timeout, env, expected_exits)


def _sample_is_ok(r: Dict[str, Any], expected_exits: Tuple[int, ...]) -> bool:
    if expected_exits == (0,):
        return bool(r["ok"])
    return (not r.get("timeout", False)) and (r.get("exit") in expected_exits)


def _new_cell_accumulator() -> Dict[str, Any]:
    return {
        "samples": [],
        "exits": [],
        "stdouts": [],
        "stats_samples": [],
        "ttfi_samples": [],
        "timed_out_samples": 0,
        "last_output": "",
        "last_failure_output": "",
    }


def _record_sample(
    acc: Dict[str, Any], r: Dict[str, Any], expected_exits: Tuple[int, ...]
) -> None:
    ok = _sample_is_ok(r, expected_exits)
    acc["last_output"] = r["output"]
    acc["exits"].append(r["exit"])
    acc["timed_out_samples"] += int(r["timeout"])
    if not ok and r["output"]:
        acc["last_failure_output"] = r["output"]
    if ok:
        acc["samples"].append(float(r["wall_s"]))
        acc["stdouts"].append(r.get("stdout", r["output"]))
        parsed = parse_dtvm_stats(r["output"])
        if parsed:
            acc["stats_samples"].append(parsed)
        acc["ttfi_samples"].append(parse_ttfi(r["output"], parsed))


def _warmup_failed_cell(r: Dict[str, Any], last_output: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "exit": r.get("exit"),
        "timeout": r.get("timeout", False),
        "sample_exits": [],
        "failed_samples": 0,
        "timed_out_samples": 0,
        "samples_s": [],
        "median_s": None,
        "min_s": None,
        "max_s": None,
        "statistics": None,
        "ttfi": empty_ttfi("warmup-failed"),
        "output_tail": last_output[-4000:],
        "_sample_stdouts": [],
    }


def _finalize_cell(
    acc: Dict[str, Any], repeats: int, keep_output: bool
) -> Dict[str, Any]:
    samples = acc["samples"]
    exits = acc["exits"]
    stats_samples = acc["stats_samples"]
    ttfi_samples = acc["ttfi_samples"]
    timed_out_samples = acc["timed_out_samples"]
    last_output = acc["last_output"]
    last_failure_output = acc["last_failure_output"]

    stats_med: Optional[Dict[str, float]] = None
    if stats_samples:
        keys = sorted({k for s in stats_samples for k in s})
        stats_med = {
            k: float(statistics.median([s[k] for s in stats_samples if k in s]))
            for k in keys
            if any(k in s for s in stats_samples)
        }
    ttfi_med = empty_ttfi("not-instrumented")
    metric_samples = {}
    # Do not publish a median from only the subset that emitted a metric.
    # Wall measurements may still succeed when optional diagnostics are absent.
    for key in ("ttfi_ms", "compile_ms", "ttfi_est_ms", "execution_ms"):
        vals = [t[key] for t in ttfi_samples if t.get(key) is not None]
        metric_samples[key] = len(vals)
        if len(vals) == repeats and repeats > 0:
            ttfi_med[key] = float(statistics.median(vals))
    if len(samples) != repeats:
        ttfi_med["ttfi_unavailable"] = "incomplete-measurements"
    elif ttfi_med["compile_ms"] is not None or ttfi_med["ttfi_est_ms"] is not None:
        ttfi_med["ttfi_unavailable"] = "not-measured"
    elif any(metric_samples.values()):
        ttfi_med["ttfi_unavailable"] = "incomplete-metric-samples"
    ttfi_med["metric_samples"] = metric_samples
    return {
        "ok": len(samples) == repeats and repeats > 0,
        "exit": exits[-1] if exits else None,
        "timeout": timed_out_samples > 0,
        "sample_exits": exits,
        "failed_samples": len(exits) - len(samples),
        "timed_out_samples": timed_out_samples,
        "samples_s": samples,
        "median_s": median(samples),
        "min_s": min(samples) if samples else None,
        "max_s": max(samples) if samples else None,
        "statistics": stats_med,
        "ttfi": ttfi_med,
        "output_tail": (
            (last_failure_output or last_output)[-4000:]
            if keep_output or len(samples) != repeats else ""
        ),
        "_sample_stdouts": acc["stdouts"],
    }


def run_cell(
    cmd: Sequence[str],
    cwd: Path,
    stdin: Optional[str],
    warmup: int,
    repeats: int,
    timeout: float,
    env: Optional[Dict[str, str]],
    keep_output: bool,
    expected_exits: Sequence[int] = (0,),
) -> Dict[str, Any]:
    exits_tuple = tuple(int(x) for x in expected_exits)
    last_output = ""
    r: Dict[str, Any] = {"ok": True, "exit": exits_tuple[0], "timeout": False}
    for _ in range(warmup):
        r = _invoke_time_once(cmd, cwd, stdin, timeout, env, exits_tuple)
        last_output = r["output"]
        if not _sample_is_ok(r, exits_tuple):
            return _warmup_failed_cell(r, last_output)
    acc = _new_cell_accumulator()
    for _ in range(repeats):
        r = _invoke_time_once(cmd, cwd, stdin, timeout, env, exits_tuple)
        _record_sample(acc, r, exits_tuple)
    return _finalize_cell(acc, repeats, keep_output)


def build_round_order(
    cell_count: int, repeats: int, schedule: str
) -> List[Tuple[int, int]]:
    if schedule == "blocked":
        return [(c, r) for c in range(cell_count) for r in range(repeats)]
    if schedule == "interleaved":
        return [(c, r) for r in range(repeats) for c in range(cell_count)]
    if schedule == "abba":
        order: List[Tuple[int, int]] = []
        for r in range(repeats):
            indices = (
                range(cell_count) if r % 2 == 0 else range(cell_count - 1, -1, -1)
            )
            for c in indices:
                order.append((c, r))
        return order
    die(f"unknown schedule {schedule!r}; expected blocked, interleaved, or abba")
    raise AssertionError("unreachable")


REACTOR_TYPED_HEX_RE = re.compile(r"^(0x[0-9a-fA-F]+):(i32|i64|f32|f64)$")
REACTOR_DEC_INT_RE = re.compile(r"^[+-]?\d+$")
REACTOR_HEX_INT_RE = re.compile(r"^0x[0-9a-fA-F]+$")


def parse_reactor_line(line: str) -> Tuple[str, Any]:
    s = line.strip()
    m = REACTOR_TYPED_HEX_RE.match(s)
    if m:
        raw_hex, typ = m.group(1), m.group(2)
        bits = int(raw_hex, 16)
        if typ == "i32":
            return ("i32", bits & 0xFFFFFFFF)
        if typ == "i64":
            return ("i64", bits & 0xFFFFFFFFFFFFFFFF)
        return (typ, bits)
    if REACTOR_DEC_INT_RE.match(s):
        return ("int", int(s, 10))
    if REACTOR_HEX_INT_RE.match(s):
        return ("int", int(s, 16))
    return ("raw", s)


def reactor_tokens_equal(a: Tuple[str, Any], b: Tuple[str, Any]) -> bool:
    if a == b:
        return True
    ka, va = a
    kb, vb = b
    if (ka, kb) == ("i32", "int"):
        return -(1 << 31) <= vb < (1 << 32) and (vb & 0xFFFFFFFF) == va
    if (ka, kb) == ("int", "i32"):
        return -(1 << 31) <= va < (1 << 32) and (va & 0xFFFFFFFF) == vb
    if (ka, kb) == ("i64", "int"):
        return -(1 << 63) <= vb < (1 << 64) and (vb & 0xFFFFFFFFFFFFFFFF) == va
    if (ka, kb) == ("int", "i64"):
        return -(1 << 63) <= va < (1 << 64) and (va & 0xFFFFFFFFFFFFFFFF) == vb
    return False


def outputs_equivalent(stdout_a: str, stdout_b: str, kind: str) -> bool:
    if kind == "reactor":
        lines_a = [ln.strip() for ln in stdout_a.splitlines() if ln.strip()]
        lines_b = [ln.strip() for ln in stdout_b.splitlines() if ln.strip()]
        if len(lines_a) != len(lines_b):
            return False
        return all(
            reactor_tokens_equal(parse_reactor_line(a), parse_reactor_line(b))
            for a, b in zip(lines_a, lines_b)
        )
    return stdout_a == stdout_b


def _preview(text: str, limit: int = 160) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"... ({len(text)} chars)"


def verify_case_equivalence(
    case: Dict[str, Any],
    records: Sequence[Dict[str, Any]],
    stdouts_by_idx: Sequence[List[str]],
) -> Dict[str, Any]:
    active = [
        (rec, stdouts_by_idx[i])
        for i, rec in enumerate(records)
        if not rec.get("skipped")
    ]
    checked = [f"{rec['runtime']}/{rec['mode']}" for rec, _ in active]
    fairness = case.get("fairness", "same-wasm")
    if fairness != "same-wasm":
        return {
            "status": "not-same-wasm",
            "match": True,
            "exits_match": True,
            "checked_cells": checked,
        }
    if len(active) < 2:
        return {
            "status": "single-cell",
            "match": True,
            "exits_match": True,
            "checked_cells": checked,
        }
    if any(not rec["ok"] for rec, _ in active):
        return {
            "status": "cell-failed",
            "match": False,
            "exits_match": False,
            "checked_cells": checked,
        }

    expected_exits = expected_exits_for_case(case)
    ref_rec, ref_stdouts = active[0]
    ref_label = f"{ref_rec['runtime']}/{ref_rec['mode']}"
    ref_exit = ref_rec["sample_exits"][0] if ref_rec["sample_exits"] else ref_rec["exit"]
    exits_match = (ref_exit in expected_exits) and all(
        all(ex == ref_exit and ex in expected_exits for ex in rec["sample_exits"])
        for rec, _ in active
    )

    if not case.get("deterministic_output", True):
        return {
            "status": "skipped-nondeterministic",
            "match": exits_match,
            "exits_match": exits_match,
            "reference": ref_label,
            "checked_cells": checked,
        }

    kind = case.get("kind", "wasi-main")
    ref_out = ref_stdouts[0] if ref_stdouts else ""
    mismatches: List[Dict[str, Any]] = []
    for rec, cell_stdouts in active:
        label = f"{rec['runtime']}/{rec['mode']}"
        for sample_idx, out in enumerate(cell_stdouts):
            if not outputs_equivalent(ref_out, out, kind):
                mismatches.append(
                    {
                        "cell": label,
                        "sample": sample_idx,
                        "expected_preview": _preview(ref_out),
                        "actual_preview": _preview(out),
                    }
                )
                break

    matched = exits_match and not mismatches
    res: Dict[str, Any] = {
        "status": "match" if matched else "mismatch",
        "match": matched,
        "exits_match": exits_match,
        "reference": ref_label,
        "checked_cells": checked,
    }
    if mismatches:
        res["mismatches"] = mismatches
    return res


def skipped_cell(reason: str) -> Dict[str, Any]:
    return {
        "ok": False,
        "skipped": True,
        "skip_reason": reason,
        "exit": None,
        "timeout": False,
        "sample_exits": [],
        "failed_samples": 0,
        "timed_out_samples": 0,
        "samples_s": [],
        "median_s": None,
        "min_s": None,
        "max_s": None,
        "statistics": None,
        "ttfi": empty_ttfi(reason),
        "output_tail": "",
        "_sample_stdouts": [],
    }


def markdown_table(
    runs: Sequence[Dict[str, Any]],
    equivalence: Optional[Dict[str, Dict[str, Any]]] = None,
) -> str:
    benches = []
    seen = set()
    for r in runs:
        if r["bench"] not in seen:
            seen.add(r["bench"])
            benches.append(r["bench"])
    cols: List[Tuple[str, str]] = []
    col_seen = set()
    for r in runs:
        key = (r["runtime"], r["mode"])
        if key not in col_seen:
            col_seen.add(key)
            cols.append(key)
    show_equiv = bool(equivalence)
    header = ["bench", "fairness"] + [f"{rt}/{mode}" for rt, mode in cols]
    if show_equiv:
        header.append("equiv")
    lines = [
        "| " + " | ".join(header) + " |",
        "|" + "|".join(["---"] * len(header)) + "|",
    ]
    for bench in benches:
        fairness = next(r["fairness"] for r in runs if r["bench"] == bench)
        row = [bench, fairness]
        for rt, mode in cols:
            cell = next(
                (
                    x
                    for x in runs
                    if x["bench"] == bench and x["runtime"] == rt and x["mode"] == mode
                ),
                None,
            )
            if cell is None:
                row.append("—")
            elif cell.get("skipped"):
                row.append("skip")
            elif not cell.get("ok", True) or cell["median_s"] is None:
                row.append("fail")
            else:
                row.append(f"{cell['median_s']:.4f}")
        if show_equiv:
            eq = (equivalence or {}).get(bench)
            if not eq or eq.get("status") in ("single-cell", "not-same-wasm"):
                row.append("—")
            elif eq.get("status") == "skipped-nondeterministic":
                row.append("nondet" if eq.get("match") else "EXIT-MISMATCH")
            elif eq.get("match"):
                row.append("ok")
            else:
                row.append("MISMATCH")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    lines.append("Values are median wall seconds of successful samples (warmup discarded).")
    return "\n".join(lines) + "\n"


def selftest() -> int:
    import tempfile

    catalog = read_json(CATALOG_PATH)
    cases = load_cases(catalog)
    assert any(c["id"] == "atax" for c in cases), "polybench discovery failed"
    assert any(c["id"] == "figlet" for c in cases)
    smoke = select_cases(cases, "smoke", catalog, None, "dev", None)
    assert [c["id"] for c in smoke] == [
        "atax",
        "fib_iter_dev",
        "overflow_dtvm_dev",
        "overflow_non_dtvm_dev",
        "figlet",
    ]

    dtvm = Path("/tmp/fake-dtvm")
    wt = Path("/tmp/fake-wasmtime")
    wt45 = Path("/tmp/wasmtime-45.0.0/out/wasmtime")
    wt49 = Path("/tmp/wasmtime-49.0.7/out/wasmtime")
    wt51 = Path("/tmp/wasmtime-51.0.1/out/wasmtime")
    assert detect_wasmtime_version(wt45) == (45, 0, 0)
    assert detect_wasmtime_version(wt49) == (49, 0, 7)
    assert detect_wasmtime_version(wt51) == (51, 0, 1)

    atax = next(c for c in cases if c["id"] == "atax")
    dcmd = dtvm_cmd(dtvm, atax, "multipass-G-ST", stats=True)
    assert dcmd[:1] == [str(dtvm)]
    assert "-m" in dcmd and "multipass" in dcmd
    assert "--disable-multipass-multithread" in dcmd
    assert "--enable-statistics" in dcmd
    assert dcmd[-1].endswith("atax.wasm")
    wcmd = wasmtime_cmd(wt, atax)
    assert wcmd[1:4] == ["run", "-C", "cache=n"]
    assert "--invoke" not in wcmd
    assert "cache=y" not in wcmd
    assert "-S" not in wcmd
    wcmd_winch = wasmtime_cmd(wt51, atax, mode="winch-nocache")
    assert wcmd_winch[1:6] == ["run", "-C", "cache=n", "-C", "compiler=winch"]
    assert "-S" not in wcmd_winch

    fib = next(c for c in cases if c["id"] == "fib_iter_dev")
    fcmd = dtvm_cmd(dtvm, fib, "lazy-F-ST", stats=False)
    assert "-f" in fcmd and "test_fib_iter" in fcmd
    assert "--args" in fcmd and "1000000" in fcmd
    fw = wasmtime_cmd(wt, fib)
    assert "--invoke" in fw and "test_fib_iter" in fw
    assert "500000000" not in fw

    # Verify fib_iter_unrolled export name fix (both dev and paper scales).
    for cid in ("fib_iter_unrolled_dev", "fib_iter_unrolled_paper"):
        unrolled = next(c for c in cases if c["id"] == cid)
        assert unrolled["function"] == "test_fib_iter_unrolled"
        assert "test_fib_iter_unrolled" in dtvm_cmd(dtvm, unrolled, "multipass-G-ST", False)
        uwt = wasmtime_cmd(wt51, unrolled, mode="winch-nocache")
        assert "--invoke" in uwt and "test_fib_iter_unrolled" in uwt
        assert "--" not in uwt

    # Verify automatic -S preview0 on wasi_unstable modules for Wasmtime 51+ only,
    # and ensure "--" is never inserted into guest argv.
    echo = next(c for c in cases if c["id"] == "echo")
    echo_wt49 = wasmtime_cmd(wt49, echo)
    echo_wt51 = wasmtime_cmd(wt51, echo)
    assert "--" not in echo_wt51
    assert echo_wt51[-1] == "1234567890"
    if wasm_looks_valid(paper_join(echo["wasm"])):
        assert wasm_imports_wasi_unstable(paper_join(echo["wasm"]))
        assert "-S" not in echo_wt49
        assert "-S" in echo_wt51 and "preview0" in echo_wt51

    # Verify sam expected_exit and non-deterministic markers for fortune/uuid.
    sam = next(c for c in cases if c["id"] == "sam")
    assert expected_exits_for_case(sam) == (1,)
    sam_wt51 = wasmtime_cmd(wt51, sam)
    assert "--" not in sam_wt51
    assert sam_wt51[-2:] == ["-debug", "sam.wav"]
    fortune = next(c for c in cases if c["id"] == "fortune")
    uuid_case = next(c for c in cases if c["id"] == "uuid")
    assert fortune.get("deterministic_output") is False
    assert uuid_case.get("deterministic_output") is False

    ov_dtvm = next(c for c in cases if c["id"] == "overflow_dtvm_dev")
    assert ov_dtvm["fairness"] == "dtvm-hostapi-only"
    assert not allowed_runtime(ov_dtvm, "wasmtime")
    assert not allowed_runtime(ov_dtvm, "wasmtime-51.0.1")
    assert allowed_runtime(ov_dtvm, "dtvm")
    ov_wt = next(c for c in cases if c["id"] == "overflow_non_dtvm_dev")
    assert ov_wt["fairness"] == "different-wasm"
    assert allowed_runtime(ov_wt, "wasmtime")
    assert allowed_runtime(ov_wt, "wasmtime-51.0.1")
    assert not allowed_runtime(ov_wt, "dtvm")

    fig = next(c for c in cases if c["id"] == "figlet")
    fdt = dtvm_cmd(dtvm, fig, "singlepass", stats=False)
    assert any(a == "--dir=fonts" or a.startswith("--dir=fonts") for a in fdt)
    assert fdt.index(str(paper_join(fig["wasm"]))) < next(
        i for i, a in enumerate(fdt) if a.startswith("--dir=")
    )
    assert "--args" in fdt and "hello" in fdt
    fwt = wasmtime_cmd(wt, fig)
    assert "--dir" in fwt and "fonts" in fwt and "hello" in fwt
    assert "--" not in fwt

    sample = (
        "================  [Begin] ZetaEngine Statistics  ================\n"
        "Load:\t\t\t1 times, avg 1.000ms, total 1.000ms, 1.00%\n"
        "JIT Compilation:\t\t1 times, avg 87.000ms, total 87.000ms, 54.00%\n"
        "Execution:\t\t1 times, avg 72.100ms, total 72.100ms, 45.00%\n"
        "Total:\t\t160.100ms\n"
        "=================  [End] ZetaEngine Statistics =================\n"
    )
    parsed = parse_dtvm_stats(sample)
    assert parsed is not None
    assert parsed["jit_compilation_ms"] == 87.0
    assert parsed["execution_ms"] == 72.1
    assert parsed["total_ms"] == 160.1

    assert canonicalize_mode("lazy") == "lazy-F-ST"
    assert canonicalize_mode("multipass") == "multipass-F-ST"
    assert canonicalize_mode("multipass_greedy_mt") == "multipass-G-MT"
    assert canonicalize_mode("lazy-priv") == "lazy-priv"
    assert canonicalize_mode("lazy_private") == "lazy-priv"
    assert canonicalize_mode("default") == WASMTIME_MODE
    assert canonicalize_mode("winch") == "winch-nocache"
    lp_cmd = dtvm_cmd(dtvm, fig, "lazy-priv", stats=False)
    assert "--enable-multipass-lazy" in lp_cmd and "--enable-lazy-private-tiering" in lp_cmd
    bd = build_stats_breakdown(parsed)
    assert bd is not None and bd["load_ms"] == 1.0 and bd["compile_ms"] == 87.0 and bd["exec_ms"] == 72.1

    # Interleaved & ABBA round scheduling.
    assert build_round_order(2, 2, "blocked") == [(0, 0), (0, 1), (1, 0), (1, 1)]
    assert build_round_order(2, 2, "interleaved") == [(0, 0), (1, 0), (0, 1), (1, 1)]
    assert build_round_order(2, 3, "abba") == [
        (0, 0), (1, 0), (1, 1), (0, 1), (0, 2), (1, 2)
    ]

    # Output equivalence: reactor hex vs decimal (positive & two's-complement negative),
    # exact WASI stdout, and deterministic_output=False exit-only checks.
    assert outputs_equivalent("0xcb228:i64\n", "832040\n", "reactor")
    assert outputs_equivalent("0xffffffff:i32\n", "-1\n", "reactor")
    assert not outputs_equivalent("0xcb228:i64\n", "832041\n", "reactor")
    assert outputs_equivalent("1234567890\n", "1234567890\n", "wasi-main")
    assert not outputs_equivalent("1234567890\n", "-- 1234567890\n", "wasi-main")

    eq_nondet = verify_case_equivalence(
        fortune,
        [
            {"runtime": "dtvm", "mode": "singlepass", "ok": True, "exit": 0, "sample_exits": [0]},
            {"runtime": "wasmtime", "mode": WASMTIME_MODE, "ok": True, "exit": 0, "sample_exits": [0]},
        ],
        [["quote A\n"], ["quote B\n"]],
    )
    assert eq_nondet["status"] == "skipped-nondeterministic"
    assert eq_nondet["match"] is True

    # Git LFS pointer detection.
    import contextlib
    import io

    with tempfile.TemporaryDirectory() as tmp:
        lfs_path = Path(tmp) / "fake.wasm"
        lfs_path.write_text(
            "version https://git-lfs.github.com/spec/v1\n"
            "oid sha256:0000000000000000000000000000000000000000000000000000000000000000\n"
            "size 1234\n",
            encoding="utf-8",
        )
        assert is_git_lfs_pointer(lfs_path)
        assert not wasm_looks_valid(lfs_path)
        err_buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(err_buf):
                require_wasm(lfs_path)
            raise AssertionError("require_wasm should have rejected LFS pointer")
        except SystemExit as exc:
            assert exc.code == 2
        assert "git lfs pull" in err_buf.getvalue()
        assert "git-lfs.github.com/spec/v1" in err_buf.getvalue()

    ttfi_line = "Total compilation time: 12 ms (12345 μs)\nExecution 0: 3.5 ms\n"
    ttfi = parse_ttfi(ttfi_line, None)
    assert ttfi["compile_ms"] == 12.345
    assert ttfi["ttfi_ms"] is None
    assert ttfi["ttfi_unavailable"] == "not-measured"
    assert ttfi["execution_ms"] == 3.5
    stock = parse_ttfi("wasmtime 45.0.0\n", None)
    assert stock["ttfi_ms"] is None
    assert stock["ttfi_unavailable"] == "not-instrumented"
    lazy_stats_txt = (
        "Load:\t\t\t1 times, avg 1.000ms, total 1.200ms, 1.00%\n"
        "JIT Lazy Precompilation:\t1 times, avg 0.400ms, total 0.400ms, 1.00%\n"
        "JIT Lazy Compilation(Fg):\t2 times, avg 3.000ms, total 6.000ms, 1.00%\n"
        "Instantiation:\t\t1 times, avg 0.100ms, total 0.100ms, 1.00%\n"
        "================  [Begin] ZetaEngine Statistics  ================\n"
    )
    lazy_stats = parse_dtvm_stats(lazy_stats_txt)
    assert lazy_stats is not None
    assert abs(lazy_stats["ttfi_est_ms"] - (1.2 + 0.4 + 0.1 + 6.0 / 2)) < 1e-9
    est = parse_ttfi("no compile line", lazy_stats)
    assert est["ttfi_est_ms"] == lazy_stats["ttfi_est_ms"]
    assert est["ttfi_ms"] is None

    assert find_wasmtime("/no-such-wasmtime-binary") is None

    skip = skipped_cell("wasmtime-not-found")
    assert skip["skipped"] is True
    assert skip["median_s"] is None
    assert skip["ttfi"]["ttfi_ms"] is None

    skip_md = markdown_table(
        [
            {
                "bench": "atax",
                "fairness": "same-wasm",
                "runtime": "wasmtime",
                "mode": WASMTIME_MODE,
                "median_s": None,
                "skipped": True,
            }
        ]
    )
    assert "skip" in skip_md
    assert "0.0" not in skip_md

    assert median([3.0, 1.0, 2.0]) == 2.0
    assert median([1.0, 2.0]) == 1.5
    assert median([]) is None

    missing = [
        c["wasm"]
        for c in cases
        if not paper_join(c["wasm"]).is_file()
    ]
    assert not missing, f"catalog wasm missing: {missing[:5]}"
    pointers = [
        c["wasm"]
        for c in cases
        if paper_join(c["wasm"]).is_file()
        and is_git_lfs_pointer(paper_join(c["wasm"]))
    ]
    if pointers:
        print(
            f"selftest: note {len(pointers)} wasm files are LFS pointers "
            "(run git lfs pull); command construction still checked"
        )

    fake_runs = [
        {
            "bench": "atax",
            "fairness": "same-wasm",
            "runtime": "dtvm",
            "mode": "singlepass",
            "median_s": 0.0754,
        },
        {
            "bench": "atax",
            "fairness": "same-wasm",
            "runtime": "wasmtime",
            "mode": WASMTIME_MODE,
            "median_s": 0.08,
        },
    ]
    md = markdown_table(fake_runs)
    assert "atax" in md and "same-wasm" in md

    preset_names = available_presets(catalog)
    parser = build_argparser(catalog)
    for name in preset_names:
        assert parser.parse_args(["--preset", name]).preset == name
    assert "realworld" in preset_names
    assert "wasm2" in preset_names

    print("selftest: ok")
    print(f"  cases={len(cases)} polybench="
          f"{sum(1 for c in cases if c['suite']=='polybench')} "
          f"wapm={sum(1 for c in cases if c['suite']=='wapm')}")
    return 0


def available_presets(catalog: Optional[Dict[str, Any]] = None) -> List[str]:
    if catalog is None:
        catalog = read_json(CATALOG_PATH)
    presets = catalog.get("presets") or {}
    return list(presets.keys())


def build_argparser(catalog: Optional[Dict[str, Any]] = None) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="DTVM paper-bench harness (PolyBench/fib/overflow/WAPM vs Wasmtime)"
    )
    p.add_argument(
        "--preset",
        default="smoke",
        choices=available_presets(catalog),
    )
    p.add_argument("--cases", help="comma-separated case ids (overrides preset)")
    p.add_argument("--suites", help="comma-separated suite filter")
    p.add_argument(
        "--scale",
        default="dev",
        choices=["dev", "paper"],
        help="fib/overflow iteration scale (dev=1e6, paper=500M/100M)",
    )
    p.add_argument(
        "--runtimes",
        default="dtvm,wasmtime",
        help="comma-separated: dtvm,wasmtime,wasmer (wasmer is skip-only unless present)",
    )
    p.add_argument(
        "--dtvm-modes",
        default=",".join(DEFAULT_DTVM_MODES),
        help="comma-separated dtvm modes (aliases: lazy, multipass, multipass_greedy_mt, lazy-priv)",
    )
    p.add_argument(
        "--wasmtime-modes",
        default=WASMTIME_MODE,
        help="comma-separated wasmtime modes: cranelift-nocache, winch-nocache (aliases: cranelift, winch)",
    )
    p.add_argument(
        "--wasmtime-version",
        help="pin Wasmtime version(s) under runtimes/wasmtime-<ver>/out/wasmtime (e.g. 45, 49, 51 or 49.0.7,51.0.1)",
    )
    p.add_argument(
        "--paper-modes",
        action="store_true",
        help="use paper xlsx dtvm modes (multipass-F-ST, lazy-F-ST) instead of Phase 1.5",
    )
    p.add_argument("--warmup", type=int, default=1)
    p.add_argument("--repeats", type=int, default=3)
    p.add_argument(
        "--schedule",
        default="blocked",
        choices=["blocked", "interleaved", "abba"],
        help="repetition schedule across runtime/mode cells per bench (default: blocked)",
    )
    p.add_argument(
        "--verify-output",
        dest="verify_output",
        action="store_true",
        default=True,
        help="verify cross-runtime stdout / return-value equivalence on same-wasm cases (default: enabled)",
    )
    p.add_argument(
        "--no-verify-output",
        dest="verify_output",
        action="store_false",
        help="disable cross-runtime output equivalence verification",
    )
    p.add_argument("--cpu", type=int, default=0, help="taskset CPU index; -1 disables")
    p.add_argument("--timeout", type=float, default=600.0)
    p.add_argument(
        "--stats",
        action="store_true",
        help="collect DTVM statistics in a separate instrumented pass",
    )
    p.add_argument(
        "--stats-breakdown",
        action="store_true",
        help="collect DTVM statistics and emit phase breakdown JSON metrics (load/compile/instantiate/exec)",
    )
    p.add_argument(
        "--metric",
        default="wall",
        choices=["wall", "ttfi", "both"],
        help="wall = process seconds; ttfi/both also collect compile and lazy-estimate diagnostics; measured TTFI remains unavailable",
    )
    p.add_argument(
        "--require-wasmtime",
        action="store_true",
        help="exit 2 if a Wasmtime binary is required but missing (default: skip, no invented numbers)",
    )
    p.add_argument("--dtvm")
    p.add_argument("--wasmtime")
    p.add_argument("--wasmer")
    p.add_argument("--out", help="output directory (default raw_data/harness/<stamp>)")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--selftest", action="store_true")
    p.add_argument("--keep-output", action="store_true")
    p.add_argument(
        "--include-interp-heavy",
        action="store_true",
        help="do not skip interp on catalog skip_interp cases (e.g. jacobi-2d)",
    )
    return p


def _build_run_record(
    case: Dict[str, Any],
    rt: str,
    mode: str,
    cmd: List[str],
    cell: Dict[str, Any],
    instrumented: Optional[Dict[str, Any]],
    keep_output: bool,
) -> Dict[str, Any]:
    if instrumented is not None:
        instrumented = {k: v for k, v in instrumented.items() if k != "_sample_stdouts"}
    stats_obj = (instrumented or cell)["statistics"]
    rec: Dict[str, Any] = {
        "bench": case["id"],
        "suite": case["suite"],
        "wasm": case["wasm"],
        "fairness": case.get("fairness", "same-wasm"),
        "runtime": rt,
        "mode": mode,
        "command": cmd or None,
        "cwd": str(case_cwd(case)),
        "exit": cell["exit"],
        "timeout": cell["timeout"] or bool(instrumented and instrumented["timeout"]),
        "sample_exits": cell["sample_exits"],
        "failed_samples": cell["failed_samples"],
        "timed_out_samples": cell["timed_out_samples"],
        "ok": cell["ok"] and (instrumented is None or instrumented["ok"]),
        "wall_ok": cell["ok"],
        "skipped": bool(cell.get("skipped")),
        "skip_reason": cell.get("skip_reason"),
        "samples_s": cell["samples_s"],
        "median_s": cell["median_s"],
        "min_s": cell["min_s"],
        "max_s": cell["max_s"],
        "statistics": stats_obj,
        "stats_breakdown": build_stats_breakdown(stats_obj) if rt == "dtvm" else None,
        "ttfi": (instrumented or cell).get("ttfi"),
        "instrumented": instrumented,
    }
    if cell.get("output_tail") and (keep_output or not cell["ok"]):
        rec["output_tail"] = cell["output_tail"]
    if instrumented and instrumented.get("output_tail"):
        rec["output_tail"] = instrumented["output_tail"]
    return rec


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_argparser().parse_args(argv)
    if args.selftest:
        return selftest()
    if args.repeats < 1 or args.warmup < 0 or args.timeout <= 0:
        die("--repeats must be positive, --warmup non-negative, and --timeout positive")

    catalog = read_json(CATALOG_PATH)
    all_cases = load_cases(catalog)
    only = [s.strip() for s in args.cases.split(",") if s.strip()] if args.cases else None
    suites = (
        [s.strip() for s in args.suites.split(",") if s.strip()] if args.suites else None
    )
    selected = select_cases(all_cases, args.preset, catalog, only, args.scale, suites)
    if not selected:
        die("no cases selected")

    runtimes = [s.strip() for s in args.runtimes.split(",") if s.strip()]
    for rt in runtimes:
        if rt not in ("dtvm", "wasmtime", "wasmer"):
            die(f"unsupported runtime {rt!r} (dtvm|wasmtime|wasmer)")
    dtvm_modes = (
        list(PAPER_DTVM_MODES)
        if args.paper_modes
        else [
            canonicalize_mode(s.strip())
            for s in args.dtvm_modes.split(",")
            if s.strip()
        ]
    )
    for mode in dtvm_modes:
        if mode not in DTVM_MODE_FLAGS:
            die(f"unknown dtvm mode {mode!r}; known: {sorted(DTVM_MODE_FLAGS)}")

    wasmtime_modes = [
        canonicalize_mode(s.strip())
        for s in args.wasmtime_modes.split(",")
        if s.strip()
    ]
    for mode in wasmtime_modes:
        if mode not in WASMTIME_MODE_FLAGS:
            die(
                f"unknown wasmtime mode {mode!r}; known: {sorted(WASMTIME_MODE_FLAGS)}"
            )

    want_stats = bool(args.stats) or bool(args.stats_breakdown) or args.metric in ("ttfi", "both")
    cpu = None if args.cpu < 0 else args.cpu
    prefix = pin_prefix(cpu)

    dtvm_bin = None
    # List of (rt_label, wt_path_or_None, wt_version_tuple_or_None)
    wt_targets: List[Tuple[str, Optional[Path], Optional[Tuple[int, int, int]]]] = []
    skipped_runtimes: List[Dict[str, Any]] = []
    if "dtvm" in runtimes and not args.dry_run:
        dtvm_bin = resolve_dtvm(args.dtvm)
        warn_if_debug_dtvm(dtvm_bin)
    elif "dtvm" in runtimes:
        dtvm_bin = Path(args.dtvm) if args.dtvm else Path("${DTVM}")
    if "wasmtime" in runtimes:
        wt_versions = (
            [s.strip() for s in args.wasmtime_version.split(",") if s.strip()]
            if args.wasmtime_version
            else []
        )
        if len(wt_versions) > 1 and args.wasmtime:
            die("cannot combine multiple --wasmtime-version values with --wasmtime")
        if not wt_versions:
            specs: List[Tuple[str, Optional[str], Optional[str]]] = [
                ("wasmtime", None, args.wasmtime)
            ]
        elif len(wt_versions) == 1:
            specs = [("wasmtime", wt_versions[0], args.wasmtime)]
        else:
            specs = [(f"wasmtime-{v.lstrip('v')}", v, None) for v in wt_versions]

        for label, ver_req, explicit_path in specs:
            found = (
                find_wasmtime(explicit_path)
                if ver_req is None
                else find_wasmtime(explicit_path, version=ver_req)
            )
            if args.dry_run:
                if found:
                    wt_path = found
                elif explicit_path:
                    wt_path = Path(explicit_path)
                elif ver_req:
                    wt_path = (
                        PAPER_ROOT
                        / "runtimes"
                        / f"wasmtime-{ver_req.lstrip('v')}"
                        / "out"
                        / "wasmtime"
                    )
                else:
                    wt_path = Path("${WASMTIME}")
                wt_targets.append((label, wt_path, detect_wasmtime_version(wt_path)))
            else:
                if found is None:
                    reason = "wasmtime-not-found"
                    skipped_runtimes.append({"runtime": label, "reason": reason})
                    ver_hint = f" {ver_req}" if ver_req else ""
                    print(
                        f"warning: Wasmtime{ver_hint} binary not found; skipping {label} cells "
                        "(no invented numbers). Fetch with harness/fetch_wasmtime.sh"
                        f"{ver_hint} or pass --wasmtime. Use --require-wasmtime to fail instead.",
                        file=sys.stderr,
                    )
                    if args.require_wasmtime:
                        die(reason)
                    wt_targets.append((label, None, None))
                else:
                    wt_targets.append((label, found, detect_wasmtime_version(found)))

    if "wasmer" in runtimes:
        wm = find_wasmer(args.wasmer)
        if wm is None:
            skipped_runtimes.append(
                {"runtime": "wasmer", "reason": "wasmer-not-found"}
            )
            print(
                "warning: Wasmer binary not found; skipping Wasmer "
                "(no invented numbers).",
                file=sys.stderr,
            )
        else:
            skipped_runtimes.append(
                {
                    "runtime": "wasmer",
                    "reason": "wasmer-runner-not-in-this-harness",
                    "binary": str(wm),
                }
            )
            print(
                "warning: Wasmer is present but this harness does not emit "
                "Wasmer timings (avoid mixing unrun numbers).",
                file=sys.stderr,
            )

    any_wt_present = any(
        wt_path is not None and str(wt_path) != "${WASMTIME}"
        for _lbl, wt_path, _ver in wt_targets
    )
    will_execute = (not args.dry_run) and (
        ("dtvm" in runtimes and dtvm_bin is not None)
        or ("wasmtime" in runtimes and any_wt_present)
    )
    if will_execute:
        for case in selected:
            require_wasm(paper_join(case["wasm"]))
    elif args.dry_run:
        lfs_hits = [
            case["wasm"]
            for case in selected
            if is_git_lfs_pointer(paper_join(case["wasm"]))
        ]
        if lfs_hits:
            print(
                f"warning: {len(lfs_hits)} selected wasm files are Git LFS pointers "
                "(run: git lfs pull --include 'benchmarks/paper/benchmarks/**')",
                file=sys.stderr,
            )

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (
        Path(args.out)
        if args.out
        else PAPER_ROOT / "raw_data" / "harness" / f"{args.preset}_{stamp}"
    )
    out_dir.mkdir(parents=True, exist_ok=True)

    plan = []
    for case in selected:
        for rt in runtimes:
            if rt == "wasmer":
                continue
            if rt == "dtvm":
                if not allowed_runtime(case, rt):
                    continue
                modes = list(dtvm_modes)
                if case.get("skip_interp") and not args.include_interp_heavy:
                    modes = [m for m in modes if m != "interp"]
                for mode in modes:
                    # Published wall samples must never include statistics overhead.
                    cmd = dtvm_cmd(dtvm_bin, case, mode, stats=False)
                    full = prefix + cmd if cmd else []
                    plan.append((case, "dtvm", mode, full, None, None))
            elif rt == "wasmtime":
                for wt_label, wt_path, wt_ver in wt_targets:
                    if not allowed_runtime(case, wt_label):
                        continue
                    for mode in wasmtime_modes:
                        if wt_path is None and not args.dry_run:
                            plan.append(
                                (case, wt_label, mode, [], None, "wasmtime-not-found")
                            )
                        else:
                            cmd = wasmtime_cmd(
                                wt_path, case, mode=mode, wt_version=wt_ver
                            )
                            full = prefix + cmd if cmd else []
                            plan.append(
                                (
                                    case,
                                    wt_label,
                                    mode,
                                    full,
                                    {"WASMTIME_CACHE": "0"},
                                    None,
                                )
                            )

    if args.dry_run:
        payload = {
            "schema_version": SCHEMA_VERSION,
            "preset": args.preset,
            "scale": args.scale,
            "metric": args.metric,
            "schedule": args.schedule,
            "verify_output": args.verify_output,
            "commands": [
                {
                    "bench": case["id"],
                    "suite": case["suite"],
                    "runtime": rt,
                    "mode": mode,
                    "fairness": case.get("fairness", "same-wasm"),
                    "cwd": str(case_cwd(case)),
                    "command": full,
                    "instrumented_command": (
                        prefix + dtvm_cmd(dtvm_bin, case, mode, stats=True)
                        if rt == "dtvm" and want_stats else None
                    ),
                    "stdin": case.get("stdin"),
                    "skip_reason": skip_reason,
                }
                for case, rt, mode, full, _env, skip_reason in plan
            ],
        }
        write_json(out_dir / "commands.json", payload)
        print(json.dumps(payload, indent=2))
        print(f"wrote {out_dir / 'commands.json'}")
        return 0

    runs: List[Dict[str, Any]] = []
    stdouts_by_bench: Dict[str, List[List[str]]] = {}
    records_by_bench: Dict[str, List[Dict[str, Any]]] = {}
    cases_by_id = {c["id"]: c for c in selected}
    total = len(plan)

    if args.schedule == "blocked":
        for i, (case, rt, mode, cmd, env, skip_reason) in enumerate(plan, 1):
            expected_exits = expected_exits_for_case(case)
            instrumented_cmd = (
                prefix + dtvm_cmd(dtvm_bin, case, mode, stats=True)
                if rt == "dtvm" and want_stats and not skip_reason else None
            )
            print(f"[{i}/{total}] {rt}/{mode} {case['id']}", flush=True)
            if skip_reason:
                cell = skipped_cell(skip_reason)
            else:
                cell = run_cell(
                    cmd,
                    case_cwd(case),
                    case.get("stdin"),
                    args.warmup,
                    args.repeats,
                    args.timeout,
                    env,
                    args.keep_output,
                    expected_exits,
                )
            instrumented = None
            if instrumented_cmd and cell["ok"]:
                instrumented = run_cell(
                    instrumented_cmd,
                    case_cwd(case),
                    case.get("stdin"),
                    args.warmup,
                    args.repeats,
                    args.timeout,
                    env,
                    args.keep_output,
                    expected_exits,
                )
                instrumented["command"] = instrumented_cmd
            rec = _build_run_record(
                case, rt, mode, cmd, cell, instrumented, args.keep_output
            )
            runs.append(rec)
            records_by_bench.setdefault(case["id"], []).append(rec)
            stdouts_by_bench.setdefault(case["id"], []).append(
                list(cell.get("_sample_stdouts") or [])
            )
            if rec.get("skipped"):
                print(
                    f"    skipped ({rec['skip_reason']}) fairness={rec['fairness']}",
                    flush=True,
                )
            else:
                med = rec["median_s"] if rec["ok"] else None
                print(
                    f"    median_s={med if med is not None else 'fail'} "
                    f"n={len(rec['samples_s'])} fairness={rec['fairness']}",
                    flush=True,
                )
    else:
        # Interleaved or ABBA execution grouped per benchmark case.
        plan_by_case: Dict[str, List[Tuple[Any, ...]]] = {}
        case_order: List[str] = []
        for item in plan:
            cid = item[0]["id"]
            if cid not in plan_by_case:
                case_order.append(cid)
                plan_by_case[cid] = []
            plan_by_case[cid].append(item)

        step = 0
        for cid in case_order:
            items = plan_by_case[cid]
            case = cases_by_id[cid]
            cwd = case_cwd(case)
            stdin = case.get("stdin")
            expected_exits = expected_exits_for_case(case)
            print(
                f"[{args.schedule}] {cid} ({len(items)} cells x {args.repeats} rounds)",
                flush=True,
            )

            cells: List[Optional[Dict[str, Any]]] = [None] * len(items)
            active_indices: List[int] = []
            accs: Dict[int, Dict[str, Any]] = {}

            # Warmup each runnable cell before timed rounds.
            for idx, (_case, _rt, _mode, cmd, env, skip_reason) in enumerate(items):
                if skip_reason:
                    cells[idx] = skipped_cell(skip_reason)
                    continue
                last_output = ""
                warm_ok = True
                warm_res: Dict[str, Any] = {
                    "ok": True,
                    "exit": expected_exits[0],
                    "timeout": False,
                }
                for _ in range(args.warmup):
                    warm_res = _invoke_time_once(
                        cmd, cwd, stdin, args.timeout, env, expected_exits
                    )
                    last_output = warm_res["output"]
                    if not _sample_is_ok(warm_res, expected_exits):
                        warm_ok = False
                        break
                if not warm_ok:
                    cells[idx] = _warmup_failed_cell(warm_res, last_output)
                else:
                    active_indices.append(idx)
                    accs[idx] = _new_cell_accumulator()

            # Execute interleaved or ABBA timed rounds.
            for pos, _rep in build_round_order(
                len(active_indices), args.repeats, args.schedule
            ):
                idx = active_indices[pos]
                _case, _rt, _mode, cmd, env, _skip = items[idx]
                r = _invoke_time_once(
                    cmd, cwd, stdin, args.timeout, env, expected_exits
                )
                _record_sample(accs[idx], r, expected_exits)

            for idx in active_indices:
                cells[idx] = _finalize_cell(accs[idx], args.repeats, args.keep_output)

            # Finalize records & optional separate instrumented DTVM pass.
            for idx, (_case, rt, mode, cmd, env, skip_reason) in enumerate(items):
                step += 1
                cell = cells[idx]
                assert cell is not None
                instrumented_cmd = (
                    prefix + dtvm_cmd(dtvm_bin, case, mode, stats=True)
                    if rt == "dtvm" and want_stats and not skip_reason else None
                )
                instrumented = None
                if instrumented_cmd and cell["ok"]:
                    instrumented = run_cell(
                        instrumented_cmd,
                        cwd,
                        stdin,
                        args.warmup,
                        args.repeats,
                        args.timeout,
                        env,
                        args.keep_output,
                        expected_exits,
                    )
                    instrumented["command"] = instrumented_cmd
                rec = _build_run_record(
                    case, rt, mode, cmd, cell, instrumented, args.keep_output
                )
                runs.append(rec)
                records_by_bench.setdefault(cid, []).append(rec)
                stdouts_by_bench.setdefault(cid, []).append(
                    list(cell.get("_sample_stdouts") or [])
                )
                if rec.get("skipped"):
                    print(
                        f"  [{step}/{total}] {rt}/{mode} skipped ({rec['skip_reason']})",
                        flush=True,
                    )
                else:
                    med = rec["median_s"] if rec["ok"] else None
                    print(
                        f"  [{step}/{total}] {rt}/{mode} "
                        f"median_s={med if med is not None else 'fail'} "
                        f"n={len(rec['samples_s'])}",
                        flush=True,
                    )

    equivalence: Dict[str, Dict[str, Any]] = {}
    if args.verify_output:
        for cid, recs in records_by_bench.items():
            eq = verify_case_equivalence(
                cases_by_id[cid], recs, stdouts_by_bench.get(cid, [])
            )
            equivalence[cid] = eq
            if eq["status"] == "mismatch":
                print(
                    f"error: output equivalence mismatch on {cid}: {eq.get('mismatches')}",
                    file=sys.stderr,
                )
            elif eq["status"] == "skipped-nondeterministic" and not eq["match"]:
                print(
                    f"error: exit code mismatch on non-deterministic case {cid}",
                    file=sys.stderr,
                )

    primary_wt = wt_targets[0][1] if wt_targets else None
    primary_wt_ver = wt_targets[0][2] if wt_targets else None
    stats_breakdown_rows = [
        {
            "bench": r["bench"],
            "mode": r["mode"],
            **r["stats_breakdown"],
        }
        for r in runs
        if r.get("stats_breakdown") is not None
    ]
    result = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": stamp,
        "host": host_info(),
        "config": {
            "preset": args.preset,
            "scale": args.scale,
            "metric": args.metric,
            "schedule": args.schedule,
            "verify_output": args.verify_output,
            "cpu": cpu,
            "warmup": args.warmup,
            "repeats": args.repeats,
            "timeout_s": args.timeout,
            "stats": want_stats,
            "stats_breakdown": bool(args.stats_breakdown),
            "statistics_separate_pass": want_stats,
            "dtvm": str(dtvm_bin) if dtvm_bin else None,
            "wasmtime": str(primary_wt) if primary_wt else None,
            "wasmtime_version": (
                ".".join(str(x) for x in primary_wt_ver) if primary_wt_ver else None
            ),
            "wasmtime_binaries": {
                lbl: {
                    "path": str(path) if path else None,
                    "version": ".".join(str(x) for x in ver) if ver else None,
                }
                for lbl, path, ver in wt_targets
            },
            "wasmtime_present": any_wt_present,
            "dtvm_modes": dtvm_modes,
            "wasmtime_modes": wasmtime_modes,
            "runtimes": runtimes,
            "skipped_runtimes": skipped_runtimes,
            "mode_aliases": MODE_ALIASES,
            "repo": str(REPO_ROOT),
        },
        "fairness_notes": catalog.get("notes", {}),
        "equivalence": equivalence,
        "stats_breakdown": stats_breakdown_rows,
        "runs": runs,
    }
    raw_path = out_dir / "results.json"
    md_path = out_dir / "median-table.md"
    table_md = markdown_table(runs, equivalence=equivalence if args.verify_output else None)
    write_json(raw_path, result)
    md_path.write_text(table_md, encoding="utf-8")
    print(f"wrote {raw_path}")
    print(f"wrote {md_path}")
    print(table_md)
    failed = [r for r in runs if not r["ok"] and not r.get("skipped")]
    skipped = [r for r in runs if r.get("skipped")]
    eq_failed = [
        cid
        for cid, eq in equivalence.items()
        if eq.get("status") in ("mismatch", "skipped-nondeterministic")
        and not eq.get("match", True)
    ]
    if skipped:
        print(
            f"note: {len(skipped)} skipped cells (missing runtime / not invented)",
            file=sys.stderr,
        )
    if failed:
        print(f"warning: {len(failed)} failed cells", file=sys.stderr)
        return 1
    if eq_failed:
        print(
            f"error: output equivalence check failed on: {', '.join(eq_failed)}",
            file=sys.stderr,
        )
        return 1
    if not any(r["ok"] for r in runs):
        print("error: no benchmark cells executed successfully", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
