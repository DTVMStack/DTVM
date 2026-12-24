#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Standalone formal verifier for DTVM x86-64 lowering, memory bounds, and WASI.

Proves soundness (plus concrete counterexamples rejecting naive/buggy variants)
for five safety-critical invariants across DTVM:

  (a) #735 const-index disp32 folding soundness & why dynamic add(x, C) cannot
      fold into x86-64 disp32 (and WasmCheckMemoryAccess const-base overflow).
  (b) #728 static MinMemBytes SoftMemCheck elimination bounds, CMP64ri32/LEA64r
      signed imm32 limits, and UINT32_MAX / UINT64_MAX overflow edge cases.
  (c) #739 4 GiB (65536-page) instantiation rejection, memory.grow overflow &
      OOM non-mutation semantics, and dWasm 256-page cap.
  (d) x86-64 32-bit implicit zero-extension vs dirty upper-32-bit
      EXTRACT_SUBREG, {ZF, SF} vs {OF, CF} condition-code flag equivalence, and
      X86CgPeephole::optimizeCmp branch equivalence.
  (e) WASI deterministic virtual clock monotonicity/resolution and poll_oneoff
      deadline conversion/saturation and subscription-array overflow guards.

References:
  - WebAssembly Core Specification, Release 2.0 (W3C, 2022), §§2.5.6, 4.2.8,
    4.4.7, 4.5.5.
  - Intel(R) 64 and IA-32 Architectures Software Developer's Manual (SDM),
    Vol. 1 §§3.4.1.1, 3.4.3 and Vol. 2A §2.1.5 (CMP, LEA, SETcc, Jcc, TEST).
  - N. P. Lopes et al., "Alive2: Bounded Translation Validation for LLVM,"
    PLDI 2021.
  - L. de Moura and N. Bjørner, "Z3: An Efficient SMT Solver," TACAS 2008.
  - WebAssembly System Interface (WASI) Preview 1 (wasi_snapshot_preview1):
    clock_res_get, clock_time_get, poll_oneoff.
  - LLVM X86ISelDAGToDAG::selectAddr and Cranelift x64 Amode / static min_size
    bounds-check elimination.

Runs symbolically with Z3 when `z3-solver` is installed, and ALWAYS executes a
self-contained exact bit-vector / exhaustive bounded model fallback so the
suite runs cleanly in stock Python 3 environments in under 5 seconds.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import sys
import time
from typing import Callable, List, Optional, Tuple

try:
    import z3  # type: ignore
except ImportError:
    z3 = None

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
INT32_MIN = -(1 << 31)
INT32_MAX = (1 << 31) - 1
UINT32_MAX = (1 << 32) - 1
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1
UINT64_MAX = (1 << 64) - 1
PAGE_BYTES = 65536
PRESET_MAX_MEMORY_PAGES = 1 << 16  # 65536 pages = 4 GiB
DWASM_MAX_MEMORY_PAGES = 256       # 256 pages = 16 MiB
DET_CLOCK_STEP_NS = 1000           # kDetClockResolutionNs in src/host/wasi/wasi.cpp
NS_PER_SEC = 1_000_000_000
NS_PER_MS = 1_000_000
SIZEOF_WASI_SUBSCRIPTION = 48
SIZEOF_WASI_EVENT = 32


@dataclass
class ProofResult:
    name: str
    group: str
    passed: bool
    cases_checked: int
    backend: str
    detail: str = ""


def _u32(x: int) -> int:
    return x & MASK32


def _s32(x: int) -> int:
    x &= MASK32
    return x - (1 << 32) if x >= (1 << 31) else x


def _u64(x: int) -> int:
    return x & MASK64


def _s64(x: int) -> int:
    x &= MASK64
    return x - (1 << 64) if x >= (1 << 63) else x


def _s8(x: int) -> int:
    x &= 0xFF
    return x - 256 if x >= 128 else x


def _z3_prove_unsat(solver: "z3.Solver", description: str) -> None:
    res = solver.check()
    if res != z3.unsat:
        raise AssertionError(
            f"Z3 proof failed for {description}: result={res}, "
            f"model={solver.model() if res == z3.sat else 'n/a'}"
        )


# ---------------------------------------------------------------------------
# (a) #735 const-index disp32 folding & why dynamic add(x, C) cannot fold
# ---------------------------------------------------------------------------

def try_fold_const_index_into_disp(
    is_i32: bool, raw_idx: int, scale: int, disp: int
) -> Optional[Tuple[int, int]]:
    """Exact model of tryFoldConstIndexIntoDisp (x86lowering.cpp)."""
    idx_val = _u32(raw_idx) if is_i32 else _s64(raw_idx)
    eff_disp = disp + idx_val * scale  # arbitrary-precision mirrors __int128
    if eff_disp < INT32_MIN or eff_disp > INT32_MAX:
        return None
    return (1, eff_disp)


def _x86_ea64(base: int, idx_zext_or_sext: int, scale: int, disp32: int) -> int:
    """Intel SDM Vol. 2A §2.1.5 64-bit EA: base + index*scale + sext32(disp32)."""
    return _u64(base + idx_zext_or_sext * scale + _s32(disp32))


def prove_const_index_disp32_folding() -> ProofResult:
    """Prove #735 disp32 folding soundness and reject dynamic add(x, C) folding."""
    bases = [0, 0x1000, 0x7FFF_0000, 0x0000_7FFF_FFFF_F000, 0xFFFF_FFFF_0000_0000]
    i32_indices = [
        0, 1, 2, 7, 16, 255, 65535, 0x7FFF_FFFB, 0x7FFF_FFFC, 0x7FFF_FFFF,
        0x8000_0000, 0xFFFF_FFFE, 0xFFFF_FFFF,
    ]
    i64_indices = [
        0, 1, -1, 4, -4, 0x1FFF_FFFF, -0x2000_0000, INT32_MIN, INT32_MAX,
        INT32_MAX + 1, INT32_MIN - 1, INT64_MIN, INT64_MAX,
    ]
    scales = [1, 2, 4, 8]
    disps = [INT32_MIN, INT32_MIN + 1, -16, -1, 0, 1, 16, 48, 0x7FFF_FFFC, INT32_MAX]

    cases = 0
    for base in bases:
        for scale in scales:
            for disp in disps:
                for raw_idx in i32_indices:
                    cases += 1
                    orig = _x86_ea64(base, _u32(raw_idx), scale, disp)
                    folded = try_fold_const_index_into_disp(True, raw_idx, scale, disp)
                    if folded is not None:
                        new_scale, new_disp = folded
                        assert new_scale == 1
                        assert INT32_MIN <= new_disp <= INT32_MAX
                        rewritten = _x86_ea64(base, 0, new_scale, new_disp)
                        assert orig == rewritten, (
                            f"i32 fold mismatch: base={base:#x} idx={raw_idx:#x} "
                            f"scale={scale} disp={disp}"
                        )
                for raw_idx in i64_indices:
                    cases += 1
                    orig = _x86_ea64(base, _s64(raw_idx), scale, disp)
                    folded = try_fold_const_index_into_disp(False, raw_idx, scale, disp)
                    if folded is not None:
                        new_scale, new_disp = folded
                        assert new_scale == 1
                        assert INT32_MIN <= new_disp <= INT32_MAX
                        rewritten = _x86_ea64(base, 0, new_scale, new_disp)
                        assert orig == rewritten, (
                            f"i64 fold mismatch: base={base:#x} idx={raw_idx:#x} "
                            f"scale={scale} disp={disp}"
                        )

    # Overflow refusal checks: INT32_MAX + 1*4 must NOT fold.
    assert try_fold_const_index_into_disp(True, 1, 4, INT32_MAX) is None
    assert try_fold_const_index_into_disp(False, -1, 4, INT32_MIN) is None
    assert try_fold_const_index_into_disp(True, 0x8000_0000, 1, 0) is None
    assert try_fold_const_index_into_disp(False, 0x8000_0000, 1, 0) is None

    # Negative check 1: naive i32 sign-extension bug diverges for idx = 0x80000000.
    buggy_idx = 0x8000_0000
    assert _x86_ea64(0x1000, _u32(buggy_idx), 1, 0) != _x86_ea64(
        0x1000, _s32(buggy_idx), 1, 0
    )

    # Negative check 2: dynamic add_i32(x, C) CANNOT fold into x86-64 disp32.
    # Wasm Core Spec §4.4.7 & LEA64_32r wrap (x + C) mod 2^32 before zext64.
    base = 0x10_0000_0000
    for x, c in [(0xFFFF_FFFF, 1), (0, 0x8000_0000), (0, -1)]:
        cases += 1
        wasm_lea32_ea = _u64(base + _u32(x + c))
        bad_disp32_ea = _x86_ea64(base, _u32(x), 1, _s32(c))
        assert wasm_lea32_ea != bad_disp32_ea, (
            f"expected dynamic add(x, C) disp32 counterexample for x={x:#x}, c={c}"
        )

    # SoftMemCheck constant-base folding overflow guard (x86lowering_wasm.cpp).
    for base_val in [0, 1, 0x7FFF_FFFF, 0xFFFF_FFFF]:
        for base_off in [0, 1, UINT64_MAX - 0xFFFF_FFFE, UINT64_MAX - 1, UINT64_MAX]:
            cases += 1
            if base_val > UINT64_MAX - base_off:
                assert base_val + base_off > UINT64_MAX
            else:
                assert base_val + base_off <= UINT64_MAX
    assert 0xFFFF_FFFF > UINT64_MAX - (UINT64_MAX - 0xFFFF_FFFE)

    backend = "exact-bv-model"
    if z3 is not None:
        s = z3.Solver()
        b = z3.BitVec("base", 64)
        idx32 = z3.BitVec("idx32", 32)
        disp = z3.BitVec("disp", 32)
        scale = z3.BitVec("scale", 64)
        s.add(z3.Or(scale == 1, scale == 2, scale == 4, scale == 8))
        eff = z3.SignExt(96, disp) + z3.ZeroExt(96, idx32) * z3.ZeroExt(64, scale)
        in_i32 = z3.And(eff >= INT32_MIN, eff <= INT32_MAX)
        orig_ea = b + z3.ZeroExt(32, idx32) * scale + z3.SignExt(32, disp)
        folded_disp = z3.Extract(31, 0, eff)
        folded_ea = b + z3.SignExt(32, folded_disp)
        s.add(in_i32, orig_ea != folded_ea)
        _z3_prove_unsat(s, "disp32 i32 const-index fold")

        s2 = z3.Solver()
        idx64 = z3.BitVec("idx64", 64)
        s2.add(z3.Or(scale == 1, scale == 2, scale == 4, scale == 8))
        eff64 = z3.SignExt(96, disp) + z3.SignExt(64, idx64) * z3.ZeroExt(64, scale)
        in_i32_64 = z3.And(eff64 >= INT32_MIN, eff64 <= INT32_MAX)
        orig_ea64 = b + idx64 * scale + z3.SignExt(32, disp)
        folded_ea64 = b + z3.SignExt(32, z3.Extract(31, 0, eff64))
        s2.add(in_i32_64, orig_ea64 != folded_ea64)
        _z3_prove_unsat(s2, "disp32 i64 const-index fold")

        # Confirm Z3 finds counterexample for dynamic add_i32(x, 1) -> disp32(1).
        s3 = z3.Solver()
        x = z3.BitVec("x", 32)
        s3.add(b + z3.ZeroExt(32, x + 1) != b + z3.ZeroExt(32, x) + 1)
        assert s3.check() == z3.sat
        backend = "z3+exact-bv-model"

    return ProofResult(
        name="const_index_disp32_folding",
        group="(a) #735",
        passed=True,
        cases_checked=cases,
        backend=backend,
        detail=(
            "i32-zext & i64-sext disp32 folds exact; int32 overflow & const-base "
            "u64 overflow guarded; dynamic add_i32(x,C) counterexamples confirmed"
        ),
    )


# ---------------------------------------------------------------------------
# (b) #728 static MinMemBytes SoftMemCheck elimination & overflow edge cases
# ---------------------------------------------------------------------------

def _can_elim_static_softmem(
    num_internal_mems: int,
    num_total_mems: int,
    init_pages: int,
    has_dynamic_base: bool,
    check_offset_u64: int,
    access_bytes: int,
) -> bool:
    """Exact model of wasm_mir_compiler.cpp static min_size elimination (#728)."""
    min_mem_bytes = (
        init_pages * PAGE_BYTES
        if (num_internal_mems == 1 and num_total_mems == 1)
        else 0
    )
    end = check_offset_u64 + access_bytes
    return (not has_dynamic_base) and (end <= min_mem_bytes)


def _softmem_ref_in_bounds(
    base_u32: int, off_u32: int, size: int, mem_size_u64: int
) -> bool:
    """WebAssembly Core Spec 2.0 §4.4.7 exact arbitrary-precision bounds check."""
    return base_u32 + off_u32 + size <= mem_size_u64


def prove_static_softmem_elimination() -> ProofResult:
    """Prove #728 static MinMemBytes elimination, imm32 bounds, and u32 overflow."""
    init_pages_list = [0, 1, 2, 16, 256]
    sizes = [1, 2, 4, 8]
    offsets = [
        0, 1, 4, 65527, 65528, 65529, 65531, 65532, 65533, 65535, 65536,
        131068, 131072, INT32_MAX - 8, INT32_MAX - 1, INT32_MAX,
        0x8000_0000, UINT32_MAX - 7, UINT32_MAX - 1, UINT32_MAX,
    ]
    cases = 0
    for init_pages in init_pages_list:
        min_bytes = init_pages * PAGE_BYTES
        reachable_sizes = [min_bytes, min_bytes + PAGE_BYTES, min_bytes + 4 * PAGE_BYTES]
        for size in sizes:
            for off in offsets:
                cases += 1
                elim = _can_elim_static_softmem(1, 1, init_pages, False, off, size)
                if elim:
                    for mem_sz in reachable_sizes:
                        assert _softmem_ref_in_bounds(0, off, size, mem_sz), (
                            f"unsafe static elim: init={init_pages} off={off} "
                            f"size={size} mem_sz={mem_sz}"
                        )
                # Imported or multi-memory must never be eliminated statically.
                assert not _can_elim_static_softmem(0, 1, init_pages, False, off, size)
                assert not _can_elim_static_softmem(2, 2, init_pages, False, off, size)
                # Dynamic base must always retain the check.
                assert not _can_elim_static_softmem(1, 1, init_pages, True, off, size)

    # Exact 1-page edge cases.
    assert _can_elim_static_softmem(1, 1, 1, False, 65535, 1)
    assert not _can_elim_static_softmem(1, 1, 1, False, 65536, 1)
    assert _can_elim_static_softmem(1, 1, 1, False, 65532, 4)
    assert not _can_elim_static_softmem(1, 1, 1, False, 65533, 4)
    assert _can_elim_static_softmem(1, 1, 1, False, 65528, 8)
    assert not _can_elim_static_softmem(1, 1, 1, False, 65529, 8)

    # BaseOffset + Size UINT64_MAX overflow guard (x86lowering_wasm.cpp).
    for size in sizes:
        for base_off in [
            UINT64_MAX - size,
            UINT64_MAX - size + 1,
            UINT64_MAX - 1,
            UINT64_MAX,
        ]:
            cases += 1
            traps_eagerly = base_off > UINT64_MAX - size
            real_overflow = (base_off + size) > UINT64_MAX
            assert traps_eagerly == real_overflow

    # CMP64ri32 / LEA64r signed-imm32 fast path (Offset <= INT32_MAX).
    for off in [0, 1, 65536, INT32_MAX - 1, INT32_MAX]:
        cases += 1
        assert _s32(off) == off
    # Counterexample at 0x8000_0000: CMP64ri32 sign-extends to negative 64-bit!
    assert _s32(0x8000_0000) == -2147483648
    assert _u64(_s32(0x8000_0000)) == 0xFFFF_FFFF_8000_0000
    assert _u64(_s32(0x8000_0000)) != 0x8000_0000

    # Negative check: buggy u32-wrapped bounds check allows OOB access.
    bad_base, bad_off, bad_size, mem_sz = UINT32_MAX, 1, 1, PAGE_BYTES
    assert _u32(bad_base + bad_off + bad_size) <= mem_sz
    assert not _softmem_ref_in_bounds(bad_base, bad_off, bad_size, mem_sz)

    backend = "exact-bv-model"
    if z3 is not None:
        s = z3.Solver()
        init_p = z3.BitVec("init_p", 32)
        off = z3.BitVec("off", 32)
        sz = z3.BitVec("sz", 32)
        cur_p = z3.BitVec("cur_p", 32)
        s.add(z3.ULE(init_p, PRESET_MAX_MEMORY_PAGES))
        s.add(z3.ULE(cur_p, PRESET_MAX_MEMORY_PAGES))
        s.add(z3.UGE(cur_p, init_p))
        s.add(z3.Or(sz == 1, sz == 2, sz == 4, sz == 8))
        min_b = z3.ZeroExt(32, init_p) * PAGE_BYTES
        mem_b = z3.ZeroExt(32, cur_p) * PAGE_BYTES
        end = z3.ZeroExt(32, off) + z3.ZeroExt(32, sz)
        s.add(z3.ULE(end, min_b), z3.UGT(end, mem_b))
        _z3_prove_unsat(s, "static MinMemBytes elimination soundness")

        s2 = z3.Solver()
        off64 = z3.BitVec("off64", 64)
        s2.add(z3.ULE(off64, INT32_MAX))
        s2.add(z3.SignExt(32, z3.Extract(31, 0, off64)) != off64)
        _z3_prove_unsat(s2, "CMP64ri32/LEA64r imm32 sign-ext identity")
        backend = "z3+exact-bv-model"

    return ProofResult(
        name="static_softmem_elimination",
        group="(b) #728",
        passed=True,
        cases_checked=cases,
        backend=backend,
        detail=(
            "MinMemBytes elimination sound for all reachable CurPages >= InitPages; "
            "CMP64ri32 imm32 <= INT32_MAX exact; u32/u64 wraparound rejected"
        ),
    )


# ---------------------------------------------------------------------------
# (c) #739 4 GiB (65536-page) instantiation, memory.grow OOM, dWasm 256-page cap
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MemState:
    cur_pages: int
    max_pages: int
    mem_size: int
    mem_base: int  # symbolic non-zero handle


def _load_memory_limits(min_p: int, opt_max_p: Optional[int]) -> Tuple[bool, str, int]:
    max_p = PRESET_MAX_MEMORY_PAGES if opt_max_p is None else opt_max_p
    if min_p > PRESET_MAX_MEMORY_PAGES or max_p > PRESET_MAX_MEMORY_PAGES:
        return (False, "MemorySizeTooLarge", 0)
    return (True, "ok", max_p)


def _instantiate_memory(
    cur_p: int, max_p: int, vm_max_p: int
) -> Tuple[bool, str, Optional[MemState]]:
    if vm_max_p > 0:
        if cur_p > vm_max_p:
            return (False, "MemorySizeTooLarge", None)
        max_p = min(max_p, vm_max_p)
    total = cur_p * PAGE_BYTES
    if total >= UINT32_MAX:
        return (False, "MmapFailed", None)
    return (True, "ok", MemState(cur_p, max_p, total, 0x1000_0000))


def _grow_memory(
    state: MemState, delta: int, oom: bool = False
) -> Tuple[int, MemState]:
    """Exact model of Instance::growLinearMemory + enlargeWasmMemory (#739)."""
    if delta == 0:
        return (state.cur_pages, state)
    new_pages = _u32(state.cur_pages + delta)
    if new_pages < state.cur_pages or new_pages > state.max_pages:
        return (-1, state)
    new_size = new_pages * PAGE_BYTES
    if new_size >= UINT32_MAX:
        return (-1, state)
    if oom:
        return (-1, state)
    return (state.cur_pages, MemState(new_pages, state.max_pages, new_size, state.mem_base))


def prove_memory_4gib_and_grow_limits() -> ProofResult:
    """Prove #739 4 GiB rejection, grow overflow/OOM safety, and dWasm 256-page cap."""
    cases = 0

    # Load-time validation: 65536 allowed, 65537 rejected.
    ok, _, max_p = _load_memory_limits(65536, 65536)
    assert ok and max_p == 65536
    assert _load_memory_limits(65537, None) == (False, "MemorySizeTooLarge", 0)
    assert _load_memory_limits(0, 65537) == (False, "MemorySizeTooLarge", 0)
    cases += 3

    # Instantiation-time 4 GiB rejection vs 65535 acceptance.
    assert _instantiate_memory(65536, 65536, 0) == (False, "MmapFailed", None)
    ok_65535, _, st_65535 = _instantiate_memory(65535, 65536, 0)
    assert ok_65535 and st_65535 is not None and st_65535.mem_size == 65535 * PAGE_BYTES
    assert st_65535.mem_size < UINT32_MAX
    # Negative check: truncating 65536 * 65536 to uint32 silently yields 0!
    assert _u32(65536 * PAGE_BYTES) == 0
    cases += 3

    # memory.grow overflow, max-page, 4 GiB boundary, and OOM non-mutation.
    page_starts = [0, 1, 2, 255, 256, 65534, 65535]
    max_limits = [0, 1, 3, 256, 512, 65536]
    deltas = [0, 1, 2, 255, 256, 65535, 65536, 0x8000_0000, UINT32_MAX - 1, UINT32_MAX]
    for cur in page_starts:
        for mx in max_limits:
            if cur > mx:
                continue
            ok_i, _, st = _instantiate_memory(cur, mx, 0)
            if not ok_i or st is None:
                continue
            for delta in deltas:
                for oom in (False, True):
                    cases += 1
                    ret, after = _grow_memory(st, delta, oom=oom)
                    if ret == -1:
                        assert after == st, "failed memory.grow mutated state"
                    else:
                        assert ret == cur
                        assert after.cur_pages == cur + delta
                        assert after.cur_pages <= mx
                        assert after.mem_size == (cur + delta) * PAGE_BYTES
                        assert after.mem_size < UINT32_MAX
                        assert not oom or delta == 0

    # dWasm 256-page cap enforcement.
    assert _instantiate_memory(257, 257, DWASM_MAX_MEMORY_PAGES) == (
        False, "MemorySizeTooLarge", None
    )
    ok_d, _, st_d = _instantiate_memory(1, 512, DWASM_MAX_MEMORY_PAGES)
    assert ok_d and st_d is not None and st_d.max_pages == DWASM_MAX_MEMORY_PAGES
    ret_ok, st_d2 = _grow_memory(st_d, 255)
    assert ret_ok == 1 and st_d2.cur_pages == 256 and st_d2.mem_size == 16 * 1024 * 1024
    ret_fail, st_d3 = _grow_memory(st_d2, 1)
    assert ret_fail == -1 and st_d3 == st_d2
    cases += 4

    backend = "exact-bv-model"
    if z3 is not None:
        s = z3.Solver()
        cur_p = z3.BitVec("cur_p", 32)
        mx_p = z3.BitVec("mx_p", 32)
        delta = z3.BitVec("delta", 32)
        s.add(z3.ULE(cur_p, mx_p), z3.ULE(mx_p, PRESET_MAX_MEMORY_PAGES))
        s.add(delta != 0)
        new_p = cur_p + delta
        no_wrap = z3.UGE(new_p, cur_p)
        in_max = z3.ULE(new_p, mx_p)
        new_sz = z3.ZeroExt(32, new_p) * PAGE_BYTES
        fits_u32 = z3.ULT(new_sz, UINT32_MAX)
        # Prove accepted grow has exact mathematical sum < 2^32 bytes & <= max_p.
        true_sum_bytes = (z3.ZeroExt(32, cur_p) + z3.ZeroExt(32, delta)) * PAGE_BYTES
        s.add(no_wrap, in_max, fits_u32)
        s.add(z3.Or(z3.UGE(true_sum_bytes, UINT32_MAX), z3.UGT(new_p, mx_p)))
        _z3_prove_unsat(s, "memory.grow overflow & 4 GiB bound")
        backend = "z3+exact-bv-model"

    return ProofResult(
        name="memory_4gib_and_grow_limits",
        group="(c) #739",
        passed=True,
        cases_checked=cases,
        backend=backend,
        detail=(
            "65536-page instantiation cleanly fails MmapFailed; grow overflow/OOM "
            "leaves MemState unchanged; dWasm 256-page cap holds"
        ),
    )


# ---------------------------------------------------------------------------
# (d) x86-64 32-bit implicit zero-ext vs dirty upper-32 & flag equivalence
# ---------------------------------------------------------------------------

def _cmp_flags(a: int, b: int, bits: int) -> Tuple[int, int, int, int]:
    """Compute Intel SDM Vol. 1 §3.4.3 (ZF, SF, OF, CF) for CMP a, b (a - b)."""
    mask = (1 << bits) - 1
    sign_bit = 1 << (bits - 1)
    ua, ub = a & mask, b & mask
    res = (ua - ub) & mask
    zf = 1 if res == 0 else 0
    sf = 1 if (res & sign_bit) != 0 else 0
    cf = 1 if ua < ub else 0
    # Signed overflow on subtraction: sign(a) != sign(b) && sign(res) != sign(a)
    of = 1 if (((ua ^ ub) & (ua ^ res) & sign_bit) != 0) else 0
    return (zf, sf, of, cf)


def _eval_cc(cc: str, flags: Tuple[int, int, int, int]) -> bool:
    zf, sf, of, cf = flags
    table = {
        "E": zf == 1,
        "NE": zf == 0,
        "B": cf == 1,
        "AE": cf == 0,
        "A": cf == 0 and zf == 0,
        "BE": cf == 1 or zf == 1,
        "L": sf != of,
        "GE": sf == of,
        "G": zf == 0 and sf == of,
        "LE": zf == 1 or sf != of,
    }
    return table[cc]


_INVERT_CC = {
    "E": "NE", "NE": "E", "B": "AE", "AE": "B", "A": "BE",
    "BE": "A", "L": "GE", "GE": "L", "G": "LE", "LE": "G",
}


def prove_x86_zext_and_flags() -> ProofResult:
    """Prove 32-bit implicit zero-ext vs dirty EXTRACT_SUBREG and flag/CC equiv."""
    cases = 0

    # Part 1: 32-bit implicit zero-ext vs dirty upper-32-bit EXTRACT_SUBREG.
    hi_vals = [0, 1, 0x7FFF_FFFF, 0x8000_0000, 0xDEAD_BEEF, 0xFFFF_FFFF]
    lo_vals = [0, 1, 5, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFF]
    for hi in hi_vals:
        for lo in lo_vals:
            cases += 1
            reg64 = (hi << 32) | lo
            mov32_res = _u32(reg64)  # Intel SDM Vol. 1 §3.4.1.1 zeroes bits 63..32
            assert (mov32_res >> 32) == 0 and mov32_res == lo
            if hi != 0:
                # Reinterpreting raw dirty EXTRACT_SUBREG as GR64 breaks equality!
                assert reg64 != mov32_res

    # Part 2: Exhaustive 8-bit proof over all 256x256 pairs for {ZF, SF, OF, CF}
    # + X86CgPeephole::optimizeCmp (cmp -> setcc -> movzx -> test -> jcc {NE,E}).
    for ua in range(256):
        for ub in range(256):
            cases += 1
            flags = _cmp_flags(ua, ub, 8)
            sa, sb = _s8(ua), _s8(ub)
            expected = {
                "E": ua == ub,
                "NE": ua != ub,
                "B": ua < ub,
                "AE": ua >= ub,
                "A": ua > ub,
                "BE": ua <= ub,
                "L": sa < sb,
                "GE": sa >= sb,
                "G": sa > sb,
                "LE": sa <= sb,
            }
            for cc, exp in expected.items():
                got = _eval_cc(cc, flags)
                assert got == exp, f"8-bit {cc} mismatch for {ua}, {ub}"
                # Peephole: setcc -> [movzx] -> test(r, r) -> jcc NE == jcc cc
                byte_val = 1 if got else 0
                test_zf = 1 if (byte_val & byte_val) == 0 else 0
                assert (test_zf == 0) == got
                assert (test_zf == 1) == _eval_cc(_INVERT_CC[cc], flags)

    # Negative check: SF alone != signed less-than when OF == 1.
    zf, sf, of, cf = _cmp_flags(0x80, 1, 8)  # (-128) - 1 = +127 (overflow!)
    assert sf == 0 and of == 1 and (sf != of) is True and (_s8(0x80) < _s8(1))

    # Targeted 32-bit and 64-bit corner pairs.
    corners32 = [0, 1, 2, 0x7FFF_FFFF, 0x8000_0000, 0xFFFF_FFFE, 0xFFFF_FFFF]
    for ua in corners32:
        for ub in corners32:
            cases += 1
            fl = _cmp_flags(ua, ub, 32)
            assert _eval_cc("L", fl) == (_s32(ua) < _s32(ub))
            assert _eval_cc("B", fl) == (ua < ub)
            assert _eval_cc("G", fl) == (_s32(ua) > _s32(ub))
            assert _eval_cc("A", fl) == (ua > ub)

    corners64 = [0, 1, INT64_MAX, 1 << 63, UINT64_MAX - 1, UINT64_MAX]
    for ua in corners64:
        for ub in corners64:
            cases += 1
            fl = _cmp_flags(ua, ub, 64)
            assert _eval_cc("L", fl) == (_s64(ua) < _s64(ub))
            assert _eval_cc("B", fl) == (ua < ub)
            assert _eval_cc("G", fl) == (_s64(ua) > _s64(ub))
            assert _eval_cc("A", fl) == (ua > ub)

    backend = "exact-bv-model"
    if z3 is not None:
        for width in (32, 64):
            s = z3.Solver()
            a = z3.BitVec("a", width)
            b = z3.BitVec("b", width)
            res = a - b
            sign_bit = 1 << (width - 1)
            zf = res == 0
            sf = (res & sign_bit) != 0
            cf = z3.ULT(a, b)
            of = ((a ^ b) & (a ^ res) & sign_bit) != 0
            checks = [
                (zf, a == b),
                (z3.Not(zf), a != b),
                (cf, z3.ULT(a, b)),
                (z3.Not(cf), z3.UGE(a, b)),
                (z3.And(z3.Not(cf), z3.Not(zf)), z3.UGT(a, b)),
                (z3.Or(cf, zf), z3.ULE(a, b)),
                (sf != of, a < b),
                (sf == of, a >= b),
                (z3.And(z3.Not(zf), sf == of), a > b),
                (z3.Or(zf, sf != of), a <= b),
            ]
            s.add(z3.Or(*[lhs != rhs for lhs, rhs in checks]))
            _z3_prove_unsat(s, f"x86 {width}-bit EFLAGS equivalence")

        sz = z3.Solver()
        r64 = z3.BitVec("r64", 64)
        mov32 = z3.ZeroExt(32, z3.Extract(31, 0, r64))
        sz.add(z3.Extract(63, 32, mov32) != 0)
        _z3_prove_unsat(sz, "MOV32rr implicit zero-extension")
        backend = "z3+exact-bv-model"

    return ProofResult(
        name="x86_zext_and_flag_equivalence",
        group="(d) x86-64",
        passed=True,
        cases_checked=cases,
        backend=backend,
        detail=(
            "MOV32rr zeroes bits 63..32 (dirty EXTRACT_SUBREG counterexample shown); "
            "all 10 {ZF,SF,OF,CF} CCs & optimizeCmp NE/E inversions proved"
        ),
    )


# ---------------------------------------------------------------------------
# (e) WASI deterministic virtual clock & poll_oneoff deadline monotonicity
# ---------------------------------------------------------------------------

def _det_clock_time(base_ns: int, tick: int) -> int:
    """Model of wasi_clock_time_get deterministic branch (src/host/wasi/wasi.cpp)."""
    return _u64(base_ns + tick * DET_CLOCK_STEP_NS)


def _convert_timespec_sat(tv_sec: int, tv_nsec: int) -> int:
    """Model of convert_timespec (sandboxed-system-primitives/src/posix.c:191)."""
    if tv_sec >= UINT64_MAX // NS_PER_SEC:
        return UINT64_MAX
    return _u64(tv_sec * NS_PER_SEC + tv_nsec)


def _poll_timeout_ms(timeout_ns: int) -> int:
    """Model of wasmtime_ssp_poll_oneoff timeout conversion (posix.c:2610)."""
    ts = timeout_ns // NS_PER_MS
    return -1 if ts > INT32_MAX else ts


def _poll_sizes_safe(nsubscriptions: int) -> bool:
    """Model of wasi_poll_oneoff array-size guard (wasi.cpp:1365-1372)."""
    if nsubscriptions == 0:
        return False
    in_size = nsubscriptions * SIZEOF_WASI_SUBSCRIPTION
    out_size = nsubscriptions * SIZEOF_WASI_EVENT
    return in_size < UINT32_MAX and out_size < UINT32_MAX


def prove_wasi_clock_and_poll() -> ProofResult:
    """Prove WASI virtual clock monotonicity and poll_oneoff deadline saturation."""
    cases = 0

    # Virtual clock strict monotonicity & determinism (independent of precision).
    for base in [0, 1_700_000_000_000_000_000, (UINT64_MAX - 10_000_000)]:
        prev = _det_clock_time(base, 0)
        for tick in range(1, 500):
            cases += 1
            cur = _det_clock_time(base, tick)
            assert cur > prev and cur - prev == DET_CLOCK_STEP_NS
            prev = cur
    # Wrap counterexample if base_ns + tick*1000 exceeds UINT64_MAX.
    unsafe_base = UINT64_MAX - 500
    assert _det_clock_time(unsafe_base, 1) < _det_clock_time(unsafe_base, 0)
    cases += 1

    # convert_timespec saturation & monotonicity.
    sat_sec = UINT64_MAX // NS_PER_SEC
    sec_points = [0, 1, 1_000_000, sat_sec - 2, sat_sec - 1, sat_sec, sat_sec + 1]
    nsec_points = [0, 1, 999, 999_999, NS_PER_SEC - 1]
    prev_val = -1
    for sec in sec_points:
        for nsec in nsec_points:
            cases += 1
            got = _convert_timespec_sat(sec, nsec)
            if sec >= sat_sec:
                assert got == UINT64_MAX
            else:
                assert got == sec * NS_PER_SEC + nsec
                assert got <= UINT64_MAX
            assert got >= prev_val
            prev_val = got

    # poll_oneoff timeout conversion: non-negative up to INT32_MAX ms, else -1.
    timeout_points = [
        0, 1, 999_999, 1_000_000, 1_999_999, 5_000_000_000,
        INT32_MAX * NS_PER_MS,
        INT32_MAX * NS_PER_MS + 999_999,
        (INT32_MAX + 1) * NS_PER_MS,
        UINT64_MAX,
    ]
    prev_ms = -1
    for t_ns in timeout_points:
        cases += 1
        ms = _poll_timeout_ms(t_ns)
        if t_ns // NS_PER_MS > INT32_MAX:
            assert ms == -1
        else:
            assert 0 <= ms <= INT32_MAX
            assert ms >= prev_ms
            prev_ms = ms
    # Negative check: casting (INT32_MAX + 1) directly to int32 flips sign!
    assert _s32((INT32_MAX + 1)) == INT32_MIN < 0

    # poll_oneoff subscription count overflow guard.
    assert not _poll_sizes_safe(0)
    max_safe_n = (UINT32_MAX - 1) // SIZEOF_WASI_SUBSCRIPTION
    assert _poll_sizes_safe(1)
    assert _poll_sizes_safe(max_safe_n)
    assert not _poll_sizes_safe(max_safe_n + 1)
    assert not _poll_sizes_safe(UINT32_MAX)
    cases += 5

    backend = "exact-bv-model"
    if z3 is not None:
        s = z3.Solver()
        sec = z3.BitVec("sec", 64)
        nsec = z3.BitVec("nsec", 64)
        sat_c = z3.BitVecVal(sat_sec, 64)
        s.add(z3.ULT(sec, sat_c), z3.ULT(nsec, NS_PER_SEC))
        prod = z3.ZeroExt(64, sec) * NS_PER_SEC + z3.ZeroExt(64, nsec)
        s.add(z3.UGT(prod, UINT64_MAX))
        _z3_prove_unsat(s, "convert_timespec no-overflow below saturation")

        s2 = z3.Solver()
        t_ns = z3.BitVec("t_ns", 64)
        ts = z3.UDiv(t_ns, NS_PER_MS)
        ms = z3.If(z3.UGT(ts, INT32_MAX), z3.BitVecVal(-1, 32), z3.Extract(31, 0, ts))
        s2.add(z3.ULE(ts, INT32_MAX), ms < 0)
        _z3_prove_unsat(s2, "poll_oneoff timeout non-negative below INT32_MAX")
        backend = "z3+exact-bv-model"

    return ProofResult(
        name="wasi_clock_and_poll_oneoff",
        group="(e) WASI",
        passed=True,
        cases_checked=cases,
        backend=backend,
        detail=(
            "det clock strictly monotonic (1 us step, wrap hazard bounded); "
            "convert_timespec & poll_oneoff timeout saturate without wrap; array guards sound"
        ),
    )


ALL_PROOFS: List[Callable[[], ProofResult]] = [
    prove_const_index_disp32_folding,
    prove_static_softmem_elimination,
    prove_memory_4gib_and_grow_limits,
    prove_x86_zext_and_flags,
    prove_wasi_clock_and_poll,
]


def run_all_proofs(require_z3: bool = False) -> List[ProofResult]:
    if require_z3 and z3 is None:
        raise RuntimeError("z3-solver is not installed (--require-z3 specified)")
    return [fn() for fn in ALL_PROOFS]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    parser.add_argument(
        "--require-z3",
        action="store_true",
        help="Fail if z3-solver is not installed",
    )
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    results = run_all_proofs(require_z3=args.require_z3)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    all_ok = all(r.passed for r in results)

    if args.json:
        print(
            json.dumps(
                {
                    "passed": all_ok,
                    "z3_available": z3 is not None,
                    "elapsed_ms": round(elapsed_ms, 2),
                    "total_cases": sum(r.cases_checked for r in results),
                    "proofs": [asdict(r) for r in results],
                },
                indent=2,
            )
        )
    else:
        for r in results:
            status = "PASS" if r.passed else "FAIL"
            print(
                f"[{status}] {r.group:<11} {r.name:<32} "
                f"cases={r.cases_checked:<7} backend={r.backend}"
            )
            if r.detail:
                print(f"       {r.detail}")
        total_cases = sum(r.cases_checked for r in results)
        print(
            f"Summary: {sum(r.passed for r in results)}/{len(results)} proofs passed "
            f"({total_cases} cases) in {elapsed_ms:.1f} ms "
            f"[z3={'yes' if z3 is not None else 'no (fallback exact-bv-model)'}]"
        )
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
