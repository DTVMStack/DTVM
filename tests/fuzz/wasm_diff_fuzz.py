#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deterministic Optimuzz-style Wasm differential fuzzer & Wasm-R3 trace replay CLI.

Generates seeded WebAssembly 1.0 MVP modules (default) and WebAssembly 2.0 core
proposal modules (--wasm2: 0xFC non-trapping trunc_sat and bulk-memory/table
operations, DataCount, passive/declarative segments) targeting DTVM engines and
optimization families (MIRPeephole, MIRLoopIdiom, X86CgLoopOpt, X86MCLowering,
Tier0Singlepass, LazyPrivateTiering, PreparedInterpreter). Executes them
differentially across DTVM modes (interp, singlepass, multipass, lazy, lazy-priv)
and optionally Wasmtime (cranelift, winch).

Generator design references:
  - Optimuzz / stack-driven Wasm generation: Perényi & Midtgaard,
    "Stack-Driven Program Generation for WebAssembly" (APLAS 2020)
  - WebAssembly 2.0 Core Specification (nontrapping-float-to-int, bulk-memory)
  - Wasmtime differential fuzzing conventions (oracle + trap parity)

Supports Wasm-R3-style JSON trace recording (--record) and replay (--replay),
plus automatic mismatch reporting/minimization with reproducing .wasm/.wat artifacts.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

I32 = 0x7F
I64 = 0x7E
F32 = 0x7D
F64 = 0x7C
FUNCREF = 0x70
VOID = 0x40

DTVM_MODES: Dict[str, List[str]] = {
    "interp": ["-m", "interpreter"],
    "singlepass": ["-m", "singlepass"],
    "multipass": ["-m", "multipass"],
    "lazy": ["-m", "multipass", "--enable-multipass-lazy"],
    "lazy-priv": [
        "-m",
        "multipass",
        "--enable-multipass-lazy",
        "--enable-lazy-private-tiering",
        "--lazy-tier-policy",
        "calls",
        "--lazy-tier-call-threshold",
        "2",
    ],
}

WASMTIME_MODES: Dict[str, List[str]] = {
    "wasmtime-cranelift": ["run", "-C", "cache=n"],
    "wasmtime-winch": ["run", "-C", "cache=n", "-C", "compiler=winch"],
}

TYPED_HEX_RE = re.compile(r"^(0x[0-9a-fA-F]+):(i32|i64|f32|f64)$")
DEC_INT_RE = re.compile(r"^[+-]?\d+$")
HEX_INT_RE = re.compile(r"^0x[0-9a-fA-F]+$")


def _u32_leb(v: int) -> bytes:
    out = bytearray()
    v &= 0xFFFFFFFF
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            return bytes(out)


def _s32_leb(v: int) -> bytes:
    # Sign-extend from 32-bit
    v = ((v + (1 << 31)) % (1 << 32)) - (1 << 31)
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _s64_leb(v: int) -> bytes:
    v = ((v + (1 << 63)) % (1 << 64)) - (1 << 63)
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _str(s: str) -> bytes:
    b = s.encode("utf-8")
    return _u32_leb(len(b)) + b


def _section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _u32_leb(len(payload)) + payload


@dataclass
class WasmFunc:
    name: Optional[str]
    params: List[int]
    results: List[int]
    locals_spec: List[Tuple[int, int]]
    body: bytearray


class WasmModuleBuilder:
    def __init__(self) -> None:
        self.funcs: List[WasmFunc] = []
        self.globals: List[Tuple[int, bool, int]] = []  # (valtype, mutable, init)
        self.init_pages = 1
        self.max_pages = 2
        self.has_table = False
        self.table_init_size = 0
        self.table_max_size = 0
        # Optional Wasm 2.0 extensions (left empty in Wasm 1.0 MVP mode).
        self.elem_segments: List[Tuple[int, int, List[int]]] = []  # (flag, offset, func_idxs)
        self.has_data_count = False
        self.data_segments: List[Tuple[bool, int, bytes]] = []  # (is_passive, offset, payload)

    def add_global_i64(self, init_val: int = 0, mutable: bool = True) -> int:
        idx = len(self.globals)
        self.globals.append((I64, mutable, init_val))
        return idx

    def add_func(
        self,
        name: Optional[str],
        params: List[int],
        results: List[int],
        locals_spec: List[Tuple[int, int]],
        body: bytearray,
    ) -> int:
        idx = len(self.funcs)
        self.funcs.append(WasmFunc(name, params, results, locals_spec, body))
        return idx

    def build(self) -> bytes:
        out = bytearray(b"\x00asm\x01\x00\x00\x00")

        # 1. Type section
        tsec = bytearray(_u32_leb(len(self.funcs)))
        for fn in self.funcs:
            tsec.append(0x60)
            tsec.extend(_u32_leb(len(fn.params)))
            tsec.extend(fn.params)
            tsec.extend(_u32_leb(len(fn.results)))
            tsec.extend(fn.results)
        out.extend(_section(1, bytes(tsec)))

        # 3. Function section
        fsec = bytearray(_u32_leb(len(self.funcs)))
        for i in range(len(self.funcs)):
            fsec.extend(_u32_leb(i))
        out.extend(_section(3, bytes(fsec)))

        # 4. Table section (optional)
        if self.has_table:
            tabsec = bytearray(_u32_leb(1))
            tabsec.append(FUNCREF)
            tabsec.append(0x01)
            tabsec.extend(_u32_leb(self.table_init_size))
            tabsec.extend(_u32_leb(self.table_max_size))
            out.extend(_section(4, bytes(tabsec)))

        # 5. Memory section
        msec = bytearray(_u32_leb(1))
        msec.append(0x01)
        msec.extend(_u32_leb(self.init_pages))
        msec.extend(_u32_leb(self.max_pages))
        out.extend(_section(5, bytes(msec)))

        # 6. Global section
        if self.globals:
            gsec = bytearray(_u32_leb(len(self.globals)))
            for vt, mut, init_val in self.globals:
                gsec.append(vt)
                gsec.append(0x01 if mut else 0x00)
                if vt == I64:
                    gsec.append(0x42)
                    gsec.extend(_s64_leb(init_val))
                else:
                    gsec.append(0x41)
                    gsec.extend(_s32_leb(init_val))
                gsec.append(0x0B)
            out.extend(_section(6, bytes(gsec)))

        # 7. Export section
        exports = [(i, fn.name) for i, fn in enumerate(self.funcs) if fn.name]
        esec = bytearray(_u32_leb(len(exports)))
        for i, name in exports:
            assert name is not None
            esec.extend(_str(name))
            esec.append(0x00)
            esec.extend(_u32_leb(i))
        out.extend(_section(7, bytes(esec)))

        # 9. Element section (optional: flag 0 active, flag 1 passive, flag 3 declarative)
        if self.elem_segments:
            elsec = bytearray(_u32_leb(len(self.elem_segments)))
            for flag, offset, fidxs in self.elem_segments:
                elsec.extend(_u32_leb(flag))
                if flag == 0:
                    elsec.append(0x41)
                    elsec.extend(_s32_leb(offset))
                    elsec.append(0x0B)
                else:
                    elsec.append(0x00)  # elemkind funcref
                elsec.extend(_u32_leb(len(fidxs)))
                for fidx in fidxs:
                    elsec.extend(_u32_leb(fidx))
            out.extend(_section(9, bytes(elsec)))

        # 12. DataCount section (optional; precedes Code section per Wasm 2.0)
        if self.has_data_count:
            dcsec = bytearray(_u32_leb(len(self.data_segments)))
            out.extend(_section(12, bytes(dcsec)))

        # 10. Code section
        csec = bytearray(_u32_leb(len(self.funcs)))
        for fn in self.funcs:
            code = bytearray(_u32_leb(len(fn.locals_spec)))
            for cnt, vt in fn.locals_spec:
                code.extend(_u32_leb(cnt))
                code.append(vt)
            code.extend(fn.body)
            code.append(0x0B)
            csec.extend(_u32_leb(len(code)))
            csec.extend(code)
        out.extend(_section(10, bytes(csec)))

        # 11. Data section (optional: flag 0 active, flag 1 passive)
        if self.data_segments:
            dsec = bytearray(_u32_leb(len(self.data_segments)))
            for is_passive, offset, payload in self.data_segments:
                if is_passive:
                    dsec.extend(_u32_leb(1))
                else:
                    dsec.extend(_u32_leb(0))
                    dsec.append(0x41)
                    dsec.extend(_s32_leb(offset))
                    dsec.append(0x0B)
                dsec.extend(_u32_leb(len(payload)))
                dsec.extend(payload)
            out.extend(_section(11, bytes(dsec)))

        return bytes(out)


def _i32_const(b: bytearray, v: int) -> None:
    b.append(0x41)
    b.extend(_s32_leb(v))


def _i64_const(b: bytearray, v: int) -> None:
    b.append(0x42)
    b.extend(_s64_leb(v))


def _f32_bits(b: bytearray, bits: int) -> None:
    b.append(0x43)
    b.extend(struct.pack("<I", bits & 0xFFFFFFFF))


def _f64_bits(b: bytearray, bits: int) -> None:
    b.append(0x44)
    b.extend(struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))


def _fc_op(b: bytearray, subop: int) -> None:
    b.append(0xFC)
    b.extend(_u32_leb(subop))


def _lget(b: bytearray, idx: int) -> None:
    b.append(0x20)
    b.extend(_u32_leb(idx))


def _lset(b: bytearray, idx: int) -> None:
    b.append(0x21)
    b.extend(_u32_leb(idx))


def _ltee(b: bytearray, idx: int) -> None:
    b.append(0x22)
    b.extend(_u32_leb(idx))


def _memop(b: bytearray, op: int, align: int, offset: int) -> None:
    b.append(op)
    b.extend(_u32_leb(align))
    b.extend(_u32_leb(offset))


def generate_wasm_module(
    seed: int,
    enable_peephole: bool = True,
    enable_loop_idiom: bool = True,
    enable_private_helper: bool = True,
    enable_br_table: bool = True,
    enable_mem_grow: bool = True,
    enable_loop_carried: bool = True,
    enable_sandbox_boundary: bool = True,
) -> Tuple[bytes, List[Tuple[str, List[str]]]]:
    """Deterministically build a Wasm module & test invocations from seed."""
    rng = random.Random(seed)
    mb = WasmModuleBuilder()
    g_acc = mb.add_global_i64(0x123456789ABCDEF0, True)

    # Func 0: private helper with 8 mixed args (exercises register + stack args + LazyPrivateTiering)
    helper_body = bytearray()
    # params: 0..5 i32, 6 i64, 7 f64; local 8: i32 i, 9: i64 acc
    _lget(helper_body, 6)
    _lset(helper_body, 9)
    # Loop invariant computation + inner loop for X86CgLoopOpt & Tiering
    _i32_const(helper_body, 0)
    _lset(helper_body, 8)
    helper_body.extend([0x02, VOID, 0x03, VOID])  # block, loop
    _lget(helper_body, 8)
    _i32_const(helper_body, 12)
    helper_body.append(0x4F)  # i32.ge_u
    helper_body.extend([0x0D, 0x01])  # br_if 1
    # acc = acc * 33 ^ (p0 + (p1 << 2) + p2 + p3 + p4 + p5 + trunc(f64))
    _lget(helper_body, 9)
    _i64_const(helper_body, 33)
    helper_body.append(0x7E)  # i64.mul
    _lget(helper_body, 0)
    _lget(helper_body, 1)
    _i32_const(helper_body, 2)
    helper_body.append(0x74)  # i32.shl (LEA64_32r candidate)
    helper_body.append(0x6A)  # i32.add
    _lget(helper_body, 2)
    helper_body.append(0x6A)
    _lget(helper_body, 3)
    helper_body.append(0x6A)
    _lget(helper_body, 4)
    helper_body.append(0x6A)
    _lget(helper_body, 5)
    helper_body.append(0x6A)
    _lget(helper_body, 8)
    helper_body.append(0x73)  # i32.xor
    helper_body.append(0xAD)  # i64.extend_i32_u
    helper_body.append(0x85)  # i64.xor
    _lget(helper_body, 7)
    helper_body.append(0xBD)  # i64.reinterpret_f64
    helper_body.append(0x85)  # i64.xor
    _lset(helper_body, 9)
    _lget(helper_body, 8)
    _i32_const(helper_body, 1)
    helper_body.append(0x6A)
    _lset(helper_body, 8)
    helper_body.extend([0x0C, 0x00, 0x0B, 0x0B])  # br 0, end, end
    _lget(helper_body, 9)
    helper_idx = mb.add_func(
        None,
        [I32, I32, I32, I32, I32, I32, I64, F64],
        [I64],
        [(1, I32), (1, I64)],
        helper_body,
    )

    # Func 1: exported peephole + loop-idiom + helper kernel `run(a0, a1, a2, a3) -> i64`
    # Params: 0..3 i32. Locals: 4..7 i32, 8..9 i64
    b = bytearray()
    _lget(b, 0)
    _lset(b, 4)
    _lget(b, 1)
    _lset(b, 5)
    _lget(b, 2)
    _lset(b, 6)
    _i64_const(b, 0)
    _lset(b, 8)

    if enable_peephole:
        # Randomized Optimuzz-style MIRPeephole expression chain
        i32_ops = [0x6A, 0x6B, 0x6C, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78]
        magic_divs = [1, 2, 3, 4, 5, 7, 8, 10, 16, 100]
        for step in range(rng.randint(6, 14)):
            kind = rng.choice(["alg", "divrem", "bitcount", "select", "reassoc"])
            if kind == "alg":
                _lget(b, 4)
                _lget(b, 5)
                b.append(rng.choice(i32_ops))
                _lget(b, 6)
                _i32_const(b, rng.choice([0, 1, 2, 4, 8, -1, 0x55AA55AA]))
                b.append(rng.choice(i32_ops))
                b.append(0x6A)
                _lset(b, 4)
            elif kind == "divrem":
                d = rng.choice(magic_divs)
                _lget(b, 4)
                _i32_const(b, d)
                b.append(rng.choice([0x6E, 0x70, 0x6D]))  # div_u, rem_u, div_s
                _lget(b, 5)
                b.append(0x73)  # xor
                _lset(b, 5)
            elif kind == "bitcount":
                _lget(b, 4)
                b.append(rng.choice([0x67, 0x68, 0x69]))  # clz, ctz, popcnt
                _i32_const(b, 0)
                b.append(rng.choice([0x46, 0x47]))  # eq, ne
                _lget(b, 5)
                b.append(0x73)
                _lset(b, 5)
            elif kind == "select":
                a_v = rng.randint(-100, 100)
                b_v = rng.randint(-100, 100)
                _i32_const(b, a_v)
                _i32_const(b, b_v)
                _lget(b, 4)
                _i32_const(b, 1)
                b.append(0x71)
                b.append(0x1B)  # select
                _i32_const(b, a_v)
                b.append(rng.choice([0x46, 0x47]))
                _lget(b, 6)
                b.append(0x6A)
                _lset(b, 6)
            else:  # reassoc + LEA64_32r
                c1 = rng.randint(-1000, 1000)
                c2 = -c1 if step % 2 == 0 else rng.randint(-1000, 1000)
                _lget(b, 4)
                _i32_const(b, c1)
                b.append(0x6A)
                _i32_const(b, c2)
                b.append(0x6A)
                _lget(b, 5)
                _i32_const(b, rng.choice([1, 2, 3]))
                b.append(0x74)
                b.append(0x6A)
                _lset(b, 4)

    if enable_loop_idiom:
        # Fill 256 bytes at base 64 with deterministic pattern
        fill_byte = rng.randint(1, 250)
        _i32_const(b, 0)
        _lset(b, 7)
        b.extend([0x02, VOID, 0x03, VOID])
        _lget(b, 7)
        _i32_const(b, 256)
        b.append(0x4F)
        b.extend([0x0D, 0x01])
        _lget(b, 7)
        _i32_const(b, 64)
        b.append(0x6A)
        _lget(b, 7)
        _i32_const(b, fill_byte)
        b.append(0x6A)
        _memop(b, 0x3A, 0, 0)  # i32.store8
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x6A)
        _lset(b, 7)
        b.extend([0x0C, 0x00, 0x0B, 0x0B])

        # Copy loop (with randomized overlap/direction)
        n_copy = rng.choice([24, 32, 48, 64])
        overlap_mode = rng.choice(["fwd_disjoint", "fwd_overlap", "bwd_disjoint", "bwd_overlap"])
        if overlap_mode.startswith("fwd"):
            src_base = 64
            dst_base = 96 if overlap_mode == "fwd_disjoint" else 64 + rng.randint(1, 7)
            _i32_const(b, 0)
            _lset(b, 7)
            b.extend([0x02, VOID, 0x03, VOID])
            _lget(b, 7)
            _i32_const(b, n_copy)
            b.append(0x4F)
            b.extend([0x0D, 0x01])
            _lget(b, 7)
            _i32_const(b, dst_base)
            b.append(0x6A)
            _lget(b, 7)
            _i32_const(b, src_base)
            b.append(0x6A)
            _memop(b, 0x2D, 0, 0)  # i32.load8_u
            _memop(b, 0x3A, 0, 0)  # i32.store8
            _lget(b, 7)
            _i32_const(b, 1)
            b.append(0x6A)
            _lset(b, 7)
            b.extend([0x0C, 0x00, 0x0B, 0x0B])
        else:
            src_base = 128
            dst_base = 300 if overlap_mode == "bwd_disjoint" else 128 - rng.randint(1, 7)
            _i32_const(b, n_copy)
            _lset(b, 7)
            b.extend([0x02, VOID, 0x03, VOID])
            _lget(b, 7)
            b.append(0x45)  # i32.eqz
            b.extend([0x0D, 0x01])
            _lget(b, 7)
            _i32_const(b, 1)
            b.append(0x6B)
            _lset(b, 7)
            _lget(b, 7)
            _i32_const(b, dst_base)
            b.append(0x6A)
            _lget(b, 7)
            _i32_const(b, src_base)
            b.append(0x6A)
            _memop(b, 0x2D, 0, 0)
            _memop(b, 0x3A, 0, 0)
            b.extend([0x0C, 0x00, 0x0B, 0x0B])

        # Constant fill loop (triggers memset idiom)
        fill_const = rng.randint(0, 255)
        _i32_const(b, 0)
        _lset(b, 7)
        b.extend([0x02, VOID, 0x03, VOID])
        _lget(b, 7)
        _i32_const(b, 32)
        b.append(0x4F)
        b.extend([0x0D, 0x01])
        _lget(b, 7)
        _i32_const(b, 512)
        b.append(0x6A)
        _i32_const(b, fill_const)
        _memop(b, 0x3A, 0, 0)
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x6A)
        _lset(b, 7)
        b.extend([0x0C, 0x00, 0x0B, 0x0B])

    if enable_private_helper:
        # Call private helper 8 times to trigger lazy private tiering admission & promotion
        _i32_const(b, 0)
        _lset(b, 7)
        b.extend([0x02, VOID, 0x03, VOID])
        _lget(b, 7)
        _i32_const(b, 8)
        b.append(0x4F)
        b.extend([0x0D, 0x01])
        _lget(b, 4)
        _lget(b, 5)
        _lget(b, 6)
        _lget(b, 3)
        _lget(b, 7)
        _i32_const(b, 99)
        _lget(b, 8)
        b.append(0x44)  # f64.const 1.5
        b.extend(b"\x00\x00\x00\x00\x00\x00\xf8\x3f")
        b.append(0x10)
        b.extend(_u32_leb(helper_idx))
        _lget(b, 8)
        b.append(0x7C)  # i64.add
        _lset(b, 8)
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x6A)
        _lset(b, 7)
        b.extend([0x0C, 0x00, 0x0B, 0x0B])

    if enable_br_table:
        # Dense br_table (6 cases + default) with side-effecting selector and arm-specific updates
        # (block $d (block $c3 (block $c2 (block $c1 (block $c0
        #   (br_table 0 1 2 3 0 1 4 (local.tee 7 (i32.and (i32.add (local.get 4) (i32.const 1)) (i32.const 7)))))
        # ) ... ))))
        b.extend([0x02, VOID, 0x02, VOID, 0x02, VOID, 0x02, VOID, 0x02, VOID])
        _lget(b, 4)
        _i32_const(b, 1)
        b.append(0x6A)  # i32.add
        _i32_const(b, rng.choice([7, 15, -1]))
        b.append(0x71 if (seed % 3 != 0) else 0x6A)  # and or add (exercises OOB default arm)
        _ltee(b, 7)
        b.append(0x0E)  # br_table
        b.extend(_u32_leb(6))
        for tgt in (0, 1, 2, 3, 1, 2, 4):
            b.extend(_u32_leb(tgt))
        b.append(0x0B)  # end $c0
        _lget(b, 8)
        _i64_const(b, 0x101)
        b.append(0x7C)
        _lset(b, 8)
        b.extend([0x0C, 0x03, 0x0B])  # br $d, end $c1
        _lget(b, 8)
        _i64_const(b, 0x202)
        b.append(0x85)
        _lset(b, 8)
        b.extend([0x0C, 0x02, 0x0B])  # br $d, end $c2
        _lget(b, 8)
        _i64_const(b, 0x303)
        b.append(0x7D)
        _lset(b, 8)
        b.extend([0x0C, 0x01, 0x0B])  # br $d, end $c3
        _lget(b, 8)
        _i64_const(b, 0x404)
        b.append(0x7C)
        _lset(b, 8)
        b.append(0x0B)  # end $d

    if enable_mem_grow:
        # Bounds invalidation across memory.grow: load before grow, grow 1 page (within max=2),
        # access newly grown page [65536..65540), then fold memory.size into acc.
        _i32_const(b, 64)
        _memop(b, 0x28, 2, 0)  # i32.load
        b.append(0xAD)
        _lget(b, 8)
        b.append(0x7C)
        _lset(b, 8)
        _i32_const(b, 1)
        b.extend([0x40, 0x00])  # memory.grow 0
        _ltee(b, 7)
        _i32_const(b, -1)
        b.append(0x47)  # i32.ne
        b.extend([0x04, VOID])  # if grow succeeded
        _i32_const(b, 65536)
        _lget(b, 4)
        _i32_const(b, 0x5A5A)
        b.append(0x73)
        _memop(b, 0x36, 2, 0)  # i32.store in new page
        _i32_const(b, 65536)
        _memop(b, 0x28, 2, 0)  # i32.load from new page
        b.append(0xAD)
        _lget(b, 8)
        b.append(0x85)
        _lset(b, 8)
        b.append(0x0B)  # end if
        b.extend([0x3F, 0x00])  # memory.size 0
        b.append(0xAD)
        _lget(b, 8)
        b.append(0x7C)
        _lset(b, 8)

    if enable_loop_carried:
        # Multi-accumulator loop-carried state with select, rotl, and carried i64 values
        _i32_const(b, 0)
        _lset(b, 7)
        b.extend([0x02, VOID, 0x03, VOID])
        _lget(b, 7)
        _i32_const(b, 10)
        b.append(0x4F)
        b.extend([0x0D, 0x01])
        _lget(b, 4)
        _lget(b, 5)
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x71)
        b.append(0x1B)  # select
        _i32_const(b, 3)
        b.append(0x77)  # i32.rotl
        _ltee(b, 4)
        b.append(0xAD)
        _lget(b, 8)
        _i64_const(b, 17)
        b.append(0x7C)
        b.append(0x85)
        _lset(b, 8)
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x6A)
        _lset(b, 7)
        b.extend([0x0C, 0x00, 0x0B, 0x0B])

    if enable_sandbox_boundary:
        # 1. CVE-2026-34987-style wrap32 offset + dirty upper-32-bit index.
        # Compute ea32 = i32.wrap_i64(0xdeadbeef00000000 | (a0 & 0xf)) + (0x80000000 + 0x80000000).
        _i64_const(b, 0xDEADBEEF00000000)
        _lget(b, 0)
        _i32_const(b, 0x0F)
        b.append(0x71)  # i32.and
        b.append(0xAD)  # i64.extend_i32_u
        b.append(0x84)  # i64.or
        b.append(0xA7)  # i32.wrap_i64
        _i32_const(b, -0x80000000)
        b.append(0x6A)  # i32.add
        _i32_const(b, -0x80000000)
        b.append(0x6A)  # i32.add (wraps cleanly back to 0..15)
        _ltee(b, 7)
        # Access near exact end of page 0 via large memarg.offset (0xFFF0 + [0..15] -> 65520..65535)
        _memop(b, 0x2D, 0, 0x0000FFF0)  # i32.load8_u
        b.append(0xAD)
        _lget(b, 8)
        b.append(0x85)
        _lset(b, 8)

        # Guarded (unreachable at runtime) huge memarg.offset load/store so JIT
        # compilers still lower and bounds-check the 31/32-bit offset paths.
        _lget(b, 7)
        _i32_const(b, 0x100)
        b.append(0x4B)  # i32.gt_u (always false)
        b.extend([0x04, VOID])
        _lget(b, 7)
        _memop(b, 0x28, 2, rng.choice([0x7FFFFFFF, 0xFFFFFFFC, 0x00010000]))
        b.append(0xAD)
        _lget(b, 8)
        b.append(0x7C)
        _lset(b, 8)
        _lget(b, 7)
        _i32_const(b, 0x5A)
        _memop(b, 0x3A, 0, 0xFFFFFFFF)
        b.extend([0x0B])

        # 2. End-of-page fill/copy loop edge: zero-length at exact end (65536) and 1 byte past (65537).
        edge_dst = rng.choice([65536, 65537])
        _i32_const(b, 0)
        _lset(b, 7)
        b.extend([0x02, VOID, 0x03, VOID])
        _lget(b, 7)
        _i32_const(b, 0)  # len = 0
        b.append(0x4F)  # i32.ge_u
        b.extend([0x0D, 0x01])
        _i32_const(b, edge_dst)
        _lget(b, 7)
        b.append(0x6A)
        _i32_const(b, 0x33)
        _memop(b, 0x3A, 0, 0)
        _lget(b, 7)
        _i32_const(b, 1)
        b.append(0x6A)
        _lset(b, 7)
        b.extend([0x0C, 0x00, 0x0B, 0x0B])

        # 3. Sub-word boundary loads/stores straddling/touching exact end of page 0.
        subword_loads = [
            (0x2C, 1),  # i32.load8_s
            (0x2D, 1),  # i32.load8_u
            (0x2E, 2),  # i32.load16_s
            (0x2F, 2),  # i32.load16_u
            (0x28, 4),  # i32.load
            (0x30, 1),  # i64.load8_s
            (0x31, 1),  # i64.load8_u
            (0x32, 2),  # i64.load16_s
            (0x33, 2),  # i64.load16_u
            (0x34, 4),  # i64.load32_s
            (0x35, 4),  # i64.load32_u
            (0x29, 8),  # i64.load
        ]
        load_op, width = rng.choice(subword_loads)
        _i32_const(b, 65536 - width)
        _memop(b, load_op, 0, 0)
        if load_op in (0x2C, 0x2D, 0x2E, 0x2F, 0x28):
            b.append(0xAC if load_op in (0x2C, 0x2E) else 0xAD)
        _lget(b, 8)
        b.append(0x85)
        _lset(b, 8)

        subword_stores = [
            (0x3A, 1, False),  # i32.store8
            (0x3B, 2, False),  # i32.store16
            (0x3C, 1, True),   # i64.store8
            (0x3D, 2, True),   # i64.store16
            (0x3E, 4, True),   # i64.store32
        ]
        store_op, swidth, is_i64 = rng.choice(subword_stores)
        _i32_const(b, 65536 - swidth)
        if is_i64:
            _i64_const(b, rng.randint(0, 0x7FFF))
        else:
            _i32_const(b, rng.randint(0, 0x7F))
        _memop(b, store_op, 0, 0)

        # Guarded straddling load at 65536 - width + 1 (exercises lowering without trapping)
        if width > 1:
            _i32_const(b, 0)
            b.extend([0x04, VOID])
            _i32_const(b, 65536 - width + 1)
            _memop(b, load_op, 0, 0)
            b.append(0x1A)  # drop
            b.extend([0x0B])

    # Fold linear memory region [64..600) into i64 checksum + global update
    _i32_const(b, 64)
    _lset(b, 7)
    b.extend([0x02, VOID, 0x03, VOID])
    _lget(b, 7)
    _i32_const(b, 600)
    b.append(0x4F)
    b.extend([0x0D, 0x01])
    _lget(b, 8)
    _i64_const(b, 131)
    b.append(0x7E)
    _lget(b, 7)
    _memop(b, 0x2D, 0, 0)
    b.append(0xAD)
    b.append(0x7C)
    _lset(b, 8)
    _lget(b, 7)
    _i32_const(b, 1)
    b.append(0x6A)
    _lset(b, 7)
    b.extend([0x0C, 0x00, 0x0B, 0x0B])

    # Update global and combine with local states
    b.append(0x23)  # global.get
    b.extend(_u32_leb(g_acc))
    _lget(b, 8)
    b.append(0x85)  # xor
    _lget(b, 4)
    b.append(0xAD)
    b.append(0x7C)
    _lget(b, 5)
    b.append(0xAD)
    b.append(0x85)
    _lget(b, 6)
    b.append(0xAD)
    b.append(0x7C)
    _ltee(b, 9)
    b.append(0x24)  # global.set
    b.extend(_u32_leb(g_acc))
    _lget(b, 9)

    mb.add_func("run", [I32, I32, I32, I32], [I64], [(4, I32), (2, I64)], b)

    args = [
        str(rng.randint(-50000, 50000)),
        str(rng.randint(1, 20000)),
        str(rng.randint(-200, 200)),
        str(rng.randint(0, 1000)),
    ]
    return mb.build(), [("run", args)]


def parse_result_token(stdout: str) -> Tuple[str, Any]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    if not lines:
        return ("empty", None)
    s = lines[-1]
    m = TYPED_HEX_RE.match(s)
    if m:
        bits = int(m.group(1), 16)
        ty = m.group(2)
        if ty == "i32":
            return ("i32", bits & 0xFFFFFFFF)
        if ty == "i64":
            return ("i64", bits & 0xFFFFFFFFFFFFFFFF)
        return (ty, bits)
    if DEC_INT_RE.match(s):
        return ("int", int(s, 10))
    if HEX_INT_RE.match(s):
        return ("int", int(s, 16))
    return ("raw", s)


def tokens_equal(a: Tuple[str, Any], b: Tuple[str, Any]) -> bool:
    if a == b:
        return True
    ka, va = a
    kb, vb = b
    if va is None or vb is None:
        return False
    if {ka, kb} == {"i64", "int"} and isinstance(va, int) and isinstance(vb, int):
        return (va & 0xFFFFFFFFFFFFFFFF) == (vb & 0xFFFFFFFFFFFFFFFF)
    if {ka, kb} == {"i32", "int"} and isinstance(va, int) and isinstance(vb, int):
        return (va & 0xFFFFFFFF) == (vb & 0xFFFFFFFF)
    return False


def _is_load_or_validation_error(stdout: str, stderr: str) -> bool:
    msg = (stdout + "\n" + stderr).lower()
    markers = (
        "failed to load",
        "failed to parse",
        "validation failed",
        "type mismatch",
        "invalid wasm",
        "unknown opcode",
        "unexpected end",
    )
    return any(m in msg for m in markers)


def run_engine_call(
    engine: str,
    bin_path: Path,
    wasm_path: Path,
    func: str,
    args: Sequence[str],
    timeout: float = 30.0,
) -> Dict[str, Any]:
    if engine in DTVM_MODES:
        cmd = [str(bin_path), *DTVM_MODES[engine], "-f", func, str(wasm_path), "--args", *args]
    elif engine in WASMTIME_MODES:
        cmd = [str(bin_path), *WASMTIME_MODES[engine], "--invoke", func, str(wasm_path), *args]
    else:
        raise ValueError(f"Unknown engine: {engine}")

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    stdout = (proc.stdout or "").strip()
    stderr = (proc.stderr or "").strip()
    tok = parse_result_token(stdout)
    load_err = _is_load_or_validation_error(stdout, stderr)
    return {
        "engine": engine,
        "exit": proc.returncode,
        "ok": proc.returncode == 0 and not load_err,
        "load_error": load_err,
        "stdout": stdout,
        "stderr": stderr,
        "token": tok,
    }


def detect_supported_dtvm_modes(dtvm: Path, requested: Sequence[str], probe_wasm: Path) -> List[str]:
    supported: List[str] = []
    for mode in requested:
        if mode not in DTVM_MODES:
            raise ValueError(f"Unknown dtvm mode: {mode}")
        res = run_engine_call(mode, dtvm, probe_wasm, "run", ["1", "2", "3", "4"])
        msg = (res["stdout"] + "\n" + res["stderr"]).lower()
        if not res["ok"] and (
            "please recompile with -dzen_enable_" in msg
            or "not supported" in msg
            or "not compiled" in msg
            or "running mode" in msg
            or "--mode" in msg
        ):
            # Skip only when the mode itself is disabled at compile time
            continue
        if res["load_error"]:
            raise RuntimeError(
                f"Generated probe Wasm failed load/validation on {mode}: "
                f"stdout={res['stdout']!r} stderr={res['stderr']!r}"
            )
        if res["ok"]:
            supported.append(mode)
        else:
            raise RuntimeError(
                f"Probe execution failed unexpectedly on {mode} (exit={res['exit']}): "
                f"stdout={res['stdout']!r} stderr={res['stderr']!r}"
            )
    return supported


def results_match(a: Dict[str, Any], b: Dict[str, Any], allow_trap: bool = False) -> bool:
    if a.get("load_error") or b.get("load_error"):
        return False
    if not allow_trap and (not a["ok"] or not b["ok"]):
        return False
    if a["ok"] != b["ok"]:
        return False
    if not a["ok"]:
        return True
    return tokens_equal(a["token"], b["token"])


def generate_wasm2_module(
    seed: int,
    enable_trunc_sat: bool = True,
    enable_mem_bulk: bool = True,
    enable_data_init: bool = True,
    enable_table_bulk: bool = True,
) -> Tuple[bytes, List[Tuple[str, List[str]]]]:
    """Deterministically generate a valid WebAssembly 2.0 core proposal module.

    Follows Optimuzz / stack-driven generation (Perényi & Midtgaard, APLAS 2020)
    and targets the WebAssembly 2.0 nontrapping-float-to-int and bulk-memory
    specifications (0xFC 0x00..0x0E, DataCount, passive/declarative segments),
    producing non-trapping differential executions across DTVM engines and
    Wasmtime (plus guarded OOB/wraparound branches for compiler lowering).
    """
    rng = random.Random(seed)
    mb = WasmModuleBuilder()
    mb.init_pages = 1
    mb.max_pages = 2
    g_acc = mb.add_global_i64(0x243F6A8885A308D3, True)

    # Func 0..2: table target callbacks with uniform (i32) -> i32 signature.
    fn_addrs: List[int] = []
    for k, op, cval in (
        ("add", 0x6A, rng.randint(1, 31)),
        ("xor", 0x73, rng.randint(1, 255)),
        ("mul", 0x6C, rng.choice([3, 5, 7, 11])),
    ):
        fb = bytearray()
        _lget(fb, 0)
        _i32_const(fb, cval)
        fb.append(op)
        fn_addrs.append(mb.add_func(None, [I32], [I32], [], fb))

    if enable_table_bulk:
        mb.has_table = True
        mb.table_init_size = 8
        mb.table_max_size = 8
        # Elem 0: active (auto-dropped at instantiation)
        mb.elem_segments.append((0, 0, [fn_addrs[0], fn_addrs[1]]))
        # Elem 1: passive (initialized, copied, dropped)
        mb.elem_segments.append((1, 0, [fn_addrs[2], fn_addrs[0], fn_addrs[1]]))
        # Elem 2: declarative (starts dropped)
        mb.elem_segments.append((3, 0, [fn_addrs[0]]))

    if enable_data_init:
        mb.has_data_count = True
        # Data 0: active at offset 0 (auto-dropped at instantiation)
        active_payload = bytes((seed + i * 17) & 0xFF for i in range(8))
        mb.data_segments.append((False, 0, active_payload))
        # Data 1: passive 24-byte segment
        passive_payload = bytes((seed * 7 + i * 29 + 3) & 0xFF for i in range(24))
        mb.data_segments.append((True, 0, passive_payload))

    # Exported run(a0, a1, a2, a3) -> i64
    # Params: 0..3 i32. Locals: 4 i32 (tmp), 5 i64 (acc), 6 i32 (i)
    b = bytearray()
    _i64_const(b, seed & 0xFFFFFFFF)
    _lset(b, 5)

    # 1. All 8 non-trapping trunc_sat opcodes on edge IEEE-754 patterns + inputs
    if enable_trunc_sat:
        f32_edges = [
            0x00000000,  # +0.0
            0x80000000,  # -0.0
            0x00000001,  # min +subnormal
            0x80000001,  # min -subnormal
            0x3F000000,  # 0.5
            0xBF800000,  # -1.0
            0x4F000000,  # 2^31
            0xCF000000,  # -2^31
            0x4F800000,  # 2^32
            0x5F000000,  # 2^63
            0xDF000000,  # -2^63
            0x5F800000,  # 2^64
            0x7F800000,  # +Inf
            0xFF800000,  # -Inf
            0x7FC00000,  # +qNaN
            0xFFC00001,  # -qNaN payload
            0x7F800001,  # +sNaN
        ]
        f64_edges = [
            0x0000000000000000,  # +0.0
            0x8000000000000000,  # -0.0
            0x0000000000000001,  # min +subnormal
            0xBFF0000000000000,  # -1.0
            0x41DFFFFFFFE00000,  # 2^31 - 0.5
            0x41E0000000000000,  # 2^31
            0xC1E0000000000000,  # -2^31
            0x41F0000000000000,  # 2^32
            0x43DFFFFFFFFFFFFF,  # 0x1p63 - 1 ULP
            0x43E0000000000000,  # 2^63
            0xC3E0000000000000,  # -2^63
            0x43F0000000000000,  # 2^64
            0x7FF0000000000000,  # +Inf
            0xFFF0000000000000,  # -Inf
            0x7FF8000000000000,  # +qNaN
            0xFFF8000000001234,  # -qNaN payload
            0x7FF0000000000001,  # +sNaN
        ]
        for subop in (0x00, 0x01, 0x04, 0x05):  # f32 sources
            bits = rng.choice(f32_edges)
            _f32_bits(b, bits)
            _fc_op(b, subop)
            if subop in (0x00, 0x01):
                b.append(0xAD)  # i64.extend_i32_u
            _lget(b, 5)
            b.append(0x7C)  # i64.add
            _lset(b, 5)
        for subop in (0x02, 0x03, 0x06, 0x07):  # f64 sources
            bits = rng.choice(f64_edges)
            _f64_bits(b, bits)
            _fc_op(b, subop)
            if subop in (0x02, 0x03):
                b.append(0xAD)
            _lget(b, 5)
            b.append(0x85)  # i64.xor
            _lset(b, 5)
        # Dynamic input-derived float conversions -> trunc_sat
        _lget(b, 0)
        b.append(0xB2)  # f32.convert_i32_s
        _fc_op(b, rng.choice([0x00, 0x01]))
        b.append(0xAD)
        _lget(b, 5)
        b.append(0x7C)
        _lset(b, 5)
        _lget(b, 1)
        b.append(0xB7)  # f64.convert_i32_s
        _fc_op(b, rng.choice([0x06, 0x07]))
        _lget(b, 5)
        b.append(0x85)
        _lset(b, 5)

    # 2. memory.fill + overlapping forward/backward memory.copy + post-grow fill
    if enable_mem_bulk:
        fill_base = rng.randint(32, 128)
        fill_len = rng.randint(16, 96)
        fill_val = rng.randint(0, 0x1FFFF)  # exercises byte truncation
        _i32_const(b, fill_base)
        _i32_const(b, fill_val)
        _i32_const(b, fill_len)
        _fc_op(b, 0x0B)  # memory.fill 0
        b.append(0x00)

        # Overlapping forward copy (src < dst)
        copy_len = rng.randint(8, 32)
        src_f = 64
        dst_f = src_f + rng.randint(1, 7)
        _i32_const(b, dst_f)
        _i32_const(b, src_f)
        _i32_const(b, copy_len)
        _fc_op(b, 0x0A)  # memory.copy 0 0
        b.extend([0x00, 0x00])

        # Overlapping backward copy (dst < src)
        src_b = 96
        dst_b = src_b - rng.randint(1, 7)
        _i32_const(b, dst_b)
        _i32_const(b, src_b)
        _i32_const(b, copy_len)
        _fc_op(b, 0x0A)
        b.extend([0x00, 0x00])

        # Identical copy and 0-len at exact end of page 0
        _i32_const(b, 65536)
        _i32_const(b, 65536)
        _i32_const(b, 0)
        _fc_op(b, 0x0A)
        b.extend([0x00, 0x00])
        _i32_const(b, 65536)
        _i32_const(b, 0xAA)
        _i32_const(b, 0)
        _fc_op(b, 0x0B)
        b.append(0x00)

        # Guarded unreachable-at-runtime u32 wraparound bulk ops for JIT lowering
        _i32_const(b, 0)
        b.extend([0x04, VOID])
        _i32_const(b, -1)
        _i32_const(b, 0)
        _i32_const(b, 2)
        _fc_op(b, 0x0A)
        b.extend([0x00, 0x00])
        _i32_const(b, -1)
        _i32_const(b, 1)
        _i32_const(b, 2)
        _fc_op(b, 0x0B)
        b.append(0x00)
        b.append(0x0B)  # end if

        # Grow 1 page and fill across the 65536 boundary
        _i32_const(b, 1)
        b.extend([0x40, 0x00])
        _i32_const(b, -1)
        b.append(0x47)
        b.extend([0x04, VOID])
        _i32_const(b, 65520)
        _i32_const(b, rng.randint(1, 255))
        _i32_const(b, 32)
        _fc_op(b, 0x0B)
        b.append(0x00)
        b.append(0x0B)

    # 3. memory.init (active auto-drop 0-len + passive slice) + double data.drop
    if enable_data_init:
        _i32_const(b, 0)
        _i32_const(b, 0)
        _i32_const(b, 0)
        _fc_op(b, 0x08)  # memory.init 0 0 (active auto-dropped, 0-len OK)
        b.extend([0x00, 0x00])

        src_off = rng.randint(0, 8)
        init_len = rng.randint(4, 16)
        dst_off = rng.randint(256, 320)
        _i32_const(b, dst_off)
        _i32_const(b, src_off)
        _i32_const(b, init_len)
        _fc_op(b, 0x08)  # memory.init 1 0
        b.extend([0x01, 0x00])

        # data.drop 1 twice (idempotent) then post-drop (0, 0, 0)
        _fc_op(b, 0x09)
        b.append(0x01)
        _fc_op(b, 0x09)
        b.append(0x01)
        _i32_const(b, 0)
        _i32_const(b, 0)
        _i32_const(b, 0)
        _fc_op(b, 0x08)
        b.extend([0x01, 0x00])

    # 4. table.init (active/declarative 0-len + passive slice), table.copy overlap,
    #    call_indirect, double elem.drop, post-drop (0, 0, 0)
    if enable_table_bulk:
        # active elem 0 & declarative elem 2: 0-len init OK
        for eidx in (0, 2):
            _i32_const(b, 0)
            _i32_const(b, 0)
            _i32_const(b, 0)
            _fc_op(b, 0x0C)  # table.init eidx 0
            b.extend([eidx, 0x00])

        # passive elem 1 -> table[2..5)
        _i32_const(b, 2)
        _i32_const(b, 0)
        _i32_const(b, 3)
        _fc_op(b, 0x0C)
        b.extend([0x01, 0x00])

        # overlapping forward then backward table.copy
        _i32_const(b, 3)
        _i32_const(b, 2)
        _i32_const(b, 3)
        _fc_op(b, 0x0E)  # table.copy 0 0
        b.extend([0x00, 0x00])

        _i32_const(b, 1)
        _i32_const(b, 3)
        _i32_const(b, 3)
        _fc_op(b, 0x0E)
        b.extend([0x00, 0x00])

        # 0-len table.copy at exact table end (8)
        _i32_const(b, 8)
        _i32_const(b, 8)
        _i32_const(b, 0)
        _fc_op(b, 0x0E)
        b.extend([0x00, 0x00])

        # call_indirect over populated slots [0..5]
        for slot in range(6):
            _lget(b, slot % 4)
            _i32_const(b, slot)
            b.append(0x11)  # call_indirect type=fn_addrs[0] table=0
            b.extend(_u32_leb(fn_addrs[0]))
            b.append(0x00)
            b.append(0xAD)
            _lget(b, 5)
            b.append(0x7C)
            _lset(b, 5)

        # elem.drop 1 twice (idempotent) + post-drop (0, 0, 0)
        _fc_op(b, 0x0D)
        b.append(0x01)
        _fc_op(b, 0x0D)
        b.append(0x01)
        _i32_const(b, 0)
        _i32_const(b, 0)
        _i32_const(b, 0)
        _fc_op(b, 0x0C)
        b.extend([0x01, 0x00])

    # Fold memory checksum [0..400) into acc
    _i32_const(b, 0)
    _lset(b, 6)
    b.extend([0x02, VOID, 0x03, VOID])
    _lget(b, 6)
    _i32_const(b, 400)
    b.append(0x4F)
    b.extend([0x0D, 0x01])
    _lget(b, 5)
    _i64_const(b, 131)
    b.append(0x7E)
    _lget(b, 6)
    _memop(b, 0x2D, 0, 0)
    b.append(0xAD)
    b.append(0x7C)
    _lset(b, 5)
    _lget(b, 6)
    _i32_const(b, 1)
    b.append(0x6A)
    _lset(b, 6)
    b.extend([0x0C, 0x00, 0x0B, 0x0B])

    # Fold grown page edge if present
    b.extend([0x3F, 0x00])
    _i32_const(b, 1)
    b.append(0x4B)  # pages > 1
    b.extend([0x04, VOID])
    _i32_const(b, 65520)
    _memop(b, 0x2D, 0, 0)
    b.append(0xAD)
    _i32_const(b, 65551)
    _memop(b, 0x2D, 0, 0)
    b.append(0xAD)
    b.append(0x7C)
    _lget(b, 5)
    b.append(0x85)
    _lset(b, 5)
    b.append(0x0B)

    b.append(0x23)
    b.extend(_u32_leb(g_acc))
    _lget(b, 5)
    b.append(0x85)
    _ltee(b, 5)
    b.append(0x24)
    b.extend(_u32_leb(g_acc))
    _lget(b, 5)

    mb.add_func("run", [I32, I32, I32, I32], [I64], [(1, I32), (1, I64), (1, I32)], b)
    args = [
        str(rng.randint(-50000, 50000)),
        str(rng.randint(-20000, 20000)),
        str(rng.randint(-200, 200)),
        str(rng.randint(0, 1000)),
    ]
    return mb.build(), [("run", args)]


def minimize_mismatch(
    seed: int,
    engines: List[Tuple[str, Path]],
    tmp_dir: Path,
    allow_trap: bool = False,
    wasm2: bool = False,
) -> Optional[Dict[str, Any]]:
    """Shrink failing generated module by disabling optimization/proposal families."""
    if wasm2:
        w2_configs = [
            (False, False, False, False),
            (True, False, False, False),
            (False, True, False, False),
            (False, False, True, False),
            (False, False, False, True),
            (True, True, True, True),
        ]
        for tsat, mblk, dini, tblk in w2_configs:
            wasm_bytes, calls = generate_wasm2_module(seed, tsat, mblk, dini, tblk)
            wasm_path = tmp_dir / (
                f"min_w2_seed_{seed}_{int(tsat)}{int(mblk)}{int(dini)}{int(tblk)}.wasm"
            )
            wasm_path.write_bytes(wasm_bytes)
            for fn, args in calls:
                outs = [run_engine_call(eng, bpath, wasm_path, fn, args) for eng, bpath in engines]
                ref = outs[0]
                bad_single = ref.get("load_error") or (not allow_trap and not ref["ok"])
                mismatch_got = None if not bad_single else ref
                if not bad_single:
                    for got in outs[1:]:
                        if not results_match(ref, got, allow_trap=allow_trap):
                            mismatch_got = got
                            break
                if mismatch_got is not None:
                    wat_path = wasm_path.with_suffix(".wat")
                    if shutil.which("wasm2wat"):
                        subprocess.run(
                            ["wasm2wat", str(wasm_path), "-o", str(wat_path)],
                            capture_output=True,
                        )
                    return {
                        "seed": seed,
                        "wasm2": True,
                        "wasm": str(wasm_path),
                        "wat": str(wat_path) if wat_path.is_file() else None,
                        "flags": {
                            "trunc_sat": tsat,
                            "mem_bulk": mblk,
                            "data_init": dini,
                            "table_bulk": tblk,
                        },
                        "function": fn,
                        "args": list(args),
                        "ref": ref,
                        "got": mismatch_got,
                    }
        return None

    configs = [
        (False, False, False, False, False, False),
        (True, False, False, False, False, False),
        (False, True, False, False, False, False),
        (False, False, True, False, False, False),
        (False, False, False, True, False, False),
        (False, False, False, False, True, False),
        (False, False, False, False, False, True),
        (True, True, False, False, False, False),
        (True, True, True, True, True, True),
    ]
    for peep, idiom, priv, brt, mgrow, lcarr in configs:
        wasm_bytes, calls = generate_wasm_module(
            seed, peep, idiom, priv, brt, mgrow, lcarr
        )
        wasm_path = tmp_dir / (
            f"min_seed_{seed}_{int(peep)}{int(idiom)}{int(priv)}"
            f"{int(brt)}{int(mgrow)}{int(lcarr)}.wasm"
        )
        wasm_path.write_bytes(wasm_bytes)
        for fn, args in calls:
            outs = [run_engine_call(eng, bpath, wasm_path, fn, args) for eng, bpath in engines]
            ref = outs[0]
            bad_single = ref.get("load_error") or (not allow_trap and not ref["ok"])
            mismatch_got = None if not bad_single else ref
            if not bad_single:
                for got in outs[1:]:
                    if not results_match(ref, got, allow_trap=allow_trap):
                        mismatch_got = got
                        break
            if mismatch_got is not None:
                wat_path = wasm_path.with_suffix(".wat")
                if shutil.which("wasm2wat"):
                    subprocess.run(
                        ["wasm2wat", str(wasm_path), "-o", str(wat_path)],
                        capture_output=True,
                    )
                return {
                    "seed": seed,
                    "wasm": str(wasm_path),
                    "wat": str(wat_path) if wat_path.is_file() else None,
                    "flags": {
                        "peephole": peep,
                        "loop_idiom": idiom,
                        "private_helper": priv,
                        "br_table": brt,
                        "mem_grow": mgrow,
                        "loop_carried": lcarr,
                    },
                    "function": fn,
                    "args": list(args),
                    "ref": ref,
                    "got": mismatch_got,
                }
    return None


def record_trace(
    seed: int,
    dtvm: Path,
    ref_mode: str,
    out_path: Path,
    wasm2: bool = False,
) -> Dict[str, Any]:
    wasm_bytes, calls = generate_wasm2_module(seed) if wasm2 else generate_wasm_module(seed)
    with tempfile.TemporaryDirectory(prefix="wasm-r3-rec-") as td:
        wasm_path = Path(td) / f"seed_{seed}.wasm"
        wasm_path.write_bytes(wasm_bytes)
        events = []
        for fn, args in calls:
            res = run_engine_call(ref_mode, dtvm, wasm_path, fn, args)
            if res.get("load_error") or not res["ok"]:
                raise RuntimeError(
                    f"record_trace failed on seed={seed} mode={ref_mode}: "
                    f"exit={res['exit']} stdout={res['stdout']!r} stderr={res['stderr']!r}"
                )
            events.append(
                {
                    "op": "call",
                    "function": fn,
                    "args": list(args),
                    "expected": {
                        "ok": res["ok"],
                        "exit": res["exit"],
                        "stdout": res["stdout"],
                        "token_type": res["token"][0],
                        "token_bits": res["token"][1],
                    },
                }
            )
    trace = {
        "schema": "wasm-r3-trace-v1",
        "seed": seed,
        "wasm2": wasm2,
        "wasm_b64": base64.b64encode(wasm_bytes).decode("ascii"),
        "events": events,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    return trace


def replay_trace(
    trace_path: Path,
    engines: List[Tuple[str, Path]],
    allow_trap: bool = False,
) -> Tuple[bool, List[str]]:
    trace = json.loads(trace_path.read_text(encoding="utf-8"))
    if trace.get("schema") != "wasm-r3-trace-v1":
        return False, [f"Unsupported trace schema: {trace.get('schema')}"]
    wasm_bytes = base64.b64decode(trace["wasm_b64"])
    errors: List[str] = []
    with tempfile.TemporaryDirectory(prefix="wasm-r3-rep-") as td:
        wasm_path = Path(td) / "replay.wasm"
        wasm_path.write_bytes(wasm_bytes)
        for idx, ev in enumerate(trace["events"]):
            if ev.get("op") != "call":
                continue
            exp = ev["expected"]
            if not allow_trap and not exp.get("ok"):
                errors.append(f"event[{idx}]: trace expected ok=False in non-trapping replay")
                continue
            exp_tok = (exp["token_type"], exp["token_bits"])
            for eng, bpath in engines:
                got = run_engine_call(eng, bpath, wasm_path, ev["function"], ev["args"])
                if got.get("load_error") or got["ok"] != exp["ok"] or (
                    exp["ok"] and not tokens_equal(got["token"], exp_tok)
                ):
                    errors.append(
                        f"event[{idx}] {eng}: expected={exp} got={{ok={got['ok']}, load_error={got.get('load_error')}, tok={got['token']}, stdout={got['stdout']!r}}}"
                    )
    return (len(errors) == 0), errors


def run_fuzz_rounds(
    rounds: int,
    base_seed: int,
    engines: List[Tuple[str, Path]],
    artifact_dir: Optional[Path] = None,
    allow_trap: bool = False,
    wasm2: bool = False,
) -> Tuple[int, List[Dict[str, Any]]]:
    mismatches: List[Dict[str, Any]] = []
    exec_count = 0
    with tempfile.TemporaryDirectory(prefix="wasm-diff-fuzz-") as td:
        td_path = Path(td)
        for r in range(rounds):
            seed = base_seed + r
            wasm_bytes, calls = generate_wasm2_module(seed) if wasm2 else generate_wasm_module(seed)
            wasm_path = td_path / f"fuzz_{seed}.wasm"
            wasm_path.write_bytes(wasm_bytes)
            for fn, args in calls:
                outs = []
                for eng, bpath in engines:
                    outs.append(run_engine_call(eng, bpath, wasm_path, fn, args))
                    exec_count += 1
                ref = outs[0]
                failing_got: Optional[Dict[str, Any]] = None
                if ref.get("load_error") or (not allow_trap and not ref["ok"]):
                    failing_got = ref
                else:
                    for got in outs[1:]:
                        if not results_match(ref, got, allow_trap=allow_trap):
                            failing_got = got
                            break
                if failing_got is not None:
                    repro_dir = artifact_dir or Path(tempfile.mkdtemp(prefix="wasm-fuzz-repro-"))
                    repro_dir.mkdir(parents=True, exist_ok=True)
                    min_info = minimize_mismatch(
                        seed, engines, repro_dir, allow_trap=allow_trap, wasm2=wasm2
                    )
                    mismatches.append(
                        min_info
                        or {
                            "seed": seed,
                            "wasm2": wasm2,
                            "function": fn,
                            "args": list(args),
                            "ref": ref,
                            "got": failing_got,
                        }
                    )
    return exec_count, mismatches


def find_default_dtvm(explicit: Optional[str]) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        return p if p.is_file() and os.access(p, os.X_OK) else None
    repo = Path(__file__).resolve().parents[2]
    for cand in (
        Path("/tmp/dtvm-w5-base/dtvm"),
        Path("/tmp/dtvm-w4-base/dtvm"),
        repo / "build-rel" / "dtvm",
        repo / "build" / "dtvm",
    ):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


class WasmDiffFuzzTests(unittest.TestCase):
    def test_wasm_generation_is_deterministic_and_valid(self) -> None:
        w1, c1 = generate_wasm_module(42)
        w2, c2 = generate_wasm_module(42)
        self.assertEqual(w1, w2)
        self.assertEqual(c1, c2)
        self.assertEqual(w1[:8], b"\x00asm\x01\x00\x00\x00")
        self.assertNotEqual(w1, generate_wasm_module(43)[0])
        if shutil.which("wasm-validate"):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "test.wasm"
                p.write_bytes(w1)
                proc = subprocess.run(["wasm-validate", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_pattern_mutator_slices_are_valid_wasm(self) -> None:
        for flags in (
            (False, False, False, True, False, False, False),
            (False, False, False, False, True, False, False),
            (False, False, False, False, False, True, False),
            (False, False, False, False, False, False, True),
            (True, True, True, True, True, True, True),
        ):
            w, _ = generate_wasm_module(17, *flags)
            self.assertEqual(w[:8], b"\x00asm\x01\x00\x00\x00")
            if shutil.which("wasm-validate"):
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td) / "mut.wasm"
                    p.write_bytes(w)
                    proc = subprocess.run(["wasm-validate", str(p)], capture_output=True, text=True)
                    self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_sandbox_boundary_mutators_pass_wasm_validate(self) -> None:
        if not shutil.which("wasm-validate"):
            self.skipTest("wasm-validate not installed")
        with tempfile.TemporaryDirectory() as td:
            for seed in range(1, 21):
                w, _ = generate_wasm_module(
                    seed,
                    enable_peephole=False,
                    enable_loop_idiom=False,
                    enable_private_helper=False,
                    enable_br_table=False,
                    enable_mem_grow=False,
                    enable_loop_carried=False,
                    enable_sandbox_boundary=True,
                )
                p = Path(td) / f"sandbox_{seed}.wasm"
                p.write_bytes(w)
                proc = subprocess.run(["wasm-validate", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"seed={seed}: {proc.stderr}")

    def test_wasm2_generation_deterministic_and_valid(self) -> None:
        w1, c1 = generate_wasm2_module(42)
        w2, c2 = generate_wasm2_module(42)
        self.assertEqual(w1, w2)
        self.assertEqual(c1, c2)
        self.assertEqual(w1[:8], b"\x00asm\x01\x00\x00\x00")
        self.assertIn(b"\xfc", w1)
        self.assertNotEqual(w1, generate_wasm2_module(43)[0])
        if not shutil.which("wasm-validate"):
            self.skipTest("wasm-validate not installed")
        with tempfile.TemporaryDirectory() as td:
            for seed in range(1, 21):
                w, _ = generate_wasm2_module(seed)
                p = Path(td) / f"wasm2_{seed}.wasm"
                p.write_bytes(w)
                proc = subprocess.run(["wasm-validate", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"wasm2 seed={seed}: {proc.stderr}")

    def test_wasm2_pattern_slices_pass_wasm_validate(self) -> None:
        if not shutil.which("wasm-validate"):
            self.skipTest("wasm-validate not installed")
        with tempfile.TemporaryDirectory() as td:
            for flags in (
                (False, False, False, False),
                (True, False, False, False),
                (False, True, False, False),
                (False, False, True, False),
                (False, False, False, True),
                (True, True, True, True),
            ):
                w, _ = generate_wasm2_module(19, *flags)
                p = Path(td) / f"w2_{''.join(str(int(x)) for x in flags)}.wasm"
                p.write_bytes(w)
                proc = subprocess.run(["wasm-validate", str(p)], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"flags={flags}: {proc.stderr}")

    def test_token_equivalence_and_deterministic_raw_token(self) -> None:
        t_dtvm = parse_result_token("0xffffffffffffffff:i64\n")
        t_wt = parse_result_token("-1\n")
        self.assertTrue(tokens_equal(t_dtvm, t_wt))
        self.assertFalse(tokens_equal(t_dtvm, parse_result_token("0:i64\n")))
        raw = parse_result_token("hello world\n")
        self.assertEqual(raw, ("raw", "hello world"))

    def test_trace_record_replay_and_fuzz_with_dtvm_or_mock(self) -> None:
        dtvm = find_default_dtvm(None)
        if dtvm is not None:
            with tempfile.TemporaryDirectory() as td:
                probe = Path(td) / "probe.wasm"
                probe.write_bytes(generate_wasm_module(1)[0])
                modes = detect_supported_dtvm_modes(dtvm, ["interp", "singlepass", "multipass", "lazy", "lazy-priv"], probe)
                self.assertGreaterEqual(len(modes), 1)
                trace_path = Path(td) / "trace.json"
                trace = record_trace(7, dtvm, modes[0], trace_path)
                self.assertEqual(trace["schema"], "wasm-r3-trace-v1")
                self.assertTrue(trace["events"][0]["expected"]["ok"])
                self.assertEqual(trace["events"][0]["expected"]["token_type"], "i64")
                self.assertIsInstance(trace["events"][0]["expected"]["token_bits"], int)
                engines = [(m, dtvm) for m in modes]
                ok, errs = replay_trace(trace_path, engines)
                self.assertTrue(ok, errs)
                execs, mismatches = run_fuzz_rounds(3, 100, engines)
                self.assertEqual(mismatches, [])
                self.assertEqual(execs, 3 * len(engines))
        else:
            # Mocked CLI fallback for Python-only CI runners without compiled dtvm
            with tempfile.TemporaryDirectory() as td:
                mock = Path(td) / "mock_dtvm.py"
                mock.write_text(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    "print('0x1234:i64')\n",
                    encoding="utf-8",
                )
                mock.chmod(0o755)
                trace_path = Path(td) / "trace.json"
                trace = record_trace(7, mock, "interp", trace_path)
                self.assertTrue(trace["events"][0]["expected"]["ok"])
                ok, errs = replay_trace(trace_path, [("interp", mock), ("multipass", mock)])
                self.assertTrue(ok, errs)
                execs, mismatches = run_fuzz_rounds(3, 100, [("interp", mock), ("multipass", mock)])
                self.assertEqual(mismatches, [])
                self.assertEqual(execs, 6)

    def test_wasm2_mock_fuzz_and_minimization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.py"
            bad = Path(td) / "bad.py"
            good.write_text(f"#!{sys.executable}\nprint('0x1234:i64')\n", encoding="utf-8")
            bad.write_text(
                f"#!{sys.executable}\nimport sys\n"
                "print('0x5678:i64' if 'multipass' in sys.argv else '0x1234:i64')\n",
                encoding="utf-8",
            )
            good.chmod(0o755)
            bad.chmod(0o755)
            trace_path = Path(td) / "w2_trace.json"
            trace = record_trace(3, good, "interp", trace_path, wasm2=True)
            self.assertTrue(trace["wasm2"])
            ok, errs = replay_trace(trace_path, [("interp", good), ("multipass", good)])
            self.assertTrue(ok, errs)
            execs, mismatches = run_fuzz_rounds(
                1, 7, [("interp", good), ("multipass", bad)], artifact_dir=Path(td) / "repro", wasm2=True
            )
            self.assertEqual(execs, 2)
            self.assertEqual(len(mismatches), 1)
            self.assertTrue(mismatches[0]["wasm2"])
            self.assertTrue(Path(mismatches[0]["wasm"]).is_file())

    def test_load_error_and_unexpected_failure_never_vacuously_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_load = Path(td) / "bad_load.py"
            bad_load.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "print('failed to load module: type mismatch expect i64 but got f64')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            bad_load.chmod(0o755)
            execs, mismatches = run_fuzz_rounds(
                1, 1, [("interp", bad_load), ("multipass", bad_load)], artifact_dir=Path(td) / "repro"
            )
            self.assertEqual(execs, 2)
            self.assertEqual(len(mismatches), 1)
            with self.assertRaises(RuntimeError):
                record_trace(1, bad_load, "interp", Path(td) / "trace.json")

    def test_mismatch_minimization_reports_buggy_engine(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.py"
            bad = Path(td) / "bad.py"
            good.write_text(f"#!{sys.executable}\nprint('0x1:i64')\n", encoding="utf-8")
            bad.write_text(
                f"#!{sys.executable}\nimport sys\n"
                "print('0x2:i64' if 'multipass' in sys.argv else '0x1:i64')\n",
                encoding="utf-8",
            )
            good.chmod(0o755)
            bad.chmod(0o755)
            execs, mismatches = run_fuzz_rounds(
                1, 5, [("interp", good), ("multipass", bad)], artifact_dir=Path(td) / "repro"
            )
            self.assertEqual(execs, 2)
            self.assertEqual(len(mismatches), 1)
            self.assertEqual(mismatches[0]["seed"], 5)
            self.assertTrue(Path(mismatches[0]["wasm"]).is_file())


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Optimuzz-style Wasm differential fuzzer & Wasm-R3 trace CLI")
    ap.add_argument("--rounds", type=int, default=30, help="number of deterministic fuzz rounds")
    ap.add_argument("--seed", type=int, default=1, help="initial PRNG seed")
    ap.add_argument("--wasm2", action="store_true", help="generate Wasm 2.0 (0xFC bulk-memory & trunc_sat) modules")
    ap.add_argument("--dtvm", help="path to dtvm executable")
    ap.add_argument(
        "--modes",
        default="interp,singlepass,multipass,lazy,lazy-priv",
        help="comma-separated dtvm modes",
    )
    ap.add_argument("--wasmtime", help="optional path to wasmtime executable")
    ap.add_argument("--require-wasmtime", action="store_true")
    ap.add_argument("--record", help="record deterministic Wasm-R3 trace JSON to path")
    ap.add_argument("--replay", help="replay Wasm-R3 trace JSON across engines")
    ap.add_argument("--repro-dir", help="directory to store minimized failing artifacts")
    ap.add_argument("--selftest", action="store_true", help="run unit tests")
    args = ap.parse_args(argv)

    if args.selftest:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(WasmDiffFuzzTests)
        res = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if res.wasSuccessful() else 1

    dtvm = find_default_dtvm(args.dtvm)
    if dtvm is None:
        print("error: dtvm binary not found (pass --dtvm)", file=sys.stderr)
        return 2

    req_modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    with tempfile.TemporaryDirectory(prefix="wasm-diff-probe-") as td:
        probe = Path(td) / "probe.wasm"
        probe_bytes = generate_wasm2_module(args.seed)[0] if args.wasm2 else generate_wasm_module(args.seed)[0]
        probe.write_bytes(probe_bytes)
        active_modes = detect_supported_dtvm_modes(dtvm, req_modes, probe)

    if not active_modes:
        print("error: no requested DTVM modes are supported by this binary", file=sys.stderr)
        return 2

    engines: List[Tuple[str, Path]] = [(m, dtvm) for m in active_modes]

    wt_path: Optional[Path] = None
    if args.wasmtime:
        cand = Path(args.wasmtime)
        if cand.is_file() and os.access(cand, os.X_OK):
            wt_path = cand
    elif os.environ.get("WASMTIME"):
        cand = Path(os.environ["WASMTIME"])
        if cand.is_file() and os.access(cand, os.X_OK):
            wt_path = cand
    else:
        which_wt = shutil.which("wasmtime")
        if which_wt:
            wt_path = Path(which_wt)

    if wt_path is not None:
        engines.append(("wasmtime-cranelift", wt_path))
        engines.append(("wasmtime-winch", wt_path))
    elif args.require_wasmtime:
        print("error: wasmtime binary not found", file=sys.stderr)
        return 2

    if args.record:
        trace_path = Path(args.record)
        record_trace(args.seed, dtvm, active_modes[0], trace_path, wasm2=args.wasm2)
        print(f"Recorded Wasm-R3 trace (seed={args.seed}, wasm2={args.wasm2}) to {trace_path}")

    if args.replay:
        ok, errs = replay_trace(Path(args.replay), engines)
        if not ok:
            for e in errs:
                print(f"REPLAY MISMATCH: {e}", file=sys.stderr)
            return 1
        print(f"Replay PASS across {len(engines)} engines: {[e for e, _ in engines]}")
        if not args.record:
            return 0

    repro_dir = Path(args.repro_dir) if args.repro_dir else None
    execs, mismatches = run_fuzz_rounds(args.rounds, args.seed, engines, repro_dir, wasm2=args.wasm2)
    if mismatches:
        for mm in mismatches:
            print(f"MISMATCH: {json.dumps(mm, default=str)}", file=sys.stderr)
        return 1

    label = "wasm2" if args.wasm2 else "wasm1"
    print(
        f"[wasm_diff_fuzz] PASS ({label}): {args.rounds} rounds ({execs} executions) across "
        f"{[e for e, _ in engines]} with 0 mismatches."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
