#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""WAT generators for benchmarks/workloads.

Every emitted module exports:
  - (memory (export "memory") 1)
  - (func (export "run") (param $iters i32) (result i64))

All Wasm 1.0 MVP workloads emit zero post-MVP instructions (0xFC, 0xFD, 0xFE,
0xC0-0xC4, multi-value, reference-types). The sole Wasm 2.0 workload
(`wasm2_bulk_ops`) intentionally emits bulk-memory (memory.copy, memory.fill,
memory.init, data.drop) and saturating float-to-int (trunc_sat) 0xFC opcodes.
"""

from __future__ import annotations

import struct
from typing import Callable, Dict, List

from ref_algos import (
    BLAKE3_CHUNK_END,
    BLAKE3_CHUNK_START,
    BLAKE3_IV,
    BLAKE3_MSG_PERM,
    BLAKE3_ROOT,
    CHACHA20_INIT_BUF,
    CHACHA20_INIT_KEY,
    CHACHA20_INIT_NONCE,
    CHACHA20_SIGMA,
    FE25519_INIT_A,
    FE25519_INIT_B,
    FE25519_MASK51,
    FNV1A_OFFSET,
    FNV1A_PRIME,
    KECCAK_RC,
    KECCAK_RHO_PI,
    LZ4_SRC_LEN,
    SECP256K1_N,
    SECP256K1_N0_INV,
    SHA256_IV,
    SHA256_K,
    WASM2_F64_HEX_VALUES,
    WASM2_SEED_BYTES,
    WASM2_SEED_LEN,
    _fe25519_from_int,
    json_byte_class,
    lz4_make_input,
    make_json_document,
)


def _wat_escape_bytes(data: bytes) -> str:
    return "".join(f"\\{b:02x}" for b in data)


def _i32_signed(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - (1 << 32) if val >= (1 << 31) else val


def _i64_signed(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    return val - (1 << 64) if val >= (1 << 63) else val


def _i32c(val: int) -> str:
    return f"(i32.const {_i32_signed(val)})"


def _i64c(val: int) -> str:
    return f"(i64.const {_i64_signed(val)})"


# ---------------------------------------------------------------------------
# 1. sha256 (FIPS 180-4)
# ---------------------------------------------------------------------------


def gen_sha256_wat() -> str:
    init_buf = bytes((i * 37 + 17) & 0xFF for i in range(64))
    k_bytes = struct.pack("<64I", *SHA256_K)
    iv_bytes = struct.pack("<8I", *SHA256_IV)
    # Memory map:
    #   0..31    state H[0..7] (u32 LE)
    #   64..127  block buf[0..63]
    #   128..383 schedule W[0..63] (u32 LE)
    #   512..767 K[0..63] (u32 LE)
    #   768..799 initial IV[0..7]
    #   800..863 initial block buf
    return f""";; SHA-256 compression benchmark (NIST FIPS 180-4, Wasm 1.0 MVP)
;; Clean-room implementation; constants mathematically derived in ref_algos.py.
(module
  (memory (export "memory") 1)
  (data (i32.const 512) "{_wat_escape_bytes(k_bytes)}")
  (data (i32.const 768) "{_wat_escape_bytes(iv_bytes)}")
  (data (i32.const 800) "{_wat_escape_bytes(init_buf)}")

  (func $load_be32 (param $addr i32) (result i32)
    (i32.or
      (i32.or
        (i32.shl (i32.load8_u (local.get $addr)) (i32.const 24))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 1))) (i32.const 16)))
      (i32.or
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 2))) (i32.const 8))
        (i32.load8_u (i32.add (local.get $addr) (i32.const 3))))))

  (func $store_be32 (param $addr i32) (param $val i32)
    (i32.store8 (local.get $addr) (i32.shr_u (local.get $val) (i32.const 24)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 1)) (i32.shr_u (local.get $val) (i32.const 16)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 2)) (i32.shr_u (local.get $val) (i32.const 8)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 3)) (local.get $val)))

  (func $compress
    (local $i i32) (local $w15 i32) (local $w2 i32) (local $s0 i32) (local $s1 i32)
    (local $a i32) (local $b i32) (local $c i32) (local $d i32)
    (local $e i32) (local $f i32) (local $g i32) (local $h i32)
    (local $t1 i32) (local $t2 i32) (local $ch i32) (local $maj i32)
    (local $off i32)

    ;; Load 16 big-endian words into W[0..15]
    (local.set $i (i32.const 0))
    (loop $load_w
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (i32.store
        (i32.add (i32.const 128) (local.get $off))
        (call $load_be32 (i32.add (i32.const 64) (local.get $off))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $load_w (i32.lt_u (local.get $i) (i32.const 16))))

    ;; Extend message schedule W[16..63]
    (local.set $i (i32.const 16))
    (loop $sched
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (local.set $w15 (i32.load (i32.add (i32.const 68) (local.get $off))))   ;; 128 - 15*4 = 68
      (local.set $w2  (i32.load (i32.add (i32.const 120) (local.get $off))))  ;; 128 - 2*4  = 120
      (local.set $s0
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $w15) (i32.const 7))
            (i32.rotr (local.get $w15) (i32.const 18)))
          (i32.shr_u (local.get $w15) (i32.const 3))))
      (local.set $s1
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $w2) (i32.const 17))
            (i32.rotr (local.get $w2) (i32.const 19)))
          (i32.shr_u (local.get $w2) (i32.const 10))))
      (i32.store
        (i32.add (i32.const 128) (local.get $off))
        (i32.add
          (i32.add
            (i32.load (i32.add (i32.const 64) (local.get $off)))   ;; 128 - 16*4 = 64
            (local.get $s0))
          (i32.add
            (i32.load (i32.add (i32.const 100) (local.get $off)))  ;; 128 - 7*4  = 100
            (local.get $s1))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $sched (i32.lt_u (local.get $i) (i32.const 64))))

    (local.set $a (i32.load (i32.const 0)))
    (local.set $b (i32.load (i32.const 4)))
    (local.set $c (i32.load (i32.const 8)))
    (local.set $d (i32.load (i32.const 12)))
    (local.set $e (i32.load (i32.const 16)))
    (local.set $f (i32.load (i32.const 20)))
    (local.set $g (i32.load (i32.const 24)))
    (local.set $h (i32.load (i32.const 28)))

    (local.set $i (i32.const 0))
    (loop $rounds
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (local.set $s1
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $e) (i32.const 6))
            (i32.rotr (local.get $e) (i32.const 11)))
          (i32.rotr (local.get $e) (i32.const 25))))
      (local.set $ch
        (i32.xor
          (i32.and (local.get $e) (local.get $f))
          (i32.and (i32.xor (local.get $e) (i32.const -1)) (local.get $g))))
      (local.set $t1
        (i32.add
          (i32.add (local.get $h) (local.get $s1))
          (i32.add
            (local.get $ch)
            (i32.add
              (i32.load (i32.add (i32.const 512) (local.get $off)))
              (i32.load (i32.add (i32.const 128) (local.get $off)))))))
      (local.set $s0
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $a) (i32.const 2))
            (i32.rotr (local.get $a) (i32.const 13)))
          (i32.rotr (local.get $a) (i32.const 22))))
      (local.set $maj
        (i32.xor
          (i32.xor
            (i32.and (local.get $a) (local.get $b))
            (i32.and (local.get $a) (local.get $c)))
          (i32.and (local.get $b) (local.get $c))))
      (local.set $t2 (i32.add (local.get $s0) (local.get $maj)))
      (local.set $h (local.get $g))
      (local.set $g (local.get $f))
      (local.set $f (local.get $e))
      (local.set $e (i32.add (local.get $d) (local.get $t1)))
      (local.set $d (local.get $c))
      (local.set $c (local.get $b))
      (local.set $b (local.get $a))
      (local.set $a (i32.add (local.get $t1) (local.get $t2)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $i) (i32.const 64))))

    (i32.store (i32.const 0)  (i32.add (i32.load (i32.const 0))  (local.get $a)))
    (i32.store (i32.const 4)  (i32.add (i32.load (i32.const 4))  (local.get $b)))
    (i32.store (i32.const 8)  (i32.add (i32.load (i32.const 8))  (local.get $c)))
    (i32.store (i32.const 12) (i32.add (i32.load (i32.const 12)) (local.get $d)))
    (i32.store (i32.const 16) (i32.add (i32.load (i32.const 16)) (local.get $e)))
    (i32.store (i32.const 20) (i32.add (i32.load (i32.const 20)) (local.get $f)))
    (i32.store (i32.const 24) (i32.add (i32.load (i32.const 24)) (local.get $g)))
    (i32.store (i32.const 28) (i32.add (i32.load (i32.const 28)) (local.get $h))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $w0 i32)
    ;; Initialize state and working block from immutable templates (no memory.copy)
    (local.set $i (i32.const 0))
    (loop $init_st
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 768) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_st (i32.lt_u (local.get $i) (i32.const 32))))
    (local.set $i (i32.const 0))
    (loop $init_buf
      (i32.store (i32.add (i32.const 64) (local.get $i)) (i32.load (i32.add (i32.const 800) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_buf (i32.lt_u (local.get $i) (i32.const 64))))

    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $compress)
        (local.set $w0 (call $load_be32 (i32.const 64)))
        (call $store_be32 (i32.const 64) (i32.xor (local.get $w0) (i32.load (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))

    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
"""


# ---------------------------------------------------------------------------
# 2. keccak256 (Keccak-f[1600], Ethereum domain 0x01)
# ---------------------------------------------------------------------------


def gen_keccak256_wat() -> str:
    init_state = [
        (0x0123456789ABCDEF + i * 0x1020304050607081) & 0xFFFFFFFFFFFFFFFF
        if i < 17
        else 0
        for i in range(25)
    ]
    st_bytes = struct.pack("<25Q", *init_state)
    rc_bytes = struct.pack("<24Q", *KECCAK_RC)

    rho_pi_lines: List[str] = [
        f"        (local.set $cur (i64.load (i32.const {KECCAK_RHO_PI[0][0] * 8})))"
    ]
    for _src, dst, rot in KECCAK_RHO_PI:
        rho_pi_lines.append(f"        (local.set $nxt (i64.load (i32.const {dst * 8})))")
        if rot == 0:
            rho_pi_lines.append(
                f"        (i64.store (i32.const {dst * 8}) (local.get $cur))"
            )
        else:
            rho_pi_lines.append(
                f"        (i64.store (i32.const {dst * 8}) "
                f"(i64.rotl (local.get $cur) (i64.const {rot})))"
            )
        rho_pi_lines.append("        (local.set $cur (local.get $nxt))")

    theta_c_lines = []
    for x in range(5):
        theta_c_lines.append(
            f"        (i64.store (i32.const {200 + x * 8}) "
            f"(i64.xor (i64.xor (i64.xor (i64.xor "
            f"(i64.load (i32.const {x * 8})) "
            f"(i64.load (i32.const {(x + 5) * 8}))) "
            f"(i64.load (i32.const {(x + 10) * 8}))) "
            f"(i64.load (i32.const {(x + 15) * 8}))) "
            f"(i64.load (i32.const {(x + 20) * 8}))))"
        )
    theta_d_lines = []
    for x in range(5):
        left = 200 + ((x + 4) % 5) * 8
        right = 200 + ((x + 1) % 5) * 8
        theta_d_lines.append(
            f"        (local.set $d{x} "
            f"(i64.xor (i64.load (i32.const {left})) "
            f"(i64.rotl (i64.load (i32.const {right})) (i64.const 1))))"
        )
    theta_xor_lines = []
    for x in range(5):
        for y in range(5):
            off = (x + 5 * y) * 8
            theta_xor_lines.append(
                f"        (i64.store (i32.const {off}) "
                f"(i64.xor (i64.load (i32.const {off})) (local.get $d{x})))"
            )

    chi_lines = []
    for y in range(5):
        base = y * 5
        for x in range(5):
            chi_lines.append(
                f"        (local.set $d{x} (i64.load (i32.const {(base + x) * 8})))"
            )
        for x in range(5):
            x1 = (x + 1) % 5
            x2 = (x + 2) % 5
            chi_lines.append(
                f"        (i64.store (i32.const {(base + x) * 8}) "
                f"(i64.xor (local.get $d{x}) "
                f"(i64.and (i64.xor (local.get $d{x1}) (i64.const -1)) (local.get $d{x2}))))"
            )

    return (
        ";; Keccak-f[1600] sponge permutation benchmark (Wasm 1.0 MVP)\n"
        ";; Clean-room implementation; LFSR RC & rho/pi derived in ref_algos.py.\n"
        "(module\n"
        '  (memory (export "memory") 1)\n'
        f'  (data (i32.const 512) "{_wat_escape_bytes(rc_bytes)}")\n'
        f'  (data (i32.const 768) "{_wat_escape_bytes(st_bytes)}")\n\n'
        "  (func $keccak_f1600\n"
        "    (local $r i32) (local $cur i64) (local $nxt i64)\n"
        "    (local $d0 i64) (local $d1 i64) (local $d2 i64) (local $d3 i64) (local $d4 i64)\n"
        "    (local.set $r (i32.const 0))\n"
        "    (loop $round\n"
        + "\n".join(theta_c_lines)
        + "\n"
        + "\n".join(theta_d_lines)
        + "\n"
        + "\n".join(theta_xor_lines)
        + "\n"
        + "\n".join(rho_pi_lines)
        + "\n"
        + "\n".join(chi_lines)
        + "\n"
        "        (i64.store (i32.const 0)\n"
        "          (i64.xor (i64.load (i32.const 0))\n"
        "            (i64.load (i32.add (i32.const 512) (i32.shl (local.get $r) (i32.const 3))))))\n"
        "        (local.set $r (i32.add (local.get $r) (i32.const 1)))\n"
        "        (br_if $round (i32.lt_u (local.get $r) (i32.const 24)))))\n\n"
        '  (func (export "run") (param $iters i32) (result i64)\n'
        "    (local $i i32)\n"
        "    (local.set $i (i32.const 0))\n"
        "    (loop $init\n"
        "      (i64.store (local.get $i) (i64.load (i32.add (i32.const 768) (local.get $i))))\n"
        "      (local.set $i (i32.add (local.get $i) (i32.const 8)))\n"
        "      (br_if $init (i32.lt_u (local.get $i) (i32.const 200))))\n"
        "    (local.set $i (i32.const 0))\n"
        "    (block $done\n"
        "      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))\n"
        "      (loop $iter\n"
        "        (i64.store (i32.const 0)\n"
        "          (i64.xor (i64.load (i32.const 0))\n"
        "            (i64.extend_i32_u (i32.add (local.get $i) (i32.const 1)))))\n"
        "        (call $keccak_f1600)\n"
        "        (local.set $i (i32.add (local.get $i) (i32.const 1)))\n"
        "        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))\n"
        "    (i64.xor\n"
        "      (i64.xor (i64.load (i32.const 0)) (i64.load (i32.const 8)))\n"
        "      (i64.xor (i64.load (i32.const 16)) (i64.load (i32.const 24)))))\n"
        ")\n"
    )


# ---------------------------------------------------------------------------
# 3. blake3_compress (BLAKE3 Section 2.1-2.2)
# ---------------------------------------------------------------------------


def gen_blake3_wat() -> str:
    iv_bytes = struct.pack("<8I", *BLAKE3_IV)
    init_msg = [(i * 0x01010101 + 0x13579BDF) & 0xFFFFFFFF for i in range(16)]
    msg_bytes = struct.pack("<16I", *init_msg)
    perm_bytes = bytes(BLAKE3_MSG_PERM)
    flags = BLAKE3_CHUNK_START | BLAKE3_CHUNK_END | BLAKE3_ROOT
    # Memory:
    #   0..31    cv[0..7]
    #   64..127  msg[0..15]
    #   128..191 v[0..15]
    #   192..255 tmp[0..15]
    #   512..543 IV[0..7]
    #   544..559 perm[0..15]
    #   576..639 initial msg[0..15]
    return f""";; BLAKE3 compression benchmark (BLAKE3 spec 2.1-2.2, Wasm 1.0 MVP)
;; Clean-room implementation; IV derived mathematically in ref_algos.py.
(module
  (memory (export "memory") 1)
  (data (i32.const 512) "{_wat_escape_bytes(iv_bytes)}")
  (data (i32.const 544) "{_wat_escape_bytes(perm_bytes)}")
  (data (i32.const 576) "{_wat_escape_bytes(msg_bytes)}")

  (func $g (param $a i32) (param $b i32) (param $c i32) (param $d i32) (param $mx i32) (param $my i32)
    (local $va i32) (local $vb i32) (local $vc i32) (local $vd i32)
    (local.set $va (i32.load (i32.add (i32.const 128) (i32.shl (local.get $a) (i32.const 2)))))
    (local.set $vb (i32.load (i32.add (i32.const 128) (i32.shl (local.get $b) (i32.const 2)))))
    (local.set $vc (i32.load (i32.add (i32.const 128) (i32.shl (local.get $c) (i32.const 2)))))
    (local.set $vd (i32.load (i32.add (i32.const 128) (i32.shl (local.get $d) (i32.const 2)))))

    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $mx)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 16)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 12)))
    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $my)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 8)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 7)))

    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $a) (i32.const 2))) (local.get $va))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $b) (i32.const 2))) (local.get $vb))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $c) (i32.const 2))) (local.get $vc))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $d) (i32.const 2))) (local.get $vd)))

  (func $compress_one (param $counter i32)
    (local $i i32) (local $r i32) (local $idx i32)
    ;; Initialize working state v[0..15]
    (local.set $i (i32.const 0))
    (loop $init_v
      (i32.store (i32.add (i32.const 128) (local.get $i)) (i32.load (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_v (i32.lt_u (local.get $i) (i32.const 32))))
    (i32.store (i32.const 160) (i32.load (i32.const 512)))
    (i32.store (i32.const 164) (i32.load (i32.const 516)))
    (i32.store (i32.const 168) (i32.load (i32.const 520)))
    (i32.store (i32.const 172) (i32.load (i32.const 524)))
    (i32.store (i32.const 176) (local.get $counter))
    (i32.store (i32.const 180) (i32.const 0))
    (i32.store (i32.const 184) (i32.const 64))
    (i32.store (i32.const 188) (i32.const {flags}))

    ;; Copy msg[0..15] into working tmp[0..15] (192..255)
    (local.set $i (i32.const 0))
    (loop $copy_m
      (i32.store (i32.add (i32.const 192) (local.get $i)) (i32.load (i32.add (i32.const 64) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $copy_m (i32.lt_u (local.get $i) (i32.const 64))))

    ;; 7 ARX rounds with message schedule permutation
    (local.set $r (i32.const 0))
    (loop $rounds
      (call $g (i32.const 0) (i32.const 4) (i32.const 8)  (i32.const 12) (i32.load (i32.const 192)) (i32.load (i32.const 196)))
      (call $g (i32.const 1) (i32.const 5) (i32.const 9)  (i32.const 13) (i32.load (i32.const 200)) (i32.load (i32.const 204)))
      (call $g (i32.const 2) (i32.const 6) (i32.const 10) (i32.const 14) (i32.load (i32.const 208)) (i32.load (i32.const 212)))
      (call $g (i32.const 3) (i32.const 7) (i32.const 11) (i32.const 15) (i32.load (i32.const 216)) (i32.load (i32.const 220)))
      (call $g (i32.const 0) (i32.const 5) (i32.const 10) (i32.const 15) (i32.load (i32.const 224)) (i32.load (i32.const 228)))
      (call $g (i32.const 1) (i32.const 6) (i32.const 11) (i32.const 12) (i32.load (i32.const 232)) (i32.load (i32.const 236)))
      (call $g (i32.const 2) (i32.const 7) (i32.const 8)  (i32.const 13) (i32.load (i32.const 240)) (i32.load (i32.const 244)))
      (call $g (i32.const 3) (i32.const 4) (i32.const 9)  (i32.const 14) (i32.load (i32.const 248)) (i32.load (i32.const 252)))

      ;; Permute tmp into 256..319, then copy back to 192..255
      (local.set $i (i32.const 0))
      (loop $perm
        (local.set $idx (i32.load8_u (i32.add (i32.const 544) (local.get $i))))
        (i32.store
          (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 192) (i32.shl (local.get $idx) (i32.const 2)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $perm (i32.lt_u (local.get $i) (i32.const 16))))
      (local.set $i (i32.const 0))
      (loop $wb
        (i32.store (i32.add (i32.const 192) (local.get $i)) (i32.load (i32.add (i32.const 256) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br_if $wb (i32.lt_u (local.get $i) (i32.const 64))))

      (local.set $r (i32.add (local.get $r) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $r) (i32.const 7))))

    ;; Feed forward: msg[counter & 15] ^= v[8] ^ cv[0]; cv[i] = v[i] ^ v[i+8]
    (local.set $idx (i32.shl (i32.and (local.get $counter) (i32.const 15)) (i32.const 2)))
    (i32.store
      (i32.add (i32.const 64) (local.get $idx))
      (i32.xor
        (i32.load (i32.add (i32.const 64) (local.get $idx)))
        (i32.xor (i32.load (i32.const 160)) (i32.load (i32.const 0)))))
    (local.set $i (i32.const 0))
    (loop $ff
      (i32.store
        (local.get $i)
        (i32.xor
          (i32.load (i32.add (i32.const 128) (local.get $i)))
          (i32.load (i32.add (i32.const 160) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $ff (i32.lt_u (local.get $i) (i32.const 32)))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32)
    (local.set $i (i32.const 0))
    (loop $init_cv
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 512) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_cv (i32.lt_u (local.get $i) (i32.const 32))))
    (local.set $i (i32.const 0))
    (loop $init_msg
      (i32.store (i32.add (i32.const 64) (local.get $i)) (i32.load (i32.add (i32.const 576) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_msg (i32.lt_u (local.get $i) (i32.const 64))))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $compress_one (local.get $i))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
"""


# ---------------------------------------------------------------------------
# 4. u256_mulmod (CIOS Montgomery multiplication mod secp256k1 p)
# ---------------------------------------------------------------------------


def gen_u256_mulmod_wat() -> str:
    n_bytes = struct.pack("<8I", *SECP256K1_N)
    init_a = 0x123456789ABCDEF0FEDCBA98765432100123456789ABCDEF0123456789ABCDEF
    init_b = 0x0F1E2D3C4B5A69788796A5B4C3D2E1F0A1B2C3D4E5F60718293A4B5C6D7E8F91
    a_bytes = struct.pack("<8I", *[(init_a >> (32 * i)) & 0xFFFFFFFF for i in range(8)])
    b_bytes = struct.pack("<8I", *[(init_b >> (32 * i)) & 0xFFFFFFFF for i in range(8)])
    # Memory:
    #   0..31    a[0..7]
    #   32..63   b[0..7]
    #   64..95   c[0..7]
    #   96..135  t[0..9]
    #   256..287 modulus N[0..7]
    #   320..351 init_a
    #   352..383 init_b
    return f""";; 256-bit CIOS Montgomery modular multiply (secp256k1 p, Wasm 1.0 MVP)
;; Clean-room implementation of Koc et al. (1996) CIOS algorithm.
(module
  (memory (export "memory") 1)
  (data (i32.const 256) "{_wat_escape_bytes(n_bytes)}")
  (data (i32.const 320) "{_wat_escape_bytes(a_bytes)}")
  (data (i32.const 352) "{_wat_escape_bytes(b_bytes)}")

  (func $mont_mul
    (local $i i32) (local $j i32) (local $off i32)
    (local $ai i64) (local $m i64) (local $carry i64) (local $prod i64) (local $s i64)
    (local $ge i32) (local $borrow i64) (local $diff i64)
    ;; Zero t[0..9]
    (local.set $i (i32.const 0))
    (loop $zero_t
      (i32.store (i32.add (i32.const 96) (local.get $i)) (i32.const 0))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $zero_t (i32.lt_u (local.get $i) (i32.const 40))))

    (local.set $i (i32.const 0))
    (loop $outer
      (local.set $ai (i64.extend_i32_u (i32.load (i32.shl (local.get $i) (i32.const 2)))))
      (local.set $carry (i64.const 0))
      (local.set $j (i32.const 0))
      (loop $mul_b
        (local.set $off (i32.shl (local.get $j) (i32.const 2)))
        (local.set $prod
          (i64.add
            (i64.add
              (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
              (i64.mul (local.get $ai) (i64.extend_i32_u (i32.load (i32.add (i32.const 32) (local.get $off))))))
            (local.get $carry)))
        (i32.store (i32.add (i32.const 96) (local.get $off)) (i32.wrap_i64 (local.get $prod)))
        (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $mul_b (i32.lt_u (local.get $j) (i32.const 8))))
      (local.set $s (i64.add (i64.extend_i32_u (i32.load (i32.const 128))) (local.get $carry)))
      (i32.store (i32.const 128) (i32.wrap_i64 (local.get $s)))
      (i32.store (i32.const 132) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 32))))

      ;; m = (t[0] * N0_INV) mod 2^32
      (local.set $m
        (i64.and
          (i64.mul
            (i64.extend_i32_u (i32.load (i32.const 96)))
            {_i64c(SECP256K1_N0_INV)})
          (i64.const 4294967295)))
      (local.set $prod
        (i64.add
          (i64.extend_i32_u (i32.load (i32.const 96)))
          (i64.mul (local.get $m) (i64.extend_i32_u (i32.load (i32.const 256))))))
      (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))

      (local.set $j (i32.const 1))
      (loop $red
        (local.set $off (i32.shl (local.get $j) (i32.const 2)))
        (local.set $prod
          (i64.add
            (i64.add
              (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
              (i64.mul (local.get $m) (i64.extend_i32_u (i32.load (i32.add (i32.const 256) (local.get $off))))))
            (local.get $carry)))
        (i32.store (i32.add (i32.const 92) (local.get $off)) (i32.wrap_i64 (local.get $prod)))
        (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $red (i32.lt_u (local.get $j) (i32.const 8))))
      (local.set $s (i64.add (i64.extend_i32_u (i32.load (i32.const 128))) (local.get $carry)))
      (i32.store (i32.const 124) (i32.wrap_i64 (local.get $s)))
      (i32.store
        (i32.const 128)
        (i32.add (i32.load (i32.const 132)) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 32)))))
      (i32.store (i32.const 132) (i32.const 0))

      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $i) (i32.const 8))))

    ;; Conditional subtract: ge = (t[8] != 0) || (t[0..7] >= N[0..7])
    (local.set $ge (i32.ne (i32.load (i32.const 128)) (i32.const 0)))
    (if (i32.eqz (local.get $ge))
      (then
        (local.set $ge (i32.const 1))
        (local.set $i (i32.const 7))
        (block $cmp_done
          (loop $cmp
            (local.set $off (i32.shl (local.get $i) (i32.const 2)))
            (if (i32.gt_u
                  (i32.load (i32.add (i32.const 96) (local.get $off)))
                  (i32.load (i32.add (i32.const 256) (local.get $off))))
              (then (br $cmp_done)))
            (if (i32.lt_u
                  (i32.load (i32.add (i32.const 96) (local.get $off)))
                  (i32.load (i32.add (i32.const 256) (local.get $off))))
              (then
                (local.set $ge (i32.const 0))
                (br $cmp_done)))
            (br_if $cmp_done (i32.eqz (local.get $i)))
            (local.set $i (i32.sub (local.get $i) (i32.const 1)))
            (br $cmp)))))

    (if (local.get $ge)
      (then
        (local.set $borrow (i64.const 0))
        (local.set $i (i32.const 0))
        (loop $sub
          (local.set $off (i32.shl (local.get $i) (i32.const 2)))
          (local.set $diff
            (i64.sub
              (i64.sub
                (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
                (i64.extend_i32_u (i32.load (i32.add (i32.const 256) (local.get $off)))))
              (local.get $borrow)))
          (i32.store (i32.add (i32.const 64) (local.get $off)) (i32.wrap_i64 (local.get $diff)))
          (local.set $borrow (i64.and (i64.shr_u (local.get $diff) (i64.const 63)) (i64.const 1)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $sub (i32.lt_u (local.get $i) (i32.const 8)))))
      (else
        (local.set $i (i32.const 0))
        (loop $cpy
          (local.set $off (i32.shl (local.get $i) (i32.const 2)))
          (i32.store (i32.add (i32.const 64) (local.get $off)) (i32.load (i32.add (i32.const 96) (local.get $off))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $cpy (i32.lt_u (local.get $i) (i32.const 8)))))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $k i32)
    (local.set $k (i32.const 0))
    (loop $init
      (i32.store (local.get $k) (i32.load (i32.add (i32.const 320) (local.get $k))))
      (local.set $k (i32.add (local.get $k) (i32.const 4)))
      (br_if $init (i32.lt_u (local.get $k) (i32.const 64))))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $mont_mul)
        ;; b = a; a = c
        (local.set $k (i32.const 0))
        (loop $rot
          (i32.store (i32.add (i32.const 32) (local.get $k)) (i32.load (local.get $k)))
          (i32.store (local.get $k) (i32.load (i32.add (i32.const 64) (local.get $k))))
          (local.set $k (i32.add (local.get $k) (i32.const 4)))
          (br_if $rot (i32.lt_u (local.get $k) (i32.const 32))))
        (if (i32.and (i32.load (i32.const 0)) (i32.const 1))
          (then
            (i32.store (i32.const 0) (i32.xor (i32.load (i32.const 0)) {_i32c(0x5A5A5A5A)}))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
"""


# ---------------------------------------------------------------------------
# 5. lz4_roundtrip (LZ4-style block compress + decompress + FNV-1a verify)
# ---------------------------------------------------------------------------


def gen_lz4_roundtrip_wat() -> str:
    src = lz4_make_input()
    # Memory:
    #   0..2047      src (working copy)
    #   4096..8191   comp output
    #   8192..10239  dst decompressed
    #   12288..14335 initial src template
    #   16384..32767 hash table ht[0..4095] (i32)
    return f""";; LZ4-style block compress + decompress + FNV-1a roundtrip (Wasm 1.0 MVP)
;; Clean-room implementation matching ref_algos.py bit-for-bit.
(module
  (memory (export "memory") 1)
  (data (i32.const 12288) "{_wat_escape_bytes(src)}")

  (func $load_le32 (param $addr i32) (result i32)
    (i32.or
      (i32.or
        (i32.load8_u (local.get $addr))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 1))) (i32.const 8)))
      (i32.or
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 2))) (i32.const 16))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 3))) (i32.const 24)))))

  (func $compress (result i32)
    (local $i i32) (local $pos i32) (local $anchor i32) (local $op i32)
    (local $h i32) (local $ref i32) (local $lit_len i32) (local $mp i32) (local $rp i32)
    (local $ml_code i32) (local $tok_lit i32) (local $tok_ml i32) (local $rem i32) (local $off i32)
    ;; Initialize hash table to -1
    (local.set $i (i32.const 0))
    (loop $clr
      (i32.store (i32.add (i32.const 16384) (local.get $i)) (i32.const -1))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $clr (i32.lt_u (local.get $i) (i32.const 16384))))

    (local.set $pos (i32.const 0))
    (local.set $anchor (i32.const 0))
    (local.set $op (i32.const 4096))
    (block $main_done
      (loop $main
        (br_if $main_done (i32.ge_u (local.get $pos) (i32.const {LZ4_SRC_LEN - 12})))
        (local.set $h
          (i32.shr_u
            (i32.mul (call $load_le32 (local.get $pos)) {_i32c(2654435761)})
            (i32.const 20)))
        (local.set $ref (i32.load (i32.add (i32.const 16384) (i32.shl (local.get $h) (i32.const 2)))))
        (i32.store (i32.add (i32.const 16384) (i32.shl (local.get $h) (i32.const 2))) (local.get $pos))
        (if (i32.and
              (i32.ge_s (local.get $ref) (i32.const 0))
              (i32.le_s (i32.sub (local.get $pos) (local.get $ref)) (i32.const 65535)))
          (then
            (if (i32.eq (call $load_le32 (local.get $ref)) (call $load_le32 (local.get $pos)))
              (then
            (local.set $lit_len (i32.sub (local.get $pos) (local.get $anchor)))
            (local.set $mp (i32.add (local.get $pos) (i32.const 4)))
            (local.set $rp (i32.add (local.get $ref) (i32.const 4)))
            (block $ext_done
              (loop $ext
                (br_if $ext_done (i32.ge_u (local.get $mp) (i32.const {LZ4_SRC_LEN - 5})))
                (br_if $ext_done (i32.ne (i32.load8_u (local.get $rp)) (i32.load8_u (local.get $mp))))
                (local.set $mp (i32.add (local.get $mp) (i32.const 1)))
                (local.set $rp (i32.add (local.get $rp) (i32.const 1)))
                (br $ext)))
            (local.set $ml_code (i32.sub (i32.sub (local.get $mp) (local.get $pos)) (i32.const 4)))
            (local.set $tok_lit
              (select (local.get $lit_len) (i32.const 15) (i32.lt_u (local.get $lit_len) (i32.const 15))))
            (local.set $tok_ml
              (select (local.get $ml_code) (i32.const 15) (i32.lt_u (local.get $ml_code) (i32.const 15))))
            (i32.store8 (local.get $op) (i32.or (i32.shl (local.get $tok_lit) (i32.const 4)) (local.get $tok_ml)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (if (i32.ge_u (local.get $lit_len) (i32.const 15))
              (then
                (local.set $rem (i32.sub (local.get $lit_len) (i32.const 15)))
                (block $ll_done
                  (loop $ll
                    (br_if $ll_done (i32.lt_u (local.get $rem) (i32.const 255)))
                    (i32.store8 (local.get $op) (i32.const 255))
                    (local.set $op (i32.add (local.get $op) (i32.const 1)))
                    (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
                    (br $ll)))
                (i32.store8 (local.get $op) (local.get $rem))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))))
            (local.set $i (local.get $anchor))
            (block $cp_done
              (loop $cp
                (br_if $cp_done (i32.ge_u (local.get $i) (local.get $pos)))
                (i32.store8 (local.get $op) (i32.load8_u (local.get $i)))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $cp)))
            (local.set $off (i32.sub (local.get $pos) (local.get $ref)))
            (i32.store8 (local.get $op) (local.get $off))
            (i32.store8 (i32.add (local.get $op) (i32.const 1)) (i32.shr_u (local.get $off) (i32.const 8)))
            (local.set $op (i32.add (local.get $op) (i32.const 2)))
            (if (i32.ge_u (local.get $ml_code) (i32.const 15))
              (then
                (local.set $rem (i32.sub (local.get $ml_code) (i32.const 15)))
                (block $ml_done
                  (loop $ml
                    (br_if $ml_done (i32.lt_u (local.get $rem) (i32.const 255)))
                    (i32.store8 (local.get $op) (i32.const 255))
                    (local.set $op (i32.add (local.get $op) (i32.const 1)))
                    (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
                    (br $ml)))
                (i32.store8 (local.get $op) (local.get $rem))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))))
            (local.set $pos (local.get $mp))
            (local.set $anchor (local.get $pos)))
              (else
                (local.set $pos (i32.add (local.get $pos) (i32.const 1))))))
          (else
            (local.set $pos (i32.add (local.get $pos) (i32.const 1)))))
        (br $main)))

    ;; Trailing literals
    (local.set $lit_len (i32.sub (i32.const {LZ4_SRC_LEN}) (local.get $anchor)))
    (local.set $tok_lit
      (select (local.get $lit_len) (i32.const 15) (i32.lt_u (local.get $lit_len) (i32.const 15))))
    (i32.store8 (local.get $op) (i32.shl (local.get $tok_lit) (i32.const 4)))
    (local.set $op (i32.add (local.get $op) (i32.const 1)))
    (if (i32.ge_u (local.get $lit_len) (i32.const 15))
      (then
        (local.set $rem (i32.sub (local.get $lit_len) (i32.const 15)))
        (block $tl_done
          (loop $tl
            (br_if $tl_done (i32.lt_u (local.get $rem) (i32.const 255)))
            (i32.store8 (local.get $op) (i32.const 255))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
            (br $tl)))
        (i32.store8 (local.get $op) (local.get $rem))
        (local.set $op (i32.add (local.get $op) (i32.const 1)))))
    (local.set $i (local.get $anchor))
    (block $tc_done
      (loop $tc
        (br_if $tc_done (i32.ge_u (local.get $i) (i32.const {LZ4_SRC_LEN})))
        (i32.store8 (local.get $op) (i32.load8_u (local.get $i)))
        (local.set $op (i32.add (local.get $op) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $tc)))
    (i32.sub (local.get $op) (i32.const 4096)))

  (func $decompress (param $clen i32)
    (local $ip i32) (local $iend i32) (local $op i32) (local $tok i32)
    (local $lit_len i32) (local $b i32) (local $off i32) (local $ml i32) (local $mp i32)
    (local.set $ip (i32.const 4096))
    (local.set $iend (i32.add (i32.const 4096) (local.get $clen)))
    (local.set $op (i32.const 8192))
    (block $done
      (loop $dec
        (br_if $done (i32.ge_u (local.get $ip) (local.get $iend)))
        (local.set $tok (i32.load8_u (local.get $ip)))
        (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
        (local.set $lit_len (i32.shr_u (local.get $tok) (i32.const 4)))
        (if (i32.eq (local.get $lit_len) (i32.const 15))
          (then
            (block $ll_done
              (loop $ll
                (local.set $b (i32.load8_u (local.get $ip)))
                (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
                (local.set $lit_len (i32.add (local.get $lit_len) (local.get $b)))
                (br_if $ll_done (i32.ne (local.get $b) (i32.const 255)))
                (br $ll)))))
        (block $cl_done
          (loop $cl
            (br_if $cl_done (i32.eqz (local.get $lit_len)))
            (i32.store8 (local.get $op) (i32.load8_u (local.get $ip)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
            (local.set $lit_len (i32.sub (local.get $lit_len) (i32.const 1)))
            (br $cl)))
        (br_if $done (i32.ge_u (local.get $ip) (local.get $iend)))
        (local.set $off
          (i32.or
            (i32.load8_u (local.get $ip))
            (i32.shl (i32.load8_u (i32.add (local.get $ip) (i32.const 1))) (i32.const 8))))
        (local.set $ip (i32.add (local.get $ip) (i32.const 2)))
        (local.set $ml (i32.add (i32.and (local.get $tok) (i32.const 15)) (i32.const 4)))
        (if (i32.eq (i32.and (local.get $tok) (i32.const 15)) (i32.const 15))
          (then
            (block $ml_done
              (loop $ml_loop
                (local.set $b (i32.load8_u (local.get $ip)))
                (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
                (local.set $ml (i32.add (local.get $ml) (local.get $b)))
                (br_if $ml_done (i32.ne (local.get $b) (i32.const 255)))
                (br $ml_loop)))))
        (local.set $mp (i32.sub (local.get $op) (local.get $off)))
        (block $cm_done
          (loop $cm
            (br_if $cm_done (i32.eqz (local.get $ml)))
            (i32.store8 (local.get $op) (i32.load8_u (local.get $mp)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $mp (i32.add (local.get $mp) (i32.const 1)))
            (local.set $ml (i32.sub (local.get $ml) (i32.const 1)))
            (br $cm)))
        (br $dec))))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $clen i32) (local $mismatch i32)
    (local $h i64) (local $acc i64)
    ;; Copy template src
    (local.set $i (i32.const 0))
    (loop $init
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 12288) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init (i32.lt_u (local.get $i) (i32.const {LZ4_SRC_LEN}))))
    (local.set $acc {_i64c(FNV1A_OFFSET)})
    (local.set $it (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (i32.store8 (i32.const 0) (i32.and (i32.add (i32.const 98) (local.get $it)) (i32.const 127)))
        (local.set $clen (call $compress))
        (call $decompress (local.get $clen))
        (local.set $mismatch (i32.const 0))
        (local.set $h {_i64c(FNV1A_OFFSET)})
        (local.set $i (i32.const 0))
        (loop $verify
          (if (i32.ne
                (i32.load8_u (i32.add (i32.const 8192) (local.get $i)))
                (i32.load8_u (local.get $i)))
            (then (local.set $mismatch (i32.const 1))))
          (local.set $h
            (i64.mul
              (i64.xor (local.get $h) (i64.extend_i32_u (i32.load8_u (i32.add (i32.const 8192) (local.get $i)))))
              {_i64c(FNV1A_PRIME)}))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $verify (i32.lt_u (local.get $i) (i32.const {LZ4_SRC_LEN}))))
        (local.set $acc
          (i64.mul
            (i64.xor
              (i64.xor (local.get $acc) (local.get $h))
              (i64.or
                (i64.shl (i64.extend_i32_u (local.get $clen)) (i64.const 32))
                (i64.extend_i32_u (local.get $mismatch))))
            {_i64c(FNV1A_PRIME)}))
        (local.set $it (i32.add (local.get $it) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $it) (local.get $iters)))))
    (local.get $acc))
)
"""


# ---------------------------------------------------------------------------
# 6. json_scanner (RFC 8259 structural br_table FSM)
# ---------------------------------------------------------------------------


def gen_json_scanner_wat() -> str:
    doc = make_json_document()
    cls_table = bytes(json_byte_class(b) for b in range(256))
    # Memory:
    #   0..len-1     JSON document
    #   2048..2303   byte class lookup table[0..255]
    #   4096..5119   bracket stack (u32)
    return f""";; Structural JSON tokenizer/validator with br_table FSM (RFC 8259, Wasm 1.0 MVP)
;; Clean-room implementation matching ref_algos.py bit-for-bit.
(module
  (memory (export "memory") 1)
  (data (i32.const 0) "{_wat_escape_bytes(doc)}")
  (data (i32.const 2048) "{_wat_escape_bytes(cls_table)}")

  (func $scan_once (result i64)
    (local $pos i32) (local $b i32) (local $cls i32) (local $state i32)
    (local $sp i32) (local $tokens i32) (local $max_depth i32) (local $valid i32)
    (local $h i64) (local $top i32)
    (local.set $pos (i32.const 0))
    (local.set $state (i32.const 0))
    (local.set $sp (i32.const 0))
    (local.set $tokens (i32.const 0))
    (local.set $max_depth (i32.const 0))
    (local.set $valid (i32.const 1))
    (local.set $h {_i64c(FNV1A_OFFSET)})

    (block $done
      (loop $scan
        (br_if $done (i32.ge_u (local.get $pos) (i32.const {len(doc)})))
        (local.set $b (i32.load8_u (local.get $pos)))
        (local.set $cls (i32.load8_u (i32.add (i32.const 2048) (local.get $b))))
        (local.set $pos (i32.add (local.get $pos) (i32.const 1)))

        (block $next_byte
          (block $st_ident
            (block $st_num
              (block $st_esc
                (block $st_str
                  (block $st_norm
                    (br_table $st_norm $st_str $st_esc $st_num $st_ident $st_norm (local.get $state)))
                  ;; State 0: NORMAL
                  (block $n_bad
                    (block $n_ident
                      (block $n_num
                        (block $n_quote
                          (block $n_punct
                            (block $n_rbrack
                              (block $n_lbrack
                                (block $n_rbrace
                                  (block $n_lbrace
                                    (br_table
                                      $next_byte $n_lbrace $n_rbrace $n_lbrack $n_rbrack
                                      $n_punct $n_punct $n_quote $n_bad $n_num
                                      $n_num $n_ident $n_ident $n_ident $n_bad $n_bad
                                      $n_bad (local.get $cls)))
                                  ;; '{{'
                                  (i32.store (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2))) (i32.const 1))
                                  (local.set $sp (i32.add (local.get $sp) (i32.const 1)))
                                  (if (i32.gt_u (local.get $sp) (local.get $max_depth))
                                    (then (local.set $max_depth (local.get $sp))))
                                  (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                                  (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 1)) {_i64c(FNV1A_PRIME)}))
                                  (br $next_byte))
                                ;; '}}'
                                (if (i32.eqz (local.get $sp))
                                  (then (local.set $valid (i32.const 0)))
                                  (else
                                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                                    (local.set $top (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))))
                                    (if (i32.ne (local.get $top) (i32.const 1))
                                      (then (local.set $valid (i32.const 0))))))
                                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) {_i64c(FNV1A_PRIME)}))
                                (br $next_byte))
                              ;; '['
                              (i32.store (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2))) (i32.const 2))
                              (local.set $sp (i32.add (local.get $sp) (i32.const 1)))
                              (if (i32.gt_u (local.get $sp) (local.get $max_depth))
                                (then (local.set $max_depth (local.get $sp))))
                              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 3)) {_i64c(FNV1A_PRIME)}))
                              (br $next_byte))
                            ;; ']'
                            (if (i32.eqz (local.get $sp))
                              (then (local.set $valid (i32.const 0)))
                              (else
                                (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                                (local.set $top (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))))
                                (if (i32.ne (local.get $top) (i32.const 2))
                                  (then (local.set $valid (i32.const 0))))))
                            (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                            (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) {_i64c(FNV1A_PRIME)}))
                            (br $next_byte))
                          ;; ':' or ','
                          (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                          (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) {_i64c(FNV1A_PRIME)}))
                          (br $next_byte))
                        ;; '"'
                        (local.set $state (i32.const 1))
                        (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                        (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 7)) {_i64c(FNV1A_PRIME)}))
                        (br $next_byte))
                      ;; number start
                      (local.set $state (i32.const 3))
                      (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                      (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 10)) {_i64c(FNV1A_PRIME)}))
                      (br $next_byte))
                    ;; ident start (t/f/n)
                    (local.set $state (i32.const 4))
                    (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                    (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) {_i64c(FNV1A_PRIME)}))
                    (br $next_byte))
                  (local.set $valid (i32.const 0))
                  (br $next_byte))

                ;; State 1: IN_STRING
                (if (i32.eq (local.get $cls) (i32.const 8))
                  (then (local.set $state (i32.const 2)))
                  (else
                    (if (i32.eq (local.get $cls) (i32.const 7))
                      (then
                        (local.set $state (i32.const 0))
                        (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 83)) {_i64c(FNV1A_PRIME)}))))))
                (br $next_byte))

              ;; State 2: ESCAPE
              (local.set $state (i32.const 1))
              (br $next_byte))

            ;; State 3: IN_NUMBER
            (if (i32.or
                  (i32.or (i32.eq (local.get $cls) (i32.const 10)) (i32.eq (local.get $cls) (i32.const 15)))
                  (i32.eq (local.get $cls) (i32.const 9)))
              (then (br $next_byte)))
            (local.set $state (i32.const 0))
            (br_if $next_byte (i32.eqz (local.get $cls)))
            (if (i32.eq (local.get $cls) (i32.const 2))
              (then
                (if (i32.eqz (local.get $sp))
                  (then (local.set $valid (i32.const 0)))
                  (else
                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                    (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 1))
                      (then (local.set $valid (i32.const 0))))))
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) {_i64c(FNV1A_PRIME)}))
                (br $next_byte)))
            (if (i32.eq (local.get $cls) (i32.const 4))
              (then
                (if (i32.eqz (local.get $sp))
                  (then (local.set $valid (i32.const 0)))
                  (else
                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                    (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 2))
                      (then (local.set $valid (i32.const 0))))))
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) {_i64c(FNV1A_PRIME)}))
                (br $next_byte)))
            (if (i32.or (i32.eq (local.get $cls) (i32.const 5)) (i32.eq (local.get $cls) (i32.const 6)))
              (then
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) {_i64c(FNV1A_PRIME)}))
                (br $next_byte)))
            (local.set $valid (i32.const 0))
            (br $next_byte))

          ;; State 4: IN_IDENT
          (if (i32.ge_u (local.get $cls) (i32.const 11))
            (then (br $next_byte)))
          (local.set $state (i32.const 0))
          (br_if $next_byte (i32.eqz (local.get $cls)))
          (if (i32.eq (local.get $cls) (i32.const 2))
            (then
              (if (i32.eqz (local.get $sp))
                (then (local.set $valid (i32.const 0)))
                (else
                  (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                  (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 1))
                    (then (local.set $valid (i32.const 0))))))
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) {_i64c(FNV1A_PRIME)}))
              (br $next_byte)))
          (if (i32.eq (local.get $cls) (i32.const 4))
            (then
              (if (i32.eqz (local.get $sp))
                (then (local.set $valid (i32.const 0)))
                (else
                  (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                  (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 2))
                    (then (local.set $valid (i32.const 0))))))
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) {_i64c(FNV1A_PRIME)}))
              (br $next_byte)))
          (if (i32.or (i32.eq (local.get $cls) (i32.const 5)) (i32.eq (local.get $cls) (i32.const 6)))
            (then
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) {_i64c(FNV1A_PRIME)}))
              (br $next_byte)))
          (local.set $valid (i32.const 0)))
        (br $scan)))

    (if (i32.or (i32.ne (local.get $sp) (i32.const 0)) (i32.ne (local.get $state) (i32.const 0)))
      (then (local.set $valid (i32.const 0))))
    (i64.xor
      (local.get $h)
      (i64.or
        (i64.or
          (i64.shl (i64.extend_i32_u (local.get $valid)) (i64.const 48))
          (i64.shl (i64.extend_i32_u (local.get $tokens)) (i64.const 16)))
        (i64.extend_i32_u (local.get $max_depth)))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $acc i64)
    (local.set $acc (i64.const 0))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (local.set $acc
          (i64.mul (i64.xor (local.get $acc) (call $scan_once)) {_i64c(FNV1A_PRIME)}))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (local.get $acc))
)
"""


# ---------------------------------------------------------------------------
# 7. coremark_mix (CoreMark-inspired synthetic mix, NOT official CoreMark)
# ---------------------------------------------------------------------------


def gen_coremark_mix_wat() -> str:
    stream = bytearray()
    for i in range(64):
        ch = (ord("0") + (i % 10)) if (i % 4 != 3) else ord(",")
        stream.append(ch)
    stream[5] = ord("-")
    stream[11] = ord(".")
    stream[19] = ord("e")
    # Memory:
    #   0..255     keys[0..63] (i32)
    #   256..511   nxt[0..63]  (i32)
    #   1024..2047 mat_a[0..255] (i32)
    #   2048..3071 mat_b[0..255] (i32)
    #   4096..4159 stream[0..63] (u8)
    return f""";; CoreMark-inspired synthetic mix (linked-list sort + 16x16 matmul + CRC16 FSM)
;; Clean-room Wasm 1.0 MVP module. NOT official EEMBC CoreMark.
(module
  (memory (export "memory") 1)
  (data (i32.const 4096) "{_wat_escape_bytes(bytes(stream))}")

  (func $crc16_byte (param $b i32) (param $crc i32) (result i32)
    (local $i i32)
    (local.set $crc (i32.xor (local.get $crc) (i32.shl (i32.and (local.get $b) (i32.const 255)) (i32.const 8))))
    (local.set $i (i32.const 0))
    (loop $bit
      (if (i32.and (local.get $crc) (i32.const 32768))
        (then (local.set $crc (i32.xor (i32.shl (local.get $crc) (i32.const 1)) (i32.const 4129))))
        (else (local.set $crc (i32.shl (local.get $crc) (i32.const 1)))))
      (local.set $crc (i32.and (local.get $crc) (i32.const 65535)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $bit (i32.lt_u (local.get $i) (i32.const 8))))
    (local.get $crc))

  (func $crc16_u16 (param $val i32) (param $crc i32) (result i32)
    (call $crc16_byte
      (i32.shr_u (local.get $val) (i32.const 8))
      (call $crc16_byte (local.get $val) (local.get $crc))))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $r i32) (local $c i32) (local $k i32)
    (local $head i32) (local $cur i32) (local $nxt_idx i32) (local $key i32)
    (local $crc i32) (local $list_crc i32) (local $mat_sum i32) (local $acc i32)
    (local $state i32) (local $tokens i32) (local $b i32) (local $last_it i32)

    (local.set $crc (i32.const 65535))
    (local.set $last_it (i32.const 0))
    (local.set $it (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        ;; Part A: array-backed singly linked list insertion sort (64 nodes)
        (local.set $head (i32.const -1))
        (local.set $i (i32.const 0))
        (loop $sort
          (local.set $key
            (i32.and
              (i32.add (i32.add (i32.mul (local.get $i) (i32.const 29)) (i32.mul (local.get $it) (i32.const 7))) (i32.const 13))
              (i32.const 255)))
          (i32.store (i32.shl (local.get $i) (i32.const 2)) (local.get $key))
          (i32.store (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2))) (i32.const -1))
          (if (i32.eq (local.get $head) (i32.const -1))
            (then (local.set $b (i32.const 1)))
            (else (local.set $b (i32.lt_s (local.get $key) (i32.load (i32.shl (local.get $head) (i32.const 2)))))))
          (if (local.get $b)
            (then
              (i32.store (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2))) (local.get $head))
              (local.set $head (local.get $i)))
            (else
              (local.set $cur (local.get $head))
              (block $ins_done
                (loop $ins
                  (local.set $nxt_idx (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
                  (br_if $ins_done (i32.eq (local.get $nxt_idx) (i32.const -1)))
                  (br_if $ins_done (i32.gt_s (i32.load (i32.shl (local.get $nxt_idx) (i32.const 2))) (local.get $key)))
                  (local.set $cur (local.get $nxt_idx))
                  (br $ins)))
              (i32.store
                (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2)))
                (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
              (i32.store (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2))) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $sort (i32.lt_u (local.get $i) (i32.const 64))))

        (local.set $list_crc (local.get $crc))
        (local.set $cur (local.get $head))
        (block $walk_done
          (loop $walk
            (br_if $walk_done (i32.eq (local.get $cur) (i32.const -1)))
            (local.set $list_crc
              (call $crc16_u16 (i32.load (i32.shl (local.get $cur) (i32.const 2))) (local.get $list_crc)))
            (local.set $cur (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
            (br $walk)))

        ;; Part B: 16x16 integer matrix multiply-accumulate
        (local.set $r (i32.const 0))
        (loop $init_m
          (local.set $c (i32.const 0))
          (loop $init_mc
            (local.set $k (i32.shl (i32.add (i32.shl (local.get $r) (i32.const 4)) (local.get $c)) (i32.const 2)))
            (i32.store
              (i32.add (i32.const 1024) (local.get $k))
              (i32.sub
                (i32.and (i32.add (i32.add (i32.mul (local.get $r) (i32.const 17)) (i32.mul (local.get $c) (i32.const 31))) (local.get $it)) (i32.const 127))
                (i32.const 64)))
            (i32.store
              (i32.add (i32.const 2048) (local.get $k))
              (i32.sub
                (i32.and (i32.add (i32.add (i32.mul (local.get $r) (i32.const 13)) (i32.mul (local.get $c) (i32.const 19))) (i32.const 5)) (i32.const 127))
                (i32.const 64)))
            (local.set $c (i32.add (local.get $c) (i32.const 1)))
            (br_if $init_mc (i32.lt_u (local.get $c) (i32.const 16))))
          (local.set $r (i32.add (local.get $r) (i32.const 1)))
          (br_if $init_m (i32.lt_u (local.get $r) (i32.const 16))))

        (local.set $mat_sum (i32.const 0))
        (local.set $r (i32.const 0))
        (loop $mm_r
          (local.set $c (i32.const 0))
          (loop $mm_c
            (local.set $acc (i32.const 0))
            (local.set $k (i32.const 0))
            (loop $mm_k
              (local.set $acc
                (i32.add
                  (local.get $acc)
                  (i32.mul
                    (i32.load (i32.add (i32.const 1024) (i32.shl (i32.add (i32.shl (local.get $r) (i32.const 4)) (local.get $k)) (i32.const 2))))
                    (i32.load (i32.add (i32.const 2048) (i32.shl (i32.add (i32.shl (local.get $k) (i32.const 4)) (local.get $c)) (i32.const 2)))))))
              (local.set $k (i32.add (local.get $k) (i32.const 1)))
              (br_if $mm_k (i32.lt_u (local.get $k) (i32.const 16))))
            (local.set $mat_sum (i32.add (local.get $mat_sum) (local.get $acc)))
            (local.set $c (i32.add (local.get $c) (i32.const 1)))
            (br_if $mm_c (i32.lt_u (local.get $c) (i32.const 16))))
          (local.set $r (i32.add (local.get $r) (i32.const 1)))
          (br_if $mm_r (i32.lt_u (local.get $r) (i32.const 16))))

        ;; Part C: br_table numeric token FSM
        (local.set $state (i32.const 0))
        (local.set $tokens (i32.const 0))
        (local.set $i (i32.const 0))
        (loop $fsm
          (local.set $b (i32.load8_u (i32.add (i32.const 4096) (local.get $i))))
          (if (i32.and (i32.ge_u (local.get $b) (i32.const 48)) (i32.le_u (local.get $b) (i32.const 57)))
            (then
              (block $dig_done
                (block $s_exp
                  (block $s_frac
                    (block $s_int
                      (block $s_start
                        (br_table $s_start $s_int $s_frac $s_exp $s_exp (local.get $state)))
                      (local.set $state (i32.const 1))
                      (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                      (br $dig_done))
                    (br $dig_done))
                  (br $dig_done))
                (local.set $state (i32.const 3))))
            (else
              (if (i32.eq (local.get $b) (i32.const 45))
                (then
                  (local.set $state (select (i32.const 1) (i32.const 3) (i32.eqz (local.get $state))))
                  (local.set $tokens (i32.add (local.get $tokens) (i32.const 1))))
                (else
                  (if (i32.eq (local.get $b) (i32.const 46))
                    (then (local.set $state (i32.const 2)))
                    (else
                      (if (i32.eq (local.get $b) (i32.const 101))
                        (then (local.set $state (i32.const 3)))
                        (else (local.set $state (i32.const 0))))))))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $fsm (i32.lt_u (local.get $i) (i32.const 64))))

        (local.set $crc
          (i32.and
            (i32.xor
              (i32.xor (local.get $list_crc) (i32.and (local.get $mat_sum) (i32.const 65535)))
              (i32.and (local.get $tokens) (i32.const 65535)))
            (i32.const 65535)))
        (local.set $crc (call $crc16_u16 (local.get $crc) (i32.and (local.get $it) (i32.const 65535))))
        (local.set $last_it (local.get $it))
        (local.set $it (i32.add (local.get $it) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $it) (local.get $iters)))))

    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $crc)) (i64.const 32))
      (i64.extend_i32_u
        (i32.xor (local.get $last_it) (i32.mul (local.get $crc) {_i32c(0x9E3779B1)})))))
)
"""


# ---------------------------------------------------------------------------
# 8. chacha20_stream (RFC 8439 §2.1-2.4, strict Wasm 1.0 MVP)
# ---------------------------------------------------------------------------


def _chacha_qr_wat(a: int, b: int, c: int, d: int) -> str:
    xa, xb, xc, xd = f"$x{a}", f"$x{b}", f"$x{c}", f"$x{d}"
    return (
        f"        (local.set {xa} (i32.add (local.get {xa}) (local.get {xb})))\n"
        f"        (local.set {xd} (i32.rotl (i32.xor (local.get {xd}) (local.get {xa})) (i32.const 16)))\n"
        f"        (local.set {xc} (i32.add (local.get {xc}) (local.get {xd})))\n"
        f"        (local.set {xb} (i32.rotl (i32.xor (local.get {xb}) (local.get {xc})) (i32.const 12)))\n"
        f"        (local.set {xa} (i32.add (local.get {xa}) (local.get {xb})))\n"
        f"        (local.set {xd} (i32.rotl (i32.xor (local.get {xd}) (local.get {xa})) (i32.const 8)))\n"
        f"        (local.set {xc} (i32.add (local.get {xc}) (local.get {xd})))\n"
        f"        (local.set {xb} (i32.rotl (i32.xor (local.get {xb}) (local.get {xc})) (i32.const 7)))"
    )


def gen_chacha20_stream_wat() -> str:
    # Memory map:
    #   128..191  keystream output block out[0..15] (u32 LE)
    #   256..287  working key[0..7] (u32 LE)
    #   288..299  working nonce[0..2] (u32 LE)
    #   512..575  working buffer buf[0..15] (u32 LE)
    #   768..799  initial key (data)
    #   800..811  initial nonce (data)
    #   832..895  initial buf (data)
    qr_body = "\n".join(
        [
            _chacha_qr_wat(0, 4, 8, 12),
            _chacha_qr_wat(1, 5, 9, 13),
            _chacha_qr_wat(2, 6, 10, 14),
            _chacha_qr_wat(3, 7, 11, 15),
            _chacha_qr_wat(0, 5, 10, 15),
            _chacha_qr_wat(1, 6, 11, 12),
            _chacha_qr_wat(2, 7, 8, 13),
            _chacha_qr_wat(3, 4, 9, 14),
        ]
    )
    add_store_lines: List[str] = []
    for i in range(4):
        add_store_lines.append(
            f"    (i32.store (i32.const {128 + i * 4}) (i32.add (local.get $x{i}) {_i32c(CHACHA20_SIGMA[i])}))"
        )
    for i in range(8):
        add_store_lines.append(
            f"    (i32.store (i32.const {128 + (4 + i) * 4}) (i32.add (local.get $x{4 + i}) (i32.load (i32.const {256 + i * 4}))))"
        )
    add_store_lines.append(
        "    (i32.store (i32.const 176) (i32.add (local.get $x12) (local.get $counter)))"
    )
    for i in range(3):
        add_store_lines.append(
            f"    (i32.store (i32.const {128 + (13 + i) * 4}) (i32.add (local.get $x{13 + i}) (i32.load (i32.const {288 + i * 4}))))"
        )
    add_store = "\n".join(add_store_lines)

    return f""";; ChaCha20 quarter-round stream cipher (RFC 8439 §2.1-2.4, Wasm 1.0 MVP)
;; Clean-room implementation; sigma constant derived from b"expand 32-byte k".
(module
  (memory (export "memory") 1)
  (data (i32.const 768) "{_wat_escape_bytes(CHACHA20_INIT_KEY)}")
  (data (i32.const 800) "{_wat_escape_bytes(CHACHA20_INIT_NONCE)}")
  (data (i32.const 832) "{_wat_escape_bytes(CHACHA20_INIT_BUF)}")

  (func $chacha20_block (param $counter i32)
    (local $x0 i32) (local $x1 i32) (local $x2 i32) (local $x3 i32)
    (local $x4 i32) (local $x5 i32) (local $x6 i32) (local $x7 i32)
    (local $x8 i32) (local $x9 i32) (local $x10 i32) (local $x11 i32)
    (local $x12 i32) (local $x13 i32) (local $x14 i32) (local $x15 i32)
    (local $r i32)

    (local.set $x0 {_i32c(CHACHA20_SIGMA[0])})
    (local.set $x1 {_i32c(CHACHA20_SIGMA[1])})
    (local.set $x2 {_i32c(CHACHA20_SIGMA[2])})
    (local.set $x3 {_i32c(CHACHA20_SIGMA[3])})
    (local.set $x4 (i32.load (i32.const 256)))
    (local.set $x5 (i32.load (i32.const 260)))
    (local.set $x6 (i32.load (i32.const 264)))
    (local.set $x7 (i32.load (i32.const 268)))
    (local.set $x8 (i32.load (i32.const 272)))
    (local.set $x9 (i32.load (i32.const 276)))
    (local.set $x10 (i32.load (i32.const 280)))
    (local.set $x11 (i32.load (i32.const 284)))
    (local.set $x12 (local.get $counter))
    (local.set $x13 (i32.load (i32.const 288)))
    (local.set $x14 (i32.load (i32.const 292)))
    (local.set $x15 (i32.load (i32.const 296)))

    (local.set $r (i32.const 0))
    (loop $rounds
{qr_body}
      (local.set $r (i32.add (local.get $r) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $r) (i32.const 10))))

{add_store})

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $j i32) (local $off i32)
    (local $kaddr i32) (local $baddr i32) (local $h i64)

    ;; Initialize working key (32 B), nonce (12 B), and buffer (64 B).
    (local.set $j (i32.const 0))
    (loop $init_k
      (i32.store (i32.add (i32.const 256) (local.get $j)) (i32.load (i32.add (i32.const 768) (local.get $j))))
      (local.set $j (i32.add (local.get $j) (i32.const 4)))
      (br_if $init_k (i32.lt_u (local.get $j) (i32.const 32))))
    (local.set $j (i32.const 0))
    (loop $init_n
      (i32.store (i32.add (i32.const 288) (local.get $j)) (i32.load (i32.add (i32.const 800) (local.get $j))))
      (local.set $j (i32.add (local.get $j) (i32.const 4)))
      (br_if $init_n (i32.lt_u (local.get $j) (i32.const 12))))
    (local.set $j (i32.const 0))
    (loop $init_b
      (i32.store (i32.add (i32.const 512) (local.get $j)) (i32.load (i32.add (i32.const 832) (local.get $j))))
      (local.set $j (i32.add (local.get $j) (i32.const 4)))
      (br_if $init_b (i32.lt_u (local.get $j) (i32.const 64))))

    (if (i32.gt_s (local.get $iters) (i32.const 0))
      (then
        (local.set $it (i32.const 0))
        (loop $iter
          (call $chacha20_block (i32.add (local.get $it) (i32.const 1)))
          (local.set $j (i32.const 0))
          (loop $xor_buf
            (local.set $off (i32.shl (local.get $j) (i32.const 2)))
            (i32.store
              (i32.add (i32.const 512) (local.get $off))
              (i32.xor
                (i32.load (i32.add (i32.const 512) (local.get $off)))
                (i32.load (i32.add (i32.const 128) (local.get $off)))))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br_if $xor_buf (i32.lt_u (local.get $j) (i32.const 16))))
          (local.set $kaddr (i32.add (i32.const 256) (i32.shl (i32.and (local.get $it) (i32.const 7)) (i32.const 2))))
          (local.set $baddr (i32.add (i32.const 512) (i32.shl (i32.and (local.get $it) (i32.const 15)) (i32.const 2))))
          (i32.store (local.get $kaddr) (i32.xor (i32.load (local.get $kaddr)) (i32.load (local.get $baddr))))
          (local.set $it (i32.add (local.get $it) (i32.const 1)))
          (br_if $iter (i32.lt_s (local.get $it) (local.get $iters))))))

    ;; FNV-1a 64-bit digest over working buffer bytes 512..575.
    (local.set $h {_i64c(FNV1A_OFFSET)})
    (local.set $j (i32.const 0))
    (loop $hash
      (local.set $h
        (i64.mul
          (i64.xor (local.get $h) (i64.extend_i32_u (i32.load8_u (i32.add (i32.const 512) (local.get $j)))))
          {_i64c(FNV1A_PRIME)}))
      (local.set $j (i32.add (local.get $j) (i32.const 1)))
      (br_if $hash (i32.lt_u (local.get $j) (i32.const 64))))
    (local.get $h))
)
"""


# ---------------------------------------------------------------------------
# 9. fe25519_arith (RFC 7748 §5 / RFC 8032 §5.1, GF(2^255 - 19) 5x51-bit, MVP)
# ---------------------------------------------------------------------------


def _fe_mul51_add_wat(acc_lo: str, acc_hi: str, a_expr: str, b_expr: str) -> str:
    return f"""    (local.set $ma {a_expr})
    (local.set $mb {b_expr})
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get {acc_lo}) (local.get $plo)))
    (local.set {acc_hi}
      (i64.add
        (i64.add (local.get {acc_hi}) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get {acc_lo})))))
    (local.set {acc_lo} (local.get $nlo))"""


def gen_fe25519_arith_wat() -> str:
    init_a = _fe25519_from_int(FE25519_INIT_A)
    init_b = _fe25519_from_int(FE25519_INIT_B)
    a_bytes = struct.pack("<5Q", *init_a)
    b_bytes = struct.pack("<5Q", *init_b)
    two_p0 = 2 * (FE25519_MASK51 - 18)
    two_pn = 2 * FE25519_MASK51

    # Memory map:
    #   0..39    x[0..4] (i64 LE)
    #   40..79   y[0..4]
    #   80..119  t[0..4]
    #   120..159 s[0..4]
    #   160..199 small scalar fe[0..4]
    #   256..295 initial x (data)
    #   296..335 initial y (data)
    groups = [
        (("$a0l", "$b0l"), ("$a1l", "$b4_19"), ("$a2l", "$b3_19"), ("$a3l", "$b2_19"), ("$a4l", "$b1_19")),
        (("$a0l", "$b1l"), ("$a1l", "$b0l"), ("$a2l", "$b4_19"), ("$a3l", "$b3_19"), ("$a4l", "$b2_19")),
        (("$a0l", "$b2l"), ("$a1l", "$b1l"), ("$a2l", "$b0l"), ("$a3l", "$b4_19"), ("$a4l", "$b3_19")),
        (("$a0l", "$b3l"), ("$a1l", "$b2l"), ("$a2l", "$b1l"), ("$a3l", "$b0l"), ("$a4l", "$b4_19")),
        (("$a0l", "$b4l"), ("$a1l", "$b3l"), ("$a2l", "$b2l"), ("$a3l", "$b1l"), ("$a4l", "$b0l")),
    ]
    mul_accum_blocks: List[str] = []
    for k, grp in enumerate(groups):
        mul_accum_blocks.append(f"    (local.set $lo{k} (i64.const 0))\n    (local.set $hi{k} (i64.const 0))")
        for x, y in grp:
            mul_accum_blocks.append(_fe_mul51_add_wat(f"$lo{k}", f"$hi{k}", f"(local.get {x})", f"(local.get {y})"))
    mul_accum = "\n".join(mul_accum_blocks)

    return f""";; Curve25519 / Ed25519 GF(2^255 - 19) 5x51-bit limb arithmetic (RFC 7748 §5 / RFC 8032 §5.1)
;; Strict Wasm 1.0 MVP; emulated unsigned 51x51->102-bit accumulate via 32-bit partial products.
(module
  (memory (export "memory") 1)
  (data (i32.const 256) "{_wat_escape_bytes(a_bytes)}")
  (data (i32.const 296) "{_wat_escape_bytes(b_bytes)}")

  (func $fe_reduce (param $ptr i32)
    (local $h0 i64) (local $h1 i64) (local $h2 i64) (local $h3 i64) (local $h4 i64)
    (local $c i64) (local $q i64) (local $pass i32)
    (local.set $h0 (i64.load (local.get $ptr)))
    (local.set $h1 (i64.load (i32.add (local.get $ptr) (i32.const 8))))
    (local.set $h2 (i64.load (i32.add (local.get $ptr) (i32.const 16))))
    (local.set $h3 (i64.load (i32.add (local.get $ptr) (i32.const 24))))
    (local.set $h4 (i64.load (i32.add (local.get $ptr) (i32.const 32))))

    (local.set $pass (i32.const 0))
    (loop $carry
      (local.set $c (i64.shr_u (local.get $h0) (i64.const 51)))
      (local.set $h0 (i64.and (local.get $h0) {_i64c(FE25519_MASK51)}))
      (local.set $h1 (i64.add (local.get $h1) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h1) (i64.const 51)))
      (local.set $h1 (i64.and (local.get $h1) {_i64c(FE25519_MASK51)}))
      (local.set $h2 (i64.add (local.get $h2) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h2) (i64.const 51)))
      (local.set $h2 (i64.and (local.get $h2) {_i64c(FE25519_MASK51)}))
      (local.set $h3 (i64.add (local.get $h3) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h3) (i64.const 51)))
      (local.set $h3 (i64.and (local.get $h3) {_i64c(FE25519_MASK51)}))
      (local.set $h4 (i64.add (local.get $h4) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h4) (i64.const 51)))
      (local.set $h4 (i64.and (local.get $h4) {_i64c(FE25519_MASK51)}))
      (local.set $h0 (i64.add (local.get $h0) (i64.mul (local.get $c) (i64.const 19))))
      (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
      (br_if $carry (i32.lt_u (local.get $pass) (i32.const 2))))

    ;; Branchless canonical subtraction of p = 2^255 - 19 when h >= p.
    (local.set $q (i64.shr_u (i64.add (local.get $h0) (i64.const 19)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h1) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h2) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h3) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h4) (local.get $q)) (i64.const 51)))
    (local.set $h0 (i64.add (local.get $h0) (i64.mul (local.get $q) (i64.const 19))))
    (local.set $c (i64.shr_u (local.get $h0) (i64.const 51)))
    (local.set $h0 (i64.and (local.get $h0) {_i64c(FE25519_MASK51)}))
    (local.set $h1 (i64.add (local.get $h1) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h1) (i64.const 51)))
    (local.set $h1 (i64.and (local.get $h1) {_i64c(FE25519_MASK51)}))
    (local.set $h2 (i64.add (local.get $h2) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h2) (i64.const 51)))
    (local.set $h2 (i64.and (local.get $h2) {_i64c(FE25519_MASK51)}))
    (local.set $h3 (i64.add (local.get $h3) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h3) (i64.const 51)))
    (local.set $h3 (i64.and (local.get $h3) {_i64c(FE25519_MASK51)}))
    (local.set $h4 (i64.and (i64.add (local.get $h4) (local.get $c)) {_i64c(FE25519_MASK51)}))

    (i64.store (local.get $ptr) (local.get $h0))
    (i64.store (i32.add (local.get $ptr) (i32.const 8)) (local.get $h1))
    (i64.store (i32.add (local.get $ptr) (i32.const 16)) (local.get $h2))
    (i64.store (i32.add (local.get $ptr) (i32.const 24)) (local.get $h3))
    (i64.store (i32.add (local.get $ptr) (i32.const 32)) (local.get $h4)))

  (func $fe_mul (param $dst i32) (param $ap i32) (param $bp i32)
    (local $a0l i64) (local $a1l i64) (local $a2l i64) (local $a3l i64) (local $a4l i64)
    (local $b0l i64) (local $b1l i64) (local $b2l i64) (local $b3l i64) (local $b4l i64)
    (local $b1_19 i64) (local $b2_19 i64) (local $b3_19 i64) (local $b4_19 i64)
    (local $lo0 i64) (local $hi0 i64) (local $lo1 i64) (local $hi1 i64)
    (local $lo2 i64) (local $hi2 i64) (local $lo3 i64) (local $hi3 i64)
    (local $lo4 i64) (local $hi4 i64)
    (local $ma i64) (local $mb i64) (local $a0 i64) (local $a1 i64) (local $b0 i64) (local $b1 i64)
    (local $p0 i64) (local $p1 i64) (local $p2 i64) (local $p3 i64)
    (local $mid i64) (local $plo i64) (local $phi i64) (local $nlo i64) (local $c i64)
    (local $r0 i64) (local $r1 i64) (local $r2 i64) (local $r3 i64) (local $r4 i64)

    (local.set $a0l (i64.load (local.get $ap)))
    (local.set $a1l (i64.load (i32.add (local.get $ap) (i32.const 8))))
    (local.set $a2l (i64.load (i32.add (local.get $ap) (i32.const 16))))
    (local.set $a3l (i64.load (i32.add (local.get $ap) (i32.const 24))))
    (local.set $a4l (i64.load (i32.add (local.get $ap) (i32.const 32))))
    (local.set $b0l (i64.load (local.get $bp)))
    (local.set $b1l (i64.load (i32.add (local.get $bp) (i32.const 8))))
    (local.set $b2l (i64.load (i32.add (local.get $bp) (i32.const 16))))
    (local.set $b3l (i64.load (i32.add (local.get $bp) (i32.const 24))))
    (local.set $b4l (i64.load (i32.add (local.get $bp) (i32.const 32))))
    (local.set $b1_19 (i64.mul (local.get $b1l) (i64.const 19)))
    (local.set $b2_19 (i64.mul (local.get $b2l) (i64.const 19)))
    (local.set $b3_19 (i64.mul (local.get $b3l) (i64.const 19)))
    (local.set $b4_19 (i64.mul (local.get $b4l) (i64.const 19)))

{mul_accum}

    (local.set $r0 (i64.and (local.get $lo0) {_i64c(FE25519_MASK51)}))
    (local.set $c (i64.or (i64.shr_u (local.get $lo0) (i64.const 51)) (i64.shl (local.get $hi0) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo1) (local.get $c)))
    (local.set $hi1 (i64.add (local.get $hi1) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r1 (i64.and (local.get $nlo) {_i64c(FE25519_MASK51)}))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi1) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo2) (local.get $c)))
    (local.set $hi2 (i64.add (local.get $hi2) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r2 (i64.and (local.get $nlo) {_i64c(FE25519_MASK51)}))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi2) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo3) (local.get $c)))
    (local.set $hi3 (i64.add (local.get $hi3) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r3 (i64.and (local.get $nlo) {_i64c(FE25519_MASK51)}))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi3) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo4) (local.get $c)))
    (local.set $hi4 (i64.add (local.get $hi4) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r4 (i64.and (local.get $nlo) {_i64c(FE25519_MASK51)}))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi4) (i64.const 13))))

    (local.set $r0 (i64.add (local.get $r0) (i64.mul (local.get $c) (i64.const 19))))
    (i64.store (local.get $dst) (local.get $r0))
    (i64.store (i32.add (local.get $dst) (i32.const 8)) (local.get $r1))
    (i64.store (i32.add (local.get $dst) (i32.const 16)) (local.get $r2))
    (i64.store (i32.add (local.get $dst) (i32.const 24)) (local.get $r3))
    (i64.store (i32.add (local.get $dst) (i32.const 32)) (local.get $r4))
    (call $fe_reduce (local.get $dst)))

  (func $fe_add (param $dst i32) (param $ap i32) (param $bp i32)
    (local $i i32)
    (local.set $i (i32.const 0))
    (loop $add_l
      (i64.store
        (i32.add (local.get $dst) (local.get $i))
        (i64.add
          (i64.load (i32.add (local.get $ap) (local.get $i)))
          (i64.load (i32.add (local.get $bp) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $add_l (i32.lt_u (local.get $i) (i32.const 40))))
    (call $fe_reduce (local.get $dst)))

  (func $fe_sub (param $dst i32) (param $ap i32) (param $bp i32)
    (i64.store (local.get $dst)
      (i64.sub (i64.add (i64.load (local.get $ap)) {_i64c(two_p0)}) (i64.load (local.get $bp))))
    (i64.store (i32.add (local.get $dst) (i32.const 8))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 8))) {_i64c(two_pn)}) (i64.load (i32.add (local.get $bp) (i32.const 8)))))
    (i64.store (i32.add (local.get $dst) (i32.const 16))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 16))) {_i64c(two_pn)}) (i64.load (i32.add (local.get $bp) (i32.const 16)))))
    (i64.store (i32.add (local.get $dst) (i32.const 24))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 24))) {_i64c(two_pn)}) (i64.load (i32.add (local.get $bp) (i32.const 24)))))
    (i64.store (i32.add (local.get $dst) (i32.const 32))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 32))) {_i64c(two_pn)}) (i64.load (i32.add (local.get $bp) (i32.const 32)))))
    (call $fe_reduce (local.get $dst)))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $h i64)
    ;; Copy initial x (0..39) and y (40..79) from data region.
    (local.set $i (i32.const 0))
    (loop $init
      (i64.store (local.get $i) (i64.load (i32.add (i32.const 256) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $init (i32.lt_u (local.get $i) (i32.const 80))))
    (i64.store (i32.const 168) (i64.const 0))
    (i64.store (i32.const 176) (i64.const 0))
    (i64.store (i32.const 184) (i64.const 0))
    (i64.store (i32.const 192) (i64.const 0))

    (if (i32.gt_s (local.get $iters) (i32.const 0))
      (then
        (local.set $it (i32.const 0))
        (loop $iter
          (call $fe_mul (i32.const 80) (i32.const 0) (i32.const 40))
          (call $fe_mul (i32.const 120) (i32.const 0) (i32.const 0))
          (call $fe_add (i32.const 0) (i32.const 80) (i32.const 120))
          (call $fe_sub (i32.const 40) (i32.const 120) (i32.const 40))
          (if (i32.eq (i32.and (local.get $it) (i32.const 3)) (i32.const 3))
            (then
              (call $fe_mul (i32.const 40) (i32.const 40) (i32.const 40)))
            (else
              (i64.store (i32.const 160) (i64.extend_i32_u (i32.add (local.get $it) (i32.const 9))))
              (call $fe_mul (i32.const 40) (i32.const 40) (i32.const 160))))
          (local.set $it (i32.add (local.get $it) (i32.const 1)))
          (br_if $iter (i32.lt_s (local.get $it) (local.get $iters))))))

    (call $fe_reduce (i32.const 0))
    (call $fe_reduce (i32.const 40))
    (local.set $h {_i64c(FNV1A_OFFSET)})
    (local.set $i (i32.const 0))
    (loop $hash
      (local.set $h
        (i64.mul
          (i64.xor (local.get $h) (i64.extend_i32_u (i32.load8_u (local.get $i))))
          {_i64c(FNV1A_PRIME)}))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $hash (i32.lt_u (local.get $i) (i32.const 80))))
    (local.get $h))
)
"""


# ---------------------------------------------------------------------------
# 10. wasm2_bulk_ops (WebAssembly 2.0 bulk-memory + trunc_sat)
# ---------------------------------------------------------------------------


def gen_wasm2_bulk_ops_wat() -> str:
    f64_bytes = struct.pack(f"<{len(WASM2_F64_HEX_VALUES)}Q", *WASM2_F64_HEX_VALUES)
    n_f64 = len(WASM2_F64_HEX_VALUES)
    return f""";; WebAssembly 2.0 bulk-memory + saturating float-to-int workload
;; Exercises memory.init, data.drop, memory.fill, memory.copy (non-overlapping
;; and overlapping forward/backward), and i32/i64.trunc_sat_f64_s/u.
(module
  (memory (export "memory") 1)
  (data $seed "{_wat_escape_bytes(WASM2_SEED_BYTES)}")
  (data $f64s "{_wat_escape_bytes(f64_bytes)}")

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $idx i32) (local $off i32) (local $fill i32)
    (local $fv f64) (local $v32s i32) (local $v32u i32) (local $v64s i64) (local $v64u i64)
    (local $sat_acc i64) (local $b_idx i32) (local $h i64) (local $i i32)

    ;; Load passive f64 table once and drop it (re-entrancy guarded at 3072).
    (if (i32.eqz (i32.load (i32.const 3072)))
      (then
        (memory.init $f64s (i32.const 2048) (i32.const 0) (i32.const {len(f64_bytes)}))
        (data.drop $f64s)
        (i32.store (i32.const 3072) (i32.const 1))))

    ;; Clear destination region so iters=0 is deterministic.
    (memory.fill (i32.const 1024) (i32.const 0) (i32.const 1024))
    (local.set $sat_acc (i64.const 0))

    (if (i32.gt_s (local.get $iters) (i32.const 0))
      (then
        (local.set $it (i32.const 0))
        (loop $iter
          ;; 1. memory.init src <- passive $seed (1024 bytes)
          (memory.init $seed (i32.const 0) (i32.const 0) (i32.const {WASM2_SEED_LEN}))
          ;; 2. memory.fill dst with iteration-dependent pattern
          (local.set $fill (i32.and (i32.add (i32.mul (local.get $it) (i32.const 17)) (i32.const 90)) (i32.const 255)))
          (memory.fill (i32.const 1024) (local.get $fill) (i32.const 1024))
          ;; 3. memory.copy non-overlapping: dst[0..512] <- src[(it&3)*64 .. +512]
          (local.set $off (i32.shl (i32.and (local.get $it) (i32.const 3)) (i32.const 6)))
          (memory.copy (i32.const 1024) (local.get $off) (i32.const 512))
          ;; 4. memory.copy overlapping forward (dst > src): dst[19..531] <- dst[0..512]
          (memory.copy (i32.const 1043) (i32.const 1024) (i32.const 512))
          ;; 5. memory.copy overlapping backward (dst < src): dst[64..576] <- dst[77..589]
          (memory.copy (i32.const 1088) (i32.const 1101) (i32.const 512))
          ;; 6. memory.fill tail slice dst[896..1024]
          (memory.fill (i32.const 1920) (i32.xor (local.get $fill) (i32.const 165)) (i32.const 128))

          ;; 7. saturating float-to-int conversions over all {n_f64} IEEE-754 f64 values
          (local.set $idx (i32.const 0))
          (loop $sat_loop
            (local.set $fv (f64.load (i32.add (i32.const 2048) (i32.shl (local.get $idx) (i32.const 3)))))
            (local.set $v32s (i32.trunc_sat_f64_s (local.get $fv)))
            (local.set $v32u (i32.trunc_sat_f64_u (local.get $fv)))
            (local.set $v64s (i64.trunc_sat_f64_s (local.get $fv)))
            (local.set $v64u (i64.trunc_sat_f64_u (local.get $fv)))
            (local.set $sat_acc
              (i64.add
                (i64.add (i64.add (local.get $sat_acc) (local.get $v64s)) (local.get $v64u))
                (i64.add
                  (i64.extend_i32_u (i32.xor (local.get $v32s) (local.get $v32u)))
                  (i64.extend_i32_u (local.get $idx)))))
            (local.set $b_idx (i32.add (i32.const 1024) (i32.and (i32.add (local.get $it) (local.get $idx)) (i32.const 63))))
            (i32.store8
              (local.get $b_idx)
              (i32.xor
                (i32.load8_u (local.get $b_idx))
                (i32.wrap_i64
                  (i64.shr_u
                    (local.get $sat_acc)
                    (i64.extend_i32_u (i32.shl (i32.and (local.get $idx) (i32.const 7)) (i32.const 3)))))))
            (local.set $idx (i32.add (local.get $idx) (i32.const 1)))
            (br_if $sat_loop (i32.lt_u (local.get $idx) (i32.const {n_f64}))))

          (local.set $it (i32.add (local.get $it) (i32.const 1)))
          (br_if $iter (i32.lt_s (local.get $it) (local.get $iters))))))

    (local.set $h {_i64c(FNV1A_OFFSET)})
    (local.set $i (i32.const 1024))
    (loop $hash
      (local.set $h (i64.mul (i64.xor (local.get $h) (i64.load (local.get $i))) {_i64c(FNV1A_PRIME)}))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $hash (i32.lt_u (local.get $i) (i32.const 2048))))
    (i64.xor (local.get $h) (local.get $sat_acc)))
)
"""


WORKLOAD_GENERATORS: Dict[str, Callable[[], str]] = {
    "sha256": gen_sha256_wat,
    "keccak256": gen_keccak256_wat,
    "blake3_compress": gen_blake3_wat,
    "u256_mulmod": gen_u256_mulmod_wat,
    "lz4_roundtrip": gen_lz4_roundtrip_wat,
    "json_scanner": gen_json_scanner_wat,
    "coremark_mix": gen_coremark_mix_wat,
    "chacha20_stream": gen_chacha20_stream_wat,
    "fe25519_arith": gen_fe25519_arith_wat,
    "wasm2_bulk_ops": gen_wasm2_bulk_ops_wat,
}
