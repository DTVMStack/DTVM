#!/usr/bin/env python3
# Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pure-Python reference implementations for benchmarks/workloads.

Constants for SHA-256, Keccak-f[1600], BLAKE3, and secp256k1 modular
arithmetic are derived mathematically from their public specifications:
  - SHA-256: NIST FIPS 180-4 (fractional parts of prime sqrt/cbrt).
  - Keccak-f[1600] / Ethereum Keccak-256: Keccak reference LFSR & rho/pi maps
    with domain separation byte 0x01.
  - BLAKE3: BLAKE3 specification section 2.1-2.2 compression function.
  - u256_mulmod: CIOS Montgomery multiplication (Koc et al., 1996) mod
    p = 2^256 - 2^32 - 977.
  - lz4_roundtrip: LZ4 block format literal/match stream + FNV-1a 64-bit hash.
  - json_scanner: RFC 8259 structural byte-class FSM + bracket depth stack.
  - coremark_mix: Clean-room synthetic mix (linked-list sort, 16x16 integer
    matmul, CRC-16/CCITT-FALSE FSM). Not official EEMBC CoreMark.
"""

from __future__ import annotations

import hashlib
import struct
from typing import List, Tuple

MASK32 = 0xFFFFFFFF
MASK64 = 0xFFFFFFFFFFFFFFFF
FNV1A_OFFSET = 0xCBF29CE484222325
FNV1A_PRIME = 0x100000001B3


def _first_n_primes(count: int) -> List[int]:
    primes: List[int] = []
    candidate = 2
    while len(primes) < count:
        if all(candidate % p != 0 for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _frac_root_u32(n: int, degree: int) -> int:
    """Return floor(frac(n ** (1 / degree)) * 2**32) using exact integers."""
    scaled = n << (32 * degree)
    lo = 0
    hi = 1 << (32 + (n.bit_length() + degree - 1) // degree)
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if mid**degree <= scaled:
            lo = mid
        else:
            hi = mid
    return lo & MASK32


def _rotr32(x: int, r: int) -> int:
    x &= MASK32
    return ((x >> r) | (x << (32 - r))) & MASK32


def _rotl64(x: int, r: int) -> int:
    x &= MASK64
    if r == 0:
        return x
    return ((x << r) | (x >> (64 - r))) & MASK64


def fnv1a_update(h: int, byte: int) -> int:
    return ((h ^ (byte & 0xFF)) * FNV1A_PRIME) & MASK64


# ---------------------------------------------------------------------------
# 1. SHA-256 (FIPS 180-4)
# ---------------------------------------------------------------------------

SHA256_PRIMES = _first_n_primes(64)
SHA256_IV = [_frac_root_u32(p, 2) for p in SHA256_PRIMES[:8]]
SHA256_K = [_frac_root_u32(p, 3) for p in SHA256_PRIMES]


def sha256_compress(state: List[int], block: bytes) -> List[int]:
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        cap_s1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
        ch = (e & f) ^ ((~e & MASK32) & g)
        t1 = (h + cap_s1 + ch + SHA256_K[i] + w[i]) & MASK32
        cap_s0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (cap_s0 + maj) & MASK32
        h, g, f, e, d, c, b, a = (
            g,
            f,
            e,
            (d + t1) & MASK32,
            c,
            b,
            a,
            (t1 + t2) & MASK32,
        )
    deltas = (a, b, c, d, e, f, g, h)
    return [(state[i] + deltas[i]) & MASK32 for i in range(8)]


def sha256_bytes(data: bytes) -> bytes:
    bit_len = len(data) * 8
    padded = data + b"\x80"
    while (len(padded) % 64) != 56:
        padded += b"\x00"
    padded += struct.pack(">Q", bit_len)
    st = list(SHA256_IV)
    for off in range(0, len(padded), 64):
        st = sha256_compress(st, padded[off : off + 64])
    return struct.pack(">8I", *st)


def ref_sha256(iters: int) -> int:
    """Hash a deterministic 64-byte block repeatedly with SHA-256 compression."""
    st = list(SHA256_IV)
    buf = bytearray((i * 37 + 17) & 0xFF for i in range(64))
    for _ in range(iters):
        st = sha256_compress(st, bytes(buf))
        word0 = struct.unpack_from(">I", buf, 0)[0]
        struct.pack_into(">I", buf, 0, word0 ^ st[0])
    return ((st[0] << 32) | st[7]) & MASK64


# ---------------------------------------------------------------------------
# 2. Keccak-f[1600] / Ethereum Keccak-256
# ---------------------------------------------------------------------------


def _keccak_round_constants() -> List[int]:
    lfsr = 1
    rc: List[int] = []
    for _ in range(24):
        val = 0
        for j in range(7):
            bit_pos = (1 << j) - 1
            if lfsr & 1:
                val ^= 1 << bit_pos
            high = lfsr & 0x80
            lfsr = (lfsr << 1) & 0xFF
            if high:
                lfsr ^= 0x71
        rc.append(val)
    return rc


def _keccak_rho_pi() -> List[Tuple[int, int, int]]:
    """Return 24-step (src_lane, dst_lane, rot_amount) sequence."""
    steps: List[Tuple[int, int, int]] = []
    x, y = 1, 0
    for t in range(24):
        src = x + 5 * y
        nx, ny = y, (2 * x + 3 * y) % 5
        dst = nx + 5 * ny
        rot = ((t + 1) * (t + 2) // 2) % 64
        steps.append((src, dst, rot))
        x, y = nx, ny
    return steps


KECCAK_RC = _keccak_round_constants()
KECCAK_RHO_PI = _keccak_rho_pi()


def keccak_f1600(state: List[int]) -> List[int]:
    a = [v & MASK64 for v in state]
    for rc in KECCAK_RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x + 4) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                a[x + 5 * y] ^= d[x]
        cur = a[KECCAK_RHO_PI[0][0]]
        for _src, dst, rot in KECCAK_RHO_PI:
            nxt = a[dst]
            a[dst] = _rotl64(cur, rot)
            cur = nxt
        for y in range(5):
            row = [a[x + 5 * y] for x in range(5)]
            for x in range(5):
                a[x + 5 * y] = row[x] ^ ((~row[(x + 1) % 5] & MASK64) & row[(x + 2) % 5])
        a[0] ^= rc
    return a


def keccak256_bytes(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80
    st = [0] * 25
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            st[i] ^= struct.unpack_from("<Q", padded, off + i * 8)[0]
        st = keccak_f1600(st)
    return struct.pack("<4Q", *st[:4])


def ref_keccak256(iters: int) -> int:
    st = [0] * 25
    for i in range(17):
        st[i] = (0x0123456789ABCDEF + i * 0x1020304050607081) & MASK64
    for i in range(iters):
        st[0] ^= (i + 1) & MASK64
        st = keccak_f1600(st)
    return (st[0] ^ st[1] ^ st[2] ^ st[3]) & MASK64


# ---------------------------------------------------------------------------
# 3. BLAKE3 Compression (Section 2.1-2.2)
# ---------------------------------------------------------------------------

BLAKE3_IV = list(SHA256_IV)
BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
BLAKE3_CHUNK_START = 1
BLAKE3_CHUNK_END = 2
BLAKE3_ROOT = 8


def _blake3_g(v: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    v[a] = (v[a] + v[b] + mx) & MASK32
    v[d] = _rotr32(v[d] ^ v[a], 16)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = _rotr32(v[b] ^ v[c], 12)
    v[a] = (v[a] + v[b] + my) & MASK32
    v[d] = _rotr32(v[d] ^ v[a], 8)
    v[c] = (v[c] + v[d]) & MASK32
    v[b] = _rotr32(v[b] ^ v[c], 7)


def blake3_compress(
    cv: List[int],
    m: List[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    v = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        BLAKE3_IV[0], BLAKE3_IV[1], BLAKE3_IV[2], BLAKE3_IV[3],
        counter & MASK32, (counter >> 32) & MASK32,
        block_len & MASK32, flags & MASK32,
    ]
    msg = list(m)
    for _ in range(7):
        _blake3_g(v, 0, 4, 8, 12, msg[0], msg[1])
        _blake3_g(v, 1, 5, 9, 13, msg[2], msg[3])
        _blake3_g(v, 2, 6, 10, 14, msg[4], msg[5])
        _blake3_g(v, 3, 7, 11, 15, msg[6], msg[7])
        _blake3_g(v, 0, 5, 10, 15, msg[8], msg[9])
        _blake3_g(v, 1, 6, 11, 12, msg[10], msg[11])
        _blake3_g(v, 2, 7, 8, 13, msg[12], msg[13])
        _blake3_g(v, 3, 4, 9, 14, msg[14], msg[15])
        msg = [msg[p] for p in BLAKE3_MSG_PERM]
    for i in range(8):
        v[i] ^= v[i + 8]
        v[i + 8] ^= cv[i]
    return v


def ref_blake3_compress(iters: int) -> int:
    cv = list(BLAKE3_IV)
    msg = [(i * 0x01010101 + 0x13579BDF) & MASK32 for i in range(16)]
    for i in range(iters):
        out = blake3_compress(cv, msg, i, 64, BLAKE3_CHUNK_START | BLAKE3_CHUNK_END | BLAKE3_ROOT)
        cv = out[:8]
        msg[i & 15] = (msg[i & 15] ^ out[8]) & MASK32
    return ((cv[0] << 32) | cv[7]) & MASK64


# ---------------------------------------------------------------------------
# 4. u256 Montgomery modular multiply (CIOS, secp256k1 field prime)
# ---------------------------------------------------------------------------

SECP256K1_P = (1 << 256) - (1 << 32) - 977
SECP256K1_N = [(SECP256K1_P >> (32 * i)) & MASK32 for i in range(8)]
SECP256K1_N0_INV = (-pow(SECP256K1_P, -1, 1 << 32)) & MASK32
SECP256K1_R2 = (1 << 512) % SECP256K1_P


def _u256_to_limbs(x: int) -> List[int]:
    return [(x >> (32 * i)) & MASK32 for i in range(8)]


def _limbs_to_u256(limbs: List[int]) -> int:
    out = 0
    for i, w in enumerate(limbs):
        out |= (w & MASK32) << (32 * i)
    return out


def mont_mul_cios_u256(a: List[int], b: List[int]) -> List[int]:
    t = [0] * 10
    for i in range(8):
        carry = 0
        ai = a[i]
        for j in range(8):
            prod = t[j] + ai * b[j] + carry
            t[j] = prod & MASK32
            carry = prod >> 32
        s = t[8] + carry
        t[8] = s & MASK32
        t[9] = s >> 32

        m = (t[0] * SECP256K1_N0_INV) & MASK32
        prod0 = t[0] + m * SECP256K1_N[0]
        carry = prod0 >> 32
        for j in range(1, 8):
            prod = t[j] + m * SECP256K1_N[j] + carry
            t[j - 1] = prod & MASK32
            carry = prod >> 32
        s = t[8] + carry
        t[7] = s & MASK32
        t[8] = t[9] + (s >> 32)
        t[9] = 0

    val = _limbs_to_u256(t[:9])
    if val >= SECP256K1_P:
        val -= SECP256K1_P
    return _u256_to_limbs(val)


def ref_u256_mulmod(iters: int) -> int:
    a = _u256_to_limbs(0x123456789ABCDEF0FEDCBA98765432100123456789ABCDEF0123456789ABCDEF)
    b = _u256_to_limbs(0x0F1E2D3C4B5A69788796A5B4C3D2E1F0A1B2C3D4E5F60718293A4B5C6D7E8F91)
    for _ in range(iters):
        c = mont_mul_cios_u256(a, b)
        b = a
        a = c
        if a[0] & 1:
            a[0] ^= 0x5A5A5A5A
    return ((a[0] << 32) | a[7]) & MASK64


# ---------------------------------------------------------------------------
# 5. LZ4-style block compress + decompress + FNV-1a roundtrip verify
# ---------------------------------------------------------------------------

LZ4_SRC_LEN = 2048


def lz4_make_input() -> bytes:
    """Deterministic 2 KiB structured payload with repeated records."""
    records = [
        b"block=001;state=READY;acct=0xdeadbeef;amt=42000;tag=alpha_record;\n",
        b"block=002;state=READY;acct=0xdeadbeef;amt=42000;tag=alpha_record;\n",
        b"block=003;state=COMMIT;acct=0xcafebabe;amt=99100;tag=beta_record;;\n",
        b"block=004;state=READY;acct=0xdeadbeef;amt=42000;tag=alpha_record;\n",
    ]
    out = bytearray()
    seed = 0x12345678
    idx = 0
    while len(out) < LZ4_SRC_LEN:
        if (idx % 5) == 4:
            for _ in range(32):
                seed = (seed * 1103515245 + 12345) & MASK32
                out.append(0x30 + (seed >> 26))
        else:
            out.extend(records[idx % len(records)])
        idx += 1
    return bytes(out[:LZ4_SRC_LEN])


def _lz4_hash(src: bytes, pos: int) -> int:
    val = struct.unpack_from("<I", src, pos)[0]
    return ((val * 2654435761) & MASK32) >> 20


def lz4_compress_block(src: bytes) -> bytes:
    """Simple LZ4-style compressor matching the Wasm implementation exactly."""
    n = len(src)
    ht = [-1] * 4096
    dst = bytearray()
    anchor = 0
    pos = 0
    limit = n - 12
    while pos < limit:
        h = _lz4_hash(src, pos)
        ref = ht[h]
        ht[h] = pos
        if (
            ref >= 0
            and (pos - ref) <= 65535
            and src[ref : ref + 4] == src[pos : pos + 4]
        ):
            lit_len = pos - anchor
            match_pos = pos + 4
            ref_pos = ref + 4
            while match_pos < n - 5 and src[ref_pos] == src[match_pos]:
                match_pos += 1
                ref_pos += 1
            match_len = match_pos - pos
            ml_code = match_len - 4
            tok_lit = lit_len if lit_len < 15 else 15
            tok_ml = ml_code if ml_code < 15 else 15
            dst.append((tok_lit << 4) | tok_ml)
            if lit_len >= 15:
                rem = lit_len - 15
                while rem >= 255:
                    dst.append(255)
                    rem -= 255
                dst.append(rem)
            dst.extend(src[anchor:pos])
            offset = pos - ref
            dst.append(offset & 0xFF)
            dst.append((offset >> 8) & 0xFF)
            if ml_code >= 15:
                rem = ml_code - 15
                while rem >= 255:
                    dst.append(255)
                    rem -= 255
                dst.append(rem)
            pos = match_pos
            anchor = pos
        else:
            pos += 1

    lit_len = n - anchor
    tok_lit = lit_len if lit_len < 15 else 15
    dst.append(tok_lit << 4)
    if lit_len >= 15:
        rem = lit_len - 15
        while rem >= 255:
            dst.append(255)
            rem -= 255
        dst.append(rem)
    dst.extend(src[anchor:n])
    return bytes(dst)


def lz4_decompress_block(comp: bytes, dst_len: int) -> bytes:
    dst = bytearray()
    ip = 0
    clen = len(comp)
    while ip < clen:
        token = comp[ip]
        ip += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                b = comp[ip]
                ip += 1
                lit_len += b
                if b != 255:
                    break
        dst.extend(comp[ip : ip + lit_len])
        ip += lit_len
        if ip >= clen:
            break
        offset = comp[ip] | (comp[ip + 1] << 8)
        ip += 2
        ml = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                b = comp[ip]
                ip += 1
                ml += b
                if b != 255:
                    break
        match_src = len(dst) - offset
        for _ in range(ml):
            dst.append(dst[match_src])
            match_src += 1
    assert len(dst) == dst_len, (len(dst), dst_len)
    return bytes(dst)


def ref_lz4_roundtrip(iters: int) -> int:
    src = bytearray(lz4_make_input())
    acc = FNV1A_OFFSET
    for it in range(iters):
        src[0] = (0x62 + it) & 0x7F
        comp = lz4_compress_block(bytes(src))
        out = lz4_decompress_block(comp, LZ4_SRC_LEN)
        mismatch = 0 if out == bytes(src) else 1
        h = FNV1A_OFFSET
        for b in out:
            h = fnv1a_update(h, b)
        acc = (acc ^ h ^ ((len(comp) << 32) | mismatch)) & MASK64
        acc = (acc * FNV1A_PRIME) & MASK64
    return acc


# ---------------------------------------------------------------------------
# 6. Structural JSON scanner / validator (br_table FSM)
# ---------------------------------------------------------------------------


def make_json_document() -> bytes:
    entries = []
    for i in range(16):
        flag = "true" if (i % 2 == 0) else "false"
        extra = "null" if (i % 3 == 0) else f'"item_{i}\\"ok"'
        entries.append(
            f'{{"id":{i},"ok":{flag},"val":{-123 + i * 17}.5e+2,'
            f'"arr":[1,2,3,{extra}]}}'
        )
    doc = '{"ver":1,"rows":[' + ",".join(entries) + "]}\n"
    return doc.encode("ascii")


# Byte classes:
#   0: whitespace  1: '{'  2: '}'  3: '['  4: ']'  5: ':'  6: ','
#   7: '"'  8: '\\'  9: '-'  10: '0'-'9'  11: 't'  12: 'f'  13: 'n'
#  14: alpha/other  15: '.'/'e'/'E'/'+'
def json_byte_class(b: int) -> int:
    if b in (0x20, 0x09, 0x0A, 0x0D):
        return 0
    if b == ord("{"):
        return 1
    if b == ord("}"):
        return 2
    if b == ord("["):
        return 3
    if b == ord("]"):
        return 4
    if b == ord(":"):
        return 5
    if b == ord(","):
        return 6
    if b == ord('"'):
        return 7
    if b == ord("\\"):
        return 8
    if b == ord("-"):
        return 9
    if 0x30 <= b <= 0x39:
        return 10
    if b == ord("t"):
        return 11
    if b == ord("f"):
        return 12
    if b == ord("n"):
        return 13
    if b in (ord("."), ord("e"), ord("E"), ord("+")):
        return 15
    return 14


def json_scan_once(doc: bytes) -> Tuple[int, int, int, int]:
    """Return (valid, token_count, max_depth, fnv_digest)."""
    # States: 0=VALUE/NORMAL, 1=IN_STRING, 2=ESCAPE, 3=IN_NUMBER, 4=IN_IDENT
    state = 0
    stack: List[int] = []
    tokens = 0
    max_depth = 0
    h = FNV1A_OFFSET
    valid = 1

    for b in doc:
        cls = json_byte_class(b)
        if state == 1:  # IN_STRING
            if cls == 8:
                state = 2
            elif cls == 7:
                state = 0
                h = fnv1a_update(h, 0x53)
        elif state == 2:  # ESCAPE
            state = 1
        elif state == 3:  # IN_NUMBER
            if cls in (10, 15, 9):
                continue
            state = 0
            if cls == 0:
                continue
            if cls == 2:
                if not stack or stack.pop() != 1:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, cls)
            elif cls == 4:
                if not stack or stack.pop() != 2:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, cls)
            elif cls in (5, 6):
                tokens += 1
                h = fnv1a_update(h, cls)
            else:
                valid = 0
        elif state == 4:  # IN_IDENT (true/false/null)
            if cls in (11, 12, 13, 14, 15):
                continue
            state = 0
            if cls == 0:
                continue
            if cls == 2:
                if not stack or stack.pop() != 1:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, cls)
            elif cls == 4:
                if not stack or stack.pop() != 2:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, cls)
            elif cls in (5, 6):
                tokens += 1
                h = fnv1a_update(h, cls)
            else:
                valid = 0
        else:  # NORMAL
            if cls == 0:
                continue
            if cls == 1:
                stack.append(1)
                if len(stack) > max_depth:
                    max_depth = len(stack)
                tokens += 1
                h = fnv1a_update(h, 1)
            elif cls == 2:
                if not stack or stack.pop() != 1:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, 2)
            elif cls == 3:
                stack.append(2)
                if len(stack) > max_depth:
                    max_depth = len(stack)
                tokens += 1
                h = fnv1a_update(h, 3)
            elif cls == 4:
                if not stack or stack.pop() != 2:
                    valid = 0
                tokens += 1
                h = fnv1a_update(h, 4)
            elif cls in (5, 6):
                tokens += 1
                h = fnv1a_update(h, cls)
            elif cls == 7:
                state = 1
                tokens += 1
                h = fnv1a_update(h, 7)
            elif cls in (9, 10):
                state = 3
                tokens += 1
                h = fnv1a_update(h, 10)
            elif cls in (11, 12, 13):
                state = 4
                tokens += 1
                h = fnv1a_update(h, cls)
            else:
                valid = 0
    if stack or state != 0:
        valid = 0
    return valid, tokens, max_depth, h


def ref_json_scanner(iters: int) -> int:
    doc = make_json_document()
    acc = 0
    for _ in range(iters):
        valid, tokens, max_depth, h = json_scan_once(doc)
        acc = (acc ^ h ^ ((valid << 48) | (tokens << 16) | max_depth)) & MASK64
        acc = (acc * FNV1A_PRIME) & MASK64
    return acc


# ---------------------------------------------------------------------------
# 7. CoreMark-inspired synthetic mix (NOT official EEMBC CoreMark)
# ---------------------------------------------------------------------------


def crc16_ccitt_false(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _crc16_u16(val: int, crc: int) -> int:
    crc ^= (val & 0xFF) << 8
    for _ in range(8):
        crc = (((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)) & 0xFFFF
    crc ^= ((val >> 8) & 0xFF) << 8
    for _ in range(8):
        crc = (((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)) & 0xFFFF
    return crc


def _s32(x: int) -> int:
    x &= MASK32
    return x - (1 << 32) if x >= (1 << 31) else x


def ref_coremark_mix(iters: int) -> int:
    n_nodes = 64
    dim = 16
    crc = 0xFFFF
    stream = bytearray()
    for i in range(64):
        ch = (ord("0") + (i % 10)) if (i % 4 != 3) else ord(",")
        stream.append(ch)
    stream[5] = ord("-")
    stream[11] = ord(".")
    stream[19] = ord("e")

    for it in range(iters):
        # Part A: array-backed singly linked list insertion sort (64 nodes)
        keys = [((i * 29 + it * 7 + 13) & 0xFF) for i in range(n_nodes)]
        nxt = [-1] * n_nodes
        head = -1
        for i in range(n_nodes):
            k = keys[i]
            if head == -1 or k < keys[head]:
                nxt[i] = head
                head = i
            else:
                cur = head
                while nxt[cur] != -1 and keys[nxt[cur]] <= k:
                    cur = nxt[cur]
                nxt[i] = nxt[cur]
                nxt[cur] = i
        list_crc = crc
        cur = head
        while cur != -1:
            list_crc = _crc16_u16(keys[cur], list_crc)
            cur = nxt[cur]

        # Part B: 16x16 integer matrix multiply-accumulate
        mat_a = [((r * 17 + c * 31 + it) & 0x7F) - 64 for r in range(dim) for c in range(dim)]
        mat_b = [((r * 13 + c * 19 + 5) & 0x7F) - 64 for r in range(dim) for c in range(dim)]
        mat_sum = 0
        for r in range(dim):
            for c in range(dim):
                acc = 0
                for k in range(dim):
                    acc = _s32(acc + mat_a[r * dim + k] * mat_b[k * dim + c])
                mat_sum = (mat_sum + (acc & MASK32)) & MASK32

        # Part C: br_table-style numeric token FSM + CRC16
        # States: 0=START, 1=INT, 2=FRAC, 3=EXP
        state = 0
        tokens = 0
        for b in stream:
            if 0x30 <= b <= 0x39:
                if state == 0:
                    state = 1
                    tokens += 1
                elif state == 1:
                    state = 1
                elif state == 2:
                    state = 2
                else:
                    state = 3
            elif b == ord("-"):
                state = 1 if state == 0 else 3
                tokens += 1
            elif b == ord("."):
                state = 2
            elif b == ord("e"):
                state = 3
            else:
                state = 0
        crc = (list_crc ^ (mat_sum & 0xFFFF) ^ (tokens & 0xFFFF)) & 0xFFFF
        crc = _crc16_u16(crc, it & 0xFFFF)

    return ((crc << 32) | (it if iters > 0 else 0) ^ (crc * 0x9E3779B1 & MASK32)) & MASK64


WORKLOAD_REFS = {
    "sha256": ref_sha256,
    "keccak256": ref_keccak256,
    "blake3_compress": ref_blake3_compress,
    "u256_mulmod": ref_u256_mulmod,
    "lz4_roundtrip": ref_lz4_roundtrip,
    "json_scanner": ref_json_scanner,
    "coremark_mix": ref_coremark_mix,
}


def verify_spec_vectors() -> None:
    """Assert derived constants & reference functions match official test vectors."""
    # SHA-256("abc") per FIPS 180-4
    assert (
        sha256_bytes(b"abc").hex()
        == hashlib.sha256(b"abc").hexdigest()
    ), "SHA-256 vector mismatch"
    assert (
        sha256_bytes(b"The quick brown fox jumps over the lazy dog").hex()
        == hashlib.sha256(b"The quick brown fox jumps over the lazy dog").hexdigest()
    ), "SHA-256 multi-word vector mismatch"

    # Ethereum Keccak-256("" and "abc") - domain byte 0x01
    assert (
        keccak256_bytes(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    ), "Keccak-256 empty vector mismatch"
    assert (
        keccak256_bytes(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    ), "Keccak-256 abc vector mismatch"

    # BLAKE3("") single empty block compression
    empty_out = blake3_compress(
        BLAKE3_IV, [0] * 16, 0, 0, BLAKE3_CHUNK_START | BLAKE3_CHUNK_END | BLAKE3_ROOT
    )
    assert (
        struct.pack("<8I", *empty_out[:8]).hex()
        == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    ), "BLAKE3 empty vector mismatch"

    # u256 Montgomery identity: from_mont(mont_mul(to_mont(x), to_mont(y))) == (x * y) % p
    x = 0x123456789ABCDEF0123456789ABCDEF0
    y = 0xFEDCBA9876543210FEDCBA9876543210
    r2_l = _u256_to_limbs(SECP256K1_R2)
    one_l = _u256_to_limbs(1)
    xm = mont_mul_cios_u256(_u256_to_limbs(x), r2_l)
    ym = mont_mul_cios_u256(_u256_to_limbs(y), r2_l)
    zm = mont_mul_cios_u256(xm, ym)
    z = _limbs_to_u256(mont_mul_cios_u256(zm, one_l))
    assert z == (x * y) % SECP256K1_P, "u256 CIOS Montgomery identity mismatch"

    # LZ4 roundtrip exactness
    sample = lz4_make_input()
    assert lz4_decompress_block(lz4_compress_block(sample), len(sample)) == sample

    # JSON scanner validity
    valid, tokens, max_depth, _ = json_scan_once(make_json_document())
    assert valid == 1 and tokens > 100 and max_depth == 4
    assert json_scan_once(b'{"a": [1, 2}')[0] == 0

    # CRC-16/CCITT-FALSE("123456789") == 0x29B1
    assert crc16_ccitt_false(b"123456789") == 0x29B1
