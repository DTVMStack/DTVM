# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every invocation gets a fresh address space and an empty JIT cache."""

import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def run(*args, reject=False):
    result = subprocess.run([sys.argv[1], *args], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode < 0 or (result.returncode != 0) != reject:
        raise AssertionError((args, result.returncode, result.stdout))
    return result.stdout


def test(folder):
    # Cross the lazy threshold and exercise direct calls, external calls and
    # absolute br_table labels. No main function: compile must not execute.
    wat = folder / "input.wat"
    wasm = folder / "input.wasm"
    first = folder / "first.dtvm"
    second = folder / "second.dtvm"
    wat.write_text('''
    (module
      (import "wasi_snapshot_preview1" "args_sizes_get"
        (func $args (param i32 i32) (result i32)))
      (memory 1 2)
      (func $grow (result i32) i32.const 1 memory.grow)
      %s
      (func (export "answer") (param i32) (result i32)
        (block $out (block $in
          local.get 0 br_table $in $out $in $out $in $out $in $out $in $out)
          i32.const 0 i32.const 4 call $args drop
          i32.const 41 call $grow i32.add return)
        i32.const 9))
    ''' % ('(func)\n' * 130))
    subprocess.run(['wat2wasm', wat, '-o', wasm], check=True)
    args = ['-f', 'answer', '--args', '0']
    assert '0x2a:i32' in run(wasm, *args)
    run(wasm, *args, '--precompile', '', reject=True)
    run(wasm, '--load-precompiled', '--precompile', first, reject=True)
    assert 'JIT Compilation:' in run(wasm, '--precompile', first, '--enable-statistics')
    run(wasm, '--precompile', second)
    data = first.read_bytes()
    assert data == second.read_bytes()
    load = ['--load-precompiled', *args]
    assert '0x2a:i32' in run(first, *load, '--expected-wasm', wasm)
    # An unchecked image must not run under a fuel budget, even a zero one.
    unsupported = 'do not support Wasm execution controls'
    assert unsupported in run(first, *load, '--gas-limit', '0', reject=True)
    controlled = folder / 'controlled.dtvm'
    assert unsupported in run(wasm, '--precompile', controlled,
                              '--gas-limit', '100', reject=True)
    assert not controlled.exists()
    run(first, *load, '--expected-wasm', wat, reject=True)
    wasm.unlink()
    output = run(first, *load, '--enable-statistics')
    assert '0x2a:i32' in output and 'JIT Compilation:' not in output
    assert '0x9:i32' in run(first, '--load-precompiled', '-f', 'answer', '--args', '1')
    run(first, *args, reject=True)
    run(first, *load, '-m', 'interpreter', reject=True)
    run(first, *load, '--disable-bulk-memory', reject=True)

    for bad in (data[:10], data[:-1], data + b'x', data[:-33] + bytes([data[-33] ^ 1]) + data[-32:]):
        second.write_bytes(bad)
        run(second, *load, reject=True)

    # Recompute the checksum so each structural check is exercised directly.
    magic, version, size, code, count, slots = struct.unpack_from('<6I', data)
    assert magic == int.from_bytes(b'DTVM', 'little') and version == 1 and slots
    start = len(data) - 32 - code - 4 * (count + slots)
    for offset in (0, 4, 8, 12, 16, 20, 24 + size, start, start + 4 * count):
        payload = bytearray(data[:-32])
        struct.pack_into('<I', payload, offset, 0xffffffff)
        second.write_bytes(payload + hashlib.blake2b(payload, digest_size=32).digest())
        run(second, *load, reject=True)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        test(Path(directory))
