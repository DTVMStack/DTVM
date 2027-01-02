# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Every invocation gets a fresh address space and an empty JIT cache."""

import hashlib
from pathlib import Path
import platform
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


def test_profiles(folder):
    wat = folder / "profile.wat"
    wasm = folder / "profile.wasm"
    image = folder / "strict.dtvm"
    wat.write_text('(module (func (export "answer") (result i32) i32.const 42))')
    subprocess.run(['wat2wasm', wat, '-o', wasm], check=True)
    for profile in ('dwasm-strict', 'wasm-1.0'):
        options = ['--wasm-profile', profile]
        run('compile', wasm, '--output', image, *options)
        assert '0x2a:i32' in run('run-precompiled', image, *options, '-f', 'answer')
        run('run-precompiled', image, '-f', 'answer', reject=True)
        image.unlink()

    wat.write_text('''(module (memory 1) (func (export "fill")
        i32.const 0 i32.const 1 i32.const 4 memory.fill))''')
    subprocess.run(['wat2wasm', wat, '-o', wasm], check=True)
    community = folder / "community.dtvm"
    run('compile', wasm, '-o', community)
    run('run-precompiled', community, '-f', 'fill')
    for profile in ('dwasm-strict', 'wasm-1.0'):
        options = ['--wasm-profile', profile]
        run('compile', wasm, '-o', image, *options, reject=True)
        assert not image.exists()
        run('run-precompiled', community, *options, '-f', 'fill', reject=True)


def test(folder):
    # Cross the x86 lazy threshold and exercise internal calls, imports and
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
    assert 'run-precompiled' in run('--help')
    run('compile', wasm, reject=True)
    run('compile', wasm, '-o', '', reject=True)
    run('compile', wasm, '-o', first, '--load-precompiled', reject=True)
    run('run-precompiled', wasm, *args, reject=True)
    run(wasm, *args, '--precompile', '', reject=True)
    run(wasm, '--load-precompiled', '--precompile', first, reject=True)
    assert 'JIT Compilation:' in run(wasm, '--precompile', first, '--enable-statistics')
    run('compile', wasm, '-o', second)
    run('compile', wasm, '-o', second, reject=True)
    data = first.read_bytes()
    assert data == second.read_bytes()
    load = ['--load-precompiled', *args]
    assert '0x2a:i32' in run(first, *load, '--expected-wasm', wasm)
    assert '0x2a:i32' in run(second, *load)
    assert '0x2a:i32' in run('run-precompiled', first, '--expected-wasm', wasm, *args)
    run('run-precompiled', first, '--expected-wasm', wat, *args, reject=True)
    run('run-precompiled', first, '-m', 'interpreter', *args, reject=True)
    run('run-precompiled', first, '--num-extra-executions', '1', *args, reject=True)
    # An unchecked image must not run under a fuel budget, even a zero one.
    unsupported = 'do not support Wasm execution controls'
    assert unsupported in run(first, *load, '--gas-limit', '0', reject=True)
    controlled = folder / 'controlled.dtvm'
    assert unsupported in run(wasm, '--precompile', controlled,
                              '--gas-limit', '100', reject=True)
    assert not controlled.exists()
    run(first, *load, '--expected-wasm', wat, reject=True)
    wasm.unlink()
    output = run('run-precompiled', second, *args, '--enable-statistics')
    assert '0x2a:i32' in output and 'JIT Compilation:' not in output
    output = run(first, *load, '--enable-statistics')
    assert '0x2a:i32' in output and 'JIT Compilation:' not in output
    assert '0x9:i32' in run(first, '--load-precompiled', '-f', 'answer', '--args', '1')
    run(first, *args, reject=True)
    run(first, *load, '-m', 'interpreter', reject=True)
    run(first, *load, '--disable-bulk-memory', reject=True)

    for bad in (data[:10], data[:-1], data + b'x', data[:-33] + bytes([data[-33] ^ 1]) + data[-32:]):
        second.write_bytes(bad)
        run(second, *load, reject=True)
        run('run-precompiled', second, *args, reject=True)

    # Recompute the checksum so each structural check is exercised directly.
    magic, version, size, code, count, slots = struct.unpack_from('<6I', data)
    assert magic == int.from_bytes(b'DTVM', 'little') and version == 1 and slots
    start = len(data) - 32 - code - 4 * (count + slots)

    def reject_word(offset, value, reason):
        payload = bytearray(data[:-32])
        struct.pack_into('<I', payload, offset, value)
        second.write_bytes(payload + hashlib.blake2b(payload, digest_size=32).digest())
        assert reason in run(second, *load, reject=True)

    key = 24 + size
    arm = platform.machine().lower() in ('aarch64', 'arm64')
    assert struct.unpack_from('<I', data, key)[0] == (2 if arm else 1)
    reject_word(4, version + 1, 'unknown artifact format or version')
    reject_word(key, 1 if arm else 2, 'incompatible target')
    if arm:
        os_id = 2 if sys.platform == 'darwin' else 1
        assert struct.unpack_from('<I', data, key + 4)[0] == os_id
        reject_word(key + 4, 3 - os_id, 'incompatible target')
        features = struct.unpack_from('<I', data, key + 8)[0]
        reject_word(key + 8, features ^ 1, 'incompatible target')
        reject_word(start + 4, 1, 'unaligned ARM64 function offset')
        reject_word(start + 4 * count, 1, 'unaligned ARM64 relocation offset')

    for offset in (0, 8, 12, 16, 20, start, start + 4 * count):
        reject_word(offset, 0xffffffff, 'failed to load module')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        test(Path(directory))
        test_profiles(Path(directory))
