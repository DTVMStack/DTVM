# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Check profile isolation at the CLI, including argument ordering."""

from pathlib import Path
import subprocess
import sys
import tempfile


def check(module, code, expected, *options):
    cmd = [sys.argv[1], "-m", "interpreter", "-f", "run", *options, module]
    result = subprocess.run(cmd, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT)
    if result.returncode != code or expected not in result.stdout:
        raise AssertionError((cmd, result.returncode, result.stdout))


with tempfile.TemporaryDirectory() as folder:
    core = Path(folder) / "core.wasm"
    bulk = Path(folder) / "bulk.wasm"
    for path, body in [(core, "i32.const 42"),
                       (bulk, """i32.const 0 i32.const 42 i32.const 1 memory.fill
                                 i32.const 0 i32.load8_u""")]:
        wat = f'(module (memory 1) (func (export "run") (result i32) {body}))'
        subprocess.run(["wat2wasm", "-", "-o", path], input=wat, text=True,
                       check=True)

    for profile in ("wasm-1.0", "dwasm-strict"):
        preset = ("--wasm-profile", profile)
        check(core, 0, "0x2a:i32", *preset, "--disable-bulk-memory")
        check(bulk, 1, "memory.fill", *preset)
        check(bulk, 1, "strict Wasm profile", *preset, "--enable-bulk-memory")
        for feature in ("bulk-memory", "nontrapping-fptoint", "mutable-globals",
                        "extended-const", "typed-select"):
            check(core, 1, "strict Wasm profile", "--enable-" + feature, *preset)

    if sys.argv[2] == "1":
        check(bulk, 1, "dWasm requires", "--enable-bulk-memory")
    else:
        check(bulk, 0, "0x2a:i32", "--wasm-profile", "community",
              "--enable-bulk-memory")
        check(bulk, 1, "memory.fill", "--disable-bulk-memory")
