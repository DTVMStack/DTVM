# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Offline CTest smoke tests and optional Wasmtime testsuite comparison."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile


def run(wasm, *args, mode="interpreter", error=None):
    cmd = [options.dtvm, wasm, "-m", mode, *args]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=15)
    if (proc.returncode < 0 or bool(proc.returncode) != bool(error)
            or (error and error not in proc.stdout)):
        raise AssertionError((cmd, proc.returncode, proc.stdout))
    return proc.stdout


def smoke(directory):
    # (tag (param i32)) (func i32.const 42 throw 0)
    # (func (export "run") (result i32)
    #   (try_table (catch 0 0) (call 0)) unreachable)
    module = bytes.fromhex("""
        0061736d01000000 010c0360017f006000006000017f 0303020102 0d03010000
        0707010372756e0001 0a1502 0600412a08000b 0c001f400100000010000b000b
    """)
    wasm = directory / "test.wasm"
    wasm.write_bytes(module)
    gated = "exceptions require the community interpreter"
    for profile in ["wasm-1.0", "dwasm-strict"]:
        run(wasm, "-f", "run", "--wasm-profile", profile, error=gated)
    run(wasm, "-f", "run", "--disable-exceptions", error=gated)
    for mode in options.modes:
        if mode != "off":
            run(wasm, "-f", "run", mode=mode, error=gated)
            if mode == "multipass":
                run(wasm, "-f", "run", "--enable-multipass-lazy",
                    mode=mode, error=gated)
    if options.profile == "strict":
        run(wasm, "-f", "run", "--wasm-profile", "community",
            error="dWasm requires strict")
        return
    assert "0x2a:i32" in run(wasm, "-f", "run")
    assert "0x2a:i32" in run(wasm, "-f", "run", "--gas-limit", "100")
    for offset, value, error in [
        (0x1e, 1, "invalid value type"),  # tag attribute
        (0x1f, 2, "invalid value type"),  # nonempty tag results
        (0x1f, 3, "unknown type"),
        (0x31, 1, "unknown tag"),
        (0x38, 1, "invalid value type"),  # catch_ref
        (0x38, 3, "invalid value type"),  # catch_all_ref
        (0x39, 1, "unknown tag"),
        (0x3a, 1, "unknown label"),
        (0x15, 0x7e, "type mismatch"),  # catch target expects i64
    ]:
        invalid = bytearray(module)
        invalid[offset] = value
        wasm.write_bytes(invalid)
        run(wasm, "-f", "run", error=error)

    # No tag section: the instructions themselves must be gated.
    header = bytes.fromhex("0061736d01000000 010401600000 03020100 0707010372756e0000")
    wasm.write_bytes(header + bytes.fromhex("0a080106001f40000b0b"))
    run(wasm, "-f", "run")
    run(wasm, "-f", "run", "--wasm-profile", "wasm-1.0", error=gated)
    for mode in options.modes:
        if mode != "off":
            run(wasm, "-f", "run", mode=mode, error=gated)
    wasm.write_bytes(header + bytes.fromhex("0a0601040008000b"))
    run(wasm, "-f", "run", "--disable-exceptions", error=gated)
    run(wasm, "-f", "run", error="unknown tag")


def number(arg):
    value = int(arg["value"])
    if arg["type"] == "f32":
        return struct.unpack("<f", struct.pack("<I", value))[0]
    if arg["type"] == "f64":
        return struct.unpack("<d", struct.pack("<Q", value))[0]
    return value


def check_script(script):
    # Wasmtime's validator uses shorter diagnostics than the spec interpreter.
    text = re.sub(r'"type mismatch: instruction requires [^"]+"',
                  '"type mismatch"', script.read_text())
    script.write_text(text)
    subprocess.run(["wasmtime", "wast", "-W", "exceptions=y", script], check=True)
    data = subprocess.check_output(["wasm-tools", "json-from-wast", script.name],
                                   cwd=script.parent)
    count = 0
    for command in json.loads(data)["commands"]:
        kind = command["type"]
        if kind == "module":
            wasm = script.parent / command["filename"]
            continue
        count += 1
        if kind == "assert_invalid":
            error = {"non-empty tag result type": "invalid value type",
                     "unknown tag 0": "unknown tag"}.get(command["text"], command["text"])
            run(script.parent / command["filename"], error=error)
            continue
        action = command["action"]
        args = ["-f", action["field"]]
        if action["args"]:
            args.extend(["--args", *[str(number(a)) for a in action["args"]]])
        if kind == "assert_exception":
            run(wasm, *args, error="uncaught Wasm exception")
        elif kind == "assert_trap":
            run(wasm, *args, error=command["text"])
        else:
            assert kind == "assert_return"
            output = run(wasm, *args)
            expected = []
            for result in command["expected"]:
                value = number(result)
                ty = result["type"]
                if ty.startswith("i"):
                    value %= 1 << int(ty[1:])
                    expected.append(f"{value:#x}:{ty}")
                else:
                    expected.append(f"{value:.7g}:{ty}")
            actual = [s for s in output.splitlines() if re.search(r":[if]\d+$", s)]
            assert actual == expected, (action, expected, output)
    print(script.name, count, "assertions passed")


def upstream(directory):
    # WebAssembly/testsuite at Wasmtime v52.0.1's tests/spec_testsuite gitlink.
    assert "wasmtime 52.0.1 " in subprocess.check_output(
        ["wasmtime", "--version"], text=True)
    for name, digest, ranges in [
        ("throw", "a0deb9073850b6b3fe2b6e8928fdf32a83a2d00b3e77744c9a81b10aa30f3bf8",
         [(1, 55)]),
        ("tag", "15a8c36165de51b8d006f5d2afb3a6e9b69ea4d9915451c86a1a62b74843957f",
         [(18, 21)]),
        # Omit linking, references and quoted syntax tests.
        ("try_table", "3e23f9755ad5ed1319394f496de31e5c3ec564a265afb6be68f963efb398fc1d",
         [(10, 10), (14, 149), (194, 204), (225, 234), (253, 311),
          (326, 326), (331, 332), (337, 340), (386, 393), (499, 523)]),
    ]:
        script = directory / (name + ".wast")
        source = (options.testsuite / script.name).read_bytes()
        assert hashlib.sha256(source).hexdigest() == digest
        if options.tail_calls and name == "try_table":
            ranges = sorted(ranges + [(235, 251), (334, 335)])
        lines = source.splitlines(keepends=True)
        script.write_bytes(b"".join(line for a, b in ranges for line in lines[a-1:b]))
        check_script(script)

    # Repeatedly unwind two calls, reclaim their locals and branch to a loop
    # parameter (not its result). A leaked frame would exhaust the stack.
    stress = directory / "unwind.wast"
    stress.write_text("""
    (module
      (tag (param i32))
      (func $raise (param i32) (local i64) local.get 0 throw 0)
      (func $forward (param i32) (local i64) local.get 0 call $raise)
      (func (export "run") (result i32) (local i32)
        i32.const 20000
        (loop $retry (param i32)
          local.tee 0 i32.eqz if i32.const 42 return end
          (try_table (catch 0 $retry)
            local.get 0 i32.const 1 i32.sub call $forward))
        unreachable))
    (assert_return (invoke "run") (i32.const 42))
    """)
    check_script(stress)
    if options.tail_calls:
        # Replace a frame with a wider one. Only the surviving parent may
        # handle the exception, even when the entry frame itself is replaced.
        tail = directory / "tail-unwind.wast"
        tail.write_text("""
        (module
          (tag (param i32))
          (func $raise (param i32 i64) (result i32) (local i64 i64)
            local.get 0 throw 0)
          (func $replace (export "replace") (result i32)
            (block $inner (result i32)
              (try_table (catch 0 $inner)
                i32.const 42 i64.const 0 return_call $raise)
              unreachable)
            drop i32.const 0)
          (func (export "parent") (result i32)
            (try_table (catch 0 0) call $replace drop)
            unreachable))
        (assert_exception (invoke "replace"))
        (assert_return (invoke "parent") (i32.const 42))
        """)
        check_script(tail)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dtvm")
    parser.add_argument("profile", choices=["community", "strict"])
    parser.add_argument("modes", nargs="*")
    parser.add_argument("--testsuite", type=Path)
    parser.add_argument("--tail-calls", action="store_true",
                        help="include combined EH and tail-call tests with --testsuite")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        smoke(Path(tmp))
        if options.testsuite:
            upstream(Path(tmp))
