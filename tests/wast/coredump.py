# Copyright (C) 2027 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Decode a partial Wasm core dump from a real guest trap."""

from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile


def u32(stream):
    value = 0
    for shift in range(0, 35, 7):
        byte = stream.read(1)[0]
        value |= (byte & 127) << shift
        if byte < 128:
            return value
    raise AssertionError("invalid u32")


def blob(stream):
    size = u32(stream)
    data = stream.read(size)
    assert len(data) == size
    return data


def decode(path, module, frames):
    subprocess.run(["wasm-validate", path], check=True)
    sections = {}
    stream = BytesIO(path.read_bytes())
    assert stream.read(8) == b"\0asm\1\0\0\0"
    while section := stream.read(1):
        payload = BytesIO(blob(stream))
        key = blob(payload).decode() if section == b"\0" else section[0]
        assert key not in sections
        sections[key] = payload

    assert sections["core"].read(1) == b"\0"
    assert blob(sections["core"]) == module
    assert sections["coremodules"].read(2) == b"\1\0"
    assert blob(sections["coremodules"]) == module
    assert sections["coreinstances"].read() == b"\1\0\0\1\0\0"
    assert b"unreachable" in blob(sections["dtvm.trap"]).lower()
    stack = sections["corestack"]
    assert stack.read(1) == b"\0" and blob(stack) == b"main"
    assert u32(stack) == len(frames)
    for index in frames:
        assert stack.read(2) == b"\0\0" and u32(stack) == index
        assert stack.read(3) == b"\0\0\0"
    assert not stack.read()
    assert sections[5].read() == b"\1\0\x11"
    data = sections[11]
    assert data.read(5) == b"\1\0\x41\0\x0b"
    memory = blob(data)
    assert len(memory) == 1 << 20 and memory[32:36] == b"DTVM"


def test(folder, cli, mode):
    wat = folder / "guest.wat"
    wat.write_text("""
    (module
      (memory 17)
      (func $fail
        i32.const 32 i32.const 0x4d565444 i32.store unreachable)
      (func (export "main") call $fail)
      (func (export "ok")))
    """)
    wasm = folder / "guest.wasm"
    subprocess.run(["wat2wasm", wat, "-o", wasm], check=True)
    dump = folder / "guest.core"

    def run(*args, status=1):
        result = subprocess.run([cli, wasm.name, "-m", mode, *args], cwd=folder,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        assert result.returncode == status, result.stdout
        return result.stdout.lower()

    baseline = run()
    assert b"unreachable" in baseline and b"core dump" not in baseline
    assert set(folder.iterdir()) == {wat, wasm}
    option = ["--coredump", dump.name]
    run(*option, "-f", "ok", status=0)
    run(*option, "-f", "missing")
    assert not dump.exists()
    assert b"unreachable" in run(*option)
    assert not dump.stat().st_mode & 0o077
    decode(dump, wasm.name.encode(), [0, 1] if mode == "interpreter" else [1])
    original = dump.read_bytes()
    failed = run(*option)
    assert b"unreachable" in failed and b"failed to write" in failed
    assert dump.read_bytes() == original
    dump.unlink()
    assert b"unreachable" in run(*option, "-f", "main")
    assert dump.read_bytes() == original


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp), Path(sys.argv[1]).resolve(), sys.argv[2])
