# Copyright (C) 2026 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Generate the large fixture and verify both eager and lazy guest traces."""

import pathlib
import re
import subprocess
import sys

build = pathlib.Path(sys.argv[1])
wat = build / "stress.wat"
wasm = wat.with_suffix(".wasm")
with wat.open("w") as out:
    out.write("""(module
  (func $leaf unreachable)
  (func $middle call $leaf)
  (func (export "outer") (param i32) call $middle)
  (func $deep (export "deep") (param i32) (result i32)
    local.get 0
    if (result i32)
      local.get 0 i32.const 1 i32.sub call $deep i32.const 1 i32.add
    else
      i32.const 0
    end)
""")
    for i in range(1024):
        out.write(f'  (func (export "f{i}") (result i32) i32.const {i})\n')
    out.write(")\n")

subprocess.run(["wat2wasm", wat, "-o", wasm], check=True)
result = subprocess.check_output([build / "jitStressChecks", wasm], text=True)
print(result)
frames = re.findall(r"^#(\d+)  \$f(\d+)", result, re.MULTILINE)
expected = [(i, 3) for i in range(16)] + [(i, i) for i in range(3)]
if [(int(n), int(f)) for n, f in frames] != expected * 2:
    sys.exit("unexpected guest frame order")
