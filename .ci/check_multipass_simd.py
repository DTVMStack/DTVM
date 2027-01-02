#!/usr/bin/env python3
"""Compare one fixed-width case per opcode against WABT on the native JIT."""

from pathlib import Path
import subprocess
import sys
import tempfile


def make_function(name, result, args, lanes):
    op = name.lower().replace("_", ".", 1)
    if lanes:
        op += f" {lanes - 1}"
    if name == "I8X16_SHUFFLE":
        op += " " + " ".join(map(str, range(28, 12, -1)))
    if name == "V128_CONST":
        op += " i64x2 33 99"

    # Positive finite operands avoid nondeterministic NaN payloads.
    vectors = [
        "(v128.const i32x4 0x3f800000 0x40400000 0x40800000 0x40a00000)",
        "(v128.const i32x4 0x40000000 0x3f800000 0x40000000 0x40800000)",
        "(v128.const i64x2 193 912)",
    ]
    values = [
        vectors[i] if ty == "V128" else f"({ty.lower()}.const 3)"
        for i, ty in enumerate(args) if ty != "VOID"
    ]
    expr = f"({op} {' '.join(values)})"
    if result == "VOID":
        expr += " (v128.load (i32.const 0))"
        result = "V128"
    # Compare exact bits without depending on vector or float text formatting.
    if result == "V128":
        expr = (f"(local $v v128) {expr} local.set $v "
                "(i64x2.extract_lane 0 (local.get $v)) "
                "(i64x2.extract_lane 1 (local.get $v))")
        result = "I64 I64"
    elif result in ("F32", "F64"):
        expr += f" i{result[1:]}.reinterpret_{result.lower()}"
        result = "I" + result[1:]
    return f'(func (export "{name}") (result {result.lower()}) {expr})'


def check(build):
    functions = {}
    for line in Path("src/common/wasm_defs/simd.def").read_text().splitlines():
        if line.startswith("SIMD_OP("):
            name, _, result, a, b, c, _, lanes = line[8:-1].split(", ")
            functions[name] = make_function(name, result, [a, b, c], int(lanes))
    if len(functions) != 236:
        raise ValueError("Incomplete fixed-width opcode coverage")
    module = ['(module (memory 1) (data (i32.const 0) "abcdefghijklmnopqrstuvwxyz")',
              *functions.values(), ")"]
    with tempfile.TemporaryDirectory(dir=build / "wast") as directory:
        unit = Path(directory) / "opcodes"
        unit.mkdir()
        wat = unit / "opcodes.wat"
        wasm = unit / "opcodes.wasm"
        wast = unit / "opcodes.wast"
        wat.write_text("\n".join(module))
        subprocess.run(["wat2wasm", wat, "-o", wasm], check=True)
        output = subprocess.check_output(
            ["wasm-interp", wasm, "--run-all-exports"], text=True)
        # Stores affect subsequent loads. Replay in the reference order.
        for line in output.splitlines():
            name, results = line.split("() => ")
            functions.pop(name)
            expected = " ".join(
                f'({value.replace(":", ".const ")})' for value in results.split(", "))
            module.append(f'(assert_return (invoke "{name}") {expected})')
        if functions:
            raise ValueError(f"Missing WABT results: {list(functions)}")
        wast.write_text("\n".join(module))
        subprocess.run(["wast2json", wast, "-o", unit / "opcodes.json"], check=True)
        for flags in ([], ["--enable-multipass-lazy"]):
            subprocess.run([build / "specUnitTests", "--mode", "multipass",
                            "--category", unit.parent.name, "opcodes", *flags],
                           check=True)
        print("Matched all 236 fixed-width opcodes in eager and lazy MultiPass")


if __name__ == "__main__":
    check(Path(sys.argv[1]))
