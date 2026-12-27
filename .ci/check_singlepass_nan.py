#!/usr/bin/env python3
"""Check observable Wasm float bits, not the spec suite's NaN classes."""

import argparse
import json
import statistics
import subprocess
import tempfile
import time
from pathlib import Path


def cases(width, payload, canonical):
    f = f"f{width}"
    x = f"({f}.reinterpret_i{width} (local.get 0))"
    one = f"({f}.const 1)"
    sign = 1 << (width - 1)
    quiet = 1 << (22 if width == 32 else 51)
    for op in ("add", "sub", "mul", "div", "min", "max"):
        yield op, f"({f}.{op} {x} {one})", payload, canonical
    for op in ("sqrt", "ceil", "floor", "trunc", "nearest"):
        yield op, f"({f}.{op} {x})", payload, canonical
    yield "rhs", f"({f}.add {one} {x})", payload, canonical
    yield "invalid", f"({f}.div {x} {x})", 0, canonical
    yield "zero", f"({f}.mul {x} {one})", sign, sign
    yield "infinity", f"({f}.div {one} {x})", 0, canonical ^ quiet
    # Signaling NaNs must not even be quieted by bitwise operations.
    snan = payload ^ quiet
    yield "imm", f"({f}.const -0.25)", 0, (0xBE800000 if width == 32 else 0xBFD0000000000000)
    yield "raw", f"({f}.const -nan:0x12345)", 0, sign | (canonical ^ quiet) | 0x12345
    product = f"({f}.mul {x} {one})"
    yield "chain", f"({f}.sub {one} ({f}.add {product} {one}))", snan, canonical
    yield "boundary", f"({f}.copysign {product} {x})", snan, sign | canonical
    yield "signal", f"({f}.add {x} {one})", snan, canonical
    yield "after", f"({f}.neg ({f}.add {x} {one}))", payload, sign | canonical
    yield "bits", x, snan, snan
    yield "abs", f"({f}.abs {x})", snan, snan ^ sign
    yield "neg", f"({f}.neg {x})", snan, snan ^ sign
    yield "copy", f"({f}.copysign {x} {one})", snan, snan ^ sign
    # Exercise the register-backed recurrence and its first bit observer.
    for name, arg, expected in [("loop_nan", snan, sign | canonical),
                                ("loop_zero", sign, 0)]:
        yield name, f"""(local.set $x {x})
            (local.set $done (i32.const 3))
            (loop $repeat
              (local.set $x ({f}.add ({f}.mul (local.get $x) {one}) ({f}.const -0)))
              (br_if $repeat (local.tee $done (i32.sub (local.get $done) (i32.const 1)))))
            ({f}.neg (local.get $x))""", arg, expected
    for name, arg, expected in [("loop_store_nan", snan, canonical),
                                ("loop_store_one", 0x3F800000 if width == 32 else
                                 0x3FF0000000000000, 0x40400000 if width == 32 else
                                 0x4008000000000000)]:
        yield name, f"""(local.set $p (i32.const 1))
            ({f}.store (local.get $p) {x})
            (local.set $done (i32.const 3))
            (loop $repeat
              ({f}.store offset=16 (local.get $p)
                (local.tee $x ({f}.add (local.get $x)
                  ({f}.mul ({f}.load (local.get $p)) ({f}.load (local.get $p))))))
              (br_if $repeat (local.tee $done (i32.sub (local.get $done) (i32.const 1)))))
            ({f}.load offset=16 (local.get $p))""", arg, expected
    yield "convert", f"({f}.convert_i{width}_s (local.get 0))", 1, (
        0x3F800000 if width == 32 else 0x3FF0000000000000)
    if width == 32:
        yield "promote", f"(f64.promote_f32 {x})", snan, 0x7FF8000000000000
    else:
        yield "demote", f"(f32.demote_f64 {x})", payload, 0x7FC00000


def run(dtvm, wasm, mode, name, arg):
    return subprocess.check_output(
        [dtvm, wasm, "-m", mode, "-f", name, f"--args={arg}"], text=True
    ).strip()


def check(dtvm, mode, wasm, base):
    functions = []
    tests = []
    for width, payload, canonical in [
        (32, 0xFFC12345, 0x7FC00000),
        (64, 0xFFF8123456789ABC, 0x7FF8000000000000),
    ]:
        for op, expr, arg, expected in cases(width, payload, canonical):
            name = f"{op}{width}"
            out = {"promote": 64, "demote": 32}.get(op, width)
            if op.startswith("loop_"):
                body = f"(local $x f{width}) (local $done i32) (local $p i32) {expr} i{out}.reinterpret_f{out}"
            else:
                body = f"(i{out}.reinterpret_f{out} {expr})"
            functions.append(f'(func (export "{name}") (param i{width}) (result i{out}) {body})')
            signed = arg - (1 << width) if arg >> (width - 1) else arg
            tests.append((name, signed, f"{expected:#x}:i{out}"))
    wat = wasm.with_suffix(".wat")
    wat.write_text("(module (memory 1)\n" + "\n".join(functions) + "\n)")
    subprocess.run(["wat2wasm", wat, "-o", wasm], check=True)
    failures = 0
    for name, arg, expected in tests:
        result = run(dtvm, wasm, mode, name, arg)
        if base:
            print(name, run(base, wasm, mode, name, arg), "->", result)
        else:
            print(name, result)
        if result != expected:
            print("expected", expected)
            failures += 1
    if failures:
        raise SystemExit(f"{failures}/{len(tests)} wrong bit patterns")


def benchmark(base, head, wasm):
    # Include startup and compilation; keep both binaries on the same runner.
    iterations = 50_000_000
    for width, value in [(32, "(local.get $x)"),
                         (64, "(f64.mul (local.get $x) (f64.const 0.9999999))")]:
        wat = wasm.with_suffix(".wat")
        wat.write_text(f"""(module (func (export "run") (param $n i32) (result i{width})
          (local $x f{width})
          (loop $loop
            (local.set $x (f{width}.add {value} (f{width}.const 0.25)))
            (br_if $loop (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
          (i{width}.reinterpret_f{width} (local.get $x))))""")
        subprocess.run(["wat2wasm", wat, "-o", wasm], check=True)
        measure(base, head, wasm, ["-f", "run", f"--args={iterations}"],
                f"f{width}", iterations, "ns/iteration")

    root = Path(__file__).resolve().parents[1] / "benchmarks"
    for name in ("atax", "bicg"):
        module = root / "paper/benchmarks/polybenchc" / f"{name}.wasm"
        measure(base, head, module, [], name)
    measure(base, head, root / "workloads/lz4_roundtrip.wasm",
            ["-f", "run", "--args=10000"], "lz4_roundtrip")


def measure(base, head, module, options, name, divisor=1_000_000, unit="ms"):
    samples = {base: [], head: []}
    outputs = set()
    for i in range(21):
        for binary in ((head, base) if i % 2 else (base, head)):
            start = time.perf_counter_ns()
            output = subprocess.check_output(
                [binary, module, "-m", "singlepass", *options],
                stderr=subprocess.STDOUT)
            elapsed = time.perf_counter_ns() - start
            outputs.add(output)
            if i:  # discard warm-up
                samples[binary].append(elapsed / divisor)
    print("samples", name, json.dumps({str(b): times for b, times in samples.items()}))
    if len(outputs) != 1:
        raise SystemExit(f"{name} results differ")
    before, after = (statistics.median(samples[b]) for b in (base, head))
    changes = sorted(y / x - 1 for x, y in zip(samples[base], samples[head]))
    # Sign-test interval for the median: ranks 6 and 15 of 20 pairs.
    print(f"{name}: {before:.4f} -> {after:.4f} {unit}; "
          f"paired median {statistics.median(changes):+.2%}, "
          f"95.9% CI [{changes[5]:+.2%}, {changes[14]:+.2%}]")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dtvm")
    parser.add_argument("--mode", default="singlepass")
    parser.add_argument("--base", help="also compare and time a SinglePass baseline")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        check(args.dtvm, args.mode, Path(tmp) / "bits.wasm", args.base)
        if args.base:
            benchmark(args.base, args.dtvm, Path(tmp) / "bench.wasm")
