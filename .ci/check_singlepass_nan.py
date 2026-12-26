#!/usr/bin/env python3
"""Check observable Wasm float bits, not the spec suite's NaN classes."""

import argparse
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
    yield "signal", f"({f}.add {x} {one})", snan, canonical
    yield "after", f"({f}.neg ({f}.add {x} {one}))", payload, sign | canonical
    yield "bits", x, snan, snan
    yield "abs", f"({f}.abs {x})", snan, snan ^ sign
    yield "neg", f"({f}.neg {x})", snan, snan ^ sign
    yield "copy", f"({f}.copysign {x} {one})", snan, snan ^ sign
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
            functions.append(f'(func (export "{name}") (param i{width}) (result i{out}) '
                             f'(i{out}.reinterpret_f{out} {expr}))')
            signed = arg - (1 << width) if arg >> (width - 1) else arg
            tests.append((name, signed, f"{expected:#x}:i{out}"))
    wat = wasm.with_suffix(".wat")
    wat.write_text("(module\n" + "\n".join(functions) + "\n)")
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
        samples = {base: [], head: []}
        outputs = set()
        for i in range(13):
            for binary in ((head, base) if i % 2 else (base, head)):
                start = time.perf_counter_ns()
                outputs.add(run(binary, wasm, "singlepass", "run", iterations))
                elapsed = time.perf_counter_ns() - start
                if i:  # discard warm-up
                    samples[binary].append(elapsed / iterations)
        if len(outputs) != 1:
            raise SystemExit(f"f{width} loop results differ: {outputs}")
        before, after = (statistics.median(samples[b]) for b in (base, head))
        print(f"f{width} {outputs.pop()}: {before:.4f} -> {after:.4f} ns/iteration "
              f"({after / before - 1:+.1%})")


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
