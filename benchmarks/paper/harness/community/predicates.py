#!/usr/bin/env python3
"""Synthetic cross-block predicate diagnostics with the community harness."""

import subprocess

from polybench import run_suite, sha

DRIVER = r"""
unsigned run(void) {
#ifdef ORDERED
    // The range keeps the outer edge predictable. The second test
    // uses a different predicate over the same pair of values.
    unsigned x = 0x1234u, y = 0x7fffffffu, sum = 0;
    for (unsigned i = 0; i < 20000000; ++i) {
        x = x * 1664525u + 1013904223u;
        y += (i & 3);
        unsigned key = x >> 2;
        if (key < y) {
            __asm__ volatile("" : "+r"(key));
            sum += key != y ? key : 0;
        }
    }
    return sum;
#else
    unsigned x = 0x243f6a88u, y = 0x85a308d3u;
    for (unsigned i = 0; i < 5000000; ++i) {
#ifdef TEE
        x = x * 1664525u + 1013904223u;
        y += 743u;
#endif
        if (x < y) {
            // Keep the nested branch visible to the Wasm optimizer.
            // The empty asm preserves the value in the tied register.
            __asm__ volatile("" : "+r"(x));
#ifdef INVALIDATE
            x ^= 0x80000000u;
#endif
#ifdef TEE
            if (x < y) {
                __asm__ volatile("");
                y ^= x;
            } else {
                y += x;
            }
#else
            if (x >= y) {
                __asm__ volatile("");
                y += x;
            } else {
                y ^= x;
            }
#endif
        } else {
            y -= x;
        }
#ifndef TEE
        x = x * 1664525u + 1013904223u;
#endif
    }
    return y;
#endif
}

#ifndef __wasm__
#include <stdio.h>
int main(void) {
    printf("%u\n", run());
    return 0;
}
#endif
"""

CASES = {"inverse": [], "tee": ["-DTEE"], "invalidate": ["-DINVALIDATE"],
         "ordered": ["-DORDERED"]}


def build(folder, case, clang):
    source = folder / "predicates.c"
    source.write_text(DRIVER)
    native = folder / f"{case}.native"
    wasm = folder / f"{case}.wasm"
    common = [clang, "-O3", "-ffreestanding", *CASES[case], str(source)]
    jobs = [common + ["-o", str(native)],
            common + ["--target=wasm32", "-nostdlib", "-Wl,--no-entry",
                      "-Wl,--export=run", "-o", str(wasm)]]
    for job in jobs:
        subprocess.run(job, check=True)
    return native, wasm, {"build": jobs, "sha256": {p.name: sha(p) for p in (source, native, wasm)}}


if __name__ == "__main__":
    run_suite(__doc__, "DTVM synthetic", CASES, build,
              required_results={"inverse": 2681175447, "tee": 2437942741,
                                "invalidate": 2858849447, "ordered": 1819617280})
