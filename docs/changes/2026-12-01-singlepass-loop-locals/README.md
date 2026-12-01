# Change: Reduce x64 Singlepass loop and constant-division costs

- **Status**: Implemented
- **Date**: 2026-12-01
- **Tier**: Full

## Overview

Use the existing Wasm validation pass to identify one non-parameter scalar
`f64` local per function that is both read and written in loops. Give that local
a fixed register in x64 Singlepass. The normal call sequence preserves it
across guest calls and runtime helpers.

Lower unsigned `i32` division and remainder by a nonzero constant to shifts,
masks, or compact multiply-high sequences in x64 Singlepass. When a reciprocal
requires an additional correction, use the existing native division. Zero
divisors use the existing trap path.

## Motivation

The innermost `2mm` loop in PolyBench reads and writes a native stack slot for
the floating-point accumulator on every iteration. `atax` has the same dependent
stack traffic. The stack round trip is on the loop's critical path. PolyBench
initialization also repeatedly uses unsigned division or remainder with a
statically known divisor.

## Impact

The [Wasm action layer](../../modules/action/spec.md) collects the optional hint
during validation for x64 Singlepass. The
[Singlepass compiler](../../modules/singlepass/spec.md) applies it to the frame
layout. The hint uses source loop depth, access count, and lowest local index
to resolve ties. Public APIs and Wasm instruction semantics are unchanged.
The choices depend on Wasm bytecode and its declared types. The register
reservation can add one 16-byte save and restore across a returning call.

## Verification

- [x] Separate the floating-point accumulator, integer index and register-copy
  experiments
- [x] Measure constant division and remainder separately
- [x] Verify locals across calls, mutations, bounds traps and memory growth
- [x] Compare end-to-end paper cases and the steady PolyBench kernels
- [x] Verify dMIR in eager and lazy Multipass and run the DWasm fixtures
