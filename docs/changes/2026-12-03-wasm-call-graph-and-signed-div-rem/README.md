# Change: Reduce Wasm loading and signed arithmetic costs

- **Status**: Proposed
- **Date**: 2026-12-03
- **Tier**: Full

## Overview

Remove the speculative call graph left over from the old Lazy scheduling
policy. Validate direct and indirect calls and element segments as before.
Keep the existing priority for start and exported functions.

Lower x64 Singlepass signed division and remainder by immediate powers of
two using arithmetic shifts and masks. Preserve truncation toward zero, the
sign of remainders, and signed division overflow.

## Motivation

Loading a module could visit every matching function-table entry at every
indirect call site even though no active scheduling policy read the graph.
In Singlepass, signed division and remainder by immediate powers of two
needed a hardware division in the generated code.

## Impact

The [compiler](../../modules/compiler/spec.md) schedules compilation using
the existing entry points and function stubs. The
[Singlepass backend](../../modules/singlepass/spec.md) changes its native x64
instruction selection for eligible signed arithmetic.

## Verification

- [x] Measure module loading and signed arithmetic independently
- [x] Compare the combined Release build with main and Wasmtime
- [x] Check Wasm spec cases, indirect calls, and arithmetic edge cases
- [x] Compare normalized frontend and optimized dMIR dumps
