# Change: Bounded Core memory64 in the interpreter

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Run single defined i64-indexed memories in the community interpreter without
changing the allocator ABI. This is a subset of Wasmtime v52.0.1, not parity.

## Impact and compatibility

The common profile selects eligibility. The action loader records the actual
index type on the runtime module. Keep strict dWasm, Wasm 1.0, tables, imports
and both JITs on memory32. Reject memory64 active data, bulk memory operations
and SIMD instructions until they have width-aware implementations.

## Implementation plan

1. Decode unsigned 64-bit limits and offsets; enforce the existing 65536-page
   limit before narrowing. Validate operand and result widths.
2. Implement scalar accesses and size/grow; exclude memory32 instruction fusion.
3. Exercise binary fixtures in the native boundary suite across profiles.

## Risks

High address bits or offset overflow could alias low memory. Reject out-of-range
components before pointer arithmetic; test wide deltas and trapping accesses.
