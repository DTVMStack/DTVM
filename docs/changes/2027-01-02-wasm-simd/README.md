# Change: Fixed-width Core Wasm SIMD in the interpreter

- **Status**: Proposed
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Accept portable vector workloads without depending on native CPU extensions.
Keep deterministic Wasm 1.0 and the default scalar ABI unchanged.

## Impact and compatibility

Common and runtime expose four-cell v128 values in SIMD builds. Action validates
and executes fixed-width instructions. Native import signatures remain scalar.
The interpreter-only feature is opt-in and incompatible with JIT and dWasm.
Relaxed SIMD is excluded.

## Implementation plan

1. Gate types and validate signatures and immediates.
2. Share instruction decoding with block traversal and interpreter execution.
3. Exercise vector operations, traps and scalar profiles in spec tests.

## Risks

Use byte copies for unaligned values, unsigned wrapping arithmetic and widened
address checks. Reject reserved opcodes, invalid lanes and excessive alignment.
