# Change: Fixed-width SIMD for MultiPass

- **Status**: Proposed
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation
Run validated fixed-width SIMD in compiled Wasm functions without interpreter fallback.

## Impact and compatibility
Action decodes SIMD for the compiler. MultiPass carries pairs of i64 through
dMIR and the native entrypoint; vector results use instance result slots.
Preserve the scalar ABI, profile validation, and dWasm build exclusion.

## Implementation plan
1. Enable the MultiPass combination and expand vector signatures.
2. Lower vector flow and use shared lane semantics for complex operations.
3. Verify native execution and scalar profile isolation on both targets.
