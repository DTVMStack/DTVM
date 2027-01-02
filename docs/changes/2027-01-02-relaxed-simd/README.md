# Change: Core Wasm relaxed SIMD in community SIMD builds

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Run binaries using the twenty relaxed vector operations without relying on
host-specific backend choices or changing either scalar profile.

## Impact and compatibility

Community SIMD builds enable relaxed SIMD by default like Wasmtime. Embedders
and CLI users can disable it separately to retain fixed-width-only validation.
Neither scalar profile enables vectors. The dWasm build remains incompatible
with SIMD; the fixed-width instruction set and value ABI are unchanged.

## Implementation plan

1. Check both feature flags at validation and declare the new signatures.
2. Share fixed-width semantics where permitted and add fused arithmetic and dots.
3. Verify binary modules for all operations, malformed input and profile isolation.

## Risks

Use explicit fused operations and NaN canonicalization to avoid implicit
contraction choices. Accumulate dot products without signed overflow.
