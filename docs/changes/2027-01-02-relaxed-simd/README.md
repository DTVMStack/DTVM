# Change: Opt-in Core Wasm relaxed SIMD

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Run binaries using the twenty relaxed vector operations without relying on
host-specific backend choices or changing existing module acceptance by default.

## Impact and compatibility

Common exposes a separate runtime flag in SIMD builds. The CLI opts in only
when SIMD is active. Action validates and executes the additional subopcodes.
Neither scalar profile enables vectors. The dWasm build remains incompatible
with SIMD; the fixed-width instruction set and value ABI are unchanged.

## Implementation plan

1. Check both feature flags at validation and declare the new signatures.
2. Share fixed-width semantics where permitted and add fused arithmetic and dots.
3. Verify binary modules for all operations, malformed input and profile isolation.

## Risks

Use explicit fused operations and NaN canonicalization to avoid implicit
contraction choices. Accumulate dot products without signed overflow.
