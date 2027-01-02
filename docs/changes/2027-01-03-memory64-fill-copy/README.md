# Change: Bounded memory64 fill, copy and SIMD readback

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview and motivation

The Wasmtime 52.0.1 comparison fills sixteen bytes, copies them with overlap
and reads the last lane of a vector. Supporting fill alone leaves that guest
unable to load.

## Impact and compatibility

Extend the [action module](../../modules/action/spec.md) interpreter only.
Keep bulk memory and fixed-width SIMD independently gated. No changes to
allocation, imports, memory.init, active data, strict profiles or JIT support.

## Implementation plan

1. Validate fill and copy using the declared address type. Check each wide
   operand before passing it to the existing bounded memory helpers.
2. Share width-aware SIMD decoding across validation, execution and block scans.
3. Compare the original guest with Wasmtime and test traps and strict rejection.

## Risks

Narrowing or overflowing an effective address could alias low memory. Test
high operands, exact-end empty ranges and offsets that would wrap.
