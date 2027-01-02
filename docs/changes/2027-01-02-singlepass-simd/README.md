# Change: SinglePass fixed-width SIMD

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Motivation and compatibility

Compile validated fixed-width Wasm SIMD without interpreter fallback. Keep
the feature opt-in; exclude relaxed SIMD, native vector imports and dWasm.

## Plan and risks

1. Share instruction decoding and extend the SinglePass frame and entry ABI.
2. Use packed x64 and AArch64 instructions for vector kernels and share
   deterministic semantics for complex operations.
3. Exercise unaligned memory, bounds traps, NaNs, calls and spills on native
   runners. Keep scalar profiles covered by the existing matrix.
