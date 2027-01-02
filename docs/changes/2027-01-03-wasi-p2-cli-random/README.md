# Change: bounded Preview 2 CLI inputs and random imports

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Light

## Overview and motivation

Extend the [fixture host](../../modules/host/spec.md#wasi-020-fixtures)
without inheriting ambient process data or silently substituting a PRNG
for secure randomness.

## Impact and plan

1. Bound aggregate CLI data for the existing single-page profile.
2. Bind insecure bytes, words and seed per instance. Require an explicit
   entropy provider to link secure random; leave dWasm and core Wasm unchanged.
3. Compare standard components on Wasmtime v52.0.1 and DTVM and exercise
   negative cases in the component loader tests.
