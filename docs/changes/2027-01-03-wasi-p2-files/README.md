# Change: read-only Preview 2 filesystem descriptors

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview and motivation

Exercise the standard filesystem interfaces for #835 without ambient access
or host filesystem nondeterminism.

## Impact and compatibility

Extend the [linker](../../modules/action/spec.md) and the
[fixture host](../../modules/host/spec.md) with an optional flat preopen.
No change to core Wasm, Preview 1 or dWasm.

## Implementation plan

1. Validate named filesystem flags and enum shapes at link time.
2. Grant owned descriptors for configured bytes only; support type and positional reads.
3. Compare the same component with Wasmtime and exercise traps and denied rights.

## Risks

Use distinct error domains, validate every guest range, and reject non-leaf
paths rather than interpreting separators, parent components or links.
