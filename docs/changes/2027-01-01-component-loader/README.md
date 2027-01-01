# Change: load scalar Component Model exports

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview

Add an opt-in C++ component instance for a closed, synchronous subset of
[Component Model binaries](https://github.com/WebAssembly/component-model/blob/main/design/mvp/Binary.md).

## Motivation

[Issue 839](https://github.com/DTVMStack/DTVM/issues/839) needs a path from a
component binary to a callable export without treating the container as core Wasm.

## Impact

### Affected Modules

[action](../../modules/action/spec.md#closed-component-loader) owns decoding and calls.
[runtime](../../modules/runtime/spec.md) exposes an import check,
[common](../../modules/common/spec.md) adds an unsupported-feature error and
[tests](../../modules/tests/spec.md) covers the subset in wasmBoundaryGlobalTests.

### Affected Contracts

The caller owns the runtime. The component owns its embedded module and
isolation. Validate the entire container before instantiating guest code.

### Compatibility

Leave core module loading, profiles and CLI unchanged.

## Implementation Plan

- [x] Decode bounded sections and resolve aliases against one closed core module.
- [x] Check canonical lift signatures and adapt integer and boolean values.
- [x] Exercise a reference-validated binary and malformed variants under CTest.

## Compatibility Notes

Future increments need multi-module linking, imports and canon lower, WIT
world/interface bindings, strings/lists, records/variants and owned/borrowed
resources. This is not general wasm32-wasip2 support.

## Risks

Reject unknown forms instead of skipping semantic sections. Keep the module
outside the runtime's name cache to avoid collisions between components.
Bound index spaces and check references at declaration time.
