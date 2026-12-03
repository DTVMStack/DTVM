# Change: Group Singlepass native code emission

- **Status**: Proposed
- **Date**: 2026-12-03
- **Tier**: Light

## Overview

Share an AsmJit code holder across consecutive functions in larger Linux x64
Singlepass compilations. Bound each group by function count and Wasm body size.
Record entry offsets in the shared text buffer and patch guest calls using
offsets relative to their containing function.

## Motivation

Per-function code holders repeat code-buffer and label allocations. They also
build separate address tables for calls to the same runtime helpers.

## Impact

See the [Singlepass compilation pipeline](../../modules/singlepass/spec.md#compilation-pipeline).
The group boundaries and final placement depend on the module's function order
and sizes. The worker split is independent of code layout. dMIR compilation
uses its existing pipeline.

## Checklist

- [x] Implementation complete
- [x] Cross-group call regression test added
- [x] Singlepass module specification updated
- [x] Release, software-check, and dWASM tests pass
