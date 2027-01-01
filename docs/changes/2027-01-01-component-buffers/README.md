# Change: canonical strings and byte lists

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

Extend the closed component subset for [issue 839](https://github.com/DTVMStack/DTVM/issues/839)
to pass text and opaque bytes without exposing guest pointers.

## Impact and compatibility

The [action loader](../../modules/action/spec.md#closed-component-loader)
extends its internal C++ value variant. Runtime provides a read-only memory
export lookup. Scalar call sites and core module loading stay unchanged.

## Implementation plan

- [x] Validate list definitions, memory aliases, options and flat signatures.
- [x] Copy arguments through guest realloc and lift indirect results.
- [x] Exercise valid and malformed components in wasmBoundaryGlobalTests.

## Risks

Guest calls can grow memory. Resolve addresses after each call, check ranges
before access and bound copies independently of guest memory size.
