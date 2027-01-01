# Change: Host bindings for non-function Wasm imports

- **Status**: Proposed
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

[Issue #840](https://github.com/DTVMStack/DTVM/issues/840) requires real host
values rather than zero-filled globals and a test-only limits override.

## Impact and contracts

Runtime owns typed, immutable initializers keyed by module and field. Action
links them after validation and before layout. Each instance owns its mutable
storage; this is not a linker between live Wasm instances. Function descriptors
remain unchanged. Only funcref tables are supported.

## Implementation plan

1. Register host values and check names, kinds, limits, mutability and indices.
2. Populate globals before constant expressions, memory and tables before segments.
3. Exercise official imports and custom cases across the interpreter and both JITs.

## Compatibility and risks

Keep the mutable globals feature gate. Missing definitions now fail in spec
builds too. Account for the host table size in cached JIT layout identity.
