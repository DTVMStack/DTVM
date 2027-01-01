# Change: Bound uninstrumented Wasm interpreter execution

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

[Issue #836](https://github.com/DTVMStack/DTVM/issues/836): setting gas alone
does not bound a guest that never calls the gas import. Check before each
interpreter dispatch, including inside start functions.

## Impact and compatibility

Runtime and action add optional per-instance fuel and a shared cancellation
flag, independent of instrumented gas. CLI Wasm gas limits select the interpreter.
Leave EVM and runs without controls unchanged.

## Implementation plan

- [x] Add runtime settings, interruption error and interpreter dispatch checks.
- [x] Route bounded CLI runs safely and document the execution contract.
- [x] Test raw loops, cancellation and exact budgets.

## Risks

Prepared opcodes can fuse instructions. Count dispatches, not source operators;
this is not a consensus gas schedule. Native JIT polling and resource quotas
remain separate increments. Host calls must implement their own timeouts.
