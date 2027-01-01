# Change: Meter native Wasm execution

- **Status**: Proposed
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

[Issue #836](https://github.com/DTVMStack/DTVM/issues/836): run bounded
Wasm without switching to the interpreter. Both JITs share the instance's
interrupt-first fuel check, including during start functions.

## Impact and compatibility

Runtime, action, SinglePass, compiler and CLI retain the configured engine.
Fuel counts executed operators, not fused interpreter dispatches or native
instructions. Controlled loads skip fusion and align branch-target accounting.
No new public configuration or change to unbounded execution.

## Implementation plan

- [x] Bind instrumentation to module loading and isolate cached code.
- [x] Emit native checks and prevent optimizations from skipping charges.
- [x] Exercise both JITs with exact budgets, start loops and cancellation.

## Risks

Calls per operator increase code size and runtime cost for controlled modules.
Avoid reusing unchecked artifacts and keep checks out of unconfigured code.
Host calls remain cooperative; quotas are a separate increment.
