# Change: capability-scoped Preview 2 component imports

- **Status**: Proposed
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

[Issue 835](https://github.com/DTVMStack/DTVM/issues/835) needs component
interfaces rather than aliases for Preview 1 syscalls. Support a synchronous
WASI 0.2.0 subset for components with one executable core module.

## Impact and compatibility

[Action](../../modules/action/spec.md) owns canonical lowering and validates
the wiring. [Runtime](../../modules/runtime/spec.md) passes an optional
per-load import resolver. [Host](../../modules/host/spec.md) owns resources
and deterministic fixtures. No changes to Preview 1 registration or defaults.

## Implementation plan

- [x] Resolve typed imports locally and validate core signatures.
- [x] Add bounded streams, polling and fixture-only networking and HTTP.
- [x] Run positive and negative component fixtures in the boundary suite.

## Risks

Reject unsupported layouts rather than guessing at ABI details. Never fall
back to ambient modules. Bound handles, guest memory accesses and output;
validate ownership before consuming resources. No OS network or stdio.
