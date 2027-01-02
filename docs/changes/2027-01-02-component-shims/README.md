# Change: Link fixed WASI component import shims

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Rust wasm32-wasip2 guests import functions that need the guest's own memory.
A forwarding table breaks the cycle; a third module fills it after lowering.
Resolve this closed graph statically, without rewriting the guest.

## Impact and compatibility

Extend only the [action WASI profile](../../modules/action/spec.md).
No API changes, shared tables, new host capabilities or dWasm changes.

## Implementation plan

- [x] Validate the shim code, table, fixup imports and element segment.
- [x] Delay guest linking until all canonical lowerings are available.
- [x] Test valid and malformed layouts and run Rust command probes.

## Risks

Bypassing executable code would change behavior. Require exact, side-effect-free
forwarders and reject start functions. Do not reenter untrusted guest allocators
while host calls hold references into memory.
