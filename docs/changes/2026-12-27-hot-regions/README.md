# Shorten x64 Lazy JIT guards and integer snapshots

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Full

## Overview and motivation

Repeated state transitions compare masked integers and Tier-0 leaf
functions sometimes reload a value immediately after storing it. Reduce
both costs without adding profile data or new inter-tier ABI contracts.

## Impact

The action visitor asks the Singlepass builder about the last read of
a local. Its existing bounded scan supplies this fact. The compiler
direct emitter checks flag consumers on both outgoing edges before
shortening comparisons. Both optimizations are disabled for dWasm.
No dMIR, shared CFG, compiled-code publication or public API changes.

## Plan and verification

- [x] Compare independent experiments against the merged baseline.
- [x] Keep the existing two-way pointer search. Extra peeling lost
  throughput on a short JIT search. Reading the next link before a hit
  could introduce an unnecessary trapping access.
- [x] Check live values, signed and unsigned comparisons, flag uses on
  both edges, backedge alignment and branch targets with machine tests.
- [x] Add Wasm fixtures for wrapping byte classification, independent
  snapshots, live parameters, later reads, wrappers and loop exits.

## Risks and compatibility

Byte compares can change sign and overflow. Bound the proof on each
successor and retain the original instructions if it fails. Register
copies must not alias the operand already on the stack. Use the normal
temporary allocator and only omit a write proven dead within the
current function. Never assume a callee will keep a particular tier.
