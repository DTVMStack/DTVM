# Change: Cooperative asynchronous host imports

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

An embedder waiting for I/O should be able to return to its event loop
without blocking a worker or replaying guest side effects. Reuse the
interpreter's explicit stack instead of saving a native stack.

## Impact and compatibility

The runtime C++ API selects one linked scalar native import for an invocation.
The action interpreter yields copied arguments instead of invoking its normal
binding. Synchronous calls retain that binding. No new Wasm instructions,
profile flags, threads, scheduling or ambient time sources.

## Implementation plan

- [x] Save the post-call frame and retain one stack per active instance.
- [x] Validate completions, reject reentry and propagate host and guest traps.
- [x] Exercise repeated yields, fuel, strict profiles and cleanup.

## Risks

A late completion must not resume another call: match a fresh request object
by identity. A suspended instance keeps its stack until completion, failure
or destruction. Fuel remains necessary to bound computation between yields.
