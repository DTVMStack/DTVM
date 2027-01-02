# Change: Cooperative Wasm deadlines

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Bound unmodified guest loops without a host watchdog thread ([#836](https://github.com/DTVMStack/DTVM/issues/836)).
Reuse existing interpreter and native execution controls.

## Impact and compatibility

Runtime gains an optional absolute monotonic deadline and common gains a
distinct expiration trap. Keep the default path free of clock reads. Exclude
deadline configuration and polling from dWasm; leave Wasm feature gates alone.

## Implementation plan

- [x] Snapshot the deadline before start and check between interrupt and fuel.
- [x] Reject uncontrolled images and document the runtime contract.
- [x] Exercise raw loops, start functions and trap priority across engines.

## Risks

Host time is not deterministic. Use fuel for repeatable limits. Cooperative
polls cannot preempt blocking imports or compilation.
