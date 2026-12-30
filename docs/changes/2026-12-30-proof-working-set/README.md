# Change: Keep useful walk proofs across root rotation and metadata updates

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Overview

Distinguish temporary root rotation from a change of working set. Retain
facts about completed scans across writes proven separate from all observed
fields. Never infer legality from profitability or input statistics.

## Motivation

Changing both roots in pairs can repeatedly discard a useful summary.
The one-bit update guard also treats many metadata writes as changes to
links or keys. Both increase the cost of rebuilding proofs.

## Impact

Private x86-64 indexed walk lowering only. No change to guest ABI, public
API, dMIR, execution modes, dispatch, gas or bounds checking contracts.
The general scan remains available. No shared runtime state or profiling
input. The main risks are stale witnesses, repeated side effects, unexpected
scratch liveness and code layout regressions.

## Plan

- [x] Reproduce phase changes, rotations and conditional metadata updates.
- [x] Isolate admission policy from the proof of non-interference.
- [x] Preserve all guest stores, reload requests and invalidate on possible overlap.
- [x] Differentially check all byte offsets, bounds, traps and parallel compilation.
- [x] Compare isolated variants, real request replays, compile times and broad controls.

## Implementation

For a completed indexed miss with bitmaps, the terminal offset is even
when the address shift is nonzero. Mark an empty spare with an odd offset.
This frees an all-zero invariant mask for normal use. Reserve both unpaid
lanes independently of that mask. Even a complete zero mask alone cannot
exclude a key.

Use the actual preceding root and the charged age of a spare rejection
to infer competition. Only that spare can start its protection interval.
Its duration depends on whether the active filter could have rejected
its first missing key without consulting bounds or maps. No trial
survives a new primary publication.

Disjoint conditional metadata writes can use bounded history, subject
to liveness checks and a single-root retry. A runtime register bit test
preserves a single-root summary across separated byte ranges. This guard
runs after the write, with no extra guest access. Strides above 32 bytes
are conservatively projected. Alias uncertainty still expires all facts.

## Validation

- Run the compiler tests, particularly `CrossLoopProofTransitions` and
  `ScopeLookupFactsByRootAndField`.
- Run the `lookup_metadata`, `lookup_offsets` and `lookup_spare`
  fixtures in spec_extra across interpreters and compiled tiers with
  both bounds policies. Check output effects before and after traps.
- Compare serial and concurrent dMIR dumps. Cross-check real ordered
  request streams against scalar walks on frozen index pools. Include
  changing pairs, cyclic roots, register pressure, unaligned updates,
  short and long walks, compile time and applications as controls.
