# Change: Key lookup evidence by root and field footprint

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Light

## Overview

Separate the identity of the starting cursor from the memory facts learned
on a complete search. Keep those facts across provably unrelated writes.

## Motivation

A changing bucket selector need not invalidate a previously scanned chain.
Conversely, a write at a different apparent displacement may overlap a key
or link through wrapping index arithmetic. The emitter must distinguish
these cases without speculating on a load or changing guest-visible state.

## Impact

Linux x86-64 Lazy Multipass direct emission only. Preserve the existing
function, instruction and byte budgets, bounds policies and dMIR.

## Design and validation

The [compiler contract](../../modules/compiler/spec.md) describes the
invalidation rules. A bucket switch temporarily prevents access to the
saved facts. A timestamp store in a distinct field preserves them.
A possible link or key edit, including moving a node to the front, ends
their lifetime. No guest pointer is used as a host cache key.

An absolute countdown boundary can coincide with every update. Measure
relearning distance relative to the last avoided traversal instead.
Repeated changes without useful rejections then return to ordinary code
without committing to a new summary on every query.

Run `mirPeepholeTests --gtest_filter=X86CgLowering.ScopeLookupFactsByRootAndField`
and `specUnitTests -m multipass --enable-multipass-lazy -c spec_extra index_pool`.
Repeat the latter with `--disable-wasm-memory-map`. The fixture covers the
first duplicate, changes to an inactive chain, an inaccessible suffix,
and visible timestamp writes. The lowering test checks register conflicts
and overlap on both sides of the record boundary.

## Checklist

- [x] Validate identity after the original prefix and avoid repeated observation on churn.
- [x] Prove disjoint field updates or forget all observations.
- [x] Exercise alias boundaries, root changes and early exits.
- [x] Update the compiler specification and verify builds and regressions.
