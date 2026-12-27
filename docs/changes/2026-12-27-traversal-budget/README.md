# Change: Bound lookup observation by work and retain permutation facts

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Light

## Overview

Use observed traversal length to avoid unproductive specialization and
separate order-dependent data from facts about the entire key set.

## Motivation

Identity checks can cost more than reading a tiny bucket. Frequent
move-to-front edits currently force another full traversal even when
the original stores only permute a known finite chain.

## Impact

Restrict changes to the existing x86-64 direct emission path, preserving
the guest load and store order and the [compiler contract](../../modules/compiler/spec.md).

## Design

A hard length cutoff discards useful evidence on repeated short chains
and can prevent discovery of a longer chain in another bucket. Charge the
existing observation budget while only short chains have been seen. Use a
saturating shift during learning, with no per-node charge on the hot path.

For a complete terminating miss, two visits to the same link address would
repeat the same successor and could not terminate. This also holds when
logical indices wrap to a common address. An observed prefix ending in
P, D thus identifies a unique physical predecessor. Checking that the
actual detach writes P, and proving the remaining stores statically,
turns a chain H … P, D, S … into D, H … P, S … . If S is null, P becomes
the tail. No backward link is assumed valid. Keep the membership filter
but discard positional shortcuts. Any unrecognized rewrite retains the
previous conservative invalidation behavior.

## Verification

Run `mirPeepholeTests --gtest_filter=X86CgLowering.ScopeLookupFactsByRootAndField`
and `specUnitTests -m multipass --enable-multipass-lazy -c spec_extra index_pool`.
Repeat the latter with `--disable-wasm-memory-map`. The lowering cases check
the optional scratch register, wrong successor and root, a key overwrite,
and a clobbered cursor. The guest fixture checks order, duplicate keys,
malformed and wrapping predecessor indices, traps and tiny buckets.

## Checklist

- [x] Measure short and mixed buckets against the existing admission policy.
- [x] Prove the two link edits and validate the actual predecessor.
- [x] Test malformed links, tail moves, traps and first matches.
- [x] Update the compiler contract and verify the combined implementation.
