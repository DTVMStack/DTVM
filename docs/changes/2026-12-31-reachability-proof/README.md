# Retain lookup evidence across independent link changes

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

A write to a chain head can change the set of reachable nodes. A proof
about a tail remains valid if the update cannot affect its dependencies.
Short batches may end before a second traversal can pay for learning it.

## Implementation and verification

1. Separate the demanded prefix from a suffix reached through a loaded
   successor. Track the addresses on which suffix membership depends.
2. Guard link stores and account for any additional complete key store.
   Retire the proof if aliasing cannot be excluded.
3. Compare admission policies across batch sizes. Reject policies that
   lose more on deep queries than they save on short ones.
4. Verify aliasing, collisions, partial stores, trap order, bounds modes
   and repeated compilation. Keep all evidence local to the invocation.

## Invariant

For each tag, the successor chain terminates and the union contains
every reachable key fingerprint. A negative answer requires both a
matching tag and a missing bit. Link writes outside the union of all
recorded link addresses preserve every certified suffix. Writes into
the projected footprint end the trial even on a hash collision.
A changed head can therefore select a previously known suffix or
force an ordered scan. No successor is loaded speculatively.

## Tests

The lookup_tail_repair fixture changes a link inside a learned chain,
writes a key through a wrapping address, and checks a newly reachable
out-of-bounds trap. The runtime proof is confined to x86 machine code
and is disabled for dWasm. The existing instruction and byte budgets
still apply.
