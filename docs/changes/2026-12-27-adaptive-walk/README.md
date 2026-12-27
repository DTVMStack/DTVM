# Adapt checked cursor reuse to traversal depth

- **Status**: Proposed
- **Tier**: Light
- **Date**: 2026-12-27

## Goal

Reduce prefix overhead when a dependent search stops before the existing
16-link checkpoint. Keep the original memory and trap order, including
when consecutive link fields overlap.

## Decision

Use a single checked transfer per search and reversal pair. Peel one
advance and reuse a three-step loop for both distances. Four successful
advances leave a nonzero cursor in the high half of the scratch register.
The low byte counts four additional triples. Completing those triples
replaces the entire register with the zero-extended 16th cursor.

The reversal compares at the corresponding depth and keeps the actual
cursor on mismatch. This requires no list metadata, persistent profiling,
extra scratch registers or new assumptions about alignment or topology.
A singleton with one result register can branch directly to the end when
the displacement fits. The ordinary result-copy path remains available.

Collecting address ranges during the first reversal also showed promise
in a native experiment with repeated traversals. A first traversal alone
cannot justify interleaving future stores with potentially trapping loads.
The compiler would need to prove all subsequent root and link mutations,
payload validity, lack of side entries and lack of observable intermediate
states before using such a proof. This change keeps the two walks separate.

## Verification

- [x] Compare fixed, disabled, peeled and shared-prefix variants.
- [x] Check packed cursors, short and wide branches, singleton exits and
      overlapping fields at both depths.
- [x] Exercise hardware and software bounds checks and dWasm exclusions.

Report paired CoreMark, WAPM, PolyBench, compilation and long-walk
measurements in the PR, separate from native region replay.
