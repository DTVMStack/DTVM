# Keep one proven miss across unrelated lookups

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

A key present in another root, or a fingerprint collision, forces
repeated full walks even when the shared summary is profitable.
Reserving a permanent vector for results increases filter collisions.

## Plan

1. Compare always replacing the entry, reducing tag capacity, and
   admitting only after an actual traversal was avoided.
2. Keep all tags and fingerprints. Separate the adjacent result from
   the retained miss and invalidate the latter when learning a root.
3. Check root and key changes, zero inputs, traps, expiry, register
   pressure, concurrent compilation and both bounds configurations.

## Verification

A six-root synthetic workload with 96 nodes per root first repeats
a fallback miss and then alternates it with unrelated successful
lookups. Across eight seeds, paired CPU time fell by 41% for a head
hit and 37% for a deep hit. Without the initial repeat, alternating
hits and misses were within noise. This does not establish a general
speedup for trace replay. No trace-specific constants are used.

Checked compiler and WAST regressions including a late trap, logical
cursor aliases and same-key lookups on distinct roots. Verified
normalized dMIR in both bounds configurations with one and four workers.
