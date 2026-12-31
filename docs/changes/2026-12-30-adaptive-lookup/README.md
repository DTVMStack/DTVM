# Adapt competing lookup proofs to observed reuse

- **Status**: Implemented
- **Tier**: Full
- **Date**: 2026-12-30

## Motivation

A recently used backup may compete with a new pair of roots. At high
occupancy, collisions in the shared set also force unnecessary scans.

## Plan

1. Compare replacement thresholds on alternating and sequential bursts.
2. Screen independent evidence for rejecting collisions on clustered keys.
3. Check first hits, late traps, concurrent compilation and code size.
4. Compare ordered request replay and unrelated workloads with main.

## Decision

Keep the existing activity lease. Extending it on immediate reuse
cannot distinguish an active pair from an impending pair change.
Instead eliminate the terminal key and address reconstruction on
both resident rejection paths when their live ranges permit it.

An admission cap based on a small fixed sample of bitmap bits can
freeze out a useful root. Keep all eight tags available. Use a second
32-bit set for clustered keys. When the sets cannot reject a query,
run the demanded scan and retain its exact result for consecutive
requests. This adds one transient slot without reallocating tags.
Renew the lease only on actual reuse. No guest clocks, per-module
counters, new ISA requirements or dMIR changes are involved.

## Limits and checks

The optional cold code budget grows by 128 bytes. Dense key spaces
can fill the auxiliary bitmap and pay its probe cost without any
extra exclusions. Random requests may never use the exact slot.

- [x] Screen lease, projection and collision handling independently.
- [x] Check late traps, full logical root identity and zero cursors.
- [x] Verify retained dMIR across both bounds modes and worker counts.
