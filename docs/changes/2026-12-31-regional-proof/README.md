# Reuse shared suffixes across localized link updates

Status: Implemented
Date: 2026-12-31
Tier: Light

## Overview

A single repeatedly edited edge used to retire all suffix lookups.
Many short private branches can also evict each other's long common tails.
The existing mutable version costs code space even when the countdown
is a known short constant.

## Plan

- Rebuild around one excluded scaled address after revoking the old tags.
  Reject a path before following the excluded edge. A second distinct
  conflict ends the trial. Keep conservative bits until epoch reset.
- Under tag pressure, compose the visited prefix with an exact suffix
  identity and negative key projection. Retain guest ordering and traps.
- Omit statically cold versions. Keep dynamic decisions local to each
  invocation, without new code publication, profiling or MIR changes.

## Verification

Run lookup_region_repair.wast and lookup_tail_repair.wast under both
bounds modes, the compiler tests and the lazy OSR stress tests. Compare
MIR across concurrent builds. Measure constant and parameterized batches
separately. Contrast head and interior edits, including converging paths,
and verify returned cursors and final memory against an ordered walk.
