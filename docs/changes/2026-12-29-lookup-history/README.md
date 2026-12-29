# Change: Keep useful lookup positions and shorten scan exits

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Evaluate separate history admission and layout changes for read-only
private x86-64 lookup walks.

## Motivation

Unusable positions can displace deep matches. Short queries and dynamic
roots are sensitive to the placement of exits and the version size cap.

## Impact

Preserve the [compiler contract](../../modules/compiler/spec.md), demand
order, exact root and key checks, and the existing code size limit.

## Checklist

- [x] Isolate history and layout changes.
- [x] Check hits, misses, phase changes and traps.
- [x] Compare serial and parallel dMIR with both bounds modes.
- [x] Measure compilation and application regressions.
