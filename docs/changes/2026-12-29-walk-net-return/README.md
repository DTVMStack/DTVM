# Change: Select cross-loop evidence by observed work

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Extend [private walk proofs](../../modules/compiler/spec.md) to reuse
completed observations when key bounds or four recent positions alone
do not save enough work.

## Motivation

An unsuccessful filter still costs instructions. A rotating working set
can also evict the next useful result before it pays for observation.

## Impact

Keep profitability local to generated x86-64 code. Never use feedback
as evidence of membership or absence. Preserve the existing matcher,
memory isolation, latch and guest trap semantics.

## Checklist

- [x] Measure proof selection independently of replacement.
- [x] Exercise aliases, partial observations and the cold fallback.
- [x] Compare representative workloads and concurrent dMIR builds.
