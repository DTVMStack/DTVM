# Change: Select lookup exits and credit skipped probes

- **Status**: Implemented
- **Date**: 2026-12-28
- **Tier**: Light

## Overview

Evaluate how the plain scan exits under different branch distributions,
and charge position reuse according to the work it saves.

## Motivation

The grouped scan can regress on irregular bucket lengths. A lookup
saving a single comparison can also keep history alive through many
failed checks.

## Impact

Preserve the [compiler contract](../../modules/compiler/spec.md), guest
demand order, logical cursor identity and the existing version size cap.

## Checklist

- [x] Separate layout effects from the history policy.
- [x] Test eligibility, terminal exits, budget and code size boundaries.
- [x] Compare serial and parallel lowering in both bounds modes.
- [x] Check application and kernel performance.
