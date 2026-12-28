# Change: Stabilize plain scans and account for avoided lookup work

- **Status**: Implemented
- **Date**: 2026-12-28
- **Tier**: Light

## Overview

Group the plain scan and charge failed history checks in the private x86-64
read-only tagged lookup path.

## Motivation

Switching among short chains and repeating near-tail hits can cost
more than a direct walk. Isolate the cost of the scan layout from
the decision to maintain evidence.

## Impact

Keep the [compiler contract](../../modules/compiler/spec.md), existing
code size and register limits, demand order and dWasm exclusion.

## Checklist

- [x] Evaluate the layout and cost policy separately and together.
- [x] Test topology, depth, cursor and expiry boundaries.
- [x] Verify the compiler contract and deterministic lowering.
- [x] Run application and kernel comparisons.
