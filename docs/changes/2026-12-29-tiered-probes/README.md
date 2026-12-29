# Change: Bound repeated probe costs

- **Status**: Implemented
- **Date**: 2026-12-29
- **Tier**: Light

## Overview

Extend [private walk proofs](../../modules/compiler/spec.md) to repeated
read-only linear searches. Measure the cost of consulting a second bank of
exact positions in indexed walks.

## Motivation

Paying for every history lane on a hit can penalize small working sets.
Repeated scans over a contiguous array or a collision cluster also perform
redundant work, but their stopping conditions differ from linked walks.

## Impact

Keep proofs local to the generated x86-64 loop. Require an exact input
match, immutable memory and complete restoration of visible loop results.
A profitability decision cannot replace a legality check.

## Checklist

- [x] Measure primary and secondary probes separately.
- [x] Check search exits, alias rejection, invalid cursors and parallel builds.
- [x] Compare representative workloads and write down remaining limitations.
