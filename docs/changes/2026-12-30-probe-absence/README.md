# Change: Prove absence during read-only searches

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Light

## Overview

Prove contiguous occupied runs in linear probes and build bounded set summaries
for retained roots in the x86-64 private walk lowering.

## Motivation

When many queries are distinct, replaying an exact match rarely avoids a
long scan. Measure avoided dependent loads separately from probe overhead.

## Impact

Keep the existing memory and scratch checks, ordinary fallback, terminal
cursor, last loaded value and first trap. No persistent state or dMIR changes.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated
- [x] Build and tests pass

## Verification

Compare first key, first empty slot, wrap, post-step stop and late traps.
Include fingerprint collisions, zero keys, both roots and all four qwords.
Check live vector registers, noncontiguous masks and initial-memory limits
in the lowering tests. Validate the guest results with software and guarded
bounds checks. Compare generated dMIR and exercise parallel compilation.

Vary trial depth and filter size independently. A two-stride trigger
increased the cost of shallow hits. Use four strides. Keeping the exact
miss avoids paying for a scan when a repeated absent key collides. Allow
space for both the filter and existing position history. Check rotations
through four, five and eight roots as well as ordered request windows.
When a tail hit alternates with an exact miss, test the miss first and
use terminal equality to bypass only the negative checks. Exercise a
duplicate terminal key to verify first-match order.
The filter may saturate and cannot avoid a scan after a collision.
