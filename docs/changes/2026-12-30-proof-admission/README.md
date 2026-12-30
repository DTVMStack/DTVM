# Change: Separate observation from proof use in indexed loops

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Light

## Overview

Use the shape of completed traversals to choose whether to build a
membership summary. Evaluate multi-root position reuse independently.

## Motivation

A cold traversal that finds its key discards most of the reduction.
Frequent switches between roots can pay for two dependent link reads
even on an exact position hit.

## Impact

Only the private x86-64 walk lowering and its policy are in scope.
A profitability signal cannot establish absence, authorize a new load
or select a cached position.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs updated
- [x] Build and tests pass

## Verification

- Compare full-history and compact lowering under the register and size
  gates. Check observation before hashing, first-match restoration,
  disjoint output stores and inactive history lanes.
- Exercise hit/miss phases, colliding keys, an invalid successor after a
  successful probe and overlapping root suffixes with a changed first match
  on a later invocation. Check both bounds policies in four execution modes.
- Compare serial and parallel dMIR dumps with the baseline. Use a fixed
  code shape when varying the observation interval. Separate early
  position reuse from keeping both banks stable on hits.
- A prototype lost the second position bank on larger prefixes when
  observation code pushed it over budget. Reserve 32 additional bytes
  only for filtered walks. Confirm both banks on four to eight roots.
