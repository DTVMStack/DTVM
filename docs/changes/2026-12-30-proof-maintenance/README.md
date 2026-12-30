# Change: Account for maintaining cross-loop proofs

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Overview

Share the price of retaining, repairing and replacing a completed loop fact.
Only an observed shortcut can justify maintaining evidence. A profitability
decision must leave proof validity and guest execution semantics unchanged.

## Motivation

A repeated challenger can evict a useful proof. A write can cost more to
repair than the subsequent queries save. Study both effects independently.

## Impact

Private compiler policy and x86-64 walk lowering. Preserve public interfaces,
bounds policies, dMIR, traps, metering and execution order.

## Implementation plan

- [x] Measure the separate replacement and write policies.
- [x] Define shared costs and map them to bounded local observations.
- [x] Test admission, expiry, repairs and side exits.
- [x] Compare generated code, application controls and ordered replays.

## Risks

Reconstructing the wrong cursor or replaying a committed update would change
the guest. Keep the original proof checks and test partial overlap, aliases,
ordered exits and recovery. Monitor code size and compile time independently.

## Implementation

The shared policy converts costs in probe units to repayment counts
and request-age guards at compile time. A carried position keeps the
existing depth test. An indexed summary uses independently earned
credits to protect or replace a resident. On update-heavy walks the
first complete miss after suspension can restart observation. Neither
age nor cost can validate an alias or a lookup result. These rules
estimate benefit from observed bypasses without per-node counters.

## Validation

Exercise cost boundaries and scratch pressure in x86 lowering tests.
Run lookup_offsets with both bounds modes, including changes to a key,
then its link, and a trap after earlier updates. Compare dMIR from
serial and parallel compilation. Measure each change independently
before replaying ordered request windows and application controls.
