# Change: Price cross-loop reuse by avoided loads

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Overview

Share a cost rule across repeated probes and indexed walks. Measure savings
only after validating a shortcut. Keep every decision independent of proof
validity and guest state.

## Motivation

A repeated hit at the first position can save no successor loads. A deep
rejection can avoid an entire chain. Treating both as one event can keep an
expensive witness alive or discard a profitable one too soon.

## Impact

Private optimization policy, x86-64 lowering and focused regression cases.
Preserve dMIR, gas, memory bounds and fault ordering.

## Implementation plan

- [x] Separate root, linear probe and write effects on the merged baseline.
- [x] Select evidence and accounting with bounded work and private state.
- [x] Exercise hit, miss, alias, rollover, trap and pressure paths.
- [x] Verify generated code, replay ordered traces and run controls.

## Decisions

- Keep the steady indexed scan unchanged. A medium-depth proof needs
  one more use to recover the displacement cost. Keep the deep tier at
  two credits. Immediate repayment on one direct rejection encouraged
  rebuilding under rapid turnover.
- Reuse only a strictly interior start of a completed array or masked
  search for the same key. Do not count the terminal as a saved stride.
- At a repairable write retain a single absent key until a possible
  insertion or an unproved update. After a failed common-bit test, check
  this witness only past the second node. Shorter walks still exit directly.

## Layout follow-up

The initial counter encoding moved hot exits by three bytes in a
representative indexed lookup. A one-node absent query regressed by
18% in a three-build comparison. Recover those bytes using register-only
copies of identical bit ranges. The same comparison then put the median
within 2% of the baseline. Keep the existing byte limit.

Revalidating the same suffix on every request made two- and four-start
rotations over 30% slower. Insert each derived start in the second history
slot. Preserve the original scan in the first slot so later queries can
still use its full range. Budget 160 bytes for the check and insertion.

## Risks

Check net benefit against instruction overhead and altered layout. Retain
ordinary paths when proof, register, target or output preconditions fail.
