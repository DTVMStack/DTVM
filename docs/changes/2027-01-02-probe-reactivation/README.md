# Early history reactivation after a change in probe cost

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Light

## Overview

Use the existing sample to distinguish renewed locality from isolated
collisions. Clear the debt bit on a normal active exit with at least
one unused lane. A batch must have renewed an exact or interval match
to finish on this edge. Occupancy bounds the number of insertions.

Adding a new observation window slowed dense short batches. Rewarding
all active exits also paid for late matches in a churning history.
Skip the last incomplete sample on cold scans. With only three
requests left, spare capacity is weak evidence of a stable set.
Keep the independent schedule intact.

## Motivation

After an unpaid trial the independent observation schedule can take
15 batches to retry. Depth alone does not establish reusable work.

## Impact

Keep feedback local to the serial grouped probe emitter. Preserve the
phase, guest access order, original results and dMIR.

## Checklist

- [x] Isolate observation and cross-batch admission.
- [x] Compare cold, changing, stable and sparse demand.
- [x] Check guest correctness, both bounds modes and parallel execution.
