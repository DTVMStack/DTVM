# Change: Separate probe observation from history admission

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Light

## Overview

Use existing trial work to observe ring probe cost. Keep admission stable
when a batch crosses a size threshold while executing.

## Motivation

A 128-request batch starts with a three-control budget and can retire with
five-control accounting. A prefix scan also duplicates the ordinary loop
in machine code and changes the cost of the observation.

## Impact

Limit changes to serial grouped probes in the x86 compiler. Preserve the
ordinary demand order, terminal values, trap behavior and dMIR output.

## Checklist

- [x] Compare fixed accounting and independent admission against main.
- [x] Run mixed lengths, trap, parallel, bounds and performance controls.

## Decision

Freeze retry eligibility at entry and advance a six-bit phase independently
of prior outcomes. Observe unpaid work during existing history trials.
Use a period of 63 to avoid synchronization with power-of-two replay
lengths. Limit unpaid retries to seven of the 63 phases. A control
query may select a local fallback but cannot shorten or extend the
cross-call schedule. See the compiler specification for the admission
rules.

A size-dependent second chance after deep probes helped some dense
batches but increased cost on sparse long runs. The final policy
freezes a single retry budget for all eligible sizes. A productive
trial still earns immediate admission on the next batch.

This estimates whether a trial encountered deep traversal. It does not
estimate the fraction of all queries that were deep. Renewals, short
calls and interruptions still affect which trials reach expiry.
