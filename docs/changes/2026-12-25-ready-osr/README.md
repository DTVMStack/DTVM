# Promote medium-sized functions through existing ready OSR gates

- **Tier**: Light
- **Status**: Implemented
- **Date**: 2026-12-25

## Motivation

Repeated calls to a function can spend much of their time executing
Tier-0 code before reaching an optimized continuation. A WASI port of
CoreMark shows eight stack accesses per list reversal iteration in a
1655-byte helper. Whole-function Greedy allocation removes all eight.

## Decision

Raise the default non-dWasm size limit from 768 to 2048 Wasm bytes
for multi-loop functions. A single-loop scanner already spends most
of its time in the continuation. Applying the full increase there
raised median background compilation from 0.27 to 1.65 ms in a
61-round diagnostic run. Keep single-loop promotion bounded at 768
even when the configured maximum is higher. This narrows eligibility
for users who previously set a larger maximum outside dWasm.
Larger helpers must also reach twice the configured re-entry count
(8192 by default, saturating at UINT64_MAX). With 4096 re-entries,
viu triggered a whole-function promotion and median process latency
rose from 46.52 to 49.56 ms over 61 trials. With 8192 the extra
promotion was absent in the diagnostic run. Keep the existing gate,
deduplication and publication protocol. This can increase background compilation and
code memory for sustained workloads. An explicit 768 restores the
previous limit. Zero disables promotion.

A separate prototype rearmed rejected OSR sites. In a three-round
shuffled ablation (300000 iterations per process) the median scores
were 13900 on main, 18176 changing only the cap on main, 14341 with
the prototype at 768 and 18833 with both. The incremental difference
does not justify another concurrent state. Some sites in the same
function already have valid continuations. Rejected sites stay disabled.

## Verification

Exercise the default through a padded two-loop helper and explicitly
restore the former size limit to check opt-out behavior. Queue both
sites on their final visit. Earlier warmups ran past the threshold and
could enter an already published continuation before the next probe.
Keep the concurrency, deduplication and trap checks. dWasm retains its
existing size limit. The policy change touches no dMIR transformation.
