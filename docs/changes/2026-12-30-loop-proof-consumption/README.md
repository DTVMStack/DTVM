# Change: Budget cross-loop proof construction and retirement

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Overview

Introduce a common profitability policy for bounded reuse of facts about
completed inner loops across requests of an enclosing countdown loop.
Separate the cost of building and displacing a proof from the correctness
requirements for issuing, consuming and invalidating it.

## Motivation

After #813, alternating roots and changing missing keys repeatedly displace
useful filters. An initial run of shallow array or ring queries can also
suppress profitable reuse for the rest of a function invocation.

## Impact

### Affected Modules

Compiler policy and private x86-64 code generation for indexed walks,
linear searches and open-addressed probes.

### Affected Contracts

No public API, guest ABI, stack map or dMIR format changes. The analysis
must still establish immutable inputs, exact identity, demand order,
register availability and a reconstructible exit before applying policy.

### Compatibility

Retain current fallback on unsupported shapes and platforms, unproved
memory ranges, observable writes, exhausted scratch or excessive code size.

## Implementation Plan

### Phase 1: Profitability

- [x] Derive admission and retirement from bounded saved-work estimates.
- [x] Measure displacement on stationary, alternating and drifting roots.

### Phase 2: Lowering

- [x] Share request accounting and bound reactivation in multiple families.
- [x] Preserve latch semantics, guest trap order and fact invalidation.

### Phase 3: Verification

- [x] Exercise collisions, changes of phase, short hits and late traps.
- [x] Check both bounds policies, concurrent dMIR and benchmark controls.

## Compatibility Notes

No settings or persistent profile data. Every activation starts with
independent evidence and loses it on exit.

## Risks

An economic decision must never certify a guest read. Keep the existing
fallback and verify that larger versions do not silently lose a history
bank. Compare abrupt changes with sustained churn and include low-use cases.
