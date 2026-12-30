# Change: Account for lookup work by root and separate write dependencies

- **Status**: Implemented
- **Date**: 2026-12-30
- **Tier**: Full

## Overview

Separate the cost of retaining an indexed walk from the field dependencies
needed to reuse it. Use only local observations and preserve the original
memory operations on every path.

## Motivation

Alternating pairs of roots can displace each other before a useful summary
pays for itself. Many updates affect only a subset of the observed bytes.
Both cases can lead to unnecessary walks.

## Impact

Private x86-64 Lazy Multipass lowering. No public API, gas, dMIR, bounds or
dispatch change. Incorrect alias classification could preserve stale data.
Treat all ambiguous effects conservatively. Resource limits keep the
ordinary walk available.

## Implementation plan

- [x] Compare separate policies on stable, rotating and changing roots.
- [x] Derive write effects from direct indexed byte footprints.
- [x] Test surviving and invalidated facts, traps and exact output.
- [x] Verify serial and concurrent compilation, application controls and traces.

## Implementation

Use the kind of successful rejection to account for work on the current
root. Give a repairable mutable walk its own recency stamp. A fresh
observation never refreshes the enclosing observation budget. This
avoids coupling root replacement to the period of a conditional store.

Classify writes by their byte footprints. A complete key replacement
can preserve the order and weaken the common bits. Repair both endpoints
using the full effective address. The conditional update and latch run
once, including on failure of a post-store check.

See the [compiler specification](../../modules/compiler/spec.md) for
the supported forms, guard requirements and register lifetimes.

## Validation

Exercise the proof policy and x86 lowering tests, including live scratch
registers and a store that uses both the cursor and value. Run
`spec_extra/lookup_offsets` with both bounds policies. Check delayed
root switches, earlier duplicate keys, changed links, wrapping offsets
and traps against the scalar walk. Compare serial and concurrent dMIR
dumps. Time paired root changes with independent write schedules and
compare ordered request replays and unrelated application controls.
