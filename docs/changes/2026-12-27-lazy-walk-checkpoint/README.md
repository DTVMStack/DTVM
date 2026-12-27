# Reuse a checked cursor across consecutive pointer walks

- **Status**: Implemented
- **Tier**: Light
- **Date**: 2026-12-27

## Goal

Split the dependent load chain in a search followed by link reversal.
Avoid changing the set or order of guest accesses.

## Plan

- [x] Compare eager range checks, buffered replay and a checked cursor.
- [x] Prove scratch lifetimes, bound code growth and preserve all exits.
- [x] Validate branch relaxation, early exits, aliases and fault ordering.
- [x] Compare the paired workloads and measure compilation overhead.

## Decision

Full fusion needs a proof that earlier stores cannot affect later
searches or change trap order. Its validation cost dominates short runs.
Buffering an address sequence adds storage and replay work. Instead,
pass a single register between loops and validate its current value
once. This preserves the original memory schedule with no runtime
allocation, shared cache, topology assumptions or new dMIR operations.

The fixed distance aligns two-way search and three-way reversal after
one peeled step. Compare alternative distances and an equal-size NOP
control, then check whole-program performance against the parent.
