# Lower small local state switches to direct x86 branches

- **Tier**: Light
- **Status**: Implemented
- **Date**: 2026-12-25

## Motivation

In a WASI build of CoreMark the state transition helper dispatches on
a local for every character. Its eight-entry switch includes an alias
of the default. The x86 table path needs a range check, a relative
offset load, an add and an indirect branch. A short sequence of direct
conditional branches can avoid the dependent load and indirect jump.

## Decision and risks

Use the bounded local-transition heuristic in the [compiler
specification](../../modules/compiler/spec.md) during x86 lowering.
The check reads case blocks in index order, allocates no profiling
state and changes neither dMIR nor OSR publication. It inspects only
the first statement in each target. Neither reachability nor frequency
is inferred for correctness. Every original selector remains valid.

An unrestricted eight-entry chain increased time by about 25% and
68% in synthetic fixed-last and default-only probes. The local-write
guard excludes those probes. A matching state machine can still
favor late cases and lose performance. Reverting the extra eligibility
condition restores the previous table policy.

## Validation

Use the SmallStateSwitchRequiresDistinctTransitionsAndAlias lowering
test to check instruction selection and the multipass loop_dispatch
WAST for outputs, repeated targets, out-of-range selectors and traps.
Replay the extracted state helper and the complete WASI workload in
randomized fresh processes. In 21 isolated replays of 80,000 passes
the median fell from 175.79 to 146.12 ms, with identical results in
every process. These are diagnostic measurements on a shared x86-64
host and do not represent a certified CoreMark score.
