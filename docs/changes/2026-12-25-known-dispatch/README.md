# Thread known loop states in x86 Lazy direct text

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

A scanner can spend many iterations in one state. After lowering a small
switch to equality tests, entering the same arm still requires retesting
the selector. A shared latch can also merge different next states. Moving
the entire latch into one arm would lose those distinctions.

## Implementation and limits

At the end of register allocation the direct emitter can prove the state
on individual incoming edges. It handles an immediate assignment in the
source block or a unique path from a taken equality edge. It tracks physical
register aliases and stops at calls and ambiguous definitions.

On a proven edge, repeat the loop guard and the original address calculations
and loads, then branch to the selected arm. The guard still targets the
original exit. A conditional source branches over the copy on its other
path. An arm must overwrite flags immediately. All new jumps participate
in the normal branch relaxation. The common code remains available for
other entries, including dynamic table targets.

Only the first candidate header is examined. The emitter considers up to
four consecutive comparisons, follows up to four blocks to the latch and
checks at most 16 instructions across three blocks for a state proof.
It emits at most eight copies per function. Each prefix fits in 32 bytes
before relaxation, excluding the final branch. This trades code space
for fewer dispatches. It does not alter dMIR, gas charges, the compiler
queue, OSR snapshots or the Singlepass and ELF emission paths.

## Verification

The native tests inspect the bytes, branch destinations and unmodified CFG
for immediate and inherited states, alias clobbers and merges. The Wasm
test exercises shared paths, unknown selectors, exact-end reads and an
out-of-bounds trap. Time the scanner both at the catalog iteration count
and at ten times that count. Compare against the parent with identical
affinity, using fresh processes and checking the result on every run.
