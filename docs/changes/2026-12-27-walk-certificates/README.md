# Reuse verified pointer-walk topology across iterations

- **Status**: Proposed
- **Tier**: Light
- **Date**: 2026-12-27

## Goal

Investigate accelerating repeated dependent lookups and reversals without
speculating across observable memory effects or traps.

## Plan

- Compare collection on a reversal and on a complete search miss.
- Limit reuse to proven control flow and topology-preserving link updates.
- Exercise invalidation, cycles, aliases and traps under both bounds modes.
- Compare generated code and time on short and long lists, CoreMark, WAPM
  and PolyBench against main. Keep dWasm and dMIR unchanged.

## Implementation and review

Use a bounded read-only entry scan. Collecting the same facts during
reversal needs rollback or a second continuation after partial writes.
The entry scan can always abandon the candidate with no guest effects.

A finite null-terminated chain cannot visit a node twice. Alignment and
the range comparison separate every link from all payloads, including
shared payloads. Reversing a visited prefix therefore cannot affect any
future lookup in the same iteration. After the first match only links
are accessed. The suffix verifier follows both outcomes of each branch.
It accepts the reversed chain or a complete remove-and-insert permutation.
Reading the front link after removal also covers a match at the new head.
All other guest writes invalidate the compile-time plan. Control leaving
the clone drops the proof, including on traps. No guest pointer or fact
is retained by the compiler or shared across invocations.

The optimization assumes ordinary exclusive execution of a private Wasm
memory. It does not support shared memories or concurrent host mutation.
The proof runs in the x86-64 Lazy direct emitter. Other backends and
dWasm keep their existing paths. Tests cover code selection and rejection,
final link order, cycles, aliases, mutation and memory observed after traps.
