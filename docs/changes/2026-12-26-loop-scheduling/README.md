# Fold invariant integer sums in x64 Lazy loops

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

Reuse existing runtime alias checks. When the fast path is a pure integer
countdown adding from one invariant address, replace the loop with one
memory multiply and add. Keep the faulting read and preserve the do-while
count including zero. Do not move stores or change the guard. There is no
new shared compilation state, dMIR rewrite or dWasm code change.

An extra guard for a second store slowed down disjoint inputs. Software
pipelining of paired reductions showed mixed results across equivalent
dot products. Four-way dependent searches regressed longer walks.
All three experiments are excluded.

## Validation

Exercise positive and negative matches in X86CgLowering, including address
dependencies, extra stores and test conditions. Run invariant_reduction
with both memory checks in all four execution modes. Compare the dWasm
emitter, OSR tests, CoreMark, short and long walks, WAPM and PolyBench.
