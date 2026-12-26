# Reduce repeated work in x64 Lazy loops

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

Use existing runtime alias checks. When the fast path is a pure integer
countdown adding from one invariant address, replace the loop with one
memory multiply and add. Keep the initial faulting read and preserve the
do-while count including zero. Do not move any stores or change the guard.

Unroll compact dependent searches four ways within a fixed byte budget.
Keep every early exit before the next potentially trapping load. Preserve
the original header and latch as targets. No new shared compilation state,
dMIR rewrites or dWasm code changes.

An extra guard for a second store slowed down disjoint inputs. Software
pipelining of paired reductions showed mixed results across equivalent
dot products. Both experiments are excluded.

## Validation

Exercise positive and negative matches in X86CgLowering, including
address dependencies, extra stores, test conditions, exit targets and
the code size limit. Run pointer_walk and invariant_reduction with both
memory checks in all four execution modes. Compare the dWasm emitter,
OSR tests, CoreMark, short and long list walks, WAPM and PolyBench.
