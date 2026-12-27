# Simplify x64 Lazy loop recurrences

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

Recognize two bounded instruction patterns in Linux x64 direct emission.
The rules run after allocation and are excluded from dWasm. No dMIR,
tier publication, shared state or profile inputs change.

## Integer countdowns

For an invariant register contribution, multiply it by the trip count.
For an i32 counter contribution, obtain the triangular sum modulo 2^32
from the low 35 bits of the square of twice the trip count plus one.
For a zero-extended contribution, consume the first addend separately
and sum the remaining unsigned range with a product that fits in i64.
Use only registers defined by the loop and restore their final values.
Zero input denotes 2^32 iterations with **zero** as the first addend.
Keep the original memory rule and its existing unshared-memory assumption.

## Link reversal

Peel the entry and rotate the three registers for current, previous and
next. Only the first load may see nonzero high bits. Preserve each load
before the corresponding write and check for null before looking ahead.
Every exit must reconstruct the same register values and condition flags.
The bounded expansion needs no extra registers and assumes no particular
list length, address alignment or absence of cycles.

## Validation

Exercise matching and rejection in X86CgLowering. Run countdown_sums
and link_reversal under both memory checks. Check integer wraparound,
overlapping links, cycles and writes visible after an out-of-bounds trap.
Compare the preprocessed dWasm emitter, OSR tests, CoreMark assembly,
WAPM, PolyBench and long reversals against the same baseline.
