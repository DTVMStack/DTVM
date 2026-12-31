# Retire unproductive lookup evidence independently

- **Status**: Implemented
- **Tier**: Full
- **Date**: 2026-12-31

## Motivation

Extra proof levels should only be credited with savings over less expensive
levels. In particular, an exhausted projection cannot reject anything,
but that says nothing about the value of keeping a consecutive result.

## Plan

1. Screen prefix saturation, exact result admission and fallback loop shape
   independently. Include the earlier two-level implementation as a control.
2. Check zero and high prefixes, collisions, late traps and transitions between
   new and previously completed roots.
3. Use disjoint seeds for confirmation. Measure real request windows and
   unrelated controls on the same host. Check deterministic compilation.

## Implementation

Represent remaining opportunities to reject a key by the complement
of the 32-bit prefix set. Clearing observed bits is monotone. Once
the mask reaches zero, the projection has zero marginal value for the
rest of the bank lifetime, even if more roots are admitted. Use the
zero flag from the existing shift to bypass the projection at lookup.
Initialize the mask again only with fresh tags and an empty filter.
This guard adds no counter and does not estimate elapsed time.

Exact consecutive results can still be useful after saturation. Keep
them available on demand. Group three ordered fallback probes with short
exits, discarding their fixups together with the optional code on budget
failure. The earlier learning probe still has a distant hit target.

## Scope and tradeoffs

No new state, ISA requirement, compilation mode, code budget or dMIR
instruction. Sparse prefix sets still pay a conditional branch. This
does not sample or adapt the number of resident tags. Always compare
both clustered and uniform keys, including short chains, against the
unmodified engine.
