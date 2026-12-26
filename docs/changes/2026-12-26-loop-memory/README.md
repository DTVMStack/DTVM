# Reduce loop memory and address work in x64 Lazy code

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

## Scope

Pair short two-block searches without moving a link load ahead of its
guard. Delay duplicate loop-result copies until fallthrough. Extend
loop-carried store forwarding to i64 and to statically disjoint fields.
Use only bounded scans of the current function after register allocation.
No dMIR edits, runtime counters, shared caches or changes to publication.
All three changes are excluded from dWasm.

## Verification

- Check exact backedges, both search exits, subregister aliases, changes to
  address registers, overlapping fields and additional stores in x86 tests.
- Exercise successful and trapping searches, observable writes before a
  trap and aliasing source loads in pointer_walk and loop_field_overlap.
- Compare independent variants with an unchanged input and run the full
  candidate against main. Inspect linked traversal and accumulator assembly.
  Keep native probes separate from CoreMark scores.

The search prefix costs at most 32 bytes before branch relaxation and is
limited to two sites per function. Long traversals may see little benefit.
