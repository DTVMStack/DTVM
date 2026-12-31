# Change: Reuse integer comparison outcomes on dominated edges

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

After a conditional branch there may be no local holding its comparison.
Existing GVN cannot reuse the result. A dominated test of the same values
can be implied by the path even when it uses a different predicate.

## Implementation

Extend MIRValueOpt with a bounded stack of facts keyed by operand value
numbers. Use only unique incoming edges, scope facts to the dominator
subtree, and preserve trapping computations and shared expression trees.
Check implication and loss of evidence after a write or merge.

## Impact

Optimized dMIR can change. No module or runtime state is added. Decisions
depend only on the existing deterministic traversal and operand numbers.

## Indexed lookups

On x86-64, the existing proof bank can use a second dead volatile
register for a wider negative projection. A single BTR replaces a
vector update sequence. A saturated mask bypasses the test. The
existing depth gate and expiry policy still bound activation.
No register is reserved and the byte cap is unchanged.

## Verification

Exercise predicate inversion and operand writes in the community
harness. Check code generation with zero, one and two spare registers.
The lookup union fixture tests classes 0, 31, 32 and 63 and a fresh
invocation after mutation. Report trace results separately from
synthetic cases.
