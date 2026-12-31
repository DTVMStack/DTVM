# Change: Reuse integer comparison outcomes on dominated edges

- **Status**: Proposed
- **Date**: 2026-12-31
- **Tier**: Light

## Motivation

After a conditional branch there may be no local holding its comparison.
Existing GVN cannot reuse the result. A dominated test of the same values
can be implied by the path even when it uses a different predicate.

## Plan

Extend MIRValueOpt with a bounded stack of facts keyed by operand value
numbers. Use only unique incoming edges, scope facts to the dominator
subtree, and preserve trapping computations and shared expression trees.
Check implication and loss of evidence after a write or merge.

## Impact

Optimized dMIR can change. No module or runtime state is added. Decisions
depend only on the existing deterministic traversal and operand numbers.
