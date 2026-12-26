# Reduce x64 Lazy work across direct calls

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Light

## Changes

During validation, prove that a function and its already validated direct
callees preserve memory base and size. Reject all growth, imports, indirect
calls and unknown targets. This costs one flag and at most one lookup per
direct call. No mutable cache or publication ordering is required.

Use the proof only to omit Tier-0 metadata reloads outside dWasm. Preserve
the guest memory accesses and the exception path. In small linear wrappers,
keep integer arguments in the existing leaf registers until the first call
when the remaining instructions cannot access locals. Keep the full wrapper
frame, context saves and current ABI.

## Alternatives and limits

A Greedy experiment removed repeated base loads but also added a spill reload.
Returning a scanner cursor in a second register did not consistently help on
integer, decimal and mixed inputs. Changing the return convention would
require a compatible target through every tier transition. Both experiments
remain outside this change. The optimization does not affect hot linked-list
traversal after promotion.

## Verification

- Check leaf, transitive, recursive, forward, growing and unknown summaries
  in ValidationFunctionSummary.
- Run leaf_params and loop_call_memory_metadata in the spec harness with both
  memory checking modes. Cover live operands, mutation, nested growth,
  indirect dispatch and failed growth.
- Compare wrapper and memory microbenchmarks, unmodified CoreMark and
  process-level WAPM and PolyBench runs. Keep diagnostic guest rewrites
  separate from scores.
