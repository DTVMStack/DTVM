# Change: Wasm multi-result functions

- **Status**: Implemented
- **Date**: 2027-01-01
- **Tier**: Full

## Overview and motivation

Issue #841 extends multi-value block support to function signatures. A caller
must receive the whole tuple in declaration order, including across native
imports and indirect calls.

## Impact and compatibility

Action and runtime validate and carry the full type vector. SinglePass,
MultiPass and the native entrypoint use a void native return for tuples,
with one eight-byte slot per result after the instance globals. Only the
largest tuple needs storage: callers materialize every slot before the next
call, and callees publish only on return. A reentrant host writes its results
after nested calls. Zero and one result retain their native ABI. MVP and
strict profiles keep rejecting multiple results.

## Implementation plan

1. Use module-owned result types and align host and interpreter marshalling.
2. Lower function labels, returns and calls through both JITs.
3. Check mixed tuples, nesting, invalid signatures and traps in spec and C tests.
