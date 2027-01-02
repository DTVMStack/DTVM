# Change: Call typed function references

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview and motivation

Community Wasm can construct a function handle but cannot call it without
a table. Support declared `ref.func` operands of `call_ref` in the interpreter.

## Impact and compatibility

The action validator keeps the concrete signature until the operand is
consumed or widened. No public value representation or ABI changes.
Reuse reference-type gating and interpreter fallback. General indexed
reference declarations, typed nulls and tail calls remain out of scope.

## Implementation plan

1. Assign the standard opcode and validate structural signature equality.
2. Decode the instance-local handle and dispatch through normal calls.
3. Compare the Wasmtime probe and test strict profiles and invalid stacks.

## Risks

Move the private local-copy instruction away from 0x14. Discard signature
information at generic block and branch boundaries to avoid accepting a
different target on another path.
