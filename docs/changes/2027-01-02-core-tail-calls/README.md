# Change: Core Wasm tail calls

- **Status**: Implemented
- **Date**: 2027-01-02
- **Tier**: Full

## Overview and motivation

Support return_call and return_call_indirect for programs that depend on
bounded stack usage, including mutual recursion across different signatures.

## Impact and compatibility

Common defines the profile bit, action validates and replaces frames, runtime
routes affected modules to the interpreter even in JIT modes. Native image
creation and loading must reject these modules. No change to Wasm 1.0 or
dWasm acceptance. Typed function references are outside this proposal.

## Implementation plan

1. Move the conflicting private interpreter opcode and gate both instructions.
2. Validate signatures, preserve indirect traps and replace bytecode frames.
3. Test deep recursion, traps, execution controls and profile isolation.

## Risks

A larger parameter area can overlap the discarded frame. Save the continuation
before moving arguments and restore the original caller's stack boundary.
Modules using tail calls trade native compilation for correct execution.
