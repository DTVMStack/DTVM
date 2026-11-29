# Change: Simplify Wasm branch table compilation

- **Status**: Implemented
- **Date**: 2026-11-30
- **Tier**: Light

## Overview

Decode every Wasm table entry and collapse a suffix that selects the default.
Use direct dMIR edges for branches that carry no result. Share result copies
by depth and assign targets and successors in first source occurrence order.
Represent consecutive case values implicitly in dMIR and reuse offset
expressions for repeated targets during x86 machine code emission.

Singlepass shares one forward branch stub per target depth and stores its
temporary label in the corresponding control record. The forward stub
preserves the hot indirect dispatch pattern.

## Motivation

Large tables can select from a small set of destinations. Sharing their
metadata reduces compilation work for generated dispatch code, including
bytecode interpreters.

## Impact

Wasm Singlepass and Multipass can share work across table entries. Stack
results, selector traps, side effects and gas charges follow the selected
Wasm control edge. EVM and text MIR continue to use explicit switch cases.

## Verification

- [x] Add a spec fixture for carried values, backward edges, repeated target
  depths, selector traps and side effects, and path-specific gas charges
- [x] Update the compiler module specification
- [x] Build, test and compare output with main and Wasmtime
