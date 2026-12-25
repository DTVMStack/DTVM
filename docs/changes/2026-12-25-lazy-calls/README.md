# Change: Reduce x64 Lazy call overhead

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Overview

Avoid redundant fixed-register transfers in Tier-0, inline small integer
leaves within a fixed budget and forward single-register fallthrough results.

## Motivation

Short arithmetic callbacks can spend more instructions saving state,
moving arguments and returning through a stack slot than computing their
result. An indirect outer call may contain a direct call to a pure helper.

## Impact

Keep the public ABI, frame layout and lazy stubs. Only functions that
directly use memory need to refresh the memory registers after calls.
A caller can reuse its existing temporaries for a bounded, validated
integer expression. An inlined call no longer creates a separate frame
or triggers lazy compilation at that site. All other calls retain normal
dispatch. The return optimization also applies to standalone Singlepass.
See the Singlepass spec for limits and fallback conditions.

All decisions use validated bytecode and local compilation state. No
change to dWasm, dMIR lowering, OSR publication or shared runtime state.

## Checklist

- [x] Compare individual changes with the combined code.
- [x] Check control flow, call arguments and memory growth.
- [x] Document the selected rules and add conformance cases.
