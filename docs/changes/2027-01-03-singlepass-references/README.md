# Change: SinglePass references and dynamic tables

- **Status**: Implemented
- **Date**: 2027-01-03
- **Tier**: Full

## Overview

Compile validated reference instructions for both SinglePass architectures.

## Motivation

Community modules using tables that can grow should not silently run in
the interpreter. Fixed inline element offsets become stale on growth.

## Impact

Action decodes table indices, SinglePass uses integer registers for validated
handles, and runtime dispatch selects native execution. Public signatures
and table storage retain their original types and encoding.

## Implementation Plan

- [x] Lower references and checked table operations.
- [x] Load live table descriptors for indirect calls on both architectures.
- [x] Exercise native dispatch, trap parity and strict profile isolation.

## Compatibility Notes

Keep Wasm 1.0 and dWasm validation, cache and precompiled restrictions intact.
No new host reference ownership or linking contract.

## Risks

Check bounds before pointer access, preserve null and signature traps, and
do not retain pointers across growth or instance switches.
