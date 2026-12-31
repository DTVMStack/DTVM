# Change: Preserve local snapshots in shared expressions

- **Status**: Implemented
- **Date**: 2026-12-31
- **Tier**: Light

## Overview

Mark expression trees shared across statements before value numbering
mutates their operands. Reuse an assigned result only while its value
number remains valid.

## Motivation

A Wasm comparison consumed through both local.tee and a later select
can read an overwritten argument after copy propagation. A reduced
case returns 42 instead of 41 in Multipass on x86-64.

## Impact

The fix can change optimized dMIR for shared expressions. All ownership
tracking is per function. The code compares instruction identities
without iterating the hash table to choose rewrites.

## Checklist

- [x] Protect shared descendants before rewriting
- [x] Cover simple and nested comparisons after reassignment
- [x] Document the value-numbering invariant
- [x] Check the reduced Wasm against the reference interpreter
- [x] Confirm the reduced case returns 41 and Embench XGBoost returns
      2520 in eager, lazy, software bounds and FastRA configurations
