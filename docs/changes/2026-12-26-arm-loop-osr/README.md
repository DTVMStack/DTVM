# Change: ARM64 SinglePass loop OSR

- **Status**: Proposed
- **Date**: 2026-12-26
- **Tier**: Full

## Overview and motivation

A private Wasm loop can spend its entire first call in a cold body.
Allow lazy LLVM to enter an optimized continuation without repeating the prefix.

## Impact and compatibility

SinglePass emits a self-contained AArch64 frame; compiler reuses the Wasm
OSR frontend, worker pool and site limits. No EVM or x86 policy change.
Use an opt-in ARM configuration until native comparisons justify enabling it.

## Implementation plan

1. Emit per-activation counters and a shared cold transfer path.
2. Publish verified LLVM continuations and count successful transfers.
3. Exercise actual transfers, fallback, bit preservation and latency on native CI.

## Risks

Use page-granular W^X, explicit traps, bounded state and acquire/release
publication. Reject shapes with unrepresentable live operands.
