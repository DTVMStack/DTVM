# Change: ARM64 MultiPass and Lazy JIT

- **Status**: Proposed
- **Date**: 2026-12-26
- **Tier**: Full

## Overview

Select LLVM native instruction selection and object relocation after dMIR on
AArch64. Keep the custom CgIR backend on x86-64.

## Motivation

The existing lowering, register allocator, relocations and mutable jump stubs
depend on x86 instructions. Linux and Apple Silicon need native ABI calls and
safe publication without modifying executing code.

## Impact

### Affected Modules

Compiler, runtime, entrypoint and tests.

### Affected Contracts

Keep runtime code entries callable with the existing native signature. Own code
until module destruction. Use explicit Wasm checks instead of x86 CPU faults.

### Compatibility

LLVM 15, little-endian 64-bit hosts. No change to the default x86 backend.

## Implementation Plan

### Phase 1: Backend
Separate shared dMIR passes from CgIR and translate verified functions to LLVM IR.

### Phase 2: Runtime
Link Wasm and EVM, correct native argument packing and publish lazy entries
through atomic data slots.

### Phase 3: Verification
Run Wasm spec, EVM and lazy tests on Linux ARM64 and macOS, and x86 regression CI.

## Compatibility Notes

Architecture-specific private profiling gates are outside the portable path.

## Risks

Check implicit carry chains, trap edges, signed zero, stack overflow,
instruction cache coherency and concurrent first calls.
