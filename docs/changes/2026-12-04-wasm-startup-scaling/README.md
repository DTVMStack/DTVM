# Change: Scale Wasm startup

- **Status**: Proposed
- **Date**: 2026-12-04
- **Tier**: Full

## Overview

Keep the first 32 distinct Wasm function signatures in declaration order.
Sort the remaining declarations by signature and original index, then assign
the first index in each equal-signature group.

Emit native text directly for supported Linux x64 Lazy Wasm functions.
Use LLVM instruction encoding and the existing guest-call relocation and
publication path.

## Motivation

Searching the complete prefix for every declaration scales quadratically
when a type section contains many distinct function signatures. A small
table keeps repeated signatures inexpensive.

Lazy compilation processes one function at a time. Writing and reading a
separate ELF object repeats section layout and object handling for each
function.

## Impact

Wasm validation and type indices retain their existing contracts. All engine
modes use the same loader. See the [Loading Pipeline](../../modules/action/spec.md#1-module-loading-pipeline).

The Linux x64 optimization runs after dMIR and register allocation. The ELF
path handles full object diagnostics, automatic padding and unsupported
fixups. See [Compiler Context Reuse](../../modules/compiler/spec.md#per-context-compiler-reuse).

## Checklist

- [x] Implementation complete
- [x] Regression test covers aliases and distinct signatures past the small table
- [x] Action and compiler module specifications updated
- [x] Release, software memory checks, and dWASM tests pass
- [x] Compare direct output to ELF and verify dMIR
