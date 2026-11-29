# Change: Reuse LLVM MC state between Lazy Multipass functions

- **Status**: Implemented
- **Date**: 2026-11-29
- **Tier**: Light

## Overview

Lazy Multipass emits a separate ELF object for each demand-compiled function.
The Linux JIT can reset and reuse the LLVM MC context and streamer after a
completed object of up to 64 KiB. A compile that stops before emitting a
complete object, a larger object, perf builds and automatic x86 branch
padding use fresh MC state.

## Motivation

Demand-compiling many small functions repeatedly initializes the assembler,
its backend, and the ELF writer. Reusing these allocations reduces work on the
first invocation path, while each emitted object gets its own symbols and
sections.

## Verification

The spec regression test calls two functions with separate jump tables and
relocations to the same callee. It checks every branch and the default arm.

- [x] Implementation complete
- [x] Spec regression test added
- [x] Compiler module spec updated
- [x] Release build and CTest passed
