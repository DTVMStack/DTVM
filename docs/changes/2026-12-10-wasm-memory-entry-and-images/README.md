# Reduce Wasm memory setup overhead

- **Status**: Implemented
- **Date**: 2026-12-10
- **Tier**: Light

## Overview

Reuse the current memory permissions on repeated Wasm entries. Keep revoking
sibling permissions when switching requires it. Growth and explicit restores
refresh permissions through the existing API.

Build initial bucket images with bounded writes for ordered, non-overlapping
data segments. Leave sparse gaps and overlapping segments to the file's
existing zero-fill and segment ordering.

## Verification

- [x] Verify bucket protection, explicit restore, growth and retirement.
- [x] Compare whole initialized images against a reference.
- [x] Measure repeated entry and cold-start workloads against main and Wasmtime.
- [x] Compare normalized dMIR across independent compiler processes.

Against main `e3d134b` on Linux x86-64 Release, 100,000 public API calls of
the C Fibonacci export take 36.3 ms with Singlepass, down from 66.9 ms.
Separate tracing of 10,000 calls counts 14 `mprotect` calls, down from
10,014. The normalized dMIR fingerprints match across 5,184 stage pairs.
