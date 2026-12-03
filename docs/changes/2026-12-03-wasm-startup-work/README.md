# Change: Reduce Wasm startup work

- **Status**: Proposed
- **Date**: 2026-12-03
- **Tier**: Full

## Overview

Split Linux x64 Singlepass compilation at a function boundary for large
modules when two CPUs are available. Keep native placement and call
relocation in module order.

Use one initial linear memory image for the POSIX Wasm memory bucket.
Map each instance's initial region privately at its assigned address.

## Motivation

Serial native instruction emission accounts for a large fraction of startup
on compilation-heavy Wasm modules. Initializing a POSIX memory bucket used
to write each data segment once per available slot, even when an application
used one instance.

## Impact

The [Singlepass backend](../../modules/singlepass/spec.md) keeps worker
state private and waits for compilation before linking the module. The
[runtime](../../modules/runtime/spec.md) preserves the reserved address
range, instance isolation, and zero-filled growth.

## Verification

- [x] Measure each change independently on original Wasm workloads
- [x] Compare combined startup and regression cases with main and Wasmtime
- [x] Check initial bytes, isolation, growth, and bucket retirement
- [x] Check call relocation and native code across the serial and parallel paths
- [x] Compare frontend and optimized dMIR stage outputs
