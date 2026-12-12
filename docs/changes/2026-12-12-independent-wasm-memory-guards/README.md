# Independent Wasm memory guards and ordered dMIR cleanup

- **Status**: Implemented
- **Date**: 2026-12-12
- **Tier**: Full

## Overview

Give each mapped Wasm linear memory its own inaccessible guard range. Share validated initialization data through private copy-on-write views. Preserve the order of live dMIR predecessors during unreachable-block cleanup.

## Motivation

Memory instances in the same reservation could expose writable pages inside another instance's guard range. Growing past the reservation slot limit also moved and copied live memory. An independent guard range stays with the instance across calls and growth, with 8 GiB of virtual address space reserved per mapped memory. A mapping failure is reported as an instantiation error. Heap-backed JIT memories use software bounds checks.

The dMIR cleanup walked dead predecessors in pointer order and removed them through swap-and-pop. Compacting the predecessor list in order removes the allocator's influence on the order of the surviving edges.

The dWasm conformance tests exercise guarded and software memory separately.
An unsuccessful host page-protection call for permitted growth terminates the
execution as a host allocation failure. Singlepass saves guest gas before
entering native exception helpers. Out-of-gas clears the remaining balance in
both JITs. Imported functions have valid targets for indirect calls, and
Multipass marks Host API calls so re-entry is rejected before guest execution.

## Affected contracts

See the [runtime memory specification](../../modules/runtime/spec.md#memory) and the [compiler dMIR invariants](../../modules/compiler/spec.md#dmir-invariants). Wasm page counts, limits, zero initialization and data-segment ordering follow the existing contracts.

## Verification

- [x] Implement independent guards and stable predecessor cleanup
- [x] Add memory-isolation and CFG-order regression coverage
- [x] Run the release tests and compare dMIR across allocator layouts
- [x] Measure ordinary workloads and growth across the previous slot boundary
- [x] Add a dWasm CTest matrix and regressions for gas, memory growth and Host API re-entry

On Linux x86-64, all seven CTest suites and 117 Wasm spec cases in each of
interpreter, singlepass, eager multipass and lazy multipass passed. A comparison
across 294 processes matched 5,184 frontend and post-pass dMIR fingerprints with
host function addresses normalized to symbols.

In 17 randomized rounds, the 512-to-513-page workload reduced median time per
instance from 23.09 to 0.98 ms in singlepass and from 22.60 to 1.05 ms in lazy
multipass. The workload writes one byte per old page, checks the contents after
growth and includes instance creation and destruction. Wasmtime 45 Winch, 45
Cranelift and 51 Cranelift took 1.07, 1.07 and 1.09 ms respectively.

The create-and-destroy-only control increased from 7.60 to 8.24 microseconds in
singlepass and from 7.43 to 8.22 in lazy multipass. The instrumented cold
singlepass `echo` retest measured a paired 8.0% wall-time increase. Its median
compilation phase grew by 0.017 ms, while instantiation and guest execution each
changed by at most 0.002 ms.

The dWasm follow-up passed 47 fixtures in each of 11 configurations on Linux
x86-64 with checked arithmetic. With CPU exceptions disabled, the interpreter
and three JIT modes used software checks. With CPU exceptions enabled, the
interpreter and all three JIT modes passed, with each JIT tested using both
guarded memory and explicit checks. A separate Linux fault test confirmed
that a host protection failure during permitted growth aborts the process.
The default dWasm limit is 256 pages, so the 512-to-513-page measurement
above applies only to ordinary Wasm.
