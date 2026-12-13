# Change: Provably-Safe Wasm Loop Memory Idiom Recognition in dMIR

- **Status**: Implemented
- **Date**: 2026-12-13
- **Tier**: Light

## Overview

Add a deterministic, function-local dMIR optimization pass (`MIRLoopIdiom`, invoked inside `MIRPeephole::runOnMFunction`) that recognizes call-free, gas-free, trap-free scalar and unrolled Wasm linear-memory copy (`memcpy` / forward & backward overlapping `memmove`), fill (`memset` / word-fill), and forward byte-scan (`memchr` / `strlen`) loops and guards them with lightweight runtime checks dispatching to bulk C/runtime helpers (`std::memmove`, `std::memset`, and `Instance::memSetI{16,32,64}OnJIT` / `Instance::memScanByteOnJIT`) while preserving the unmodified scalar loop as an exact fallback.

## Motivation

Many real-world Wasm binaries (including `wasi-libc` / musl `memmove`, `memset`, `memcpy`, and Rust `memchr` in WAPM `viu.wasm`, as well as bulk-memory-disabled or hand-written Wasm modules) spend substantial execution time in scalar byte/word memory loops. Because Wasm linear memory addressing wraps in 32-bit before adding an unbounded memarg offset, and because Wasm requires exact overlap-repeat semantics, exact partial writes before OOB traps, and exact dWasm gas accounting, naive loop replacement is unsound. A guarded bulk fast path with exact mathematical preconditions recovers native AVX2/ERMS memory throughput without violating any Wasm or dWasm invariant.

## Impact

- **`src/compiler/mir/pass/loop_idiom.{h,cpp}` & `peephole.cpp` & `src/compiler/CMakeLists.txt`**:
  - Identifies Wasm linear-memory functions RTTI-free from the Wasm stack-check entry prologue (`WasmVisitStackGuard` / `WasmCheckStackBoundary` / dWasm `CallStackExhausted`) followed by the `MemoryBase` load from `$0` (zero impact on EVM and text MIR).
  - Performs affine `i32` (mod $2^{32}$) symbolic dataflow over 1-, 2-, and 3-block loops, proving all loop-carried modified variables are strictly linear induction variables and rejecting any loop with calls, gas metering (`Instance` loads/stores or internal `br_if`), trapping arithmetic, or mismatched `WasmCheckMemoryAccess` instructions.
  - Emits threshold, exact `uint64` bounds/non-wraparound, and exact direction/overlap guards (`(Dst - Src - 1) <u (N - 1)` for forward copies, `(Src - Dst - 1) <u (N - 1)` for backward copies), inlining single-predecessor countdown threshold checks so short buffers fall straight through into the scalar loop with zero taken jumps and zero callee-saved spills when live-outs are empty.
- **`src/runtime/instance.{h,cpp}`**:
  - Adds `Instance::memSetI16OnJIT`, `memSetI32OnJIT`, `memSetI64OnJIT` (fast-pathing uniform-byte patterns to `std::memset` and using UB-free `std::memcpy` loops for arbitrary patterns), and `Instance::memScanByteOnJIT` (`std::memchr` wrapper).
- **Specs & Tests**:
  - Updated `docs/modules/compiler/spec.md`.
  - Added `tests/wast/multipass/loop_memory_idiom.wast` and `tests/wast/dwasm/loop_memory_idiom_dwasm.wast`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected)
- [x] Build and tests pass
