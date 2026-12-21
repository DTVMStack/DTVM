# Change: Counted Affine Loop Bounds-Check Versioning and Trap-Safe dMIR Scalar LICM

- **Status**: Proposed
- **Date**: 2026-12-21
- **Tier**: Light

## Overview

Add `MIRLoopOpt` (`src/compiler/mir/pass/loop_opt.{h,cpp}`) invoked inside `MIRPeephole::runOnMFunction` after `MIRLoopIdiom` and `MIRValueOpt` (with conditional `MIRValueOpt` cleanup when modified):

1. **Part A — Counted Affine Loop Bounds-Check Versioning**: For single-entry 1-block bottom-tested and 2-block top-tested call-free, trap-free Wasm inner loops containing `WasmCheckMemoryAccess` with an affine `i32` induction variable and affine linear-memory addresses, emit a preheader guard checking `TripCount >= 1`, 64-bit unsigned non-overflowing bounds `<= MemSize`, and 32-bit wraparound safety. When the guard holds, dispatch to a cloned fast loop with covered `WasmCheckMemoryAccess` instructions removed (eliminating `startNewBlockAfterBranch()` basic-block splits inside the hot loop) and optionally hoist non-overlapping invariant scalar linear-memory loads under the same preheader guard; otherwise branch to the untouched original slow loop so exact OOB trap timing, partial writes, and gas accounting are preserved.
2. **Part B — Deterministic Trap-Safe dMIR Scalar LICM**: Hoist pure, non-trapping loop-invariant expressions and pure invariant `dassign` RHS computations into the loop preheader in strict deterministic RPO and source order, never hoisting trapping operations (`div`/`rem`/`fptosi`/`fptoui`/overflow), loads across stores/calls, or across gas/call/EVM-carry boundaries.

## Motivation

Under software bounds checking (`--disable-wasm-memory-map` and dWasm `CPU_EXCEPTION=OFF`), per-iteration `WasmCheckMemoryAccess` statements split hot inner loops into multiple `CgBasicBlock`s via `startNewBlockAfterBranch()` and block scalar/address optimizations, imposing +32% to +88% overhead on PolyBench kernels (`gemm`, `durbin`, `bicg`, `atax`, `gemver`, `mvt`).

## Impact

- **Compiler module (`src/compiler/mir/pass/`)**: Adds `MIRLoopOpt` (`loop_opt.h`, `loop_opt.cpp`), integrates it in `peephole.cpp` and `src/compiler/CMakeLists.txt`.
- **Tests**: Adds `tests/mir/loop-bounds-licm.ir`, `tests/wast/multipass/loop_bounds_licm.wast`, and `tests/wast/dwasm/loop_bounds_licm_dwasm.wast`.
- **Docs**: Updates `docs/modules/compiler/spec.md`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated
- [x] Build and tests pass
