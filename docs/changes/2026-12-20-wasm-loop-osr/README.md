# Change: Continuation-Based Loop OSR from Tier-0 Singlepass to Multipass Greedy

- **Status**: Implemented
- **Date**: 2026-12-20
- **Tier**: Full

## Overview

Adds non-blocking, continuation-based on-stack replacement (OSR) from Tier-0 Singlepass (`Tier0SinglepassCompiler`) to Multipass GreedyRA (`LazyJITCompiler`) for hot loops in multithreaded lazy Wasm execution (`--enable-multipass-lazy`).

## Motivation

In Lazy MT mode, cold private functions that do not qualify for initial Multipass GreedyRA compile on demand via Tier-0 Singlepass. While `EnableLazyPrivateTiering` can upgrade frequently called private functions across invocations, single-invocation hot loops (e.g., long-running kernels or bulk memory loops inside private helpers called fewer than `LazyTierCallThreshold` times) previously remained stuck in Tier-0 Singlepass for the duration of the loop. Loop OSR upgrades those hot loops mid-invocation without changing function-entry tiering or stub patching contracts.

## Impact

### Affected Modules

- `src/singlepass/` (`docs/modules/singlepass/spec.md`): Tier-0 x64 loop-header countdown polling, `FloatLoopLocals` pinning guard for OSR-eligible functions, and shared per-function OSR marshaling/epilogue stubs.
- `src/compiler/` (`wasm_frontend/wasm_mir_compiler.{h,cpp}`, `compiler.{h,cpp}`): `WasmFrontendContext::OSRLoopOrdinal`, OSR continuation MIR generation with `OSREntryBB` + `LiveLocals` loading + early `DeadMBasicBlockElim`, dWasm `StackCost` preservation, and `LazyJITCompiler::requestLoopOSR` / `compileLoopOSR`.
- `src/runtime/config.h`: `EnableLazyLoopOSR`, `LazyLoopOSRThreshold`, `LazyLoopOSRCooldown`, and `LazyLoopOSRMaxSites`.

### Affected Contracts

- `OSRLoopSite` and `Tier0SinglepassCompiler` accept optional OSR enablement, threshold, and request callback parameters (defaults preserve non-OSR behavior when constructed directly).
- `OSRCodePtr` uses a self-contained C ABI `(Instance*, uint64_t *LiveLocals) -> RetType`, compiling the continuation from the target loop through function return in Multipass GreedyRA while leaving Tier-0's frame and dWasm `JITStackCost` accounting balanced on return or trap.

### Compatibility

- Enabled by default in multithreaded Lazy Multipass (`!DisableMultipassGreedyRA && !DisableMultipassMultithread && ThreadPool`).
- Disabled automatically when `EnableLazyLoopOSR = false`, `LazyLoopOSRMaxSites = 0`, `DisableMultipassGreedyRA = true`, or on non-Tier-0 builds.

## Implementation Plan

### Phase 1: Tier-0 OSR Polling & Marshal Stubs

- [x] Add `EnableLazyLoopOSR` configuration knobs and validation in `src/runtime/config.h`.
- [x] Add `OSRLoopSite`, `JITCompilerContext` OSR fields, and heap-free per-loop countdown polls (`Estack == 0`) with a shared per-function `SharedEnterLabel` marshaling stub on x64 (`CodeSize <= 4096`, `LoopCount <= 8`, `!hasIndirectCall()`).
- [x] Disable `FloatLoopLocals` register pinning on OSR-eligible Tier-0 functions so all Wasm params/locals live in fixed `[rbp + Offset]` stack slots.

### Phase 2: Continuation MIR Frontend & Background OSR Compilation

- [x] Add `OSRLoopOrdinal` and `FunctionMirBuilder` OSR mode (`OSREntryBB` loading `LiveLocals`, `DeadMBasicBlockElim` pruning unreachable prefix before `DwasmGasBatch`/`MVerifier`/`MIRLoopIdiom`, and preserving dWasm `StackCost` balance).
- [x] Implement `LazyJITCompiler::requestLoopOSR` and `compileLoopOSR` with continuation size guards (`LiveBBs <= 48`, `LiveStmts <= 800`), non-blocking background scheduling, and `MFuncIdx = NumInternalFunctions` so recursive self-calls target the lazy stub.

### Phase 3: Verification & Benchmarking

- [x] Add GoogleTests (`lazy_jit_greedy_ondemand_tests.cpp`) and WAST spec tests (`tests/wast/multipass/loop_osr.wast`, `tests/wast/dwasm/loop_osr_dwasm.wast`).
- [x] Verify Release, Debug+dWasm+ASan, `ci_wasm_perf.py`, and WAPM benchmarks.

## Risks

- **Compile-time overhead on cold/short loops**: Mitigated by `CodeSize <= 4096`, `LoopCount <= 8`, `!hasIndirectCall()`, `LazyLoopOSRThreshold = 65536`, `LazyLoopOSRMaxSites = 64`, shared per-function marshal stubs, and `LiveBBs <= 48` / `LiveStmts <= 800` backend guards.
- **dWasm `StackCost` or trap imbalance across OSR**: Mitigated by omitting `JITStackCost` add/sub inside `OSRCodePtr` and checking `Instance::Err` on return to Tier-0's `ExceptionExitLabel` / `emitEpilog`.
