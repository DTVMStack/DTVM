# Change: Validation-Stage FunctionSummary and Tier-0 Private Tiering Cooperation

- **Status**: Implemented
- **Date**: 2026-12-13
- **Tier**: Light

## Overview

Collect a compact, deterministic, immutable `FunctionSummary` on `runtime::CodeEntry` directly during WebAssembly validation in `FunctionLoader::load()`, replacing `LazyJITCompiler`'s redundant raw-byte prescan (`mayQualifyForInitialGreedy` and `memchr(..., LOOP, ...)`) with O(1) reads. Decouple opt-in private tiering (`--enable-lazy-private-tiering`) from disabling `Tier0SinglepassCompiler`, so cold non-candidate helpers compile directly via Tier-0 Singlepass and eligible private looping helpers start on Tier-0 Singlepass behind an entry counter gate before promoting to background Multipass profiling and GreedyRA when hot.

## Motivation

1. **False positives and redundant prescan**: Raw-byte `0x03` scanning misclassifies `0x03` immediate/local/offset bytes as `LOOP` opcodes (9,178 of 14,429 raw hits across the 21 WAPM modules and 744 of 840 across the 14 contract modules; 10,542 across all 88 repository `.wasm` files), forcing redundant bytecode re-scans in `mayQualifyForInitialGreedy`. Collecting exact loop/call/memory/intrinsic/Initial-Greedy metadata during validation eliminates the duplicate scan with zero extra passes.
2. **Private tiering startup penalty**: Enabling `--enable-lazy-private-tiering` previously disabled `Tier0SinglepassCompiler` globally (`!PrivateFunctions`) and left the background `ThreadPool` uncapped, causing a 2x–4x cold-start penalty on WAPM workloads where >99.9% of functions (18,283/18,292) are not even private tiering candidates.

## Impact

- **`src/runtime/module.h`**:
  - Adds compact 20-byte POD `FunctionSummary` (`FlagBits`, `LoopCount`, `MaxLoopDepth`, `WordLoadCount`, `WordStoreCount`, `OtherMemoryCount`, `FloatOpCount`, `IntArithCount`, `Reserved`) on `CodeEntry`, plus `Module::hasCheckedArithmeticImports()` under `ZEN_ENABLE_CHECKED_ARITHMETIC`.
- **`src/action/` (`function_loader.h`, `function_loader.cpp`, `module_loader.cpp`)**:
  - Packs `StackPolymorphic` and `OuterUnreachable` into a 1-byte `ControlBlock::UnreachableState` to keep `FunctionLoader::load()`'s hot dispatch loop register-clean, accumulates exact reachable loop/call/memory/gas/checked-arithmetic/Initial-Greedy facts in the validation pass, and writes `CodeEntry::Summary` once validation succeeds.
  - Preserves `CodeEntry::Stats`, `PrepareInterpreter`, and x64 Singlepass `selectLoopLocals()` behavior unchanged.
- **`src/compiler/` (`compiler.h`, `compiler.cpp`)**:
  - Removes `mayQualifyForInitialGreedy` (~330 lines) and `memchr(..., LOOP, ...)` in favor of O(1) `CodeEntry::Summary` reads.
  - Decouples `canUseTier0Singlepass()` from `!PrivateFunctions`, initializes `Tier0Compiler` via `std::call_once`, adds `installPrivateEntryGate()` so Tier-0-compiled private candidates participate in `Calls`/`Loops`/`Budgeted` promotion, collects FastRA spill metadata during `compilePrivateProfile` for Tier-0-origin functions, and right-sizes `ThreadPool` to `max(1, SeedTasks + PrivateActive)` (since `LazyPromotionBudget` serializes private promotions).
- **Specs & Tests**:
  - Updated `docs/modules/action/spec.md` and `docs/modules/singlepass/spec.md`.
  - Added `ValidationFunctionSummary` and `PrivateTieringUsesTier0ForColdHelpersAndPromotesHotLoops` unit tests in `src/tests/lazy_jit_greedy_ondemand_tests.cpp`, plus `tests/wast/multipass/validation_summary_private_tier0.wast`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated
- [x] Build and tests pass
