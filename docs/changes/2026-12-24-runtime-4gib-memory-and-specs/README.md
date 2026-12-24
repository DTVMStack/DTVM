# Change: Fix 4 GiB Instantiation Crash, Grow OOM Assert, Multi-Table Offset, `-Wredundant-move`, and Stale SSOT Specs

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Fixes three runtime soundness/hygiene issues and one latent multi-table bug uncovered in Waves 9–10, and synchronizes four module SSOT specifications with `f0a78eb`:

1. **4 GiB (`65536`-page) instantiation crash & dWasm `getErrorWithPhase` assert** ([instantiator.cpp](../../../src/action/instantiator.cpp)):
   - Verified `tests/wast/spec/test/core/memory*.wast` (and all `core/*.wast`): `core/memory.wast` only instantiates `(module (memory 0 65536))` and `core/memory_grow.wast` expects `memory.grow(0x10000)` to return `-1`. No core spec test expects `(memory 65536)` instantiation to succeed.
   - Replaced `ZEN_ASSERT(TotalMemSize <= UINT32_MAX)` with `if (TotalMemSize >= UINT32_MAX) { throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Instantiation); }`. Chose `ErrorCode::MmapFailed` rather than `MemorySizeTooLarge` because `MemorySizeTooLarge`'s message is `"memory size must be at most 65536 pages (4GiB)"` (contradictory for exactly 65536 pages), whereas `MmapFailed` already handles instantiation-time linear-memory allocation failure nine lines below and matches `Instance::growLinearMemory`'s `NewMemSize >= UINT32_MAX` rejection (`src/runtime/instance.cpp:227`). Under default `ZEN_ENABLE_DWASM`, `DWASM_DEFAULT_MAX_VM_LINEAR_MEMORY_PAGES = 256` rejects larger `CurPages` earlier via `checkAndUpdateMemPages` -> `DWasmModuleTooLargeInitMemoryPages` (10099).
   - Running `spec_extra/memory_65536_limits.wast` under Debug `ZEN_ENABLE_DWASM=ON` caught a latent crash in `checkAndUpdateMemPages`: calling `getErrorWithPhase(ErrorCode::MemorySizeTooLarge, ErrorPhase::Instantiation)` tripped `ZEN_ASSERT(!Err.isDWasm())` in `src/common/errors.cpp:180` because `getError` maps `MemorySizeTooLarge` to `DWasmModuleTooLargeInitMemoryPages`. Fixed by throwing `getError(ErrorCode::MemorySizeTooLarge)` under `#ifdef ZEN_ENABLE_DWASM` (same latent pattern on `TooManyMemories` at `instantiator.cpp:350` is noted as a follow-up).
2. **Latent multi-table element overlap** ([instantiator.cpp](../../../src/action/instantiator.cpp)):
   - Verified `Module::InstanceLayout::compute()` (`src/runtime/instance.cpp:42-49`) sums `InitSize * sizeof(uint32_t)` across all import and internal tables. Added `TableElemStart += TableInst.CurSize;` at the end of the `Instantiator::instantiateTables` loop so subsequent tables do not alias table 0's elements.
3. **SoftMemCheck `enlargeWasmMemory` OOM assert** ([memory.cpp](../../../src/runtime/memory.cpp)):
   - Replaced `ZEN_ASSERT(Address)` after fallback `CurRuntime->allocateZeros(NewMemorySize)` with `if (!Address) { return {}; }` so `Instance::growLinearMemory` cleanly returns `false` (`memory.grow` returns `-1` per the WebAssembly Linear Memory spec) while leaving `OldAddress` untouched. (Note: `SysMemPool::allocateZeros` itself aborts on host OOM, preserving dWasm's fatal host-allocation contract.)
4. **180-TU `-Wredundant-move` warning** ([runtime.h](../../../src/runtime/runtime.h)):
   - Changed `std::vector<std::string> wasi_args = std::move(args);` on `const std::vector<std::string> &args` to `std::vector<std::string> wasi_args = args;`.
5. **Module SSOT spec sync**:
   - Updated `docs/modules/{action,singlepass,compiler,runtime}/spec.md` to match `f0a78eb` (`MinIntLoopLocalDepth = 2`, `WasmFeatures` gating, `MIRLoopOpt` store promotion + `LocalVarRemap`, `X86CgLoopOpt` gas/latch guards, `WasmInliner` loop+const-arg bonus, static `min_size` SoftMemCheck + `LEA64r`/`CMP64ri32`, 4 GiB instantiation limit handling, and `CallThreadState` trap cleanup).

## Motivation

`ModuleLoader::readMemoryType()` accepts `65536` pages (`PresetMaxMemoryPages`), causing Debug builds to abort on `ZEN_ASSERT(TotalMemSize <= UINT32_MAX)` and Release builds to attempt an unrepresentable 4 GiB allocation. Meanwhile `enlargeWasmMemory` asserted on null fallback allocation, `instantiateTables` never advanced `TableElemStart`, `runtime.h:208` emitted `-Wredundant-move` across ~180 translation units, and module specs lagged Wave 9–10 changes.

## Impact

- `src/action/instantiator.cpp`
- `src/runtime/memory.cpp`
- `src/runtime/runtime.h`
- `tests/wast/spec_extra/memory_65536_limits.wast`
- `docs/modules/{action,singlepass,compiler,runtime}/spec.md`

## Verification

All builds and tests serialized under `flock /tmp/dtvm-bench.lock` (`-j2`, `ccache`, LLVM 15). Non-dWasm Release and Release+ASan runs are unaffected by the `#ifdef ZEN_ENABLE_DWASM` guard added in `checkAndUpdateMemPages`.

1. **Release (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`)**:
   - Compiler warnings: **0** non-LLVM `-Wredundant-move` warnings (**0** from `runtime.h:208`).
   - `dtvm memory_65536_limits.0.wasm`: `failed to create instance: failed to mmap(allocate execution memory)` (clean error, no abort).
   - `specUnitTests` across `interpreter`, `singlepass`, `singlepass --disable-wasm-memory-map`, `multipass`, `multipass --disable-wasm-memory-map`: `spec_extra/memory_65536_limits`, all 5 `core/memory*`, and all `spec_extra` passed; full suite **141/144** passed in every mode (only unpatched `spec.patch` units `core/elem`, `core/imports`, `core/linking` failed).
   - `wasiTests`: **27/27 passed**.
   - `wasmOptDiffTests`: **19/19 passed** (2200 executions, 0 mismatches).
2. **Release+ASan (`ZEN_ENABLE_ASAN=ON`, `ASAN_OPTIONS=detect_leaks=1`)**:
   - `specUnitTests` (`spec_extra/memory_65536_limits` + all 5 `core/memory*`) across all 5 modes: passed (0 leaks, 0 ASan errors).
   - `wasiTests`: **27/27 passed** (0 leaks, 0 ASan errors).
   - `wasmOptDiffTests`: **19/19 passed** (2200 executions, 0 mismatches, 0 leaks, 0 ASan errors).
3. **dWasm Debug `CPU_EXCEPTION=OFF`**:
   - `ctest -R '^dwasm\.'`: **244/244 passed**; `python3 .ci/check_dwasm.py` verified 244 tests.
   - `spec_extra/memory_65536_limits`: passed across all 5 modes.
4. **dWasm Debug `CPU_EXCEPTION=ON`**:
   - `ctest -R '^dwasm\.'`: **428/428 passed**; `python3 .ci/check_dwasm.py` verified 428 tests.
   - `spec_extra/memory_65536_limits`: passed across all 5 modes.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated
- [x] Build and tests pass
