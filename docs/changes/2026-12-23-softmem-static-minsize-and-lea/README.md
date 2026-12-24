# Change: Static Minimum-Memory Bounds-Check Elimination and Compact x86 SoftMemCheck Lowering

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Eliminate compile-time-provable constant-address software bounds checks using WebAssembly's monotonic minimum linear memory size invariant (`MinMemBytes = InitSize * 65536` when `getNumInternalMemories() == 1 && getNumTotalMemories() == 1`), and tighten x86-64 SoftMemCheck lowering in both Singlepass and Multipass (cf. Wasmtime/Cranelift static `min_size` bounds-check elimination).

## Motivation

Wave 9 `wasm_asm_bisect.py` measurements showed SoftMemCheck (`--disable-wasm-memory-map`) adding +82.66% on `keccak256` Singlepass, +53.24% on `keccak256` Lazy-G-MT, +36.52% on `blake3_compress`, +29.15% on `u256_mulmod`, and +20.09% on `sha256`. This also directly impacts dWasm (`ZEN_ENABLE_CPU_EXCEPTION=OFF`) and SGX deployments where guard-page trapping is unavailable.

## Impact

- `src/singlepass/x64/codegen.h`: elide constant-base SoftMemCheck when `End <= MinMemBytes`, emit unconditional `jmp OutOfBoundsMemory` when `End > UINT32_MAX`, and emit compact `cmp r12, int32_t(End)` (or `cmp r12d, uint32_t(End)` above `INT32_MAX`) + `jb` otherwise; also return after unconditional jump on dynamic `Offset + Size` overflow.
- `src/singlepass/a64/codegen.h`: skip `checkMemoryOverflow` when `Base.isImm()` and `End <= MinMemBytes`.
- `src/compiler/wasm_frontend/wasm_mir_compiler.cpp`: in `FunctionMirBuilder::getMemoryLocation`, skip emitting `WasmCheckMemoryAccessInstruction` and the `OutOfBoundsMemoryBB` edge when `CheckBase == nullptr && End <= MinMemBytes`.
- `src/compiler/target/x86/x86lowering_wasm.cpp`: in `X86CgLowering::lowerWasmCheckMemoryAccessStmt`, guard `Offset + Size` `uint64_t` overflow with an unconditional OOB branch, lower `Base != nullptr && Offset <= INT32_MAX` to `LEA64r [BaseReg + Offset]` (scale 1, no index/segment), and lower `Base == nullptr && Offset <= INT32_MAX` to `CMP64ri32 Boundary64Reg, int32_t(Offset)` + `COND_B`.
- Soundness invariant: `instantiator.cpp` either allocates `InitSize * 65536` bytes or throws before execution (including dWasm and `ModuleCodeCache`, since `InitSize` is immutable module bytecode and hashed in the lookup key), `growLinearMemory` only grows and rejects `NewMemSize >= UINT32_MAX`, and `instantiator.cpp:304` asserts `TotalMemSize <= UINT32_MAX`. When `MinMemBytes == 0` (e.g., `(memory 0)` or imported memory), zero checks are eliminated.
- Guarded mode (`--disable-wasm-memory-map` off) and module contracts are unchanged.

## Verification

- Release (`SINGLEPASS+MULTIPASS+WASI+SPEC_TEST`): `mirPeepholeTests` 142/142, `wasmOptDiffTests` 16/16 (2,200 execs), `mirOptDiffTests` 5/5 (432 execs), `specUnitTests` 136/139 identically across interpreter/singlepass/multipass/sp-soft/mp-soft (3 unpatched submodule cases: `core/elem`, `core/imports`, `core/linking`; `spec_extra/softmem_static_min_size` passed in all 6 modes incl. lazy soft).
- Debug+ASan (`ASAN_OPTIONS=detect_leaks=0`): `mirPeepholeTests` 142/142, `wasmOptDiffTests` 16/16, `mirOptDiffTests` 5/5.
- dWasm Debug: `CPU_EXCEPTION=OFF` 244/244 verified via `check_dwasm.py` (4/4 `softmem_static_min_size`); `CPU_EXCEPTION=ON` 428/428 verified via `check_dwasm.py` (5/5 `softmem_static_min_size`).
- Disassembly (`mprotect` dump): `keccak256` Singlepass SoftMemCheck 7,510 → 2,974 B (`-60.4%`), `cmp r12` 200 → 3 (`0` in inner loop); `sha256` Multipass SoftMemCheck 3,152 → 2,942 B, `lea [reg+disp]` 5 → 29.
- 11r `taskset -c 0` ABBA vs `a9d342e` (`match=True` 51/51): `keccak256` SoftMemCheck `-38.79%` (singlepass), `-29.42%` (`lazy-G-MT`); `u256_mulmod` `lazy-G-MT` `-12.09%`; `atax`/`bicg`/`mvt`/`echo`/`figlet`/`md5` multipass `-3.96%` to `-5.30%`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected) — none required (internal lowering/bounds-check optimization preserving contracts)
- [x] Build and tests pass
