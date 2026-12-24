# Change: Fold Constant IndexExpr into x86 `[Base + disp32]` and Post-Opt Constant Base in SoftMemCheck

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Fold constant `IndexExpr` (`ConstantInstruction`) in `X86CgLowering::lowerLoadExpr` and `X86CgLowering::lowerStoreStmt` directly into x86 `[Base + disp32]` displacement (eliminating `MOV32ri` + `SUBREG_TO_REG` + SIB byte), and fold post-optimization constant `Base` in `X86CgLowering::lowerWasmCheckMemoryAccessStmt` directly into `BaseOffset` (`CMP64ri32` + `COND_B` when `BaseOffset + Size <= INT32_MAX`, materialized `CMP64rr` + `COND_A` above `INT32_MAX`, or unconditional `JMP_1` on `uint64_t` overflow). Design matches LLVM `X86ISelDAGToDAG::selectAddr` and Cranelift `x64` `Amode` displacement folding.

## Motivation

After Wasm inlining and `MIRPeephole` constant propagation, constant memory addresses still reach `X86CgLowering` as `ConstantInstruction` `IndexExpr` / `WasmCheckMemoryAccessInstruction::Base` operands (for example, inlined BLAKE3 `$g` quarter-round loads/stores in `blake3_compress`). Before this change, each access materialized the constant into a GPR via `MOV32ri`, zero-extended it with `SUBREG_TO_REG`, and encoded an indexed SIB memory operand `[RBX + 1*reg + 0]` instead of `[RBX + disp32]`.

## Impact

- `src/compiler/target/x86/x86lowering.cpp`: add `tryFoldConstIndexIntoDisp` helper used by `lowerLoadExpr` and `lowerStoreStmt`. Computes `EffectiveDisp = (__int128)Displacement + (__int128)IdxVal * (__int128)Scale` where `I32` uses `getZExtValue()` (matching `sub_32bit` zero-extension) and `I64` uses `getSExtValue()`, folding only when `EffectiveDisp` fits in `[INT32_MIN, INT32_MAX]` (`Scale = 1`, `IndexReg = X86::NoRegister`, `Displacement = int32_t(EffectiveDisp)`). Non-constant `Add(dyn, imm)` is never folded, preserving Wasm `wrap32` semantics.
- `src/compiler/target/x86/x86lowering_wasm.cpp`: in `lowerWasmCheckMemoryAccessStmt`, fold `ConstantInstruction` `i32` `Base` via `getZExtValue()` into `BaseOffset` with an explicit `BaseVal > UINT64_MAX - BaseOffset` unconditional `JMP_1` overflow guard before the `BaseOffset + Size` check.
- `src/tests/x86_cg_lowering_tests.cpp`: add unit tests for `I32`/`I64` constant index folding, out-of-`disp32` non-folding (including `0x80000000`, `0xffffffff`, and `INT64` scaled wrap), store folding + `Add(dyn, imm)` non-folding, and post-opt constant `Base` SoftMemCheck folding/overflow (with pre-created `OobBB` return blocks for LSan cleanliness).
- `tests/wast/spec_extra/x86_const_index_fold.wast`: dWasm-compatible end-to-end WAST regression test covering direct and propagated constant loads/stores, page-0 boundaries, `memory.grow`, high-bit zero-extension, `INT32_MAX` crossing, and dynamic `i32.add` `wrap32`.
- Module contracts in `docs/modules/compiler/spec.md` are unchanged (internal x86 addressing-mode folding preserving existing Wasm/dMIR semantics).

## Verification

- **Release (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`)**: `mirPeepholeTests` 146/146, `wasmOptDiffTests` 19/19 (220 seeded programs, 2,200 executions, 0 mismatches), `mirOptDiffTests` 5/5 (36 CFGs, 432 executions), `spec_extra/x86_const_index_fold` passed in 7/7 modes (interpreter, singlepass, multipass, multipass-soft, singlepass-soft, lazy, lazy-soft), full `specUnitTests` 141/144 identically across modes `0`, `1`, `2`, `2-soft`, `1-soft` (only unpatched submodule cases `core/elem`, `core/imports`, `core/linking`).
- **Release+ASan (`ZEN_ENABLE_ASAN=ON`, `ASAN_OPTIONS=detect_leaks=1`)**: `mirPeepholeTests` 146/146, `wasmOptDiffTests` 19/19, `mirOptDiffTests` 5/5 (0 leaks, 0 ASan errors).
- **dWasm Debug**: `CPU_EXCEPTION=OFF` `ctest -R '^dwasm\.'` 244/244 verified via `.ci/check_dwasm.py` + 4/4 `x86_const_index_fold`; `CPU_EXCEPTION=ON` 428/428 verified via `.ci/check_dwasm.py` + 6/6 `x86_const_index_fold`.
- **Post-RA CgIR (`gdb` dump before `PrologEpilogInserter`, `multipass-G`)**:
  - `blake3_compress`: 711 -> 647 lines (-64), `MOV32ri` 66 -> 2 (-64, -97.0%), `MOV32rm RBX, 1, <reg>, 0` 39 -> 7 (`MOV32rm RBX, 1, $noreg, <disp>` 22 -> 54), `MOV32mr RBX, 1, <reg>, 0` 38 -> 6 (`MOV32mr RBX, 1, $noreg, <disp>` 8 -> 40).
  - `keccak256`: unchanged (2,143 lines, 1 `MOV32ri`, 220 `MOV64rm R13, 1, $noreg, <disp>`), as offsets are already encoded in Wasm memargs.
- **11-round `taskset -c 0` ABBA vs `f0a78eb` (`cand/base - 1`, 52/52 exact output match across 13 workloads x 4 modes)**:
  - `blake3_300k` `multipass-G`: 137.25 -> 122.79 ms (**-10.53%**, 95% CI `[-11.68, -10.13]%`); Exec 120.24 -> 105.00 ms (**-12.67%**).
  - `blake3_300k` `multipass-G+softmem`: 223.45 -> 212.53 ms (**-4.89%**, 95% CI `[-6.87, -3.14]%`); Exec 202.53 -> 192.20 ms (**-5.10%**).
  - `blake3_compress` (3,000 iters): Exec 1.21 -> 1.13 ms (-7.10%) `multipass-G`, 1.97 -> 1.84 ms (-6.44%) `multipass-G+softmem`.
  - `blake3_300k` `lazy-G-MT` / `lazy-G-MT+softmem`: flat (+0.55% / -0.00%) because `$compress_one` runs in Singlepass Tier-0 under `lazy-G-MT`.
  - Other workloads (`keccak256`, `sha256`, `u256_mulmod`, `chacha20_stream`, `fe25519_arith`, `lz4_roundtrip`, `swap_pool_non_dtvm_O2`, `atax`, `bicg`, `figlet`, `viu`): no algorithmic regressions; short 16-28 ms processes show a +0.2-0.4 ms wall offset (also present on CLI error exits 9.7 -> 9.9 ms) consistent with the +4,360 B binary layout shift, while `dtvm --enable-statistics` `Total:` deltas are flat/negative.
- **Recommendation**: **GO** — minimal, strictly canonical x86 addressing-mode folding with verified soundness across all builds/sanitizers, -64 eliminated `MOV32ri` in `blake3_compress`, and -10.53% wall / -12.67% exec on `blake3_300k` `multipass-G` (-4.89% / -5.10% softmem).

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected) — none required (internal lowering optimization preserving contracts)
- [x] Build and tests pass
