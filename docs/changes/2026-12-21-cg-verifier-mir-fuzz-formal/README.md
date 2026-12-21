# Change: Post-RA CgVerifier, Direct dMIR Differential Fuzzing, CVE Regressions & Expanded Formal Proofs

- **Status**: Proposed
- **Date**: 2026-12-21
- **Tier**: Light

## Overview

Strengthen DTVM compiler correctness verification and test infrastructure across three pillars:
1. **Post-RA `CgVerifier`** (`src/compiler/cgir/pass/cg_verifier.h`, hooked in `src/compiler/cgir/pass/prolog_epilog_inserter.cpp` under `#ifndef NDEBUG` or `ZEN_ENABLE_CG_VERIFY`): Cranelift `regalloc2::checker`-inspired post-RA verifier checking zero remaining virtual registers, resolved `FrameIndex` operands, CFG predecessor/successor symmetry, reserved register protection, physical register-unit def-use and MBB live-in consistency, `EFLAGS` preservation between flag definitions and consumers, and SysV callee-saved register save/restore symmetry.
2. **CLIR-style Direct dMIR Differential Fuzzer** (`src/tests/mir_opt_diff_tests.cpp` -> CTest target `mirOptDiffTests` in `src/tests/CMakeLists.txt`): structure-aware, liveness-driven dMIR generator with `Phi`, diamond edge defs, counted/uncounted loops, `Select`, `Adc`/`Sbb` carry chains, `WasmCheckMemoryAccess` SoftMemCheck, `Load`/`Store`, `Switch`, and integer conversions, cross-checking unoptimized vs `MIRPeephole`/`MIRValueOpt`/`MIRLoopIdiom`, `CgRAGreedy` vs `FastRA`, multi-thread vs single-thread normalized IR/MC determinism, and positive/negative `CgVerifier` mutation suites.
3. **Expanded VeriISLE Formal Proofs & Security CVE Regressions** (`tests/formal/verify_compiler_proofs.py`, `src/tests/wasm_opt_diff_tests.cpp`, `tests/fuzz/wasm_diff_fuzz.py`, `.github/workflows/{dtvm_wasm_test_x86.yml,paper_bench_harness.yml}`, `docs/testing/README.md`): formal bit-vector proofs for `#705` `MIRValueOpt` `MemCheckKey` subsumption/widening + `2^40` cap + edge-Phi DCE, `#704` OSR `JITStackCost` single-balance & SysV alignment, and general affine loop bounds-check hoisting; plus CVE-2026-115889/115893/CVE-2023-26489-style Wasm regression suites and `br_table`/`memory.grow`/loop-carried fuzzer mutators.

## Motivation

Compiler optimizations across `#704` (Loop OSR), `#705` (dMIR GVN/CSE/DCE/bounds-check optimization), register allocation (`FastRA`/`GreedyRA`), and x86 lowering benefit from structural post-RA invariant checking (`CgVerifier`), direct MIR-level differential fuzzing (`mirOptDiffTests`), security regression suites (`wasmOptDiffTests`), and mathematical guard verification (`verify_compiler_proofs.py`).

## Impact

- `src/compiler/cgir/pass/`: adds header-only `cg_verifier.h` and hooks it deterministically at the end of `PrologEpilogInserter::runOnCgFunction` in Debug/`ZEN_ENABLE_CG_VERIFY` builds.
- `src/tests/`: adds `mirOptDiffTests` (`mir_opt_diff_tests.cpp`) and CVE regression cases in `wasm_opt_diff_tests.cpp`.
- `tests/formal/` & `tests/fuzz/`: expands formal bit-vector proofs and adds `br_table`/`memory.grow`/loop-carried pattern mutators.
- `.github/workflows/` & `docs/testing/README.md`: wires `mirOptDiffTests` and expanded formal/fuzz checks cleanly into CI and documents them.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [ ] Module specs in `docs/modules/` updated (not applicable: no core module contract changes)
- [x] Build and tests pass
