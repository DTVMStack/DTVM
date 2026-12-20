# Change: Stronger Compiler Diff Fuzzing, Formal Proof Verification, and Wasm CI

- **Status**: Proposed
- **Date**: 2026-12-20
- **Tier**: Light

## Overview

Strengthen DTVM Wasm testing and CI regression coverage across four layers:
1. In-tree Optimuzz-style multi-engine C++ differential fuzzer (`wasmOptDiffTests` in `src/tests/wasm_opt_diff_tests.cpp`) targeting `MIRPeephole`, `MIRLoopIdiom`, `X86CgLoopOpt`, `X86MCLowering`, `Tier0Singlepass`, `LazyPrivateTiering`, `PreparedInterpreter`, and dWasm gas metering.
2. Pure-Python VeriISLE-inspired formal bit-vector equivalence & guard-proof checker (`tests/formal/verify_compiler_proofs.py`) with zero-dependency exhaustive bit-vector verification (and optional `z3` backend).
3. Cross-runtime differential fuzzer and Wasm-R3-style JSON execution trace recorder/replayer (`tests/fuzz/wasm_diff_fuzz.py`) supporting DTVM modes and Wasmtime.
4. Paper-bench harness and CI workflow improvements (`benchmarks/paper/harness/{catalog.json,run.py,test_harness.py,ci_wasm_perf.py}`, `.github/workflows/{dtvm_wasm_test_x86.yml,paper_bench_harness.yml}`, `docs/testing/README.md`).

## Motivation

Recent optimization work across dMIR peepholes, loop idiom recognition, x86 codegen loop optimizations, direct MC lowering, and lazy private tiering benefits from continuous differential fuzzing, mathematical guard verification, MIR Lit CI gating, and deterministic Wasm ABBA performance regression checks.

## Impact

- `src/tests/`: adds `wasmOptDiffTests` CTest target (guarded for non-EVM builds, including dWasm builds).
- `tests/formal/` & `tests/fuzz/`: adds standalone verification and fuzzing scripts with unittest suites.
- `benchmarks/paper/harness/`: adds `lazy-priv` mode, `--stats-breakdown`, `codegen` preset, and `ci_wasm_perf.py`.
- `.github/workflows/`: wires MIR Lit, formal proof checks, and fuzz/harness tests cleanly.
- `docs/testing/README.md`: documents the new test infrastructure.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [ ] Module specs in `docs/modules/` updated (not applicable: no core module contract changes)
- [ ] Build and tests pass
