# Wave 7 Test Infrastructure: Formal Proofs & Differential Coverage (#707, #710, #711)

- **Status:** Complete (all assigned checks run; see Merge Ordering Note below)
- **Tier:** Light
- **Date:** 2026-12-21
- **Scope:** `tests/formal/verify_compiler_proofs.py`, `src/tests/wasm_opt_diff_tests.cpp`, `src/tests/mir_opt_diff_tests.cpp`, `docs/testing/README.md`

## Summary

Extends DTVM's zero-dependency formal bit-vector prover, Wasm differential optimization suite, and direct dMIR differential fuzzer to cover the Wave 5–6 optimizations:

1. **Formal Bit-Vector Proofs (`tests/formal/verify_compiler_proofs.py`)**:
   - `#707` `MIRLoopOpt` (`loop_opt.non_overlap_guard`): exhaustive half-open interval disjointness proof for `[LdStart, LdEnd)` vs `[StMin, StMax)` plus `LdEnd <= MemSize64`, covering 0-length intervals (sound conservative fallback), adjacent non-overlapping ranges, 1-byte overlaps, wrap32 boundaries, 4 negative bug detectors, and an optional Z3 64-bit symbolic proof.
   - `#710` Loop OSR v2 (`osr_v2.stack_and_marshal`): exhaustive SysV 16-byte stack alignment for `SaveBytes`/`AllocBytes`, `F32`/`F64` 64-bit slot marshal parity (including NaN payloads and `-0.0`), `Countdown` disarm monotonicity (`dec; jle ColdLabel`), and 3 negative bug detectors.
   - `#711` `WasmInliner` (`wasm_inliner.depth_and_cycles`): exhaustive `br`/`br_if`/`return` target depth mapping inside isolated `CtrlBlockKind::BLOCK`, recursion-cycle rejection across all 512 directed 3-node call graphs, and 3 negative bug detectors.
   - Result: `20/20` proofs passed (`2,720,014` bit-vector checks) in `1.676s` with zero third-party dependencies.

2. **Wasm Differential Regression Tests (`src/tests/wasm_opt_diff_tests.cpp`)**:
   - `WasmInlinerEdgeInteractions`: `memory.grow`/OOB trap inside inlined helper, caller-local non-aliasing under depth-2 inlining, `br_if`/`return` inside inlined callee followed by caller code, and `f32`/`f64` NaN bit preservation across inlined helpers.
   - `MIRLoopOptInvariantFPLoadAliasing`: counted-loop invariant `f64.load` + affine `f64.store` across disjoint, adjacent, 1-element overlapping (start/end), partial-byte overlapping, and `n = 0` OOB cases.

3. **Direct dMIR Differential Tests (`src/tests/mir_opt_diff_tests.cpp`)**:
   - `CountedLoopMemoryOptAndCgVerifier`: synthetic counted-loop linear-memory CFG with `WasmCheckMemoryAccess`, invariant load, and aliasing store verified under `MVerifier` + `CgVerifier` across `{Unopt, MIRPeephole} x {CgRAGreedy, FastRA}` plus byte-identical codegen determinism.

4. **Documentation (`docs/testing/README.md`)**:
   - Documents the new proofs/tests and the multipass-only CI-parity build configuration (`-DZEN_ENABLE_SINGLEPASS_JIT=OFF -DZEN_ENABLE_VIRTUAL_STACK=ON`).

## Real Bug Discovered (Merge Ordering Note)

> [!IMPORTANT]
> Running Debug `mirOptDiffTests` (`MIROptDiff.CountedLoopMemoryOptAndCgVerifier`) on base `5ad362b` caught a real `llvm::BitVector::operator[]` out-of-bounds assertion in `src/compiler/mir/pass/loop_opt.cpp:2716` (`runScalarLICM`):
>
> ```cpp
> if (ModVars[V]) {
>   return VarToHoistVar.count(V) != 0;
> }
> ```
>
> When `runScalarLICM` creates new temporary hoist variables (`V >= ModVars.size()`, e.g. `V = 10`), `ModVars` is not bounds-checked. Per strict file ownership, `loop_opt.cpp` was not modified on this branch; the fix (`V < ModVars.size() && ModVars[V]`) is forwarded to the companion `perf/mir-guarded-loop-hoist-unroll` branch (`@guarded-loopopt`). **Merge `perf/mir-guarded-loop-hoist-unroll` before this PR** so CI Debug `mirOptDiffTests` passes cleanly.

## Verification

- `python3 tests/formal/verify_compiler_proofs.py`: **20/20 passed** (`2,720,014` bit-vector checks, `1.676s`)
- `python3 -m unittest tests/formal/verify_compiler_proofs.py`: **2/2 passed** (`2.570s`)
- `python3 -m unittest tests/fuzz/wasm_diff_fuzz.py`: **6/6 passed** (`1.207s`)
- Release (`-DZEN_ENABLE_SINGLEPASS_JIT=ON -DZEN_ENABLE_MULTIPASS_JIT=ON -DZEN_ENABLE_VIRTUAL_STACK=ON -DZEN_ENABLE_DWASM=ON`):
  - `wasmOptDiffTests`: **PASS** (`3.13s`)
  - `mirPeepholeTests`: **PASS** (`4.04s`)
  - `lazyJitGreedyOndemandTests`: **PASS** (`0.38s`)
  - `mirOptDiffTests`: **PASS** (`0.35s`)
- Debug (`CgVerifier` active):
  - `wasmOptDiffTests`: **PASS** (`37.67s`)
  - `mirOptDiffTests`: caught pre-existing `loop_opt.cpp:2716` `ModVars[V]` OOB assertion (see Merge Ordering Note above)
- Multipass-only CI-parity (`-DZEN_ENABLE_SINGLEPASS_JIT=OFF -DZEN_ENABLE_VIRTUAL_STACK=ON`):
  - `wasmOptDiffTests`: **PASS** (`3.00s`)
  - `mirOptDiffTests`: **PASS** (`0.38s`)
  - `lazyJitGreedyOndemandTests`: **PASS** (`0.24s`)
- Formatting: `./tools/format.sh check && git diff --check 5ad362b`: **PASS**
