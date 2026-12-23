# Change: CVE-2026-156171-Class CgIR LICM Gas Safety & Formal/Differential Verification

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Hardens `X86CgLoopOpt::hoistLoopInvariants` against CVE-2026-156171-class
(Wasmtime before 51.0.1 fuel metering bypass via Cranelift LICM) speculative
hoisting out of gas-metered loops or conditionally executed / never-taken
branches, adds adversarial CgIR/dWasm/dMIR regression tests, and expands
`tests/formal/verify_compiler_proofs.py` with CLIR-inspired (arXiv:2606.26977)
and CVE-2026-156171 pure-Python bounded formal proofs.

## Motivation

`X86CgLoopOpt` previously relied on an opcode allowlist (pure, non-trapping,
non-memory, non-EFLAGS-modifying instructions) without explicitly checking
whether a loop contains a `GasLimitExceeded` check edge or whether a candidate
block dominates every backedge latch of the loop. Tracking the lowered
`GasExceedMBB` explicitly and enforcing both guards eliminates the class of
bugs where loop-invariant work is hoisted ahead of gas checks or out of
never-taken branches inside loops, while keeping unconditional non-gas loop
hoisting intact.

## Changes

- `src/compiler/cgir/cg_function.h`: adds `GasExceedMBB` (`const CgBasicBlock *`,
  default `nullptr`) with `getGasExceedMBB()` / `setGasExceedMBB()`.
- `src/compiler/target/x86/x86lowering.cpp`: populates `MF.setGasExceedMBB(...)`
  from `_mir_func.getExceptionSetBBs().find(ErrorCode::GasLimitExceeded)` via
  `BBMap` after `lower()` (guarded by `_mir_func.containsBasicBlock(...)`).
- `src/compiler/target/x86/x86_cg_loop_opt.{h,cpp}`:
  - Check 1 (`loopContainsGasCheck`): walks to the enclosing root loop and skips
    hoisting if any block in the loop nest is or has successor `GasExceedMBB`.
  - Check 2 (mandatory execution guard): collects all backedge latch blocks
    (`Pred` in `Header->predecessors()` with `L->contains(Pred)`) and only
    hoists from blocks dominating every latch (`DomTree.dominates(BB, Latch)`).
  - Cites CVE-2026-156171 in design reference comments.
- `src/tests/x86_cg_lowering_tests.cpp`: CgIR unit tests covering never-taken
  diamond branch, two-latch loop, gas-metered loop, inner loop inside an outer
  latch-gas loop, unconditional non-gas loop (still hoisted), and MIR lowering
  population of `GasExceedMBB`.
- `tests/wast/dwasm/cve_2026_156171_licm_gas.wast`: dWasm conformance tests at
  `gas=0` and exact gas boundaries across never-taken branch (with trapping
  `div_s` + store), two-latch loop, and outer-latch-gas nested loop.
- `src/tests/mir_opt_diff_tests.cpp`: CLIR-inspired nested-loop + never-taken
  branch + gas-metered differential test across `unopt`/`peephole` x
  `greedy`/`fast` with `CgVerifier` and byte-for-byte determinism check.
- `tests/formal/verify_compiler_proofs.py`: adds
  `verify_loop_store_promotion_proofs()`, `verify_licm_gas_safety_proofs()`, and
  `verify_trunc_sat_boundary_proofs()` citing CLIR (arXiv:2606.26977) and
  CVE-2026-156171.

## Impact

- Affected module: `src/compiler/` (GreedyRA CgIR loop optimization only; FastRA
  and Singlepass unchanged).
- Follow-up: sync `docs/modules/compiler/spec.md` (`x86 GreedyRA loop-invariant
  hoisting and loop alignment`) to document the explicit `GasExceedMBB` and
  all-latch-dominance invariants.
- Performance: ~0% regression on standard non-gas Wasm benchmarks (see ABBA
  below; `GasExceedMBB == nullptr` and unconditional loops continue hoisting).

## Verification

- `python3 tests/formal/verify_compiler_proofs.py`: **24/24 PASS**
  (2,809,027 bit-vector checks; `--unittest` 2/2 OK in 3.79 s).
- Release (`-DZEN_ENABLE_SINGLEPASS_JIT=ON -DZEN_ENABLE_MULTIPASS_JIT=ON -DZEN_ENABLE_CHECKED_ARITHMETIC=ON -DZEN_ENABLE_BUILTIN_WASI=ON -DZEN_ENABLE_BUILTIN_LIBC=ON -DZEN_ENABLE_SPEC_TEST=ON`):
  - `mirPeepholeTests` (incl. `X86CgLowering` 26/26): **135/135 PASS** (2,698 ms).
  - `mirOptDiffTests`: **5/5 PASS** (361 ms).
  - `dwasmGasBatchTests`: **5/5 PASS** (302 ms; 12,906 differential executions).
  - `specUnitTests --mode multipass`: **62/62 PASS** (317 ms).
- Debug+ASan:
  - `mirPeepholeTests` (incl. `X86CgLowering` 26/26): **135/135 PASS** (61,991 ms).
  - `mirOptDiffTests`: **5/5 PASS** (4,769 ms).
- dWasm Debug (`CPU_EXCEPTION=OFF`):
  - `dwasmGasBatchTests`: **5/5 PASS** (995 ms; 12,906 differential executions).
  - 7 dWasm gas/LICM/trap spec cases (incl. `cve_2026_156171_licm_gas`) across
    Interpreter, Singlepass soft, Multipass eager soft, Multipass lazy soft:
    **28/28 PASS**.
- dWasm Debug (`CPU_EXCEPTION=ON`):
  - Same 7 dWasm spec cases across Interpreter, Singlepass (guarded + soft),
    Multipass eager (guarded + soft), Multipass lazy (guarded + soft):
    **49/49 PASS**.
- 11-round `taskset -c 0` ABBA vs `/tmp/dtvm-w9-base/dtvm` (`3b091f9`, eager
  `multipass`, 7/7 `match=True`):
  - `atax`: 202.24 vs 205.05 ms (+1.39% median; paired med diff +1.43%, 95% CI [+0.31%, +2.03%])
  - `bicg`: 209.88 vs 212.12 ms (+1.07% median; paired med diff +1.52%, 95% CI [+0.47%, +3.08%])
  - `gemm`: 3831.56 vs 3811.97 ms (-0.51% median; paired med diff +0.08%, 95% CI [-0.99%, +0.43%])
  - `mvt`: 248.40 vs 251.99 ms (+1.45% median; paired med diff +1.65%, 95% CI [+0.16%, +1.93%])
  - `echo`: 162.69 vs 159.99 ms (-1.66% median; paired med diff -1.57%, 95% CI [-2.27%, -0.70%])
  - `figlet`: 371.68 vs 371.05 ms (-0.17% median; paired med diff -0.22%, 95% CI [-1.02%, +1.18%])
  - `md5`: 177.52 vs 175.11 ms (-1.35% median; paired med diff -1.35%, 95% CI [-3.66%, -0.37%])

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [ ] Module specs in `docs/modules/` updated (follow-up noted above; out of track file ownership)
- [x] Build and tests pass
