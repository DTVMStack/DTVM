# Change: Lower x64 Singlepass Integer Loop Local Depth to 2 (Tier-0 Hold)

- **Status**: Implemented (Singlepass `MinIntLoopLocalDepth = 2`: **GO**; Tier-0 `TrackLoopLocals` / `SelfContainedABI` `IntLoopLocal` and `depth >= 1`: **HOLD**)
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Lowers `MinIntLoopLocalDepth` from `3` to `2` in `src/action/function_loader.cpp` for x86-64 `RunMode::SinglepassMode` with hardware linear-memory bounds checks (`!checkUseSoftLinearMemoryCheck()`). This lets the existing `r12` callee-saved loop-local homing path from #679 (`f04d73c`) cover hot depth-2 loops such as `fib_iter_dev`, `atax`, `bicg`, and `mvt` with zero binary `.text` growth and zero cold-start regression.

We also evaluated and ablated enabling `TrackLoopLocals` in `Tier0SinglepassCompiler` (`lazy-mt2`), allowing `IntLoopLocal` under `SelfContainedABI`, and lowering `MinIntLoopLocalDepth` to `1`. Those three changes were intentionally **not** shipped because they bloated emitted JIT code without statistically significant wall-clock speedups.

## Motivation & Audit

Disassembling baseline `/tmp/dtvm-w9-base/dtvm` (`3b091f9`) showed:
- `fib_iter_dev` (`perf_test_fib_iter_invoke.wasm`, `func[1]` inner loop `@6`), `atax` (`$main` inner loops `@2`), and `mvt` (`$main` inner loops `@2`) carry their hottest `i64`/`i32` loop-carried local at loop depth `2`, so `MinIntLoopLocalDepth = 3` left them on the stack.
- `floyd-warshall` and `gemm` already hit depth `3` and used `r12d` (`0 B` code change).
- Under `SelfContainedABI` (`Tier0SinglepassCompiler`), `emitProlog`/`emitEpilog` already save and restore `rbx`, `r12`–`r15` before stack checks, and `handleCallImpl`/`handleCallIndirectImpl`/`handleMemoryGrowImpl`/`handleMemorySizeImpl` only touch `r12` when `Ctx->UseSoftMemCheck`. `emitOSRStubs()` also safely saves/restores `inReg()` `I32`/`I64` locals.
- However, `lazy-mt2` runs `emitOSRStubs()` per loop header, and `vfprintf` (`echo`, `md5`, `atax`, `bicg`, `mvt`) has an `f64` loop local plus ~100 calls. Enabling `TrackLoopLocals` in Tier-0 forces `xmm10` save/restore at every call site (`+2,704 B` to `+2,736 B` in `vfprintf` alone) and `xmm10`/`r12` save/restore in every OSR cold stub.

Design follows DTVM's existing Singlepass loop-local homing (#679, `f04d73c`) and standard baseline-JIT local-pinning practice (e.g. V8 Liftoff / Wasmtime Winch; no external code copied).

## Changes

- `src/action/function_loader.cpp`: Changed `MinIntLoopLocalDepth` from `3` to `2` (1 line).
- `tests/wast/spec_extra/singlepass_int_loop_local_depth1.wast`: Added tests covering depth-2 `i64` (read-before-write matching `fib_iter_dev`), depth-2 `i32` preserved across direct/indirect calls and `memory.grow`/`memory.size`, depth-1 `i32`/`i64`, depth-2 `i32` coexisting with `f64` (`r12` + `xmm10`), and OOB trap recovery inside a depth-2 loop.

### Follow-Up Spec Sync Notes (outside owned files)

- `docs/modules/action/spec.md:45` still says "loop depth three or greater" (should say "two or greater").
- `docs/modules/singlepass/spec.md:189` still contains a stale sentence from #704 stating `FloatLoopLocals` pinning is disabled under `EnableLoopOSR` (superseded by #710).

## Ablations & Code-Size Gate

Four builds were ablated against baseline `/tmp/dtvm-w9-base/dtvm` (`3b091f9`):
- `ab1`: Enable `TrackLoopLocals` for `MultipassMode && EnableMultipassLazy && !DisableMultipassMultithread` (depth >= 3, `SelfContainedABI` excluded for `IntLoopLocal`).
- `ab2`: `ab1` + allow `IntLoopLocal` in `SelfContainedABI` when `!UseSoftMemCheck` (skipping redundant `getIntLoopLocalSaveOffset()` save/restore).
- `ab3`: `ab2` + `MinIntLoopLocalDepth = 2`.
- `ab4`: `ab2` + `MinIntLoopLocalDepth = 1`.

Exact emitted JIT code bytes (`asmjit::CodeHolder::copyFlattenedData` `$rdx` sum via `gdb`):

### Singlepass (`-m singlepass`)
| Case | Base (B) | `depth >= 2` (B) | Delta | `depth >= 1` (B) | Delta |
|---|---:|---:|---:|---:|---:|
| `fib_iter_dev` | 645 | 625 | **-20 (-3.10%)** | 625 | -20 (-3.10%) |
| `atax` | 55,517 | 55,517 | 0 (0.00%) | 55,574 | +57 (+0.10%) |
| `bicg` | 55,557 | 55,557 | 0 (0.00%) | 55,614 | +57 (+0.10%) |
| `mvt` | 56,101 | 56,101 | 0 (0.00%) | 56,158 | +57 (+0.10%) |
| `floyd-warshall` | 55,002 | 55,002 | 0 (0.00%) | 55,059 | +57 (+0.10%) |
| `gemm` | 55,405 | 55,405 | 0 (0.00%) | 55,462 | +57 (+0.10%) |
| `viu` | 600,690 | 600,676 | **-14 (-0.00%)** | 600,976 | +286 (+0.05%) |
| `figlet` | 108,219 | 108,268 | +49 (+0.05%) | 108,415 | +196 (+0.18%) |
| `qr2text` | 107,933 | 107,948 | +15 (+0.01%) | 108,045 | +112 (+0.10%) |
| `md5` | 61,660 | 61,660 | 0 (0.00%) | 61,767 | +107 (+0.17%) |
| `echo` | 51,600 | 51,600 | 0 (0.00%) | 51,643 | +43 (+0.08%) |

### Lazy Multipass Tier-0 (`-m multipass --enable-multipass-lazy --num-multipass-threads 2`)
| Case | Base (B) | `ab1` (T0 Float) | `ab2` (+Int d>=3) | `ab3` (+d>=2) | `ab4` (+d>=1) |
|---|---:|---:|---:|---:|---:|
| `atax` | 59,930 | 62,666 (+2,736) | 62,906 (+2,976) | 62,906 (+2,976) | 63,282 (+3,352) |
| `viu` | 642,240 | 643,504 (+1,264) | 645,920 (+3,680) | 645,824 (+3,584) | 647,904 (+5,664) |
| `figlet` | 130,727 | 130,727 (0) | 131,791 (+1,064) | 132,175 (+1,448) | 132,919 (+2,192) |
| `qr2text` | 119,289 | 119,289 (0) | 119,881 (+592) | 120,361 (+1,072) | 120,705 (+1,416) |
| `md5` | 56,807 | 59,511 (+2,704) | 59,727 (+2,920) | 59,783 (+2,976) | 60,167 (+3,360) |
| `echo` | 51,396 | 54,100 (+2,704) | 54,316 (+2,920) | 54,316 (+2,920) | 54,628 (+3,232) |

Static `.text` size delta (`size`): `30,719,863 B` vs matched-flag `MinIntLoopLocalDepth = 3` (`30,719,863 B`, **0 B** delta).

## Disassembly Before/After (`fib_iter_dev` inner loop)

Before (`MinIntLoopLocalDepth = 3`): `movq $0x1,-0x10(%rbp)` followed by `mov -0x10(%rbp),%rsi; add %rsi,%rdi; mov %rdi,-0x10(%rbp)` on every iteration step.
After (`MinIntLoopLocalDepth = 2`): `mov $0x1,%r12` followed by `mov %r12,%rsi; add %rsi,%rdi; mov %rdi,%r12` (eliminates stack loads/stores and store-to-load forwarding latency; shrinks `fib_iter_dev` by 20 B).

## Benchmarks (`taskset -c 0`, ABBA, paired 95% CI, `match=True` on all)

### Shipped Candidate (`MinIntLoopLocalDepth = 2`) — 11r Singlepass
Note: `/tmp/dtvm-w9-base/dtvm` was built with `ZEN_ENABLE_SPEC_TEST=OFF` (`3,427 B` smaller in `ModuleLoader`), which slightly slowed `echo`/`md5` cold-start (`-3.66%`/`-2.09%`) in the cross-flag run; the matched-flag (`SPEC_TEST=ON` vs `SPEC_TEST=ON`) 11r ABBA confirms zero cold-start regression.

| Case | Base med | Cand med | Speedup | Med delta | Paired 95% CI | Match |
|---|---:|---:|---:|---:|---:|---|
| `fib_iter_dev` | 46.93 ms | 35.44 ms | **1.324x** | **+24.49%** | [+18.08%, +25.48%] | True |
| `atax` (matched / cross-flag) | 138.06 / 91.07 ms | 136.05 / 85.70 ms | 1.015x / **1.063x** | +1.45% / **+5.90%** | [-3.02%, +18.15%] / [+5.32%, +6.36%] | True |
| `bicg` | 92.18 ms | 88.47 ms | **1.042x** | **+4.03%** | [+2.25%, +4.77%] | True |
| `mvt` | 135.53 ms | 131.26 ms | **1.033x** | **+3.15%** | [+0.91%, +4.99%] | True |
| `viu` | 66.93 ms | 66.56 ms | 1.006x | +0.56% | [-0.55%, +1.06%] | True |
| `figlet` | 15.39 ms | 15.52 ms | 0.992x | -0.84% | [-2.91%, +5.82%] | True |
| `qr2text` | 15.79 ms | 15.79 ms | 1.000x | +0.03% | [-1.23%, +4.59%] | True |
| `md5` | 13.19 ms | 13.47 ms | 0.979x | -2.12% | [-5.67%, +3.92%] | True |
| `echo` | 12.75 ms | 12.66 ms | 1.007x | +0.73% | [-7.65%, +2.19%] | True |

(`floyd-warshall` and `gemm` emit 0 B changed; stdout+stderr sha256 matched identically across `singlepass` and `lazy-mt2`: `780732d4fd60` and `def895184499`.)

### Rejected Tier-0 Ablation (`ab3`) — 11r `lazy-mt2` vs `/tmp/dtvm-w9-base/dtvm`
0/9 statistically significant speedups (every 95% CI spans zero; `qr2text` trended `-1.60%`) while bloating Tier-0 emitted code by `+1.1 KB` to `+3.6 KB` (`+0.56%` to `+5.68%`). Full results retained in task log (`abba11_ab3_fast.json`): `fib_iter_dev` +1.34% [-0.87%, +2.75%], `atax` +0.75% [-2.50%, +1.92%], `bicg` -0.76% [-4.64%, +1.75%], `mvt` -0.23% [-2.41%, +2.60%], `viu` -0.08% [-2.29%, +2.05%], `figlet` +1.16% [-1.96%, +2.71%], `qr2text` -1.60% [-2.59%, +0.48%], `md5` +0.57% [-1.56%, +0.59%], `echo` -0.84% [-2.57%, +3.03%].

### SoftMemCheck (`--disable-wasm-memory-map`, 5r vs `/tmp/dtvm-w9-base/dtvm`)
All 7 cases (`fib_iter_dev`, `atax`, `viu`, `figlet`, `qr2text`, `md5`, `echo`) returned `match=True` in both `singlepass-softmem` and `lazy-mt2-softmem` (int loop locals remain disabled under `UseSoftMemCheck`).

## Verification

- Release (`SPEC_TEST=ON`):
  - `specUnitTests`: `133/136` passed identically on modes `0` (interpreter), `1` (singlepass), and `2` (multipass); the 3 failures (`core/{elem,imports,linking}`) are the pre-existing unpatched `tests/wast/spec` cases.
  - `spec_extra/singlepass_int_loop_local_depth1`: passed on `singlepass`, `singlepass --disable-wasm-memory-map`, and `multipass --enable-multipass-lazy`.
  - `wasmOptDiffTests`: `16/16` passed (220 seeded programs, 2,200 executions across 10 engines, 0 mismatches).
  - `lazyJitGreedyOndemandTests`: `38/38` passed.
  - `floyd-warshall` & `gemm` stdout+stderr sha256 parity: matched across `singlepass` and `lazy-mt2`.
- Debug+ASan:
  - `wasmOptDiffTests`: `16/16` passed (220 seeded programs, 2,200 executions, 0 mismatches, 0 ASan errors).
  - `specUnitTests --mode singlepass`: `133/136` passed (same 3 pre-existing `core/{elem,imports,linking}` failures).
  - `spec_extra/singlepass_int_loop_local_depth1`: passed on `singlepass`, `singlepass --disable-wasm-memory-map`, `interpreter`, and `multipass --enable-multipass-lazy`.
- dWasm Debug `CPU_EXCEPTION=OFF`:
  - `wasmOptDiffTests`: `16/16` passed (220 seeded programs, 1,540 executions across 7 engines, 0 mismatches).
  - `specUnitTests --mode singlepass --category dwasm`: `54/54` passed (both default and `--disable-wasm-memory-map`).
  - `spec_extra/singlepass_int_loop_local_depth1`: passed on `singlepass`, `singlepass --disable-wasm-memory-map`, and `multipass --enable-multipass-lazy --disable-wasm-memory-map`.
- dWasm Debug `CPU_EXCEPTION=ON`:
  - `wasmOptDiffTests`: `16/16` passed (220 seeded programs, 2,200 executions across 10 engines, 0 mismatches).
  - `specUnitTests --mode singlepass --category dwasm`: `54/54` passed (both default and `--disable-wasm-memory-map`).
  - `spec_extra/singlepass_int_loop_local_depth1`: passed on `singlepass`, `singlepass --disable-wasm-memory-map`, and `multipass --enable-multipass-lazy`.
