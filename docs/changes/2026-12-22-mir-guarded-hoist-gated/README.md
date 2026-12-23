# Change: Profitability-Gated Guarded-Mode Invariant Load Hoisting

- **Status**: Proposed
- **Date**: 2026-12-22
- **Tier**: Light

## Overview

Extend `MIRLoopOpt` Part A (`src/compiler/mir/pass/loop_opt.{h,cpp}`) to support non-overlapping invariant linear-memory scalar load hoisting in Guarded memory mode (`!MemInfo.UseSoftMemCheck`), protected by a strict, deterministic profitability gate:

1. **Guarded-mode preheader checks**: Load `MemoryInstance::MemSize` directly as `i64` from `MemInfo.MemSizeOffset` on `Instance*` (var 0), verify `TripCount >= 1`, `LdEnd <= MemSize64`, and disjointness `[LdStart, LdEnd) ∩ [StMin, StMax) == ∅` for every affine linear store in the loop; fall back to the untouched original slow loop on any guard failure so exact trap timing and partial writes are preserved.
2. **Deterministic profitability gate (`filterProfitableGuardedLoads`)**: Only version a Guarded-mode loop if at least one alias-safe candidate invariant load (directly or through a single-def loop-local copy chain) feeds a downstream pure, non-trapping loop-invariant arithmetic expression (matching Part B `isPureNontrappingLICMNode`, e.g. `A[i][k] * 1.5` in `gemm`). Only the profitable subset of candidate loads is hoisted. Loops where invariant loads only feed loop-variant expressions (e.g. `A[i][j] * tmp[i]` in `atax`) are skipped to avoid paying guard overhead and register pressure without eliminating arithmetic.

## Motivation

Unconditional Guarded-mode invariant load hoisting accelerated `gemm` `lazy-G-MT` by `-10.28%` (`1.115x`) in Wave 7 because hoisting `A[i][k]` unlocked downstream LICM hoisting of `A[i][k] * 1.5`, but regressed `atax` (`+8.25%` `lazy-G-MT` / `+4.01%` eager), `durbin` (`+4.13%`), `echo` (`+2.57%`), and `figlet` (`+3.68%`) where no downstream invariant arithmetic was eliminated.

## Verification

All builds, tests, and benchmarks were serialized under `flock /tmp/dtvm-bench.lock` against baseline `/tmp/dtvm-w8-base/dtvm` (base `a684009`).

### Tests

- **Release**:
  - `lit tests/mir/`: 32/32 passed (including `loop-guarded-gated.ir`)
  - `mirPeepholeTests`: 133/133 passed
  - `wasmOptDiffTests`: 10/10 passed (2,200 executions, 0 mismatches)
  - `mirOptDiffTests`: 4/4 passed (432 executions, 0 mismatches)
  - `specUnitTests`: passed `multipass` (35/35 incl. `loop_guarded_gated`), `gas` (1/1), `exception` (6/6) in both Guarded and `--disable-wasm-memory-map` (SoftMemCheck) modes
- **Debug+ASan (`CgVerifier` active)**:
  - `mirOptDiffTests`: 4/4 passed (432 executions, 0 mismatches)
  - `mirPeepholeTests`: 133/133 passed

### 11r ABBA Benchmarks (`taskset -c 0`, vs `/tmp/dtvm-w8-base/dtvm`)

#### Guarded `lazy-G-MT` (`-m multipass --enable-multipass-lazy`)

| Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---:|---:|---:|---:|---:|:---:|
| `gemm` | 5 | 3664.99 | 3285.93 | **-10.34%** | `[-11.42%, -9.43%]` | True |
| `atax` | 11 | 62.57 | 62.23 | -0.53% | `[-2.39%, +0.93%]` | True |
| `bicg` | 11 | 69.82 | 70.42 | +0.85% | `[-1.03%, +2.33%]` | True |
| `gemver` | 11 | 111.92 | 112.38 | +0.42% | `[-0.40%, +1.49%]` | True |
| `mvt` | 11 | 107.86 | 108.79 | +0.87% | `[-0.08%, +2.99%]` | True |
| `durbin` | 11 | 28.73 | 28.89 | +0.55% | `[-2.76%, +2.85%]` | True |
| `echo` | 11 | 15.22 | 15.14 | -0.52% | `[-3.25%, +1.23%]` | True |
| `figlet` | 11 | 16.36 | 16.49 | +0.79% | `[-1.04%, +3.22%]` | True |

#### Guarded Eager (`-m multipass`)

| Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---:|---:|---:|---:|---:|:---:|
| `gemm` | 5 | 3507.87 | 3490.69 | -0.49% | `[-13.37%, +2.02%]` | True |
| `atax` | 11 | 221.91 | 225.56 | +1.65% | `[+0.54%, +4.08%]` | True |
| `bicg` | 11 | 227.44 | 230.51 | +1.35% | `[+0.59%, +2.10%]` | True |
| `gemver` | 11 | 268.50 | 271.71 | +1.19% | `[+0.72%, +1.95%]` | True |
| `mvt` | 11 | 266.97 | 267.63 | +0.25% | `[-2.43%, +1.07%]` | True |
| `durbin` | 11 | 185.55 | 189.51 | +2.13% | `[+0.47%, +2.88%]` | True |
| `echo` | 11 | 182.92 | 186.15 | +1.76% | `[-0.64%, +3.45%]` | True |
| `figlet` | 11 | 413.86 | 419.01 | +1.25% | `[-0.07%, +3.81%]` | True |

#### SoftMemCheck (`--disable-wasm-memory-map`)

| Mode | Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---|---:|---:|---:|---:|---:|:---:|
| `-m multipass` | `gemm` | 5 | 4171.00 | 4149.41 | -0.52% | `[-1.27%, +0.29%]` | True |
| `-m multipass` | `atax` | 11 | 301.73 | 306.22 | +1.49% | `[-0.49%, +3.42%]` | True |
| `lazy-G-MT` | `gemm` | 5 | 4345.12 | 4306.97 | -0.88% | `[-31.62%, +1.12%]` | True |
| `lazy-G-MT` | `atax` | 11 | 69.92 | 69.68 | -0.35% | `[-1.82%, +1.23%]` | True |

## Impact

- **Compiler module (`src/compiler/mir/pass/`)**: Updates `MIRLoopOpt` (`loop_opt.h`, `loop_opt.cpp`).
- **Tests**: Adds `tests/mir/loop-guarded-gated.ir` and `tests/wast/multipass/loop_guarded_gated.wast`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Release build and tests pass
- [x] Debug+ASan tests pass
- [x] Benchmarks verified
