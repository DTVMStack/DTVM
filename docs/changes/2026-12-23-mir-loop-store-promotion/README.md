# Change: Runtime-Guarded Invariant Store Sinking and Load-Modify-Store Register Promotion in MIRLoopOpt

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Extend `MIRLoopOpt` Part A ([loop_opt.h](../../../src/compiler/mir/pass/loop_opt.h), [loop_opt.cpp](../../../src/compiler/mir/pass/loop_opt.cpp)) with three deterministic, trap-exact improvements for counted affine Wasm linear-memory loops (`PostTest1` and `PreTest2`, `ExitBB` without PHIs, all linear loads and stores affine, max `kMaxPromotedStores = 2`, 4/8-byte scalar `i32`/`i64`/`f32`/`f64`):

1. **Pattern B — Load-modify-store accumulator register promotion (Guarded + SoftMemCheck modes)**: Pairs invariant linear stores (`Step == 0`) with matching invariant loads at the exact same `(Addr, MemArgOff, Width, DestType, SrcType, Sext)` in the same unconditionally executed block (`HeaderBB` for `PostTest1`, `BodyBB` for `PreTest2`), rejecting any store with static overlap against another store or non-matching load (or any non-affine linear load/store). Under exact `uint64` preheader guards (`TripCount >= 1`, 32-bit wraparound checks, `Max <= MemSize64` for every linear load/store to prevent traps before `FastExitBB`, and disjointness against all other deduplicated affine ranges), loads the accumulator once in `GuardBB`, replaces in-loop matched loads/stores with `dread`/`dassign`, and writes back once in a dedicated `FastExitBB`.
2. **Pattern A — Pure invariant store sinking (SoftMemCheck mode)**: Sinks unconditional invariant scalar linear stores with no matching in-loop load to `FastExitBB` (with zero-init in `GuardBB` for `PreTest2` so static CFG dominance holds while runtime `TripCount >= 1` always overwrites it). Gated off in Guarded mode based on empirical measurement (see Motivation below).
3. **Block-local temporary privatization (`LocalVarRemap` in `CloneBlock`)**: When cloning the fast loop, strictly block-local dead-in/dead-out temporaries (written and read only in `SrcBB`, never read before their first write in `SrcBB`, never read in any other block including PHIs) receive fresh variable indices in `DstBB`. This preserves single-def/single-use `CgRegister` properties so `X86CgPeephole::foldScalarLoad` continues to fold `mulsd`/`addsd` memory operands inside cloned fast loops instead of unfolding them to `movsd` + `mulsd`.

Design references: Carr & Kennedy (SPE 1994, scalar replacement / register promotion) and LLVM `LoopVersioning`/`LICM` register promotion, adapted to Wasm flat linear memory with exact `uint64` non-overlap, wraparound, and `MemSize` preheader guards.

## Motivation

Inner loops such as `bicg` and `gesummv` execute repeated read-modify-write sequences to an invariant address (`q[i] = q[i] + A[i][j] * p[j]`), putting a store-to-load forwarding stall directly on the loop-carried FP dependency chain.

### Empirical Pattern A Profitability Gate

Before gating Pattern A to SoftMemCheck mode, we measured both Pattern A and Pattern B in Guarded mode against `/tmp/dtvm-w9-base/dtvm` (`3b091f9`) with `--enable-statistics` and `taskset -c 0`:

- **Pattern B (`bicg`, `gesummv`)** cuts execution latency substantially: `bicg` exec `58.855 -> 53.590 ms` (`-8.95%`, 11r total `-7.50%`), `gesummv` exec `35.432 -> 32.139 ms` (`-9.29%` Guarded) and `38.314 -> 33.839 ms` (`-11.68%` SoftMemCheck).
- **Pattern A (pure store sinking, no matching in-loop load)** is hidden behind the x86-64 store buffer and FP `addsd` critical path on Guarded-mode runs (`2mm` 3r `+0.70%`, `3mm` 3r `+8.49%`, `trmm` 3r `-0.05%`, `doitgen` 3r `+0.61%`, `mvt` exec `104.674 -> 103.877 ms` / `-0.76%`, `atax` exec `49.742 -> 48.895 ms` / `-1.70%`), while versioning unversioned Guarded loops adds `+1.0-1.6 ms` foreground GreedyRA compile time (`mvt` `+1.42 ms`, `atax` `+1.36 ms`, `trisolv` `+0.99 ms`, `echo` `4.41 -> 6.03 ms` / `+37%`).

Accordingly, `collectPromotedStores` passes `AllowPureStoreSink = MemInfo.UseSoftMemCheck`, keeping Pattern B enabled in both modes and Pattern A enabled only in SoftMemCheck mode (where the loop is already versioned for bounds-check elimination).

### Disassembly Verification (`LocalVarRemap`)

Before `LocalVarRemap`, cloning `protectUnsafeValue` load temporaries reused the same variable index across slow and fast loops, giving each vreg two defs and disabling `X86CgPeephole::foldScalarLoad` across `bicg`, `mvt`, `2mm`, `3mm`, `trmm`, `doitgen`, and `atax`. After `LocalVarRemap`, captured x86-64 fast loops both eliminate the invariant store/load and retain folded `mulsd xmm, QWORD PTR [mem]`:

- `bicg` inner loop: 17 -> 15 instructions, `q[i]` load+store eliminated (pure `xmm0` accumulator), both `mulsd` folded.
- `gesummv` inner loop: 14 instructions, zero stores, both Pattern B accumulators in `xmm1`/`xmm0`, both `mulsd` folded.
- `mvt`/`2mm`/`3mm`/`trmm`/`doitgen`/`atax`: invariant store eliminated and `mulsd [mem]` folding restored (prior to Guarded-mode Pattern A gating).

## Verification

All builds, tests, and benchmarks were serialized under `flock /tmp/dtvm-bench.lock` against baseline `/tmp/dtvm-w9-base/dtvm` (`3b091f9`, Release, Multipass+Singlepass+WASI ON).

### Tests

- **Release**:
  - `mirPeepholeTests`: **135/135 passed** (2,687 ms), including `MIRLoopOptStorePromote` (Pattern A SoftMemCheck `PostTest1`/`PreTest2`, Guarded Pattern A gate, Pattern B single & 2-store, cancelling-IV address, rejections for `PreTest2` `HeaderBB`, mismatched load type, aliasing store, non-affine load, `ExitBB` PHI, narrow `i8` store, `EnableGuardedLoadHoist=false`) and `MIRLoopOptStorePromoteWasm` (Interp + Multipass Eager/Lazy x Guarded/SoftMemCheck x GreedyRA/FastRA across disjoint, adjacent, overlap, partial-overlap, `q1==q2`, zero-trip OOB, and partial-write OOB trap parity using `ErrorCode::OutOfBoundsMemory`).
  - `mirOptDiffTests`: **4/4 passed** (349 ms, 432 executions, 0 mismatches).
  - `wasmOptDiffTests`: **16/16 passed** (2,681 ms, 2,200 executions, 10 engines, 0 mismatches).
  - `specUnitTests`: `--category multipass` (35 cases) passed in `multipass` Guarded, SoftMemCheck (`--disable-wasm-memory-map`), and Lazy modes; `--category spec_extra` (18 cases) passed in `multipass` Guarded and SoftMemCheck modes.
  - `lit tests/mir/`: **32/32 passed** (7.29 s).
  - `tests/mir/loop-opt-store-promote.ir`: **4/4 `ircompiler` + `FileCheck` checks passed** (renamed to `.ir` for automatic `lit tests/mir/` discovery via `tests/mir/lit.cfg.py`).
- **Debug+ASan (`CgVerifier` active)**:
  - `mirPeepholeTests`: **135/135 passed** (61,634 ms; 0 ASan/MVerifier/CgVerifier errors).
  - `mirOptDiffTests`: **4/4 passed** (4,630 ms; 432 executions, 0 mismatches, `CgVerifier` clean).

### 11-Round ABBA Benchmarks (`taskset -c 0`, vs `/tmp/dtvm-w9-base/dtvm`)

#### Guarded `lazy-G-MT` (`-m multipass --enable-multipass-lazy`)

| Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---:|---:|---:|---:|---:|:---:|
| `bicg` | 11 | 72.64 | 67.67 | **-6.85%** | `[-10.20%, -3.70%]` | True |
| `gesummv` | 11 | 54.13 | 51.86 | **-4.19%** | `[-6.78%, -1.12%]` | True |
| `mvt` | 11 | 118.46 | 117.38 | -0.91% | `[-3.62%, +2.60%]` | True |
| `atax` | 11 | 65.86 | 66.02 | +0.25% | `[-3.30%, +2.36%]` | True |
| `trisolv` | 11 | 47.96 | 48.06 | +0.21% | `[-0.09%, +1.24%]` | True |
| `gemm` | 5 | 3903.79 | 3929.76 | +0.67% | `[-3.48%, +2.93%]` | True |
| `syrk` | 5 | 5719.73 | 5612.82 | -1.87% | `[-3.81%, +3.80%]` | True |
| `echo` | 11 | 15.19 | 15.34 | +0.98% | `[-2.62%, +8.28%]` | True |
| `md5` | 11 | 15.62 | 15.84 | +1.40% | `[-1.60%, +3.73%]` | True |
| `qr2text` | 11 | 21.00 | 21.35 | +1.65% | `[-0.73%, +4.92%]` | True |
| `figlet` | 11 | 17.73 | 17.75 | +0.13% | `[-9.38%, +4.37%]` | True (138B) |
| `viu` | 11 | 71.37 | 68.54 | **-3.97%** | `[-5.74%, +0.64%]` | True (74434B) |

#### Guarded Eager (`-m multipass`)

| Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---:|---:|---:|---:|---:|:---:|
| `bicg` | 11 | 243.33 | 235.75 | **-3.11%** | `[-4.46%, -0.92%]` | True |
| `gesummv` | 11 | 221.18 | 219.66 | -0.69% | `[-2.03%, +0.97%]` | True |
| `mvt` | 11 | 291.75 | 291.46 | -0.10% | `[-3.17%, +1.07%]` | True |
| `atax` | 11 | 243.15 | 240.98 | -0.89% | `[-6.68%, +1.82%]` | True |
| `trisolv` | 11 | 227.64 | 231.31 | +1.61% | `[-8.80%, +6.33%]` | True |
| `echo` | 11 | 190.63 | 194.13 | +1.84% | `[+0.18%, +3.82%]` | True |
| `md5` | 11 | 211.30 | 211.87 | +0.27% | `[-2.46%, +3.42%]` | True |
| `qr2text` | 11 | 418.77 | 419.09 | +0.08% | `[-3.56%, +1.27%]` | True |
| `figlet` | 11 | 448.13 | 444.42 | -0.83% | `[-1.72%, +1.51%]` | True (138B) |
| `viu` | 11 | 6469.75 | 6339.37 | **-2.02%** | `[-4.02%, +0.54%]` | True (74434B) |

#### SoftMemCheck (`--disable-wasm-memory-map`)

| Mode | Case | Rounds | Base (ms) | Cand (ms) | Delta | 95% CI | Match |
|---|---|---:|---:|---:|---:|---:|:---:|
| `lazy-G-MT-soft` | `bicg` | 11 | 84.42 | 78.50 | **-7.01%** | `[-10.86%, -4.50%]` | True |
| `lazy-G-MT-soft` | `gesummv` | 11 | 61.12 | 60.24 | -1.43% | `[-7.89%, +2.28%]` | True |
| `lazy-G-MT-soft` | `mvt` | 11 | 122.13 | 125.42 | +2.69% | `[-2.12%, +4.34%]` | True |
| `lazy-G-MT-soft` | `atax` | 11 | 76.55 | 77.58 | +1.34% | `[-1.48%, +4.44%]` | True |
| `lazy-G-MT-soft` | `trisolv` | 11 | 90.61 | 89.43 | -1.30% | `[-1.97%, +23.02%]` | True |
| `multipass-soft` | `bicg` | 11 | 342.86 | 340.09 | -0.81% | `[-5.44%, +10.43%]` | True |
| `multipass-soft` | `gesummv` | 11 | 315.60 | 317.42 | +0.58% | `[-2.68%, +2.77%]` | True |
| `multipass-soft` | `mvt` | 11 | 372.07 | 382.58 | +2.82% | `[+1.98%, +4.06%]` | True |
| `multipass-soft` | `atax` | 11 | 326.17 | 325.23 | -0.29% | `[-1.31%, +0.47%]` | True |
| `multipass-soft` | `trisolv` | 11 | 314.02 | 319.69 | +1.81% | `[-0.94%, +7.54%]` | True |

## Impact

- **Compiler module (`src/compiler/mir/pass/`)**: Updates `MIRLoopOpt` (`loop_opt.h`, `loop_opt.cpp`).
- **Tests**: Adds `MIRLoopOptStorePromote` and `MIRLoopOptStorePromoteWasm` in `src/tests/mir_peephole_tests.cpp`, and companion text-MIR test `tests/mir/loop-opt-store-promote.ir`.
- **Follow-ups**:
  - `docs/modules/compiler/spec.md` sync (outside owned files).
  - Evaluate gating Pattern A off in SoftMemCheck as well (in `mvt` `multipass-soft`, `OtherRanges` guard emission increased compile time by ~3 ms for near-zero exec gain, yielding `+2.82%`).

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Release build and tests pass
- [x] Debug+ASan tests pass
- [x] Benchmarks verified
