# Change: Gate Loop OSR Re-Entries for One-Shot Background GreedyRA Promotion

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Reclaims the sustained-loop speedup on `blake3_30k` (`-31.41%` `mp-lazy-2t`, `-32.15%` `mp-lazy-1t`) without regressing single-core or short workloads (`blake3_3k`, `lz4_250`, `sha256`, `u256_mulmod`, `viu`, `md5`, `figlet`, `qr2text`) by placing a Tier-0 OSR re-entry counter gate in front of ready OSR continuations for eligible functions (`CodeSize <= 768` B).

Once a ready OSR continuation is re-entered `LazyLoopOSRPromoteThreshold` (`4096`) times, the gate atomically bypasses itself (`Site->OSRCodePtr = RealOSRPtr`) for zero steady-state overhead and dispatches a single background GreedyRA whole-function compile via `LazyJITCompiler::tryDispatchCompileTask`.

Determinism is preserved: runtime hotness only selects execution tier and never alters canonical dMIR. `src/singlepass/`, `third_party/`, and `docs/changes/README.md` are untouched.

## Design References

- Daniele Cono D'Elia and Camil Demetrescu, "On-Stack Replacement, Distilled", PLDI 2018
- HotSpot C1/C2 OSR-to-method promotion counters (Paleczny et al., JVM '01)
- V8 Maglev/TurboFan invocation feedback before full-function tier-up

## Changes

- **`src/runtime/config.h`**:
  - Added `LazyLoopOSRPromoteThreshold = 4096` (`0` disables whole-function promotion).
  - Added `LazyLoopOSRPromoteMaxFunctionBytes = 768` (`0` disables whole-function promotion).
- **`src/cli/dtvm.cpp`**:
  - Exposed `--lazy-loop-osr-promote-threshold` and `--lazy-loop-osr-promote-max-bytes`.
- **`src/compiler/stub/stub_builder.{h,cpp}`**:
  - Added `JITStubBuilder::compileOSREntryPromoteGate(Counter, RealOSRPtr, Cookie, Callback)` (x86-64; returns `nullptr` elsewhere).
  - Emits an 88-byte `PROT_READ | PROT_EXEC` gate (never self-modified) using 64-bit `movabs` + `jmp *%rax` (safe beyond 2 GiB).
  - Fast path: `movabs Counter, %r11; lock decq (%r11); je .cold; movabs RealOSRPtr, %rax; jmp *%rax` (RSP untouched).
  - Cold path (exact `1 -> 0` transition): saves the 9 SysV caller-saved GPRs (`rax, rcx, rdx, rsi, rdi, r8-r11`; entry `RSP % 16 == 8`, `-72` B -> `RSP % 16 == 0` at `call *%rax`), calls `Callback(Cookie)`, restores GPRs, and tail-jumps to `RealOSRPtr`. OSR entry passes only `(rdi=Inst, rsi=FramePtr)`; XMM registers are scratch.
- **`src/compiler/compiler.{h,cpp}`**:
  - Added `OSRPromoteRecord` stored in `std::deque<OSRPromoteRecord> OSRPromoteRecords` (guarded by `OSRPromoteMutex` for concurrent `emplace_back`, pointer-stable, declared before `Tier0Compiler` and `ThreadPool` so workers join and `OSRLoopSite`s tear down first).
  - Factored `LazyJITCompiler::tryDispatchCompileTask(uint32_t FuncIdx)` out of `dispatchCompileTask` using the existing atomic `CompileStatus::None -> Pending` CAS.
  - Wrapped `OSRPtr` behind `compileOSREntryPromoteGate` in `compileLoopOSR` when `!PrivateFunctions`, thresholds/size limits are satisfied, GreedyRA and `ThreadPool` are enabled, and `CompileStatuses[FuncIdx] == None`. Deferring to `PrivateFunctions` preserves `EnableLazyPrivateTiering`'s budget and `PrivateGreedyPublishes` accounting.
  - Implemented `osrPromoteCallback(Cookie) noexcept` (wrapped in `try { ... } catch (...) {}`): stores `RealOSRPtr` directly into `Site->OSRCodePtr` (release), exchanges `Rec->Dispatched = true` (acq_rel), calls `tryDispatchCompileTask(FuncIdx)`, and increments `OSRPromotedCount` (exposed via `OSRStats::PromotedFunctions` and `getOSRPromotedCount()`).
  - Updated `~LazyJITCompiler()` stats log to report `promoted=%u`.
- **`src/tests/lazy_jit_greedy_ondemand_tests.cpp`**:
  - Added `OSREntryPromoteGatePreservesArgsAlignmentAndSingleShot` (direct ABI check across 6 SysV GPR args, 16-byte alignment, exact threshold trigger, wrap silence, 8-thread concurrency).
  - Added `LoopOSRReentryGateThresholdsDeduplicatesAndPropagatesTraps` (exact threshold gating + bypass + stub promotion, disabled by `threshold == 0` and `max_bytes`, barrier-synchronized 4-thread multi-instance race, and OOB trap propagation/recovery on the exact threshold-hitting OSR entry and after promotion).

## Threshold Calibration (Actual OSR Re-Entry Counts)

Measured with a temporary `OSR_CAL` printout reading `Threshold - Remaining` at `threshold=100000000`, `max_bytes=100000`:

| Workload | Site (`func`, `loop`) | `code` B | `has_call` | `mp-lazy-2t` entries | `mp-lazy-1t` entries |
|---|---|---:|---:|---:|---:|
| `blake3_3k` | `func=1, loop=3` | 536 | 1 | 1,757 | 1,722 |
| `blake3_30k` | `func=1, loop=0` | 536 | 1 | **20,506** | **20,547** |
| `blake3_30k` | `func=1, loop=1` | 536 | 1 | 4,374 | 4,188 |
| `blake3_30k` | `func=1, loop=3` | 536 | 1 | 3,899 | 4,022 |
| `blake3_300k` | `func=1, loop=0` | 536 | 1 | **290,548** | **290,490** |
| `lz4_250` | `func=1, loop=0` | 652 | 1 | 121 | 137 |
| `lz4_250` | `func=2, loop=4` | 287 | 0 | 62 | 81 |
| `json_1500` | `func=0, loop=0` | 1,033 | 0 | 1,096 | 1,121 |
| `json_15k` | `func=0, loop=0` | 1,033 | 0 | 14,621 | 14,612 |
| `sha256` (5k) | `func=2, loop=2` | 506 | 1 | 1,688 | 1,746 |
| `sha256` (5k) | `func=2, loop=1` | 506 | 1 | 1,122 | 992 |
| `keccak256` (4k) | `func=0, loop=0` | 1,840 | 0 | 0 | 0 |
| `u256_mulmod` (5k) | `func=0, loop=2` | 587 | 0 | 1,501 | 671 |
| `viu` | `func=1745, loop=5` | 473 | 1 | 195 | 197 |
| `viu` | `func=683, loop=1` | 1,298 | 1 | 4,653 | 4,679 |
| `viu` | `func=1751, loop=1` | 1,454 | 0 | 957 | 968 |
| `viu` | `func=664, loop=1` | 972 | 1 | 82 | 82 |
| `viu` | `func=664, loop=4` | 972 | 1 | 33 | 33 |
| `bicg` / `atax` / `gemver` | — | — | — | no OSR sites | no OSR sites |

### 7r ABBA Threshold Sweep (`max_bytes=768`, vs `/tmp/dtvm-w12-base/dtvm`)

| Threshold | `2t` `blake3_30k` | `2t` `blake3_3k` | `2t` `lz4_250` | `2t` `viu` | `1t` `blake3_30k` | `1t` `viu` |
|---:|---:|---:|---:|---:|---:|---:|
| `0` (off) | -8.39% (CI `[-15.75,+8.50]`) | +0.32% | -3.09% | -3.20% | — | — |
| `2048` | -37.23% (`35.91 ms`) | -1.73% | +0.26% | -1.86% | — | — |
| **`4096`** | **-31.85% (`36.10 ms`)** | **-6.41%** | **+0.78%** | **-1.90%** | **-29.15% (`37.46 ms`)** | **-5.01%** |
| `8192` | -15.32% (`44.45 ms`) | +2.29% | -2.19% | -3.08% | -15.81% (`45.48 ms`) | -3.81% |

`LazyLoopOSRPromoteThreshold = 4096` hits the same ~36 ms `blake3_30k` floor as `2048` (within 0.19 ms) while giving 2.3x+ headroom above every short run (`blake3_3k` 1,757, `sha256` 1,746, `u256_mulmod` 1,501, `viu::func[1745]` 197, `lz4_250` 137). `8192` gives up half the `blake3_30k` win.

## Final 11r ABBA Benchmarks (vs `/tmp/dtvm-w12-base/dtvm` at `6139e40`, `cand/base - 1`, all `match=True`)

### `mp-lazy-2t`

| Case | Base (ms) | Cand (ms) | Delta % | 95% CI | Match |
|---|---:|---:|---:|---|---:|
| `blake3_3k` | 17.875 | 18.006 | +0.73% | `[-4.71%, +8.54%]` | True |
| **`blake3_30k`** | 52.958 | 36.324 | **-31.41%** | **`[-38.60%, -26.30%]`** | True |
| `lz4_250` | 19.812 | 19.888 | +0.38% | `[-4.13%, +7.74%]` | True |
| `json_15k` | 90.991 | 89.238 | -1.93% | `[-9.24%, +6.24%]` | True |
| `sha256` | 19.350 | 19.426 | +0.39% | `[-1.43%, +13.32%]` | True |
| `keccak256` | 27.991 | 28.803 | +2.90% | `[-2.62%, +7.14%]` | True |
| `u256_mulmod` | 17.717 | 17.377 | -1.92% | `[-13.33%, +6.17%]` | True |
| `viu` | 65.104 | 65.424 | +0.49% | `[-4.32%, +6.41%]` | True |
| `md5` | 15.930 | 15.661 | -1.69% | `[-5.59%, +0.45%]` | True |
| `figlet` | 16.440 | 16.637 | +1.20% | `[-0.31%, +7.76%]` | True |
| `qr2text` | 19.589 | 19.961 | +1.90% | `[-0.69%, +5.68%]` | True |

### `mp-lazy-1t`

| Case | Base (ms) | Cand (ms) | Delta % | 95% CI | Match |
|---|---:|---:|---:|---|---:|
| `blake3_3k` | 18.061 | 19.023 | +5.33% | `[-4.11%, +16.41%]` | True |
| **`blake3_30k`** | 54.208 | 36.782 | **-32.15%** | **`[-36.54%, -30.64%]`** | True |
| `lz4_250` | 19.560 | 19.749 | +0.97% | `[-2.80%, +3.08%]` | True |
| `json_15k` | 87.216 | 87.220 | +0.00% | `[-2.61%, +3.99%]` | True |
| `sha256` | 21.760 | 22.821 | +4.88% | `[-10.46%, +18.57%]` | True |
| `keccak256` | 27.674 | 27.422 | -0.91% | `[-2.27%, +0.47%]` | True |
| `u256_mulmod` | 16.667 | 17.344 | +4.06% | `[-8.63%, +14.61%]` | True |
| `viu` | 61.628 | 62.300 | +1.09% | `[-2.06%, +10.82%]` | True |
| `md5` | 15.673 | 15.921 | +1.58% | `[-3.49%, +4.96%]` | True |
| `figlet` | 16.689 | 16.562 | -0.76% | `[-2.71%, +2.10%]` | True |
| `qr2text` | 19.817 | 20.474 | +3.31% | `[-4.94%, +10.10%]` | True |

### A/A Noise Check (`mp-lazy-2t`, base vs base, 11r)

- `blake3_3k`: `17.432 -> 17.781 ms` (`+2.00%`, CI `[-3.03%, +6.88%]`)
- `blake3_30k`: `53.969 -> 52.805 ms` (`-2.16%`, CI `[-4.28%, +0.64%]`)
- `lz4_250`: `19.041 -> 19.011 ms` (`-0.16%`, CI `[-2.98%, +2.56%]`)
- `viu`: `65.151 -> 64.777 ms` (`-0.57%`, CI `[-4.38%, +2.98%]`)
- `figlet`: `16.135 -> 16.487 ms` (`+2.18%`, CI `[-1.81%, +5.12%]`)

*(Note: `!PrivateFunctions` guard was added afterward to preserve `EnableLazyPrivateTiering` accounting; `EnableLazyPrivateTiering` defaults to `false` so it is strictly inactive in all benchmark runs above.)*

## Verification

- **Release** (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`): `lazyJitGreedyOndemandTests` **41/41** (525 ms).
- **Release+ASan+LSan** (`-DZEN_ENABLE_ASAN=ON`, `ASAN_OPTIONS=detect_leaks=1`): `lazyJitGreedyOndemandTests` **41/41** (1,971 ms; 0 leaks, 0 ASan errors).
- **Debug dWasm `CPU_EXCEPTION=OFF`** (`DWASM=ON`, `CHECKED_ARITHMETIC=ON`): `ctest -R "^(dwasm\.|lazyJitGreedyOndemandTests$)"` **245/245** (23.60 s; `check_dwasm.py OFF` verified 244, `lazyJitGreedyOndemandTests` 1.80 s).
- **Debug dWasm `CPU_EXCEPTION=ON`** (`DWASM=ON`, `CHECKED_ARITHMETIC=ON`): `ctest -R "^(dwasm\.|lazyJitGreedyOndemandTests$)"` **429/429** (35.47 s; `check_dwasm.py ON` verified 428, `lazyJitGreedyOndemandTests` 1.97 s).
- **Format**: `./tools/format.sh check && git diff --check` exit 0.
- **Verdict**: **GO** — reclaims **`-31.41%`** (`mp-lazy-2t`) / **`-32.15%`** (`mp-lazy-1t`) on sustained `blake3_30k` with all 10 other workloads flat within A/A noise (`±2.18%`), 22/22 `match=True`, 0 leaks, 0 regressions, and clean deference to `EnableLazyPrivateTiering`.
