# Change: Continuation-Based Loop OSR v2 (Large Functions, Multi-Loop, and FloatLoopLocals)

- **Status**: Implemented
- **Date**: 2026-12-21
- **Tier**: Full

## Overview

Upgrades continuation-based Loop OSR (`src/singlepass/x64/{codegen.h,datalayout.h}`) from v1 to v2 by raising static eligibility caps to cover large real-world functions and multi-loop functions, and by supporting register-resident locals (`Info.inReg()`, including `FloatLoopLocals` in `xmm8`/`xmm9`/`xmm10`) in OSR cold/marshal stubs.

## Motivation

OSR v1 imposed two conservative restrictions:
1. `Ctx->Func->CodeSize > 4096 || Ctx->Func->Summary.LoopCount > 8`, which excluded large real-world functions such as `tpl.wasm` `func[468]` (`body_size=31,318B`, `loops=10`, `call_indirect=0`).
2. `datalayout.h` disabled `FloatLoopLocals` pinning whenever `EnableLoopOSR` was active on OSR-eligible functions because `emitOSRStubs()` asserted `!Info.inReg()`.

## Changes

- **`src/singlepass/x64/codegen.h`**:
  - Raised `onLoopHeader()` static caps from `CodeSize <= 4096` / `LoopCount <= 8` to `MaxOSRFuncCodeSize = 40 * 1024` / `MaxOSRFuncLoopCount = 64` (covers `tpl.wasm` `func[468]` at `31,318B / 10 loops` while skipping giant VM dispatch functions like `irb.wasm` `func[0]` at `82,851B / 8,912 BBs`), retaining `Estack == 0`, `Layout.getNumReturns() <= 1`, `!hasIndirectCall()`, `MaxOSRSitesPerFunc = 64`, and `NumWasmVars <= 4096`.
  - In `emitOSRStubs()`, collect all `Layout.getLocalInfo(I).inReg()` locals:
    - Around `call Ctx->RequestOSR` on the cold miss path, save/restore `inReg()` locals in a 16-byte-aligned stack slot (`movd`/`movq` for `F32`/`F64`, `mov` for `I32`/`I64`) so System V caller-saved `xmm8`/`xmm9`/`xmm10` values are preserved across the C++ callback on both the resume path and the OSR entry path, without touching `rax`.
    - In `SharedEnterLabel`, marshal `inReg()` locals directly into `[rsp + I * 8]` (`movd edx, xmm` + `mov [rsp + I*8], rdx` for `F32`; `movq rdx, xmm` + `mov [rsp + I*8], rdx` for `F64`; zero-extended/direct `mov` for `I32`/`I64`), preserving exact FP bit patterns (including `-0.0`, subnormals, and NaN payloads).
- **`src/singlepass/x64/datalayout.h`**:
  - Re-enabled `FloatLoopLocals` (`const auto &FloatLoopLocals = LoopLocals.Float;`) when `EnableLoopOSR` is active.
- **`src/compiler/compiler.cpp`**:
  - In `compileLoopOSR()`, permanently disarm `Site->Countdown` to `std::numeric_limits<int64_t>::max() / 2` when a site fails `MaxOSRLiveBBs = 48` / `MaxOSRLiveStmts = 800` so it never re-enters `requestLoopOSR`.
- **`src/tests/lazy_jit_greedy_ondemand_tests.cpp`**:
  - Added `LazyJitGreedyOndemand.LoopOSRV2LargeMultiLoopAndFloatLoopLocals` covering a `>4096B` function, a 10-loop function triggering OSR on `LoopOrdinal == 9`, and `F32`/`F64` `FloatLoopLocals` functions checked bit-for-bit against the interpreter.

## Invariants & Parity

- **LoopOrdinal parity**: Both `singlepass` (`OnePassCodeGen::handleLoop` -> `onLoopHeader`) and `FunctionMirBuilder::handleLoop` are driven by the same shared Wasm bytecode decoder and increment their loop ordinals unconditionally in Wasm source order on every `loop` opcode.
- **Determinism**: OSR eligibility depends strictly on static validation/layout metadata; compilation triggers never alter canonical dMIR.

## Verification

- Static check (`wasm-objdump`): `tpl.wasm` `func[468]` (`body_size=31318`, `loops=10`, `call_indirect=0`) is now OSR-eligible.
- Release (`-O3`, `/tmp/dtvm-w6-osr-rel`):
  - `lazyJitGreedyOndemandTests`: 38/38 passed (initial v2 run); 3/3 `*OSR*` tests passed after the `40 KiB / 64 loops` + `INT64_MAX/2` follow-up.
  - `wasmOptDiffTests`: 3/3 passed (220 seeded modules / 2,200 executions across 10 engines, 0 mismatches).
  - `specUnitTests -m 2`: `multipass`, `spec_extra`, `proposals`, `gas`, `exception`, and `--enable-multipass-lazy -c multipass` all passed.
- Debug+ASan (`/tmp/dtvm-w6-osr-asan`):
  - `lazyJitGreedyOndemandTests`: 38/38 passed.
- Debug dWasm ON (`/tmp/dtvm-w6-osr-dwasm-ON`):
  - `ctest -R '^dwasm\.'`: 414/414 passed; `.ci/check_dwasm.py` verified 414 tests against source, CTest commands, and JUnit.
- Debug dWasm OFF (`ZEN_ENABLE_CPU_EXCEPTION=OFF`, `/tmp/dtvm-w6-osr-dwasm-OFF`):
  - `ctest -R '^dwasm\.'`: 236/236 passed; `.ci/check_dwasm.py` verified 236 tests against source, CTest commands, and JUnit.
- Exactness check vs baseline `/tmp/dtvm-w5-base/dtvm`:
  - `tpl`, `viu`, `irb`, `echo`, `figlet`, `atax`, `bicg`, `gemver` matched byte-for-byte on both `lazy-G-MT` and `lazy-priv` (with `irb`, `tpl`, `viu`, `echo`, `figlet`, `atax` re-verified after the follow-up).

## 11-Round ABBA Benchmark (`taskset -c 0`, vs `/tmp/dtvm-w5-base/dtvm`)

Updated after tightening `MaxOSRFuncCodeSize = 40 * 1024`, `MaxOSRFuncLoopCount = 64`, and `INT64_MAX / 2` disarm on `compileLoopOSR` cap failure:

### `lazy-G-MT`

| Case | Base (ms) | Cand (ms) | Delta % | Speedup | Paired 95% CI (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `irb` | 547.90 | 556.82 | +1.63% | 0.984x | [+1.63, +14.05] |
| `tpl` | 208.34 | 208.10 | -0.12% | 1.001x | [-3.30, +3.01] |
| `viu` | 68.03 | 67.08 | -1.40% | 1.014x | [-1.98, +1.23] |
| `echo` | 14.88 | 14.16 | -4.84% | 1.051x | [-0.90, -0.54] |
| `figlet` | 16.29 | 15.76 | -3.29% | 1.034x | [-0.80, -0.24] |
| `atax` | 63.58 | 62.82 | -1.19% | 1.012x | [-2.07, -0.45] |

### `lazy-priv`

| Case | Base (ms) | Cand (ms) | Delta % | Speedup | Paired 95% CI (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `irb` | 560.39 | 567.22 | +1.22% | 0.988x | [+0.22, +9.95] |
| `tpl` | 206.22 | 206.29 | +0.03% | 1.000x | [-2.14, +0.02] |
| `viu` | 69.17 | 68.28 | -1.28% | 1.013x | [-3.21, -0.16] |
| `echo` | 15.10 | 14.30 | -5.27% | 1.056x | [-1.12, -0.54] |
| `figlet` | 16.52 | 16.00 | -3.16% | 1.033x | [-0.80, -0.28] |
| `atax` | 63.05 | 62.76 | -0.46% | 1.005x | [-0.90, +0.84] |

Diagnostic note on `irb`: with the initial `256 KiB / 128 loops` cap, `irb` regressed `+4.32%` (`lazy-G-MT`) / `+3.17%` (`lazy-priv`) due to 7 extra rejected sites (`func=0` at `82,851B / 8,912 BBs / 32,703 stmts`, 5 loops in `func=101` at `6,620B / 392..678 BBs`, and `func=193` at `4,431B / 304 BBs`). Tightening to `40 KiB / 64 loops` excludes `func=0` and cuts the `taskset -c 0` `irb` delta from `+4.32%` to `+1.63%` (`lazy-G-MT`) and from `+3.17%` to `+1.22%` (`lazy-priv`), while keeping `tpl.wasm` `func[468]` (`31,318B / 10 loops`) eligible.
