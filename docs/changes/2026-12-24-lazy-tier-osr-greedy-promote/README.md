# Change: Raise Loop OSR Live-BB Cap and Harden Lazy Task Dispatch

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Raises `LazyJITCompiler::compileLoopOSR`'s continuation live basic-block cap from `48` to `96` (keeping `MaxOSRLiveStmts = 800`) and hardens `LazyJITCompiler::dispatchCompileTask` for concurrent invocation via atomic CAS (`None -> Pending`), null/bounds checks, and explicit `this` capture.

Immediate full-function background promotion after OSR compilation (`Ctx.NumGuestCalls >= 2 && FuncCode->CodeSize <= MaxPromoteBytes`) was ablated and **intentionally held back** for Wave 12 (behind a Tier-0 call/OSR-hit counter in `src/singlepass/x64/codegen.h`) because immediate promotion regressed single-core short runs (`blake3_compress` 3k `+20.05%`, `lz4_roundtrip` 250 `+20.89%`).

Determinism is preserved: runtime hotness only selects execution tier and never alters canonical dMIR. `src/runtime/config.h`, `src/compiler/lazy_initial_ra_policy.h`, `third_party/`, and `docs/changes/README.md` are untouched.

## Root Causes Diagnosed

Measuring `lazy-G-MT` vs `multipass-G` with `--enable-statistics` and per-site OSR diagnostics on `f0a78eb`:

1. **`json_scanner` (`$scan_once`, 1,033 B, 2 `br_table`s)**: OSR triggered (`queued=1, compiled=0, failed=1`) and was rejected strictly by `MaxOSRLiveBBs = 48` despite having only `live_bbs=79, live_stmts=271`. Giant `irb.wasm` functions remain far above 96 BBs (`304..8,912 BBs`), and `viu::func[282]` (`143 BBs / 864 stmts`) remains rejected.
2. **`blake3_compress` (`$compress_one`, 536 B, 8 calls) & `lz4_roundtrip` (`$compress`, 652 B, 3 calls)**: OSR compiles the inner loop continuation without promoting the enclosing function stub, so steady-state runs (`blake3_30k`) stay in Tier-0 for pre-loop code and un-inlined calls. Deferred to Wave 12 behind a Tier-0 call/OSR-hit counter so short runs never pay unamortized GreedyRA compile time.
3. **`keccak256` (`$keccak_f1600`, 1,840 B, 0 calls) & `viu.wasm` (6 OSR sites)**: Only `func=1745` (`473 B, 1 call`) is `<= 768 B`; the remaining accepted sites are 972–1,454 B. Double-compiling them in background GreedyRA caused severe `viu`/`keccak256` regressions.
4. **`fe25519_arith` (`$fe_mul`, 4,509 B, 0 loops) & `swap_pool_non_dtvm_O2` (`func[6]`, 266 B, 0 loops)**: Loop-free helpers cannot trigger loop OSR; on short runs `lazy-G-MT` stays faster end-to-end on `fe25519_arith` (`5.6 ms` vs `23.2 ms` `multipass-G`).
5. **`chacha20_stream`**: `$chacha20_block` has zero memory accesses inside its loop and already qualifies for `initialGreedyLoopCarried`.

## Design References

- Daniele Cono D'Elia and Camil Demetrescu, "On-Stack Replacement, Distilled", PLDI 2018
- HotSpot C1/C2 tiered compilation (Paleczny et al., JVM '01)
- V8 Maglev + TurboFan background tier-up

## Changes

- **`src/compiler/compiler.cpp`**:
  - `LazyJITCompiler::dispatchCompileTask`: guard `!ThreadPool || !CompileStatuses || FuncIdx >= NumInternalFunctions`, switch check-then-store to atomic `compare_exchange_strong(None -> Pending, acq_rel)`, and capture `this` explicitly.
  - `LazyJITCompiler::compileLoopOSR`: raise `MaxOSRLiveBBs` from `48` to `96` (keeping `MaxOSRLiveStmts = 800`); keep OSR-compiled loops on their GreedyRA continuation without immediate full-function background promotion.
- **`src/tests/lazy_jit_greedy_ondemand_tests.cpp`**:
  - Added `LazyJitGreedyOndemand.LoopOSRCompilesCompactBrTableFSMWithoutDuplicateBGCompile` with an inline module testing: interpreter/multipass/lazy-OSR parity for callful, call-free, and 28-case `br_table` FSM (`>48 && <=96` live BBs, `<800` live stmts) loops, plus verifying `getBackgroundPublishCount() == 3u` (zero duplicate BG GreedyRA compilation).

## Rejected / Deferred Ablations (`taskset -c 0`, vs `/tmp/dtvm-w11-base/dtvm` at `f0a78eb`)

| Variant | Policy | Key Result / Disposition |
|---|---|---|
| `VAR_A` (`exp=0, pm=1`) | Unconditional BG promote on 1st OSR compile | `blake3_30k` tot `66.18 -> 25.21 ms`, **but** `viu` regressed `+19.33%` (BG `7.10 -> 30.26 ms`) and `keccak256_40k` BG rose `1.81 -> 15.87 ms`; **rejected** |
| `exp=1` (`pm=0..5`) | Route `ExportedLoop` to Tier-0+OSR | Regressed `chacha_40k` (`7.5 -> 9.9–11.6 ms`), `u256_50k` (`19.2 -> 25.1 ms`), `lz4_2500` (`33.8 -> 36.6–44.3 ms`); **rejected** |
| `exp=0, pm=2` | Cap 96 + promote `CodeSize <= 768` | Double-compiled call-free `u256_50k` (BG `6.04 ms`) and `viu` (BG `9.74 ms`); **rejected** |
| `exp=0, pm=4` | Cap 96 + `NumGuestCalls >= 1 && CodeSize <= 768` | `blake3_30k` `-40.71%`, `json_15k` `-32.00%`, **but** `viu` regressed `+9.30%` (BG `3.17 -> 6.10 ms`) from `func=1745` (`calls=1`); **rejected** |
| `calls >= 2` | Cap 96 + `NumGuestCalls >= 2 && CodeSize <= 768` | `blake3_30k` `-37.69%` (`57.63 -> 35.91 ms`), `json_15k` `-30.42%`, `viu` BG flat (`7.02 -> 7.18 ms`), **but** regressed single-core short runs `blake3_compress` 3k (`+20.05%`, BG `0.57 -> 7.53 ms`) and `lz4_roundtrip` 250 (`+20.89%`, BG `1.56 -> 8.19 ms`); **deferred to Wave 12** behind a Tier-0 call/OSR-hit counter |
| **Final (Option 2)** | Cap 96 + `dispatchCompileTask` atomic CAS only | Keeps `json_15k` **`-30.95%`**, eliminates all `blake3_3k`/`lz4_roundtrip`/`viu` BG promotion regressions |

## Final Focused 11r ABBA (`lazy-G-MT`, `taskset -c 0`, `cand/base - 1`, all `match=True`)

| Case | Base (ms) | Cand (ms) | Delta % | 95% CI |
|---|---:|---:|---:|---|
| `json_15k` | 123.379 | 85.199 | **-30.95%** | `[-31.63%, -29.78%]` |
| `json_scanner` (1.5k) | 24.010 | 23.748 | -1.09% | `[-14.66%, +1.99%]` |
| `blake3_compress` (3k) | 19.244 | 19.891 | +3.36% | `[+2.75%, +4.36%]` |
| `lz4_roundtrip` (250) | 24.292 | 24.952 | +2.71% | `[-5.88%, +6.18%]` |
| `viu` | 66.433 | 67.832 | +2.11% | `[+1.80%, +3.03%]` |
| `echo` (0 OSR) | 14.867 | 15.353 | +3.27% | `[+2.07%, +4.78%]` |
| `figlet` (0 OSR) | 15.987 | 16.529 | +3.39% | `[+2.31%, +4.74%]` |

The uniform `+2.1%`–`+3.4%` (`~+0.5 ms`) offset matches untouched `echo`/`figlet` (0 OSR sites), reflecting the binary/layout difference vs `/tmp/dtvm-w11-base/dtvm` (`SPEC_TEST=OFF`). Zero short-run `blake3_compress` / `lz4_roundtrip` / `viu` promotion penalty remains.

## Verification

- **Release** (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`): `lazyJitGreedyOndemandTests` 39/39 (277 ms). *(Earlier superset verified `wasmOptDiffTests` 19/19, `specUnitTests -m 2` 69/69, `specUnitTests -m 2 --enable-multipass-lazy -c multipass` 35/35, dWasm Debug `CPU_EXCEPTION=OFF` 244/244, `CPU_EXCEPTION=ON` 428/428.)*
- **Release+ASan+LSan** (`ASAN_OPTIONS=detect_leaks=1`): `lazyJitGreedyOndemandTests` 39/39 (1,590 ms; 0 leaks, 0 ASan errors).
- **Format**: `./tools/format.sh check && git diff --check upstream/main..HEAD` exit 0.
