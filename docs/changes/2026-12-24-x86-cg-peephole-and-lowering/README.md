# Change: x86-64 CgIR Peephole Optimizations and Implicit Zero-Extension Elimination

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Three targeted, semantics-preserving x86-64 CgIR optimizations in `X86CgLowering` and `X86CgPeephole`, each independently ablated in 11-round `taskset -c 0` ABBA benchmarks (including same-binary env-var ablations to eliminate binary-layout bias) and refined to keep only verified wins:

1. **Implicit 32-bit zero-extension elimination (`X86CgLowering::lowerUExtExpr`)**: widen the `i32 -> i64` `SUBREG_TO_REG` fast path with an explicit allowlist `isZeroExtending32BitDef(unsigned Opc)` of 32-bit GPR-defining x86-64 instructions that implicitly zero bits `[63:32]` (Intel SDM Vol. 1 §3.4.1.1; inspired by LLVM `X86TargetLowering`). Strictly excludes `COPY`, `PHI`, `EXTRACT_SUBREG`, `SUBREG_TO_REG`, `IMPLICIT_DEF`, `MOV32rr`, and all 8/16-bit writes, and checks `GR32RegClass.hasSubClassEq` plus single-def virtual register with no subreg on operand 0.
2. **Macro-fusible redundant `TEST rr` / `CMP ri8 $0` elimination (`X86CgPeephole::optimizeRedundantTestAfterALU`)**: inspired by LLVM `X86InstrInfo::optimizeCompareInstr` and Cranelift `simplify_cmp_zero`. After 32/64-bit `ADD`/`SUB`/`AND` (`rr`/`ri`/`ri8`/`rm`) defining virtual reg `R`, erase a following `TEST rr R, R` or `CMP ri8 R, 0` (across pure non-flag-clobbering virtual `COPY`s, tracking equivalent registers safely across local reassignments) when the sole `EFLAGS` consumer before the next `EFLAGS` def/clobber or BB exit is `JCC_1`, `SETCCr`, or `CMOV*` with condition strictly in `{COND_E, COND_NE, COND_S, COND_NS}` (never `COND_L/G/LE/GE`, `CF`, `OF`, or `PF` conditions), and no successor marks `EFLAGS` live-in. Clears `isDead` on the ALU instruction's implicit `EFLAGS` def. **Intentionally excludes `OR`/`XOR`** (non-macro-fusible on Intel Sandy Bridge+ per Intel Optimization Reference Manual V2; see Ablation below).
3. **Integer scalar load folding (`X86CgPeephole::foldScalarLoad`)**: extend FP `MOVSDrm`/`MOVSSrm` folding to integer `MOV32rm`/`MOV64rm` -> `ADD/SUB/AND/OR/XOR/CMP` `*rm` forms across at most 4 pure virtual `COPY`s (zero memory/call/branch/trapping ops crossed, no address reg clobber, preserving Guarded-mode SIGSEGV trap order). Strictly RHS-only (zero extra `COPY`s; `PendingTiedDst` extra-`COPY` rewriting regressed `keccak256` in 11r ABBA, and single-def operand-1 tying is unreachable for 2-address tied CgIR instructions; see Ablation below). Chains with `optimizeCmp` and `optimizeRedundantTestAfterALU` on folded `*rm` instructions.

## Motivation

- `i64.extend_i32_u` (and EVM/dWasm/MIR `OP_uext`) emitted redundant `MOV32rr` after already zero-extending 32-bit ALU/shift/load/extension definitions (30 sites in `fe25519_arith`).
- `i32/i64` zero/sign tests following `ADD`/`SUB`/`AND` emitted redundant `TEST rr` / `CMP ri8 $0` instructions (149–152 sites in `bicg`/`atax`/`gemver`, 19 in `swap_pool_non_dtvm_O2`, 2 in `coremark_mix`'s inner CRC16 loop).
- Integer `MOV32rm`/`MOV64rm` operands fed directly into `ADD/SUB/AND/OR/XOR/CMP` without folding into x86 memory-operand `*rm` forms (35 sites in `bicg`/`atax`/`gemver`, 8 in `swap_pool_non_dtvm_O2`, 2 each in `blake3_compress`, `chacha20_stream`, `keccak256`, `u256_mulmod`, 1 each in `sha256` and `coremark_mix`).

## Impact

- `src/compiler/target/x86/x86lowering.cpp`: add `isZeroExtending32BitDef` and tighten `lowerUExtExpr` `MVT::i32 -> MVT::i64` checks.
- `src/compiler/target/x86/x86_cg_peephole.{h,cpp}`: add `optimizeRedundantTestAfterALU` (`ADD`/`SUB`/`AND` only), extend `foldScalarLoad` to integer `MOV32rm`/`MOV64rm` -> `*rm`, and chain `optimizeCmp` / `optimizeRedundantTestAfterALU` without swallowing `SUB*` (`isCompare()`).
- `src/tests/x86_cg_lowering_tests.cpp`: add comprehensive positive and negative unit tests (all created `MBasicBlock`s appended to `MFunction` for LSan cleanliness), including dirty upper-32-bit `i64 -> i32.wrap -> i64.extend_i32_u`, `EXTRACT_SUBREG`/`COPY`/`PHI`/`IMPLICIT_DEF`, `OR`/`XOR`/`LEA`/`MOV`/unsafe CC/multi-consumer rejections, `ADD/SUB/AND/OR/XOR/CMP` `*rm` RHS + commute + `COPY` placement before `RET64`, and trap-order guards.
- Module specs in `docs/modules/` are unchanged (internal x86-64 lowering/peephole optimizations preserving Wasm/EVM/dMIR contracts).

## Ablation & Rewrite Counts (`mp-G` static rewrites, 11r `taskset -c 0` ABBA)

A shared-vs-local baseline check confirmed a ~0.5–0.6 ms process-startup/teardown offset vs `/tmp/dtvm-w12-base/dtvm` (identical `Load:` and `Exec:` within noise). Sub-opt variants were therefore ablated using **same-binary env-var toggles** (zero binary-layout bias) with `--num-extra-executions` (`4` on `<5 ms` workloads, `2` on `json_scanner`, `0` on `>=50 ms` workloads) and verified against both `base-local` and `/tmp/dtvm-w12-base/dtvm`.

### Rewrite counts (`mp-G`)

| Workload | Opt 1 (`zext_elim`) | Opt 2 (`add/sub/and/or/xor` -> `jcc/setcc/cmov`) | Opt 3 (`rhs/lhs/pend/cmp`) |
|---|---:|---|---|
| `blake3_compress` | 0 | 0 | `2/0/0/0` |
| `chacha20_stream` | 0 | 0 | `2/0/0/0` |
| `sha256` | 0 | 0 | `1/0/0/0` |
| `keccak256` | 2 | 0 | `2/0/50/0` |
| `u256_mulmod` | 0 | `and=1` (`jcc=1`) | `0/0/0/2` |
| `fe25519_arith` | **30** | 0 | 0 |
| `json_scanner` | 0 | **`or=4`** (`jcc=4`) | 0 |
| `lz4_roundtrip` | 0 | `and=1` (`jcc=1`) | 0 |
| `coremark_mix` | 0 | **`and=2`** (`jcc=2`) | `0/0/0/1` |
| `swap_pool_non_dtvm_O2` | 0 | **`and=19`** (`jcc=18, cmov=1`) | `1/0/1/7` |
| `bicg` | 3 | `sub=5, and=147, or=1, xor=2` (`113/34/8`) | `7/0/1/27` |
| `atax` | 0 | `sub=3, and=146, or=1, xor=2` (`110/34/8`) | `7/0/1/27` |
| `gemver` | 0 | `sub=3, and=146, or=1, xor=2` (`110/34/8`) | `7/0/1/27` |

### Kept vs Dropped Sub-Opt Decisions

- **Sub-opt 1 (`isZeroExtending32BitDef`) — KEPT**: eliminates 30 redundant `MOV32rr` in `fe25519_arith` (same-bin `mp-F` Exec **`-7.37% [-15.53, -1.19]%*`**, `mp-G-soft` `-3.38%`), 2 in `keccak256`, 3 in `bicg`.
- **Sub-opt 2 (`ADD`/`SUB`/`AND` only) — KEPT; `OR`/`XOR` DROPPED**:
  - Including `OR`/`XOR` (`opt2-all`) reproducibly regressed `json_scanner` (where `or=4` was the sole trigger): `+7.00% [+3.68, +9.86]%*` `mp-G` / `+3.61% [+1.93, +5.92]%*` `mp-F` vs shared base; `+4.63% [+1.26, +8.15]%*` `mp-G` / `+4.30% [+3.42, +6.42]%*` `mp-F` vs `base-local`; **`+9.14% [+6.01, +13.67]%*`** `mp-G` / `+4.81% [-0.16, +8.92]%` `mp-F` same-bin.
  - Excluding `OR`/`XOR` (`opt2-no-orxor`) completely eliminated the regression (`json_scanner` same-bin: `-0.69%` `mp-G`, `-0.68%` `mp-G-soft`, `-0.90%` `mp-F`) while retaining `coremark_mix` (`-4.67%` `mp-G`, `-5.65%` `mp-F` same-bin; `-1.69%* / -2.28%* / -4.69%*` vs `base-local`) and `swap_pool_non_dtvm_O2` (`-1.30% / -1.29% / -1.86%` same-bin).
- **Sub-opt 3 (RHS + single-def/single-use commutable `ADD/AND/OR/XOR`, `SUB`/`CMP` RHS-only) — KEPT; `PendingTiedDst` DROPPED**:
  - `opt3-rhs-only` improved `blake3_compress` (`-2.34%` `mp-G`, `-2.43%` `mp-G-soft`), `keccak256` (`-1.38%`, `-0.26%`, `-1.99%`), `chacha20_stream` (`-1.23%`, `+0.00%`, `-0.65%`), and `sha256 mp-G-soft` (`-1.91% [-2.61, -0.03]%*`).
  - Adding `PendingTiedDst` (`opt3-full`) triggered 50 extra `MOV64rr + XOR64rm` rewrites on `keccak256`'s live-`$d0` stores (trading `MOV64rm` for `MOV64rr` instead of saving an instruction), turning `keccak256` from `-1.38% / -0.26% / -1.99%` to `+0.58% / -0.75% / +0.62%`. Dropped cleanly.

### Final Combined 11r ABBA (`final-vs-local`, 39/39 exact output match, 0 significant regressions)

Notable `Exec%` deltas (`cand/base - 1`, 95% bootstrap CI):
- `blake3_compress mp-G-soft`: **`-4.40% [-7.76, -3.01]%*`** (`1.818 -> 1.738 ms`)
- `chacha20_stream mp-G-soft`: **`-3.01% [-6.86, -1.24]%*`** (`0.732 -> 0.710 ms`), `mp-G`: `-1.64%`
- `sha256 mp-G`: **`-2.43% [-4.69, -1.79]%*`** (`2.754 -> 2.687 ms`)
- `coremark_mix`: `-1.50%` `mp-G`, `-1.45%` `mp-G-soft`, `-6.61%` `mp-F` (`-5.63%` wall / `-2.74%` exec vs shared base)
- `swap_pool_non_dtvm_O2`: `-1.01%` `mp-G`, `-1.07%` `mp-G-soft`, `-2.94%` `mp-F`
- `lz4_roundtrip mp-G`: `-3.11% [-4.48, +0.05]%`
- `u256_mulmod mp-G-soft`: `-2.60% [-5.59, +0.46]%`
- `json_scanner`: `-0.23%` `mp-G`, `-1.08%` `mp-G-soft`, `-0.10%` `mp-F` (regression eliminated)
- `bicg mp-G-soft`: `-4.65%` (`-4.92% [-9.64, -0.34]%` vs shared base)
- `gemver`: `-1.74%` `mp-G`, `-0.76%` `mp-G-soft`, `-1.06%` `mp-F`

## Verification

- **Release (`DWASM=OFF`)**: `mirPeepholeTests` **152/152** (3,151 ms), `mirOptDiffTests` **5/5** (380 ms; 36 CLIR-style CFGs / 432 execs + `CgVerifier`), `wasmOptDiffTests` **19/19** (2,910 ms; 220 seeded programs / 2,200 execs / 10 engines / 0 mismatches).
- **Release `specUnitTests`** (`tests/wast/spec.patch` temporarily applied and reverted cleanly): **143/143** across all 6 modes (`interpreter` 1,236 ms, `singlepass` 362 ms, `multipass` GreedyRA guarded 1,811 ms, GreedyRA softmem 1,867 ms, FastRA guarded 1,595 ms, FastRA softmem 1,598 ms).
- **Release EVM** (`SINGLEPASS=OFF, EVM=ON`, 203 missing `.evm.hex` fixtures generated with `tools/easm2bytecode.py` and removed afterward): `evmInterpTests` **282/282** (827 ms), `evmDifferentialTests` **79/79** (13,563 ms), `evmCacheTests` **PASS**, `evmJitFrontendTests` **PASS**, `evmRangeAnalyzerTests` **PASS**, `EVMStateTransactionRulesTest` **7/7** (`EVMStateTest` uninstantiated because external state-test JSON fixtures are not mounted).
- **Release+ASan+LSan** (`-DZEN_ENABLE_ASAN=ON`, `ASAN_OPTIONS=detect_leaks=1:halt_on_error=1`, 0 leaks / 0 ASan errors): `mirPeepholeTests` **152/152** (27,502 ms), `mirOptDiffTests` **5/5** (1,714 ms), `wasmOptDiffTests` **19/19** (18,361 ms).
- **Debug `DWASM=OFF`**: `mirPeepholeTests` **152/152** (23,752 ms; caught and fixed 3 duplicate `MF.appendCgBasicBlock(TestBB)` calls before `Lowering.setInsertBlock(TestBB)` in the new `UExt32To64*` unit tests — Release and Release+ASan ran prior to that test-only cleanup since `~CgFunction()`'s destructor loop is `#if !defined(NDEBUG)`).
- **Debug `DWASM=ON` (`CPU_EXCEPTION=ON`)**: `ctest -R '^dwasm\.'` **428/428** (30.12 s); `.ci/check_dwasm.py ON`: `Verified 428 dWasm tests against source, CTest commands and JUnit`.
- **Note**: `src/compiler/target/x86/x86_cg_peephole.cpp` subsequently dropped the unreachable single-def operand-1 commute branch (0 hits across all 13 benchmarked workloads; verified byte-identical intent and re-tested across all gates above).

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected) — none required (internal lowering/peephole optimization preserving contracts)
- [x] Build and tests pass
