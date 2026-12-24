# Change: Singlepass x64 ALU Register Reuse, u32 i64 Constant Compaction, and Out-of-Line br_table

- **Status**: Verified
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

Reduce redundant `RAX` bouncing, oversized 10-byte `movabs` loads for unsigned-32-bit `i64` constants, and inline jump-table data in x64 Singlepass code generation (`src/singlepass/x64/codegen.h`) while preserving single-pass compilation speed and `VmState` register ownership invariants (cf. V8 Liftoff `RegisterReuse` and Wasmtime Winch value-stack destination targeting).

## Motivation

Baseline x64 Singlepass disassembly captured via `gdb` `mprotect(PROT_READ|PROT_EXEC)` across `benchmarks/workloads/` showed:
- Repeated 3-instruction `mov eax, imm; add eax, reg; mov reg, eax` sequences (23× in `blake3_compress`, 12× in `chacha20_stream`, 9× in `json_scanner`, 9× in `lz4_roundtrip`).
- 125× 10-byte `movabs rXX, 0xffffffff` loads in `fe25519_arith` where 5–6 byte zero-extending `mov r32, imm32` suffices.
- Small `br_table` paths emitting a redundant `cmp idx, 0; je target0` after `jae default`, and large `br_table` jump tables embedded inline (with a redundant default slot) inside hot loop bodies such as `json_scanner`.

## Impact

- `src/singlepass/x64/codegen.h`:
  - `handleBinaryOpImpl`: reuse popped temp-register `LHS` in place; commute `BO_ADD`/`BO_MUL`/`BO_AND`/`BO_OR`/`BO_XOR` into a popped temp-register `RHS`; otherwise load `LHS` directly into `Ret.getReg()` when it does not alias `RHS` (falling back to `ScopedTempReg0` for `Ret.isMem()` or non-commutative `RHS == Ret` collisions).
  - `handleShiftOpImpl`: materialize non-immediate shift count into `RCX`/`CL` before selecting/writing the destination register (since `RCX` is never a temp register), reuse popped temp-register `LHS` in place, or load `LHS` directly into `Ret.getReg()`.
  - `handleBitCountOpImpl`: reuse popped temp-register `Op` in place (resolving the existing `TODO: avoid redundant mov`).
  - `handleLoadAdd`: reuse popped temp-register `LHS` in place, or load `LHS` directly into `Result.getReg()` when it does not alias `Base`.
  - `handleConstImpl<WASMType::I64>`: emit zero-extending `mov r32, imm32` (5–6 B) instead of `movabs r64, imm64` (10 B) when `static_cast<uint64_t>(Val) <= UINT32_MAX`.
  - `handleBranchTableImpl` & `finalizeFunction`: jump unconditionally to `LabelIdxs[0]` after checking `1..Bound-1` for `Bound` in `[1, 4]`, omit the redundant default slot `LabelIdxs[Bound]`, and defer jump-table emission to `JumpTables` in `finalizeFunction()` alongside `Literals`.
- Read-only audit findings (intentionally left untouched):
  - `RBX` is read directly as the gas register on traps in `src/common/traphandler.cpp:74` and `src/runtime/runtime.cpp:925,1064`, so reclaiming `RBX` as a temp register or skipping `loadGasVal()`/`saveGasVal()` without changing trap recovery would corrupt `Instance::Gas` on trap.
  - `handleGetLocal`/`handleSetLocal` live in `src/singlepass/common/codegen.h` (outside track scope) and already emit single `mov reg, [rbp-off]` / `mov [rbp-off], reg` instructions on x64.
  - `handleIntExtendImpl<I64, I32, false>` retains `mov r32, r32` for safety against callers returning dirty upper 32 bits.
- `tests/wast/spec_extra/singlepass_x64_alu_opt.wast`: dWasm-compatible regression suite covering commutative/non-commutative ALU reuse, `i64` u32 constant boundaries, shift/rotate early-`CL` ordering, bit-counts, deep spilled eval stacks (`> 6` live GPR temps), pooled/spilled float literals, `handleLoadAdd` in loops, and `br_table` bounds `1/2/4/5`.

## Disassembly Before → After (`mprotect` `PROT_READ|PROT_EXEC` dump)

| Workload | Bytes | Insns | `mov reg, ax` | `alu_ax_3insn` | `movabs u32` |
|---|---|---|---|---|---|
| `chacha20_stream` | 2005 → 1968 (-1.8%) | 572 → 548 | 12 → 0 | 12 → 0 | 0 → 0 |
| `fe25519_arith` | 15035 → 14457 (-3.8%) | 2896 → 2769 | 1 → 0 | 1 → 0 | 125 → 0 |
| `blake3_compress` | 1773 → 1691 (-4.6%) | 445 → 399 | 23 → 0 | 23 → 0 | 0 → 0 |
| `lz4_roundtrip` | 2242 → 2215 (-1.2%) | 591 → 575 | 13 → 5 | 9 → 1 | 0 → 0 |
| `json_scanner` | 2267 → 2223 (-1.9%) | 572 → 541 | 10 → 1 | 9 → 0 | 0 → 0 |
| `swap_pool_non_dtvm_O2` | 15041 → 14969 (-0.5%) | 3793 → 3832* | 34 → 32 | 5 → 5 | 4 → 0 |

*\*Objdump decodes deferred jump-table bytes differently as trailing instructions.*

All remaining `alu_ax_3insn` occurrences (1 in `lz4_roundtrip`, 5 in `swap_pool_non_dtvm_O2`) are non-commutative `BO_SUB` with non-temp `LHS` and temp-register `RHS`, where the `RHS == Ret` conflict guard preserves correctness.

## Benchmarks (`taskset -c 0` ABBA vs `f0a78eb`, `--enable-statistics`, all `match=True`)

- **Note on process startup offset**: Initial wall-clock-only 11r runs showed a constant ~`+0.4–0.6 ms` startup offset across even `echo` (`JIT` `1.893 → 1.880 ms`, `Exec` `0.069 → 0.069 ms`), masking exec gains on 12–16 ms runs. Paired `--enable-statistics` ABBA separates `Execution` and `JIT Compilation`:
- **`sp-guard` (7r)**: `blake3_compress` exec `4.431 → 3.847 ms (-13.18% [-18.54, -11.39])`; `blake3_10x` `44.235 → 38.283 ms (-13.46% [-13.69, -12.57], wall -9.93%)`; `u256_mulmod` `3.163 → 2.857 ms (-9.67% [-12.05, -8.55])`; `json_scanner` `12.393 → 11.834 ms (-4.51% [-5.92, -4.39])`; `json_10x` `123.917 → 117.607 ms (-5.09% [-6.40, -3.64], wall -4.45%)`; `viu` `26.279 → 25.308 ms (-3.69%)`; `chacha20_10x` `32.983 → 32.688 ms (-0.89%)`; `lz4_roundtrip` `8.576 → 8.513 ms (-0.73%)`; `swap_pool_O2` `66.869 → 66.425 ms (-0.66%)`; `fe25519_10x` `13.949 → 14.050 ms (+0.72%)`; `sha256` `5.863 → 6.163 ms (+5.12% [-6.98, +73.59], noisy)`; `keccak256` `7.883 → 7.877 ms (-0.08%)`; `echo` `0.069 → 0.069 ms (0.00%, jit -0.7%)`; `figlet` `1.246 → 1.231 ms (-1.20%, jit -0.1%)`.
- **`sp-soft` (7r)**: `u256_mulmod` `4.768 → 4.199 ms (-11.93% [-13.30, -11.20])`; `fe25519_10x` `14.537 → 14.129 ms (-2.81% [-4.13, -0.36])`; `blake3_10x` `58.447 → 57.450 ms (-1.71% [-3.36, -0.40])`; `chacha20_10x` `34.386 → 33.859 ms (-1.53% [-2.21, -0.58])`; `lz4_roundtrip` `9.627 → 9.569 ms (-0.60%)`; `keccak256` `7.847 → 7.834 ms (-0.17%)`; `swap_pool_O2` `70.824 → 71.245 ms (+0.59%)`; `sha256` `6.558 → 6.658 ms (+1.52% [+0.64, +3.56])`; `json_10x` `133.514 → 139.045 ms (+4.14% [+3.75, +4.55])`.
  - **Root cause of `sp-soft` `json_10x` `+4.14%`**: Live disassembly confirmed removing instructions shifted the hot `br_table` `jae` from `0x7fff77800100` (`[0x100, 0x106)`) to `0x7fff778000fd` (`[0x0fd, 0x103)`), crossing the 32-byte JCC-erratum boundary on Intel Xeon @ 2.30 GHz (whereas `sp-guard` stayed inside `[0x0c0, 0x0df)` and improved `-5.09%`).
- **`lazy-G-MT`**: `atax`/`bicg`/`mvt`/`figlet`/`viu`/`fib_iter_dev`/`swap_pool_O2` essentially flat (`-0.86%` to `+1.28%` exec); `echo` `-6.35%`; `json_scanner` `+3.74% [+0.91, +7.07]` (same Tier-0 shift); one `u256_mulmod` 60s timeout occurred during the first `taskset -c 0` ABBA run but did not reproduce in standalone checks (both `base` and `cand` passed immediately with and without `taskset -c 0`) or in the 11r stats run (`tot 7.026 → 6.910 ms`, `-1.65%`).

## Verification

- Release (`MULTIPASS+SINGLEPASS+WASI+SPEC_TEST`): `spec_extra/singlepass_x64_alu_opt` PASS across `interpreter`, `singlepass` (Guarded & SoftMemCheck), and `multipass`; `wasmOptDiffTests` 19/19 (2,200 execs); `lazyJitGreedyOndemandTests` 38/38; full `specUnitTests` 141/144 identically across modes 0/1/2 (only the 3 unpatched reference submodule cases `core/elem`, `core/imports`, `core/linking`).
- Release+ASan (`ASAN_OPTIONS=detect_leaks=1`): `wasmOptDiffTests` 19/19 (16,133 ms; 220 progs / 2,200 execs); `lazyJitGreedyOndemandTests` 38/38 (1,783 ms) — 0 leaks, 0 ASan errors.
- dWasm Debug `CPU_EXCEPTION=OFF`: `ctest -R '^dwasm\.'` 244/244 (27.94 s, `check_dwasm.py` verified 244); `spec_extra/singlepass_x64_alu_opt` PASS across 4 modes.
- dWasm Debug `CPU_EXCEPTION=ON`: `ctest -R '^dwasm\.'` 428/428 (56.27 s, `check_dwasm.py` verified 428); `spec_extra/singlepass_x64_alu_opt` PASS across 4 modes.
- Format: `./tools/format.sh check && git diff --check upstream/main..HEAD` exit 0.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected) — none required (internal x64 codegen optimization preserving contracts)
- [x] Build and tests pass
