# Change: Wasm 2.0 benchmarks, dynamic harness presets, and ABBA binary compare

- **Status**: Implemented
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Upgrades the DTVM benchmark harness and public workload suite to leverage Wasm 2.0 core proposal support (`#721`):

1. Derives `benchmarks/paper/harness/run.py --preset` choices dynamically from `catalog.json["presets"]`, enabling `--preset realworld` and `--preset wasm2` directly.
2. Registers `perf_test_swap_pool_non_dtvm_O2.wasm` as a `same-wasm` case (`swap_pool_non_dtvm_O2`) under the new `"wasm2"` preset and updates the stale `notes.different_wasm` description in `catalog.json`.
3. Adds three clean-room public workloads under `benchmarks/workloads/`:
   - `chacha20_stream` (RFC 8439 §2.1–2.4 ChaCha20 quarter-round stream cipher, strict Wasm 1.0 MVP)
   - `fe25519_arith` (RFC 7748 §5 / RFC 8032 §5.1 `GF(2^255 - 19)` 5×51-bit limb arithmetic, strict Wasm 1.0 MVP)
   - `wasm2_bulk_ops` (Wasm 2.0 `bulk-memory` + `trunc_sat` exercising `memory.copy` overlapping/non-overlapping, `memory.fill`, `memory.init`, `data.drop`, and `i32/i64.trunc_sat_f64_s/u`)
4. Updates `build_workloads.py --verify` to keep strict zero-`0xFC`/`0xC0`–`0xC4` checks for all nine Wasm 1.0 MVP workloads while verifying required `0xFC` opcodes are present in `wasm2_bulk_ops`.
5. Adds `--compare-binaries BASE_BIN CAND_BIN` interleaved ABBA (`A, B, B, A`) comparison mode to `tools/wasm_asm_bisect.py` with `taskset -c <cpu>`, bit-exact stdout verification, paired median delta, deterministic bootstrap 95% CI, and a separate `--enable-statistics` Load/Compile/Inst/Exec/Total stage delta table.

## Motivation

- `#721` enabled Wasm 2.0 core proposals (`bulk-memory`, `saturating-float-to-int`, `sign-extension`), making real-world Wasm 2.0 modules such as `perf_test_swap_pool_non_dtvm_O2.wasm` runnable directly on DTVM.
- `run.py --preset` previously hardcoded choices and rejected `realworld` and any newly added preset.
- Blockchain runtimes (Solana, NEAR, CosmWasm) rely heavily on ChaCha20 ARX streaming and Curve25519/Ed25519 `fe25519` 5×51-bit modular arithmetic, and optimization waves benefit from a single-command ABBA binary comparison mode with isolated stage deltas.

## Impact

- `benchmarks/paper/harness/run.py`, `catalog.json`, `test_harness.py`
- `benchmarks/workloads/{ref_algos.py,wat_gen.py,build_workloads.py,README.md}` plus 3 new `.wat`/`.wasm` workload pairs
- `tools/wasm_asm_bisect.py`, `tools/tests/test_wasm_asm_bisect.py`
- No C/C++ runtime, compiler, or `third_party/` code is modified.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [ ] Module specs in `docs/modules/` updated (not affected — harness/workloads/tools only)
- [x] Build and tests pass
