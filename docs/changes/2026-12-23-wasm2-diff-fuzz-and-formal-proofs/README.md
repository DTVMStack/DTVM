# Change: Wasm 2.0 Differential Tests, Fuzzer Mode, and Formal Proofs

- **Status**: Verified
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Adds comprehensive WebAssembly 2.0 (`0xFC` non-trapping float-to-int, bulk memory/table operations, passive/declarative segments, `DataCount`, and `WasmFeatures` gating) verification across three layers:

1. Multi-engine differential GTest suites in [`src/tests/wasm_opt_diff_tests.cpp`](../../../src/tests/wasm_opt_diff_tests.cpp) (covering Interpreter, Singlepass, and Multipass Eager/Lazy × Guarded/SoftMemCheck, plus default dWasm rejection).
2. A `--wasm2` structured generator, minimization path, and `wasm-validate`-checked `unittest` suite in [`tests/fuzz/wasm_diff_fuzz.py`](../../../tests/fuzz/wasm_diff_fuzz.py) (default Wasm 1.0 mode unchanged).
3. Pure-Python formal bit-vector / state-machine / path-containment proofs in [`tests/formal/verify_compiler_proofs.py`](../../../tests/formal/verify_compiler_proofs.py) covering static `MinMemBytes` bounds-check elimination and `LEA64r`/`CMP64ri32` lowering, bulk-memory semantics, and WASI SSP `strncmp` sibling-directory containment.

## Motivation

Wave 9 landed `#721` (`WasmFeatures` gating and Wasm 2.0 `0xFC` core proposals) and `#722` (WASI Preview 1 sandbox hardening, which also flagged the `validate_path` raw `strncmp` issue in `sandboxed-system-primitives/src/posix.c:1614-1637`). Wave 10 adds static `MinMemBytes` software bounds-check elimination and compact x86-64 `LEA64r`/`CMP64ri32` lowering. Dedicated differential tests, Wasm 2.0 differential fuzzing, and executable formal proofs catch semantic divergence, trap-code remapping issues (PR #719), wraparound bugs, and boundary regressions early across all build configurations.

## Impact

- Affected module: `tests` only (`src/tests/wasm_opt_diff_tests.cpp`, `tests/fuzz/wasm_diff_fuzz.py`, `tests/formal/verify_compiler_proofs.py`).
- Zero production `src/` or `third_party/` changes.
- See [`docs/modules/tests/spec.md`](../../modules/tests/spec.md) and [`docs/modules/action/spec.md`](../../modules/action/spec.md) for test and loader contracts.

## Verification

- `python3 tests/formal/verify_compiler_proofs.py`: **30/30 PASS** (`2,820,720` checks; `--unittest`: 2/2 OK in `3.783s`).
  - `minmem.static_elim_soundness` (1,028), `minmem.lea_cmp64ri32_bounds` (134), `bulk_memory.copy_overlap_and_len0` (7,461), `bulk_memory.drop_and_post_drop` (2,596), `bulk_memory.u32_wraparound_bounds` (407), `wasi_ssp.path_containment` (67; caught 17 raw `strncmp` sibling-dir escapes).
- `python3 -m unittest tests/fuzz/wasm_diff_fuzz.py`: **10/10 OK** in `1.295s` (20 Wasm 2.0 seeds + 6 slices pass `wasm-validate`).
- Live `python3 tests/fuzz/wasm_diff_fuzz.py --wasm2 --rounds 20 --dtvm /tmp/dtvm-w10-base/dtvm` (`a9d342e`): **PASS (wasm2)** — 20 rounds (100 executions) across `interp`, `singlepass`, `multipass`, `lazy`, `lazy-priv` with 0 mismatches.
- Release `wasmOptDiffTests`: **19/19 PASS** (`2,858 ms`; 220 programs / 2,200 execs across 10 engines, 0 mismatches).
- `SINGLEPASS_JIT=OFF` Release `wasmOptDiffTests`: **19/19 PASS** (`2,756 ms`; 220 programs / 1,760 execs across 8 engines, 0 mismatches).
- Debug+ASan `wasmOptDiffTests` (`ASAN_OPTIONS=detect_leaks=0`, `MemPool` assertions enabled): **19/19 PASS** (`73,363 ms`; 220 programs / 2,200 execs across 10 engines, 0 ASan errors, 0 `MemPool` leaks).
- dWasm Debug `CPU_EXCEPTION=OFF` `wasmOptDiffTests`: **17/17 PASS** (`24,978 ms`; 220 programs / 1,540 execs across 7 engines, 0 mismatches; `DWasmRejectsWasm2Proposals` PASS).
- dWasm Debug `CPU_EXCEPTION=ON` `wasmOptDiffTests`: **17/17 PASS** (`35,849 ms`; 220 programs / 2,200 execs across 10 engines, 0 mismatches; `DWasmRejectsWasm2Proposals` PASS).
- No bugs discovered in `#721`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (if affected) — N/A (test infrastructure additions only)
- [x] Build and tests pass
