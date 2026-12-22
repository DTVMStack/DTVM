# Public Benchmark Expansion (PolyBench, dWasm Gas, DTVM vs Wasmtime)

- **Status**: Completed
- **Tier**: Light (benchmark harness & suite expansion; no `src/` changes)
- **Date**: 2026-12-22
- **Branch**: `test/public-bench-expansion` (base `a684009`)

## Summary

Expanded and hardened DTVM's public benchmark coverage across three areas without checking in bloated binary blobs:

1. **PolyBench harness expansion (`benchmarks/paper/harness/`)**
   - Audited `benchmarks/paper/benchmarks/polybenchc/`: all 30 `.wasm` kernels are already discovered by `run.py`, though only 11 have legacy `*_config.py`/`.expected` files.
   - Added the curated `polybench_fast` preset to `catalog.json` (`atax`, `bicg`, `gesummv`, `mvt`, `trisolv`, `jacobi_1d`, `jacobi-2d`, `2mm`, `3mm`, `floyd-warshall`, `syrk`).
   - Added `--preset` support to `ci_wasm_perf.py` so deterministic ABBA regression checks can target `polybench_fast` and other presets directly.
   - Updated `benchmarks/paper/benchmarks/README.md` to document `codegen/`, `polybench_fast`, `compare_runtimes.py`, `ci_wasm_perf.py`, and `benchmarks/dwasm/`.

2. **Extended dWasm gas-metered benchmark suite (`benchmarks/dwasm/`)**
   - Added deterministic pure-WAT generator `benchmarks/dwasm/gen_gas_suite.py` (with `--verify` determinism check via `wat2wasm`) emitting 10 new benchmarks covering both `DwasmGasBatch`-eligible and ineligible loop/memory patterns:
     - **Eligible**: `gas_byte_xor` (`i8` load/store), `gas_strided_sum` (16-byte stride), `gas_prefix_scan` (loop-carried memory dep), `gas_popcount_fold` (`popcnt`/`clz` ALU), `gas_saxpy_f64` (`f64` scaled-index memory), `gas_short_tail` (trip count 31 < batch factor 64).
     - **Ineligible** (control baselines): `gas_branchy_filter` (two distinct gas paths), `gas_helper_call` (helper function call), `gas_dynamic_cost` (IV-dependent gas arg), `gas_early_exit` (conditional early exit).
   - Extended `benchmarks/dwasm/run_gas_bench.py` with `--suite {core,extended,all}`, `--single <dtvm_bin>`, `--list`, and `--dry-run` while preserving backwards compatibility with `--base`/`--cand` ABBA mode.

3. **DTVM vs Wasmtime 45/49/51 comparison helper**
   - Added `benchmarks/paper/harness/compare_runtimes.py` comparing DTVM (`singlepass`, `multipass-G-MT`, `lazy-G-MT`, `lazy-priv`) against Wasmtime 45/49/51 (`cranelift-nocache`, `winch-nocache`) side-by-side in Markdown and JSON. Absent Wasmtime binaries are explicitly marked `skip` with no invented numbers.
   - Added unit tests in `benchmarks/paper/harness/test_harness.py` covering `polybench_fast`, `ci_wasm_perf.py --preset`, `discover_wasmtime_binaries()`, and `compare_runtimes.py` dry-run/skip behavior.

## Verification

- `python3 benchmarks/paper/harness/run.py --selftest`: `ok` (`cases=60 polybench=30 wapm=20`)
- `python3 -m unittest discover -s benchmarks/paper/harness -p 'test_*.py'`: `Ran 37 tests — OK`
- `python3 benchmarks/dwasm/gen_gas_suite.py --verify`: all 10 generated `.wat` modules compile deterministically with `wat2wasm` (matching SHA-256 across repeated compilations).

## Measured Smoke Results (`/tmp/dtvm-w8-base/dtvm`, `taskset -c 0`)

### dWasm Gas Suite (`--suite all --rounds 3`, `-m multipass --disable-multipass-multithread`)

| Case | Eligible | Category | Median (ms) | Range (ms) | Output | Match |
|---|---|---|---:|---:|---|---|
| `gas_hash_acc` | yes | `core-alu` | 38.89 | 38.89–47.93 | `0x73e7272d:i32` | yes |
| `gas_array_dot` | yes | `core-mem-indexed` | 37.09 | 36.60–37.28 | `0x8337e50640000:i64` | yes |
| `gas_memcpy_fwd` | yes | `core-mem-fwd` | 28.40 | 25.35–28.79 | `0x2f448000:i32` | yes |
| `gas_memcpy_bwd` | yes | `core-mem-bwd` | 24.97 | 24.34–25.14 | `0x5360:i32` | yes |
| `gas_fib_iter` | yes | `core-alu-i64` | 30.08 | 29.89–30.14 | `0x0:i64` | yes |
| `gas_byte_xor` | yes | `memory-i8` | 27.14 | 27.07–27.50 | `0x7c830000:i32` | yes |
| `gas_strided_sum` | yes | `memory-strided` | 21.02 | 20.89–21.20 | `0xdabc18000:i64` | yes |
| `gas_prefix_scan` | yes | `memory-dep` | 25.14 | 23.96–29.09 | `0x2bff6570:i32` | yes |
| `gas_popcount_fold` | yes | `alu-only` | 49.17 | 49.15–52.17 | `0x5093625:i32` | yes |
| `gas_saxpy_f64` | yes | `memory-f64` | 24.90 | 24.23–27.09 | `0x3ff0000000000000:i64` | yes |
| `gas_branchy_filter` | no | `ineligible-multi-gas` | 22.37 | 22.26–23.17 | `0x84dad040:i32` | yes |
| `gas_helper_call` | no | `ineligible-call` | 26.58 | 25.29–26.67 | `0x24d522b9:i32` | yes |
| `gas_dynamic_cost` | no | `ineligible-dynamic-gas` | 25.10 | 22.81–25.25 | `0x61e92260:i32` | yes |
| `gas_early_exit` | no | `ineligible-early-exit` | 43.19 | 43.16–43.50 | `0xd59f80:i32` | yes |
| `gas_short_tail` | yes | `tail-heavy-short-trip` | 40.69 | 40.39–41.39 | `0x6b264540:i32` | yes |

### PolyBench Runtime Comparison (`compare_runtimes.py`)

Single-shot smoke validation (`--warmup 0 --repeats 1 --cpu 0 --timeout 30`, run without `flock` because `/tmp/dtvm-bench.lock` was held by concurrent Wave 8 builds — treat timings as smoke/order-of-magnitude only; Wasmtime binaries are not installed in this VM so those columns cleanly report `skip`):

| bench | fairness | dtvm:singlepass | dtvm:multipass-G-MT | dtvm:lazy-G-MT | dtvm:lazy-priv | wt-45.0.0:cranelift | wt-45.0.0:winch | wt-49.0.7:cranelift | wt-49.0.7:winch | wt-51.0.1:cranelift | wt-51.0.1:winch |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `atax` | same-wasm | 187.97 ms | 256.90 ms | 80.34 ms | 80.28 ms | skip | skip | skip | skip | skip | skip |
| `2mm` | same-wasm | 16870.02 ms | 12465.02 ms | 16090.59 ms | 11691.75 ms | skip | skip | skip | skip | skip | skip |
| `3mm` | same-wasm | 25944.91 ms | 16290.83 ms | 18721.26 ms | 18131.39 ms | skip | skip | skip | skip | skip | skip |
| `gesummv` | same-wasm | 85.90 ms | 259.21 ms | 56.81 ms | 57.58 ms | skip | skip | skip | skip | skip | skip |
| `jacobi-2d` | same-wasm | 18602.72 ms | 15597.68 ms | 14913.83 ms | 15612.30 ms | skip | skip | skip | skip | skip | skip |
| `mvt` | same-wasm | 213.50 ms | 313.88 ms | 121.14 ms | 121.93 ms | skip | skip | skip | skip | skip | skip |
| `floyd-warshall` | same-wasm | fail (>30s) | fail (>30s) | fail (>30s) | fail (>30s) | skip | skip | skip | skip | skip | skip |
| `syrk` | same-wasm | 12297.96 ms | 9692.11 ms | 10247.10 ms | 10086.63 ms | skip | skip | skip | skip | skip | skip |

Note: `floyd-warshall` exceeded the 30 s per-process smoke timeout across all four modes (`--timeout 120` is recommended for full `polybench_fast` runs).
