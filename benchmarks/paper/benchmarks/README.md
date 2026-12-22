# Benchmarks

Wasm test suites and rebuildable cases used by the paper experiments.

## Suite Status

| Directory | wasm count | Source | Build script | Status |
|-----------|-----------|--------|--------------|--------|
| `polybenchc/` | 30 | PolyBenchC-4.2.1 | `build.sh` (WASI clang) | **migrated**: 30 `.wasm` kernels (11 with `*_config.py` + `.expected`; all 30 runnable via harness) |
| `contracts/` | 15 (WAT) | Solidity + hex + WAT | testbed Bazel (see REPRODUCE) | **migrated**: sources / hex / `bench_wat/*.wat`; runner source not included |
| `wapm/` | 21 | — | — | **migrated**: paper's 20 cases + fortune (zuk substitute) wasm + confs + SHA256 |
| `overflow/` | 1 | yes (C++) | yes | **migrated** |
| `fib/` | 3 | yes (C/Solidity) | — | **migrated**: standalone fib/md5 cases |
| `codegen/` | 1 | yes (WAT) | `wat2wasm` | **migrated**: synthetic wide-compare compiler diagnostic |

> The upstream archive also contained the libsodium (72-case) and wabench (22-case) suites and 9 non-paper WAPM cases (`main`, `python`, `spidermonkey`, `sqlite`, `wasm3`, `jq`, `jyt`, `pee`, `greg`); none were used in the paper and none were migrated.
>
> For gas-metered dWasm loop & memory benchmarks (including `DwasmGasBatch`-eligible and ineligible patterns), see [`../../dwasm/`](../../dwasm/).

## PolyBench Compilation (WASI clang)

- Source: [PolyBenchC-4.2.1](https://github.com/MatthiasJReisinger/PolyBenchC-4.2.1)
- Toolchain: WASI SDK `clang` (default `/opt/wasi-sdk/bin/clang`)
- Macros: `-DSMALL_DATASET -DDATA_TYPE_IS_INT -DPOLYBENCH_DUMP_ARRAYS`
- Details: `benchmarks/polybenchc/BUILD.md`

## Contract Microbenchmark

- Directory: `benchmarks/contracts/` (archive of `test/vm_benchmark` in the contract-testbed repo)
- Reproduction: inside the source repo, `sh build.sh release.vmbench 6 false 2`
- WAT text + rebuild: `contracts/bench_wat/*.wat` (binary `.wasm` is git-ignored), `wat2wasm --enable-annotations`
- Details: `contracts/REPRODUCE.md`, `contracts/CALLS.md`

## Running

- Unified harness (all 30 PolyBench kernels, WAPM, fib, overflow, codegen):
  `python3 benchmarks/paper/harness/run.py --preset polybench_fast --dtvm-modes singlepass,multipass-G-MT,lazy-G-MT,lazy-priv`
- Side-by-side DTVM vs Wasmtime 45/49/51 (`cranelift` / `winch`) table:
  `python3 benchmarks/paper/harness/compare_runtimes.py --preset polybench_fast --dtvm <path>`
- Deterministic ABBA regression check:
  `python3 benchmarks/paper/harness/ci_wasm_perf.py --base <base> --cand <cand> --preset polybench_fast`
- Legacy per-suite scripts: `../scripts/run_polybench.sh` and `webassembly-testsuites/runtest_webassembly.py`.
