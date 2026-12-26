# Native MultiPass regression checks

[Native MultiPass performance](../../.github/workflows/native_performance.yml)
compares the PR merge revision with its exact base (manual runs: selected ref
vs main). Each job builds both with the candidate harness on **one native host**:
Ubuntu 24.04 x86-64, Ubuntu 24.04 ARM64 or macOS 26 Apple Silicon. Hosted
runners are not fixed hardware across runs. Compare within a job, not raw
times between jobs. Use a dedicated idle machine for release decisions.

## Reproduce

With submodules initialized, LLVM 15 and Ninja installed, run in both worktrees:

```sh
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DLLVM_DIR="$(llvm-config-15 --cmakedir)" -DZEN_ENABLE_SINGLEPASS_JIT=OFF \
  -DZEN_ENABLE_MULTIPASS_JIT=ON -DZEN_ENABLE_CPU_EXCEPTION=OFF -DZEN_ENABLE_EVM=ON
cmake --build build --target nativePerf --parallel 3
```

Use the same benchmark sources in both trees (see the workflow bootstrap for
older revisions). On macOS set LLVM_DIR to the extracted LLVM 15 CMake directory.
From the candidate tree:

```sh
git lfs pull --include=benchmarks/paper/benchmarks/overflow/perf_test_swap_pool_non_dtvm_O2.wasm
python3 -m unittest discover -s benchmarks/native
python3 benchmarks/native/compare.py ../base/build/nativePerf build/nativePerf \
  --base-sha "$(git -C ../base rev-parse HEAD)" --candidate-sha "$(git rev-parse HEAD)"
```

Seven pairs of fresh processes per case alternate launch order. The job
summary compares medians and shows throughput relative to the same revision's
interpreter. Download native-perf-* for raw samples, fixture hashes, revisions
and host details. A >25% drop in throughput or >25% rise in any cost warns;
use `--strict` to fail on those signals on a stable machine. This threshold
is a triage heuristic, not a noise model. Invalid metrics, wrong outputs,
gas mismatches and missing JIT code always fail.

## What is measured

* **swap**: the paper benchmark's O2 traditional Wasm AMM,
  1,000 alternating swaps of 1,000 units per call (2,118,000 total).
  Eager and serial lazy MultiPass, no background pool or code cache.
* **merkle**: deployed Solidity runtime from the paper benchmark, Cancun
  selector 8903c5a2. The alternating proof does not match the constructed
  root, so expect ABI false and 831,273 gas. Each call resets the instance.
  EVM MultiPass is eager only.
* **compile_ms**: runtime JIT timer (lazy: stub setup only).
  **foreground_ms**: lazy body compilation including linking, summed across
  the recorded body count (ms_per_body is its mean). This time is also inside **first_us**, the first
  invocation after instantiation. ARM64 additionally measures two synchronized
  cold calls sharing one module on distinct instances (paired first_us is
  wall time to finish both including join, not isolated mutex wait). The x86
  serial compiler lacks shared-frontend locking, so never run that probe there.
* **calls_s**: single-caller throughput after five warm-ups over at least
  150 ms, including API overhead and result checks. **rss_kib**: peak process
  RSS including runtime and compiler. **code_bytes**: Wasm code pool span or
  EVM published code span, including alignment, not instruction count.
