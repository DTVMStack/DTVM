# Same-source native and Wasm comparison

Run three [PolyBench/C 4.2.1](https://github.com/MatthiasJReisinger/PolyBenchC-4.2.1/tree/3e872547cef7e5c9909422ef1e6af03cf4e56072)
kernels on a little-endian host with Python 3.9+, Clang with the wasm32 target,
wasm-ld, two Multipass DTVM builds, and Wasmer with LLVM and Cranelift.
Wasmtime is optional. Use a fresh output directory for each experiment.

```sh
python3 benchmarks/paper/harness/community/polybench.py \
  --baseline /path/to/main/dtvm --candidate /path/to/branch/dtvm \
  --wasmer /path/to/wasmer --wasmtime /path/to/wasmtime \
  --rounds 21 --out /tmp/polybench-run
```

The first run downloads six SHA-256 pinned C files and headers. Copy these
files into another output directory for an offline run. The script retains
the upstream initializer, kernel and medium dataset dimensions. It replaces
the PolyBench harness with static arrays and a digest of every byte of each
live output (GEMM C, BiCG s and q, Floyd-Warshall path). Both targets compile
the same generated C file with Clang `-O3 -ffp-contract=off -ffreestanding`.
Native prints the digest and Wasm exports it through `run`. The script checks
all engines against native before and during sampling.

Each round shuffles the engines with a fixed seed and runs one fresh process
per engine. The timing includes startup, JIT where applicable, initialization,
the kernel, checksum and exit. DTVM uses lazy Multipass. Native compilation and
C-to-Wasm compilation happen before sampling. This gives a native end-to-end
reference, not an isolated kernel speedup or an official PolyBench score.
Keep results separate from the paper harness's prebuilt WASI modules.

`results.json` includes commands, binary and generated source hashes, CPU
affinity where available, output digests, paired nanosecond samples in execution
order and per-engine medians in milliseconds. Compare baseline and candidate
within rounds. Report host, source revisions and runtime versions alongside the
file. Use separate instrumentation for JIT compilation or steady-state timings.

## Embench-IoT subset

Use the same tools and engine arguments with [Embench-IoT](https://github.com/embench/embench-iot/tree/09c2ed8c3b7008c95d08b038de4a3f6dc103ed70).
Run in a separate fresh directory. The default kernels cover state machine
control (statemate), conditional branches (nsichneu) and depthwise convolution
(depthconv).

```sh
python3 benchmarks/paper/harness/community/embench.py \
  --baseline /path/to/main/dtvm --candidate /path/to/branch/dtvm \
  --wasmer /path/to/wasmer --wasmtime /path/to/wasmtime \
  --rounds 21 --out /tmp/embench-run
```

Both drivers support selecting a subset with `--cases` followed by kernel
names. The Embench script downloads pinned sources and support headers with
SHA-256 checks. Both builds use the same freestanding memset implementation,
upstream local scale factors and a global scale factor of 20. Each invocation
calls upstream initialization, benchmark and verification. The harness
requires a successful verifier result of 1 on every engine. The reported
times include verification and process overhead. This subset does not
produce an official Embench score.

Use `--cases xgboost` separately as a stricter correctness check. The
upstream verifier tests a threshold that can pass even when predictions
differ. The driver also compares the exact count of correct predictions
across all 20 passes (126 of 128 per pass, 2520 total). Any discrepancy
aborts timing. Keep failed runs out of performance comparisons.

## Cross-block predicate diagnostics

Run `predicates.py` with the same arguments as `polybench.py`. This local
synthetic suite needs no downloads. Keep its results separate from community
scores. It uses empty Clang inline assembly with a tied register to preserve
an otherwise redundant comparison through the C frontend. Both native and
Wasm builds receive the same directives. Native timings therefore describe
this diagnostic workload only.

Check the generated Wasm with `wasm2wat` when changing Clang versions.
With Clang 16, `inverse` tests unsigned less-than then greater-or-equal in
the dominated arm, and `tee` repeats unsigned greater-than after two
`local.tee` assignments. In `invalidate`, flipping the high bit of one
operand between tests makes reuse unsafe. Every execution checks the final
32-bit accumulator against a pinned result after five million iterations.

The `ordered` diagnostic uses a predictable unsigned less-than edge
followed by a non-equality check. It tests implication between distinct
predicates. Keep the artificial register barriers and synthetic workloads
separate from the upstream community scores.
