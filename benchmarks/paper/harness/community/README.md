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
