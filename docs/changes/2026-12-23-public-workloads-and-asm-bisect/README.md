# Change: Real-World Wasm 1.0 MVP Workloads and Automated Bisect Tool

- **Status**: Proposed
- **Date**: 2026-12-23
- **Tier**: Light

## Overview

Add seven license-clean, deterministic WebAssembly 1.0 MVP workloads under
`benchmarks/workloads/` (registered under the `"realworld"` preset in
`benchmarks/paper/harness/catalog.json`) and add `tools/wasm_asm_bisect.py` for
automated stage breakdown, mode/flag ablation sweeps with paired bootstrap
95% confidence intervals, and WAT/x86-64 disassembly loop-hotspot analysis.

## Motivation

Existing paper benchmarks emphasize PolyBench numeric loops, synthetic
overflow/wide-compare microbenchmarks, and legacy WAPM CLI apps (several stored
in Git LFS). We need small, committed, strict Wasm 1.0 MVP workloads covering
blockchain/crypto/compression/parsing patterns plus an automated bisect tool to
pinpoint stage overhead and machine-code loop bottlenecks for Wave 10.

## Impact

- Adds `benchmarks/workloads/` (`ref_algos.py`, `wat_gen.py`,
  `build_workloads.py`, `README.md`, and 7 `.wat`/`.wasm` pairs). Zero `0xFC`,
  `0xFD`, `0xFE`, or `0xC0`–`0xC4` opcodes.
- Registers suite/preset `"realworld"` (`fairness: "same-wasm"`,
  `runtimes: ["dtvm", "wasmtime"]`) in `benchmarks/paper/harness/catalog.json`.
- Adds `tools/wasm_asm_bisect.py` and `tools/tests/test_wasm_asm_bisect.py`.
- No changes to `src/` or `third_party/`.

## Checklist

- [x] Implementation complete
- [x] Tests added/updated
- [x] Module specs in `docs/modules/` updated (N/A: tooling & benchmarks only)
- [x] Build and tests pass (live verified on `/tmp/dtvm-w9-base/dtvm` `@ 3b091f9`)
