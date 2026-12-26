# Private Wasm loop tiering on LLVM

- **Status**: Implemented
- **Date**: 2026-12-26
- **Tier**: Full

## Motivation and scope

With a background pool, demanded private loops otherwise stay at LLVM
CodeGenOpt::None indefinitely. Reuse lazy tiering's opt-in, eligibility,
call and loop thresholds and module budgets. No changes to eager execution,
EVM, SinglePass, or the guest ABI.

## Plan and risks

1. Share the compiler state machine. Change dispatch by comparing the exact
   old slot value; never overwrite a newer optimized body. Keep all generated
   code alive for callers already executing it.
2. Emit native LLVM counters with the helper's exact signature and musttail
   forwarding. Sample loop headers only after admission. LLVM has no FastRA
   spill metadata; use local count as a proxy for the budgeted cost model,
   not as an assertion about actual machine spills.
3. Exercise calls, loops and budgeted promotion in native tests, checking
   stack arguments and exact results through transitions. Compare warm
   execution against untiered lazy in the same process. Timing affects
   compilation decisions only and is not a correctness gate.

## Validation

Use the native ARM64 workflow's Wasm-only Release configuration with
ZEN_ENABLE_SPEC_TEST=ON. Run:

```sh
cmake --build build-spec --target llvmPrivateTierTests --parallel 3
./build-spec/llvmPrivateTierTests --gtest_repeat=2
```

The comparison uses the same private_tiering.wat kernel, 16,384 calls with
256 iterations each, alternating execution order across nine pairs. The
reported median times exclude promotion; background_ms covers profiling
and optimized compilation. This is a hot helper microbenchmark, not
end-to-end application throughput. Cold modules may never recover the extra
gate and compilation costs. The policy remains off by default.

For application-level timing, use the same Release CLI with WASI enabled,
from the repository root:

```sh
git lfs pull --include="benchmarks/paper/benchmarks/wapm/pi.wasm"
cmake --build build-spec --target dtvm --parallel 3
python3 docs/changes/2026-12-26-arm64-private-tiering/benchmark.py build-spec/dtvm 11
```

Each round shuffles off, budgeted, loops and calls. Exclude the first round
and compare fresh processes from launch through exit (including compilation,
counters, statistics and teardown). Check identical guest output. Report
median wall time and median paired percentage change vs off (negative is
faster); background compilation overlaps execution and is not added again.
Admission, profiling and optimized publication counts are sums over measured
runs; publication does not prove the optimized body ran. WAPM pi varies
the work per process. The mixed integer workload is synthetic, not an
official CoreMark score. JSON scanning and LZ4 exercise memory-heavy paths.
