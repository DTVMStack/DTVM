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
