# Change: More integer loop homes for x64 Singlepass

- **Status**: Implemented
- **Date**: 2026-12-24
- **Tier**: Light

## Overview

The x64 Singlepass backend previously kept one integer in a register only
for nested loops. Rank up to three integers, including single loops, using
the existing read-before-write, depth, frequency and index criteria. This
removes repeated stack loads and stores without changing guest operations.
See the [register contract](../../modules/singlepass/spec.md). Software
bounds checks and the self-contained Tier-0 ABI retain their prior layout.

The optional per-function loop metadata grows from 8 to 12 bytes. Reserving
two temporaries can cause more spills and call saves. In particular, LZ4's
generated code grew by 92 bytes even though its execution time fell.

## Verification

Base `6139e4047dbee1c4458b071ae979698469c5eda6`, GCC 11.4, x64 Xeon
family 6 model 94, Release (`-O1 -DNDEBUG` for C and C++), Singlepass
and spec tests on, EVM and Multipass off. Pin fresh processes to CPU 1:

```sh
taskset -c 1 "$dtvm" --format wasm -m singlepass --enable-statistics \
  -f run "benchmarks/workloads/$name.wasm" --args "$iters"
```

Each round runs the rows below in order, base/candidate/candidate/base per
row. Discard the first round. An 11-round base/base control gave sums of
23.921 and 24.066 ms. The first 11-round comparison gave 23.764 and
20.747 ms; below is an independent 41-round repeat. Execution medians
exclude compilation and instantiation. The 95% intervals bootstrap the
median paired ratio (sum of both candidate times / both base times in
each round, 5,000 resamples). Code bytes use the executable protection
request size in separate runs.

| Name | Iters | Execution ms (base → candidate) | Paired ratio [95% CI] | JIT bytes |
|---|---:|---:|---:|---:|
| keccak256 | 4000 | 5.3315 → 5.2420 | 0.989 [0.977, 1.008] | 2775 → 2780 |
| u256_mulmod | 5000 | 2.0265 → 1.5605 | 0.770 [0.757, 0.779] | 1266 → 1257 |
| lz4_roundtrip | 250 | 6.0145 → 4.1310 | 0.701 [0.681, 0.719] | 2215 → 2307 |
| json_scanner | 1500 | 5.6845 → 5.2830 | 0.930 [0.914, 0.936] | 2223 → 2185 |
| coremark_mix | 200 | 4.4980 → 4.3080 | 0.974 [0.956, 0.999] | 1667 → 1708 |

Sum of execution medians: **23.5550 → 20.5245 ms** (−12.9%). Keccak's
interval includes parity. Separate sums of phase medians (ms): load
0.148 → 0.1495, JIT 0.858 → 0.864, instantiation 0.156 → 0.156,
fresh-process wall time including launch 43.757 → 40.701.

Base and candidate gave identical results on repeated runs in interpreter
and Singlepass with guarded and software memory checks. The new gas WAST
covers live i32/i64 values across a call, page-end stores, overflow,
memory after traps, exact gas and exhaustion. Release CTest passed in all
three configurations, as did Singlepass spec and differential tests under
Debug ASan.
