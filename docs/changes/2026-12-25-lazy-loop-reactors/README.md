# Demand compilation and masked assignments in Wasm loops

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

A background entry recompile cannot accelerate an already executing call.
CoreMark also compiles a loop continuation and promotes the CRC helper.
LZ4 can queue several continuations for two private helpers. Compiling
all of them up front increases latency when the helpers run only once.

## Implementation and limits

Use the existing validation summaries to select compact loop reactors.
The scheduler keeps the OSR pool and skips background entry compilation.
A private multi-loop helper can run once on Tier 0 before the next demand
installs Greedy. No extra code or counters run on subsequent calls.
The predicate is conservative about size and features but cannot prove
how many iterations will execute or whether an entry calls a given loop.
A cold caller can pay more up front. The original scheduling policy remains
available with `--disable-lazy-auto-greedy`.

Separately, x86 lowering can replace short masked local assignments with
CMOV. The matcher excludes trapping and effectful operations. No Wasm
validation, dMIR rewriting, fuel accounting or memory checks change.
The scheduling rule excludes dWasm. See the [compiler spec](../../modules/compiler/spec.md)
for eligibility and publication rules.

## Measurements

Linux x86-64, AMD EPYC 7763, Release, LLVM 15, both JITs and CPU exceptions
enabled. Pin all processes to one logical CPU, skip one warmup and shuffle
engine order in each of 31 rounds. The table reports median process wall
time in ms against be0640c and Wasmtime 51.0.0 Cranelift without caching.
All three engines returned the same i64 bits.

| workload | argument | main | change | WT51 |
|---|---:|---:|---:|---:|
| coremark_mix | 1 | 6.345 | 6.597 | 7.072 |
| coremark_mix | 200 | 10.374 | 8.084 | 9.338 |
| coremark_mix | 2000 | 33.220 | 22.821 | 32.540 |
| lz4_roundtrip | 1 | 5.856 | 5.787 | 7.790 |
| lz4_roundtrip | 250 | 13.318 | 10.303 | 10.686 |
| lz4_roundtrip | 2500 | 32.645 | 26.273 | 31.838 |
| json_scanner | 1 | 5.493 | 5.163 | 7.142 |
| json_scanner | 1500 | 13.093 | 12.973 | 12.483 |
| json_scanner | 15000 | 60.651 | 59.616 | 57.279 |

In 15 separate rounds with statistics, CoreMark at 200 increased foreground
compilation from 1.49 to 2.31 ms and reduced execution from 4.54 to 1.61 ms.
LZ4 at 250 increased foreground compilation from 1.36 to 3.69 ms and reduced
execution from 6.03 to 1.78 ms. Background work can overlap both phases.
JSON has a single-level driver and keeps the previous scheduling path.

In a separate 13-round CoreMark ablation at 2000, median execution was
29.07 ms on main, 25.26 ms with direct demand compilation alone and 17.79 ms
after adding CMOV. In 21 cold LZ4 rounds at 1, median wall time was 5.77 ms
on main, 7.26 ms with direct Greedy and 5.59 ms with the Tier 0 probe.

Run from the repository root, substituting the workload and argument above.

```sh
taskset -c 0 dtvm -m multipass --enable-multipass-lazy -f run benchmarks/workloads/coremark_mix.wasm --args 200
taskset -c 0 wasmtime run -C cache=n --invoke run benchmarks/workloads/coremark_mix.wasm 200
```

## Verification

The lazy tests cover publication, replay of a stale resolver, cold functions,
policy overrides, Tier 0 and second demand. The x86 test checks the selected
instruction and unchanged MIR block count. WAST exercises both arms and an
untaken division trap. Run the spec suite with both guarded and software
memory checks.
