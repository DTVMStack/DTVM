# Shorten dispatch paths in x86 Wasm state machines

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

In the Lazy OSR body of the JSON scanner, 20 unconditional branches and
two conditional branches target the same empty loop latch. Each then takes
a second jump to the loop header. The scanner also uses a five-way state
table whose first entry is the default. Normal input can take two indirect
branches per byte. Wasmtime 51 uses two indexed jump tables with conditional
moves to clamp the selectors.

## Implementation and limits

1. In x86 Lazy Wasm direct text, resolve a terminal direct branch through
   one shared, jump-only loop latch. Recompute branch distances and apply
   existing backedge alignment to the redirected branch. Keep the latch
   for fallthrough and table users.
2. Lower a dense four- or five-entry switch with a default alias to at
   most four equality comparisons. Retain original indices. This also
   applies to eager x86 Wasm. Other dense compare chains use short immediates.

These decisions use final block structure and validated switch targets.
They preserve dMIR, selector evaluation, gas charges, bounds checks, stub
publication and OSR thresholds. No target scanning follows a chain or
crosses a block containing an observable operation. Larger tables stay
indirect. A predictable indirect branch can beat several direct tests.

## Alternatives tested

Earlier Greedy compilation on a second call helped long enough runs but
raised the two-call median from 5.87 to 7.27 ms and the ten-call median
from 5.09 to 6.75 ms in a 17-round diagnostic. Keep the original scheduling.
Merging adjacent character equality tests did not consistently improve
execution. Leave character comparisons and jump-table entries alone.

## Verification

The native emission test checks both conditional and unconditional
displacements, an unchanged table entry, a nonempty latch and the absence
of a table. WAST covers default aliases, unsigned out-of-range indices and
observable work on a shared backedge. Differential cases exercise 972
selector values across nine switch sizes with a reference checksum.

## Results

Linux x86-64, AMD EPYC 7763, Release, LLVM 15, both JITs, CPU exceptions
enabled. One warmup followed by 31 shuffled rounds of fresh processes.
Median wall time in ms. Lazy MT uses its normal thread settings within
each CPU affinity. Wasmtime 51.0.0 uses Cranelift without caching.

| CPUs | JSON iterations | main 95c1eec | Latch only | Both | WT51 |
|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 5.596 | 5.524 | 5.400 | 7.541 |
| 1 | 1500 | 13.138 | 12.168 | 11.052 | 12.720 |
| 1 | 15000 | 62.504 | 48.753 | 41.535 | 59.670 |
| 2 | 1 | 7.352 | 8.007 | 8.053 | 8.759 |
| 2 | 1500 | 13.330 | 12.075 | 11.496 | 13.005 |
| 2 | 15000 | 62.576 | 48.035 | 42.369 | 58.993 |

In 15 separate rounds with statistics on two CPUs at 15000 iterations,
foreground compilation moved from 1.30 to 1.23 ms, execution from 55.85
to 35.36 ms and background compilation from 1.39 to 1.28 ms. Background
time overlaps other phases. The single-iteration case never reaches OSR.
After the higher two-CPU cold median, a 101-round repeat measured 6.518 ms
on main and 6.589 ms on the branch. There is no clear cold-start gain.

Keeping the scanner code fixed and replacing only the 960-byte input
yielded these one-CPU results at 7500 iterations, 11 rounds per engine.
The outputs matched the Python reference. The direct comparison chain
can lose to the latch-only build on keyword-heavy inputs.

| Input | main | Latch only | Both | WT51 |
|---|---:|---:|---:|---:|
| Long string | 30.53 | 25.47 | 19.39 | 25.32 |
| Numbers | 32.72 | 26.16 | 25.10 | 30.05 |
| Keywords | 29.64 | 20.09 | 22.84 | 28.98 |
| Escapes | 26.34 | 23.30 | 18.88 | 27.78 |
| Objects | 40.20 | 28.73 | 26.00 | 38.44 |
| Mixed array | 46.28 | 28.88 | 29.24 | 48.14 |

Run from the repository root with the desired iteration count.

```sh
taskset -c 0 dtvm -m multipass --enable-multipass-lazy -f run benchmarks/workloads/json_scanner.wasm --args 15000
taskset -c 0 wasmtime run -C cache=n --invoke run benchmarks/workloads/json_scanner.wasm 15000
```
