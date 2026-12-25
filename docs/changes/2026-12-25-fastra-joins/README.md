# Keep more loop join results in registers in FastRA

- **Status**: Implemented
- **Date**: 2026-12-25
- **Tier**: Light

## Motivation

A value defined in each arm of a diamond and read in both arms of the next
diamond scores four if the backedge is elsewhere. FastRA previously required
six. Each path then wrote a private stack slot and the next path read it back.
A chain of these dependencies can dominate the loop even when there are
plenty of free registers.

## Policy and safety

Keep the loop gate and the original ordering by score and virtual register
index. If the function has no calls or register masks and at most 16 virtual
registers may cross block boundaries, consider scores four and five after
the original candidates. The bound matches the inline candidate capacity.
Only unused caller-saved registers are eligible for the extra pins. Exclude
callee-saved aliases and keep at least five registers free in the class.

This uses the existing per-function scan and allocation machinery. It adds no
live interval analysis, timing input, mutable shared state, pass over dMIR,
or change to trap handling, gas accounting or tier selection. A prototype
that deleted stores after register allocation did not give consistent
additional gains. The final version keeps the normal spill path.

## Reproduction

Build Release with LLVM 15, both JITs and CPU exceptions enabled. From this
directory, run the following commands with each build on the same machine.

```sh
wat2wasm chain.wat -o /tmp/chain.wasm
taskset -c 0,1 "$DTVM" -m multipass --enable-multipass-lazy -f run /tmp/chain.wasm
taskset -c 1 "$DTVM" -m multipass --enable-multipass-lazy \
  --disable-multipass-multithread --disable-multipass-greedyra -f run /tmp/chain.wasm
taskset -c 1 "$WASMTIME" run -C cache=n --invoke run /tmp/chain.wasm
```

Expect 0xd3b7431. The exported worker makes the loop eligible for
foreground FastRA in a multi-function module. Removing the worker export
allows the private Tier 0 Singlepass path on this build. A single-function
module can bypass background tiering and use Greedy immediately.

## Measurements

AMD EPYC 7763, parent 1072b43, fresh process wall time including startup
and teardown, one warmup, randomized order within each round. All four-stage
results below use the bundled synthetic workload. P90 uses nearest rank.

| Mode | Rounds | Parent median | New median | Parent P90 | New P90 |
|---|---:|---:|---:|---:|---:|
| Lazy, two logical CPUs | 101 | 20.23 ms | 19.53 ms | 58.24 ms | 23.55 ms |
| Lazy, one logical CPU | 101 | 20.59 ms | 19.73 ms | 55.92 ms | 22.35 ms |
| Serial lazy FastRA | 25 | 58.36 ms | 21.21 ms | 62.80 ms | 25.41 ms |
| Serial eager FastRA | 25 | 58.12 ms | 21.15 ms | 61.97 ms | 22.58 ms |

Wasmtime 45 Winch and 51 Cranelift with cache disabled took 25.68 ms
and 22.22 ms respectively in a separate 25-round single-CPU run.
The default lazy path can execute different tiers. The most consistent
change there was a shorter slow tail. In a single-function version forced
to FastRA, the loop went from 142 to 126 bytes and from 12 static stack
accesses to zero, with 44 instructions in both versions.

## Verification

`WasmOptDiff.FastRALoopJoinChain` compares 2, 4, 8 and 20 stages across
engines with the interpreter as oracle, including the large-set fallback.
The benchmark measures dependent branch chains. It does not predict an
equivalent speedup for all programs or for other allocators.
