# Compact Wasm saturating float-to-integer conversions

- Status: Implemented
- Date: 2026-12-24
- Tier: Light

## Motivation

The Wasm 2.0 bulk workload executes four saturating conversions per input.
The existing frontend first builds saturation control flow and then emits
a trapping conversion with its own exception edges for the in-range case.

## Implementation

Use distinct, pure signed and unsigned saturation expressions. Preserve
existing opcode numbers and the trapping path. Compare code size, cold
execution and repeated conversions against the parent, with deterministic
integer-oracle checks across all eight combinations.

## Semantics and scope

- Only modules with nontrapping float-to-integer conversions enabled can
  reach the new frontend path. Strict dWasm keeps its feature gate.
- The frontend assigns the conversion at the original instruction site.
  A dropped conversion cannot suppress a trapping load. Trapping float
  conversions retain their own opcodes and exception blocks.
- Existing dMIR opcode values are preserved. The two additional conversion
  opcodes are appended. Width, signedness and IEEE exponent bits fully
  determine the thresholds. There is no runtime profiling or shared state.
- The signed low comparison produces both the unordered and lower-bound
  conditions. For unsigned i64 the upper bound is only materialized for
  inputs at least 2^63. The high-half subtraction is exact, and restoring
  the leading bit uses integer OR.

## Experiments

The first all-branchless variant computed both sides of unsigned i64
conversions and slowed down long runs. A second variant relied on masked
invalid conversions. The selected lowering uses range guards and only
converts a representable operand. Moving the maximum result to the overflow
block avoids a redundant FastRA spill on ordinary inputs. Two Singlepass prototypes were excluded
after mixed results.

On an AMD EPYC 7763 with LLVM 15, a loop performing all four saturating
conversions of one f64 load shrank from 392 to 296 native bytes with lazy
Greedy allocation. Static conditional jumps including the loop backedge
fell from 24 to 10. This is a code shape measurement.

## Verification

- Run the WasmOptDiff.Wasm2TruncSatParity integer oracle, including
  simultaneous live results and a dropped conversion of an OOB load.
- Run wasmOptDiffTests, mirPeepholeTests, and specUnitTests with Singlepass,
  eager and lazy compilation.
- Use benchmarks/workloads/wasm2_bulk_ops.wasm with the catalog argument
  2000 for cold process latency. Also test 200000 iterations to expose
  execution cost. Compare identical binaries and arguments across engines
  and verify the i64 checksum on each run.
