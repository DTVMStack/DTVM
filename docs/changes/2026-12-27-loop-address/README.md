# Reduce loop address work and shorten live ranges in x64 Lazy JIT

- **Status**: Implemented
- **Date**: 2026-12-27
- **Tier**: Light

Independently evaluate address recurrences and instruction scheduling
across basic blocks after register allocation. Preserve i32 wraparound,
address width, memory and trap order, exit registers, flags and branch
targets. Keep dMIR and dWasm unchanged. Verify machine code, compile
cost, concurrency, CoreMark, WAPM, PolyBench and short and long chains.

The x64 Lazy direct emitter pairs multi-load FP iterations and carries
the translated i32 address. Single-stream integer scans are excluded
after an isolated throughput regression. A separate rule moves leading
register writes to a private side transition when fallthrough kills
their destinations. Both use local buffers and fixed budgets. See
[compiler rules](../../modules/compiler/spec.md) for the proof conditions.

Validation covers both branch directions, odd and even trip counts,
negative steps, wrapping inputs, bounds traps, alias rejection and
relaxation of branches to and from the private transition. The tests
are in X86CgLowering and spec_extra/carry_loop_address.wast.
