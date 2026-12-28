# Wasm backend parity: December 2026

Scope: main through `c7cdda7`, starting at midnight December 1 (UTC+8).
The following first-parent query selects 62 changes, including mixed
frontend/backend work and documentation. It is **not** a count of missing
optimizations. Also inspect shared passes and ARM64 follow-ups: they need
not touch either directory.

```sh
git log --first-parent --oneline d939555..c7cdda7 -- src/compiler/target/x86 src/singlepass/x64
```

## What carries over?

ARM64 MultiPass builds Wasm dMIR, calls `JITCompilerBase::optimizeMIR`
in `target/llvm/backend.cpp`, then lowers to LLVM 15. It does not execute
the x86 CgIR passes or MC emitter. SinglePass has separate AsmJit emitters.
The table describes code paths, not measured speed or universal correctness.

| Change family (representative PRs) | ARM64 status | What to check |
| --- | --- | --- |
| MIR value, loop and memory rewrites (#705, #707, #712, #717, #726, #746) | Shared through MIRPeephole, including #712's modified-variable bounds and invariant-copy fix. | Check eligibility as well as results: guarded and software-checked memory need not select the same rewrite. |
| CgIR loop motion (#694, #724) | Not an ARM pass. The gas and all-latch dominance checks guard x86 LICM; they do not certify LLVM or MIR motion. | Preserve zero-trip and untaken exits, first trap, pre-trap writes and gas. Require a metered test before moving work across a charge. |
| NaN fixes (#773, #774) | Both MultiPass targets use the arithmetic opcode policy; both SinglePass emitters canonicalize. | Compare exact integer bits, preserving raw payloads on bitwise operations. |
| Div/rem, rotates, saturating conversions (#675, #689, #714, #715, #743) | LLVM masks shifts, uses funnel shifts and saturating intrinsics, and substitutes divisor 1 for signed remainder by -1. A64 SinglePass has separate guards and FCVTZS/FCVTZU. Not the same constant-divisor sequences. | MIN / -1 traps but MIN % -1 returns zero. Check out-of-range counts, NaN and saturation endpoints. |
| Addressing and register work (#696, #728, #735, #737, #740, #745, #750, #758–760) | Static minimum-size check elimination exists in both SinglePass emitters. x86 disp32, fixed registers, FastRA and instruction folds are target-specific. | Test wrapping i32 addresses versus non-wrapping offsets. Measure spills, bytes and first-call latency on ARM before changing register policy. |
| Lazy loops, calls and lookups (#752–757, #761–766, #778–783, #785–798, selected x64 changes) | No equivalent DTVM specialization in the LLVM emitter for the x86 walk history, root/field facts or short-walk exits. Ordinary LLVM lowering still implements the guest operations. | Replay index_pool, countdown and alias cases. A result match does not prove the fast path was selected. |
| Tiering and OSR (#698, #704, #710, #744, #754, #763, #776, #777) | LLVM eager/lazy exist. Private tiering and loop OSR are opt-in on ARM64; loop OSR defaults on for x64. ARM transfers require both JITs and eligible private helpers. | Use llvmPrivateTierTests and nativeLoopOSR counters, not elapsed time, to prove publication and entry. |

EVM gas promotion (#775) is a separate opt-in LLVM SSA path. Keep the
native EVM gas/state comparisons; Wasm parity is not evidence for EVM.

## Regression policy

1. For a backend fix, state the guest invariant and classify the other
   backend as shared, separately implemented, not applicable or missing.
   Put a minimal positive and negative case in `tests/wast/spec_extra`.
   Check the first failing access and resume on the same instance after a
   trap. Retain target-specific selection tests beside the optimization.
2. The native ARM64 workflow runs that directory in SinglePass and as part
   of the full interpreter/eager/lazy suite. Replay from the repository
   root with `bash .ci/run_native_wasm_specs.sh build singlepass` or
   `bash .ci/run_native_wasm_specs.sh build-spec` using the corresponding
   native-jit action builds. Both compare executed names with source files.
3. For exact bits and trap codes, add an export to
   `tests/wast/multipass/determinism.wat` and expected rows to
   `checkDeterminism` in `src/tests/native_jit_checks.cpp`. The native
   workflow compares repeated processes, modes, then Linux x64, Linux ARM64
   and Apple Silicon. This matrix disables SinglePass and does not exercise
   Tier-0 promotion.
4. Prioritize the missing walk optimizations by profiling short/deep hits,
   alternating roots, misses and conditional writes on ARM. If profitable,
   move **proofs**, not x86 instruction templates, into bounded dMIR
   analysis. Invalidate on aliasing writes, unknown calls and growth;
   retain the original checked path when uncertain. Gate rollout on
   same-host base/head cold and warm measurements and code size.
