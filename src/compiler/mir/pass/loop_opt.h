// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/mir/function.h"

namespace COMPILER {

/// Deterministic, trap-exact and gas-exact dMIR loop optimization pass:
///  1. Part A — Counted Affine Loop Bounds-Check Versioning for Wasm loops:
///     versions single-entry 1-block bottom-tested and 2-block top-tested
///     call-free, trap-free inner loops containing `WasmCheckMemoryAccess`
///     using a preheader guard (TripCount >= 1, exact uint64 non-overflowing
///     bounds <= MemSize, and 32-bit wraparound safety) to dispatch to a cloned
///     fast loop with covered `WasmCheckMemoryAccess` instructions removed,
///     falling back to the untouched original slow loop on any guard failure.
///     Optionally hoists non-overlapping invariant linear-memory scalar loads
///     under the preheader guard (in Guarded mode without soft bounds checks,
///     strictly gated on feeding downstream loop-invariant pure arithmetic so
///     LICM eliminates per-iteration work), sinks unconditional invariant
///     scalar linear-memory stores to a dedicated `FastExitBB` (Pattern A,
///     SoftMemCheck mode where loops are already versioned), and promotes
///     invariant load-modify-store scalar accumulators into register-allocated
///     loop variables (Pattern B, both modes).
///  2. Part B — Deterministic Trap-Safe dMIR Scalar LICM:
///     hoists pure, non-trapping loop-invariant expressions and pure invariant
///     `dassign` RHS computations into the loop preheader in deterministic RPO
///     and source order without crossing call/gas boundaries or trapping ops.
/// Function-local, RTTI-free, deterministic, no shared mutable state.
///
/// Design references:
///   - Preheader-guarded fast/slow loop versioning follows the general design
///     of LLVM's `LoopVersioning` / `IndVarSimplify` bounds-check elimination,
///     adapted to dMIR with explicit uint64 wraparound and MemSize guards.
///   - Invariant store sinking (Pattern A) and load-modify-store accumulator
///     register promotion (Pattern B) follow Carr & Kennedy (SPE 1994, scalar
///     replacement / register promotion) and LLVM `LoopVersioning`/`LICM`
///     register promotion, adapted to Wasm flat linear memory with exact uint64
///     non-overlap and bounds guards.
///   - Deterministic trap-safe scalar LICM follows LLVM's `LICM` invariant
///     motion rules, restricted to pure non-trapping ops in RPO/source order.
class MIRLoopOpt {
public:
  explicit MIRLoopOpt(bool EnableGuardedLoadHoist = true)
      : EnableGuardedLoadHoist(EnableGuardedLoadHoist) {}

  bool runOnMFunction(MFunction &Func);

private:
  bool EnableGuardedLoadHoist = true;
};

} // namespace COMPILER
