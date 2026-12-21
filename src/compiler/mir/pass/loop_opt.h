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
///     under the preheader guard.
///  2. Part B — Deterministic Trap-Safe dMIR Scalar LICM:
///     hoists pure, non-trapping loop-invariant expressions and pure invariant
///     `dassign` RHS computations into the loop preheader in deterministic RPO
///     and source order without crossing call/gas boundaries or trapping ops.
/// Function-local, RTTI-free, deterministic, no shared mutable state.
class MIRLoopOpt {
public:
  explicit MIRLoopOpt(bool EnableGuardedLoadHoist = true)
      : EnableGuardedLoadHoist(EnableGuardedLoadHoist) {}

  bool runOnMFunction(MFunction &Func);

private:
  bool EnableGuardedLoadHoist = true;
};

} // namespace COMPILER
