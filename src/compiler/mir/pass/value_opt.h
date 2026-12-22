// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/mir/function.h"

namespace COMPILER {

/// Mid-end dMIR value optimization pass:
///  1. Dominator-tree scoped copy/constant propagation & GVN/CSE on pure,
///     non-trapping expressions (cost-aware to avoid register pressure bloat).
///  2. Dominated `WasmCheckMemoryAccess` subsumption (and straight-line
///     same-block widening before side effects/traps).
///  3. Post-propagation constant `br_if` cleanup.
///  4. Whole-function liveness analysis and dead `DassignInstruction`
///     elimination (preserving trapping RHS, EVM carry/borrow chains, and
///     EVM gas register variable).
/// Function-local, deterministic, no shared mutable state.
///
/// Design references:
///   - Dominator-tree scoped hash-table GVN/CSE with undo stacks follows
///     Cooper & Torczon / Simpson's DVNT (Dominator-based Value Numbering
///     Technique) and LLVM's `EarlyCSE` scoped table design.
class MIRValueOpt {
public:
  void runOnMFunction(MFunction &Func);
};

} // namespace COMPILER
