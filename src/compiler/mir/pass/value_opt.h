// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/mir/function.h"

namespace COMPILER {

/// Mid-end dMIR value optimization pass:
///  1. Dominator-tree scoped copy/constant propagation & GVN/CSE on pure,
///     non-trapping expressions (cost-aware to avoid register pressure bloat).
///  2. Constant non-negative i32 `Index` folding into `Offset` on loads/stores,
///     plus intra-block redundant load elimination and store-to-load forwarding
///     with exact constant-offset non-overlap checks (unconditional for
///     constants, short-distance bounded for live variables to avoid register
///     spilling).
///  3. Dominated `WasmCheckMemoryAccess` subsumption (and straight-line
///     same-block widening before side effects/traps).
///  4. Post-propagation constant `br_if` cleanup.
///  5. Whole-function liveness analysis and dead `DassignInstruction`
///     elimination (preserving trapping RHS, EVM carry/borrow chains, and
///     EVM gas register variable).
/// Function-local, deterministic, no shared mutable state.
///
/// Design references:
///   - Dominator-tree scoped hash-table GVN/CSE with undo stacks follows
///     Cooper & Torczon / Simpson's DVNT (Dominator-based Value Numbering
///     Technique) and LLVM's `EarlyCSE` scoped table design.
///   - Redundant load elimination and store-to-load forwarding follow LLVM
///     `EarlyCSE` / `GVN` memory-value reuse rules, strictly conservative on
///     aliasing stores, calls, and Wasm trap ordering.
class MIRValueOpt {
public:
  void runOnMFunction(MFunction &Func);
};

} // namespace COMPILER
