// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/cgir/cg_function.h"

namespace COMPILER {

/// X86 CgIR loop optimization pass (GreedyRA pipeline, after CgLoopInfo and
/// before CgSlotIndexes/CgLiveIntervals):
/// 1. Hoists pure, non-trapping, non-EFLAGS-clobbering loop-invariant
///    instructions (wide 64-bit immediates, pure register extensions/copies,
///    register-only LEAs, BMI2 non-flag shifts/rotates) to a dominating loop
///    preheader/predecessor. Preserves dWasm gas-metering and trap semantics.
/// 2. Marks natural loop headers for code alignment during x86 MC emission
///    (following the Intel 64 and IA-32 Architectures Optimization Reference
///    Manual guidance on 16B loop header alignment and 32B JCC erratum
///    boundary avoidance, paired with `X86MCLowering`).
class X86CgLoopOpt {
public:
  explicit X86CgLoopOpt(CgFunction &MF);

private:
  void hoistLoopInvariants(CgFunction &MF);
  void alignLoopHeaders(CgFunction &MF);
};

} // namespace COMPILER
