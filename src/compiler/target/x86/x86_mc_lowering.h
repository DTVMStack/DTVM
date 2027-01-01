/**
 * Copyright (C) 2021-2023 the DTVM authors
 */
// Part of the LLVM Project, under the Apache License v2.0 with LLVM Exceptions.
// See https://llvm.org/LICENSE.txt for license information.
// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
#pragma once

#include "compiler/cgir/mc_lowering.h"
#include "compiler/target/x86/walk_region.h"

namespace COMPILER {

// Only available for a private, defined Wasm memory.
struct WalkMemory {
  size_t BaseOffset = 0;
  uint32_t InitialPages = 0;
  // Stack-owned by the serial resolver for a short first i32 argument.
  WalkRegion *DeferredWalk = nullptr;
};

class X86MCLowering final : public MCLowering<X86MCLowering> {
public:
  using MCLowering::MCLowering;
  void runOnCgFunction(CgFunction &Function, uint32_t LazyWasmFunctions = 0,
                       WalkMemory Memory = {});
  void finalize() { MCLowering::finalize(!DirectText); }
  bool hasDirectText() const { return DirectText; }
  void emitBasicBlockInstructions(CgBasicBlock *MBB);
  void emitInstruction(CgInstruction *MI);

private:
  bool tryEmitDirectText(uint32_t NumFunctions, WalkMemory Memory);

  template <typename Emit> void emitInstructions(CgInstruction *MI, Emit &&Add);
  bool DirectText = false;
};

} // namespace COMPILER
