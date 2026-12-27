// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/common/common_defs.h"

namespace llvm {
class Module;
class Function;
} // namespace llvm
namespace COMPILER {
class MModule;
class MFunction;
class MFunctionType;
class LazyJITCompiler;
class WasmFrontendContext;

namespace native {
using Slot = std::atomic<uint8_t *>;
using Entries = std::vector<uint8_t *>;

llvm::Function *declare(llvm::Module &IR, MFunctionType *Type, unsigned Index);
void lower(llvm::Module &IR, MFunction &Func, const Entries &Stubs);
struct Counter {
  std::atomic<uint64_t> *Remaining;
  void *Cookie;
  void (*Callback)(void *) noexcept;
};
uint8_t *compileLoopCounter(MModule &Mod, Counter Tick);
Entries compileWasm(WasmFrontendContext &Ctx, MModule &Mod, bool Fast,
                    const Entries &Stubs = {}, unsigned Index = 0,
                    const Counter *Entry = nullptr);
Entries compileStubs(MModule &Mod, LazyJITCompiler &Compiler, Slot *Slots);
uint8_t *compileOSR(MFunction &Func, const Entries &Stubs,
                    std::atomic<uint64_t> &EntriesTaken);
uint8_t *compileEVM(MFunction &Func, bool Fast);
} // namespace native
} // namespace COMPILER
