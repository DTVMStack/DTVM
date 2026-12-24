// Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef WASM_FRONTEND_WASM_INLINER_H
#define WASM_FRONTEND_WASM_INLINER_H

#include "common/type.h"
#include <cstdint>
#include <vector>

namespace zen {
namespace runtime {
class Module;
} // namespace runtime
namespace common {
enum class WASMType : uint8_t;
} // namespace common
} // namespace zen

namespace COMPILER {

class FunctionMirBuilder;
class Variable;

// Design reference:
//   Inspired by the Wasmtime/Cranelift Wasm-level function inliner design
//   (Nick Fitzgerald, "A Function Inliner for Wasmtime and Cranelift",
//   Bytecode Alliance Blog, Nov 2025,
//   https://fitzgen.com/2025/11/19/inliner.html). Adapted to DTVM's single-pass
//   `FunctionMirBuilder` with strict static callee-size, caller-budget, depth,
//   and recursion-cycle bounds.
//
//   Cost-benefit model:
//     - Cold / non-loop sites keep the 64 B callee limit and 512 B per-caller
//       budget so startup and compile time do not regress.
//     - Loop call sites targeting straight-line, call-free leaf callees get a
//       bounded size bonus (96 B without constant arguments, 224 B when at
//       least one argument is a compile-time constant) and a 2048 B per-caller
//       budget so constant-indexed helpers inline and fold downstream.
//     - Callees larger than 64 B are capped to depth 1 to prevent nested
//       code-size explosion.
class WasmInliner {
public:
  static constexpr uint32_t MaxCalleeCodeSize = 64;
  static constexpr uint32_t MaxLoopCalleeCodeSize = 96;
  static constexpr uint32_t MaxStraightLineLoopCalleeSize = 224;
  static constexpr uint32_t MaxCallerInlinedBytes = 512;
  static constexpr uint32_t MaxLoopCallerInlinedBytes = 2048;
  static constexpr uint32_t MaxInlineDepth = 2;
  static constexpr uint32_t MaxCalleeLocals = 32;

  struct InlineLimits {
    uint32_t MaxCodeSize = MaxCalleeCodeSize;
    uint32_t MaxRemainingBytes = MaxCallerInlinedBytes;
    uint32_t RemainingDepth = MaxInlineDepth;
    uint32_t MaxLocals = MaxCalleeLocals;
    bool InLoop = false;
    bool HasConstArg = false;
    uint32_t MaxLoopCodeSize = MaxLoopCalleeCodeSize;
    uint32_t MaxLoopRemainingBytes = MaxLoopCallerInlinedBytes;
  };

  struct CalleeInlineInfo {
    bool Eligible = false;
    bool UsesMemory = false;
    bool HasCalls = false;
    bool StraightLine = true;
    uint32_t OwnCodeSize = 0;
    uint32_t TotalCodeSize = 0;
  };

  // Statically and deterministically checks whether ModuleFuncIdx is a safe,
  // loop-free, provably terminating leaf (or bounded nested leaf) callee.
  static CalleeInlineInfo analyzeCallee(const zen::runtime::Module &Mod,
                                        uint32_t ModuleFuncIdx,
                                        const InlineLimits &Limits,
                                        const uint32_t *ActiveFuncs,
                                        uint32_t ActiveCount);

  // Emits the analyzed callee's Wasm body directly into Builder inside an
  // isolated CtrlBlockKind::BLOCK. Returns the callee's result operand
  // (empty Operand if void).
  static bool emitInlineBody(FunctionMirBuilder &Builder,
                             uint32_t ModuleFuncIdx,
                             const std::vector<Variable *> &CalleeVars,
                             zen::common::WASMType RetType,
                             Variable *&OutResultVar, bool &OutHasResult);
};

} // namespace COMPILER

#endif // WASM_FRONTEND_WASM_INLINER_H
