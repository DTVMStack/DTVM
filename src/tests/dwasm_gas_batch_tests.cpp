// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/context.h"
#include "compiler/mir/function.h"
#include "compiler/mir/module.h"
#include "compiler/mir/pass/dead_basicblock_elim.h"
#include "compiler/mir/pass/dwasm_gas_batch.h"
#include "compiler/mir/pass/peephole.h"
#include "compiler/mir/pass/verifier.h"
#include "compiler/wasm_frontend/wasm_mir_compiler.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "zetaengine.h"

#include "llvm/Support/raw_ostream.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace COMPILER;
using zen::common::ErrorCode;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::common::UntypedValue;
using zen::common::WASMType;
using zen::runtime::CodeEntry;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;
using zen::runtime::TypeEntry;

namespace {

void finishLitmus(MFunction &F) {
#ifdef NDEBUG
  F.detachFromPool();
#else
  (void)F;
#endif
}

// ============================================================================
// Minimal deterministic WebAssembly 1.0 MVP binary encoder for test modules
// ============================================================================

namespace wasm_enc {

constexpr uint8_t kI32 = 0x7f;
constexpr uint8_t kI64 = 0x7e;
constexpr uint8_t kF64 = 0x7c;
constexpr uint8_t kVoid = 0x40;

// Opcodes
constexpr uint8_t kOpBlock = 0x02;
constexpr uint8_t kOpLoop = 0x03;
constexpr uint8_t kOpIf = 0x04;
constexpr uint8_t kOpElse = 0x05;
constexpr uint8_t kOpEnd = 0x0b;
constexpr uint8_t kOpBr = 0x0c;
constexpr uint8_t kOpBrIf = 0x0d;
constexpr uint8_t kOpCall = 0x10;
constexpr uint8_t kOpDrop = 0x1a;
constexpr uint8_t kOpLocalGet = 0x20;
constexpr uint8_t kOpLocalSet = 0x21;
constexpr uint8_t kOpLocalTee = 0x22;
constexpr uint8_t kOpGlobalGet = 0x23;
constexpr uint8_t kOpGlobalSet = 0x24;
constexpr uint8_t kOpI32Load = 0x28;
constexpr uint8_t kOpI32Load8U = 0x2d;
constexpr uint8_t kOpI32Store = 0x36;
constexpr uint8_t kOpI32Store8 = 0x3a;
constexpr uint8_t kOpMemoryGrow = 0x40;
constexpr uint8_t kOpI32Const = 0x41;
constexpr uint8_t kOpI64Const = 0x42;
constexpr uint8_t kOpF64Const = 0x44;
constexpr uint8_t kOpI32Eqz = 0x45;
constexpr uint8_t kOpI32Ne = 0x47;
constexpr uint8_t kOpI32LtS = 0x48;
constexpr uint8_t kOpI32LtU = 0x49;
constexpr uint8_t kOpI32GtS = 0x4a;
constexpr uint8_t kOpI32GtU = 0x4b;
constexpr uint8_t kOpI32LeU = 0x4d;
constexpr uint8_t kOpI32GeS = 0x4e;
constexpr uint8_t kOpI32GeU = 0x4f;
constexpr uint8_t kOpI64GeU = 0x5a;
constexpr uint8_t kOpI32Add = 0x6a;
constexpr uint8_t kOpI32Sub = 0x6b;
constexpr uint8_t kOpI32Mul = 0x6c;
constexpr uint8_t kOpI32DivS = 0x6d;
constexpr uint8_t kOpI32DivU = 0x6e;
constexpr uint8_t kOpI32RemS = 0x6f;
constexpr uint8_t kOpI32RemU = 0x70;
constexpr uint8_t kOpI32Xor = 0x73;
constexpr uint8_t kOpI32Shl = 0x74;
constexpr uint8_t kOpI64Add = 0x7c;
constexpr uint8_t kOpI32TruncF64S = 0xaa;
constexpr uint8_t kOpI64ExtendI32U = 0xad;

using Bytes = std::vector<uint8_t>;

void writeU32(Bytes &Out, uint32_t V) {
  do {
    uint8_t B = static_cast<uint8_t>(V & 0x7fu);
    V >>= 7;
    if (V != 0) {
      B |= 0x80u;
    }
    Out.push_back(B);
  } while (V != 0);
}

void writeS32(Bytes &Out, int32_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7f);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80u;
    }
    Out.push_back(B);
  }
}

void writeS64(Bytes &Out, int64_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7f);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80u;
    }
    Out.push_back(B);
  }
}

void writeStr(Bytes &Out, const std::string &S) {
  writeU32(Out, static_cast<uint32_t>(S.size()));
  Out.insert(Out.end(), S.begin(), S.end());
}

void emitI32Const(Bytes &B, int32_t V) {
  B.push_back(kOpI32Const);
  writeS32(B, V);
}

void emitI64Const(Bytes &B, int64_t V) {
  B.push_back(kOpI64Const);
  writeS64(B, V);
}

void emitGas(Bytes &B, uint64_t Cost) {
  emitI64Const(B, static_cast<int64_t>(Cost));
  B.push_back(kOpCall);
  writeU32(B, 0); // Func 0 is always __instrumented_use_gas
}

void emitLocalGet(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalGet);
  writeU32(B, Idx);
}

void emitLocalSet(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalSet);
  writeU32(B, Idx);
}

void emitLocalTee(Bytes &B, uint32_t Idx) {
  B.push_back(kOpLocalTee);
  writeU32(B, Idx);
}

void emitMemOp(Bytes &B, uint8_t Op, uint32_t Align, uint32_t Offset) {
  B.push_back(Op);
  writeU32(B, Align);
  writeU32(B, Offset);
}

struct FuncDef {
  std::string Name;
  std::vector<uint8_t> Params;
  std::vector<uint8_t> Results;
  std::vector<std::pair<uint32_t, uint8_t>> Locals;
  Bytes Body;
};

struct ModuleBuilder {
  bool HasMemory = true;
  uint32_t InitMemPages = 1;
  uint32_t MaxMemPages = 2;
  bool HasGlobalI64 = true;
  std::vector<FuncDef> Funcs;

  ModuleBuilder() {
    // Func 0: __instrumented_use_gas(i64) -> ()
    FuncDef GasFn;
    GasFn.Name = "__instrumented_use_gas";
    GasFn.Params = {kI64};
    Funcs.push_back(std::move(GasFn));
  }

  uint32_t addFunc(FuncDef Fn) {
    uint32_t Idx = static_cast<uint32_t>(Funcs.size());
    Funcs.push_back(std::move(Fn));
    return Idx;
  }

  Bytes finish() const {
    Bytes Out = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

    auto appendSection = [&](uint8_t SecId, const Bytes &Payload) {
      Out.push_back(SecId);
      writeU32(Out, static_cast<uint32_t>(Payload.size()));
      Out.insert(Out.end(), Payload.begin(), Payload.end());
    };

    // Section 1: Type (one unique type per function for simplicity).
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (const auto &Fn : Funcs) {
        Sec.push_back(0x60);
        writeU32(Sec, static_cast<uint32_t>(Fn.Params.size()));
        Sec.insert(Sec.end(), Fn.Params.begin(), Fn.Params.end());
        writeU32(Sec, static_cast<uint32_t>(Fn.Results.size()));
        Sec.insert(Sec.end(), Fn.Results.begin(), Fn.Results.end());
      }
      appendSection(1, Sec);
    }

    // Section 3: Function
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (uint32_t I = 0; I < Funcs.size(); ++I) {
        writeU32(Sec, I);
      }
      appendSection(3, Sec);
    }

    // Section 5: Memory
    if (HasMemory) {
      Bytes Sec;
      writeU32(Sec, 1);
      Sec.push_back(0x01); // has max
      writeU32(Sec, InitMemPages);
      writeU32(Sec, MaxMemPages);
      appendSection(5, Sec);
    }

    // Section 6: Global (single mutable i64 initialized to 0)
    if (HasGlobalI64) {
      Bytes Sec;
      writeU32(Sec, 1);
      Sec.push_back(kI64);
      Sec.push_back(0x01); // mut
      emitI64Const(Sec, 0);
      Sec.push_back(kOpEnd);
      appendSection(6, Sec);
    }

    // Section 7: Export
    {
      Bytes Sec;
      uint32_t NumExports = 0;
      for (const auto &Fn : Funcs) {
        if (!Fn.Name.empty()) {
          ++NumExports;
        }
      }
      writeU32(Sec, NumExports);
      for (uint32_t I = 0; I < Funcs.size(); ++I) {
        if (Funcs[I].Name.empty()) {
          continue;
        }
        writeStr(Sec, Funcs[I].Name);
        Sec.push_back(0x00); // func
        writeU32(Sec, I);
      }
      appendSection(7, Sec);
    }

    // Section 10: Code
    {
      Bytes Sec;
      writeU32(Sec, static_cast<uint32_t>(Funcs.size()));
      for (const auto &Fn : Funcs) {
        Bytes Code;
        writeU32(Code, static_cast<uint32_t>(Fn.Locals.size()));
        for (const auto &[Count, Ty] : Fn.Locals) {
          writeU32(Code, Count);
          Code.push_back(Ty);
        }
        Code.insert(Code.end(), Fn.Body.begin(), Fn.Body.end());
        Code.push_back(kOpEnd);
        writeU32(Sec, static_cast<uint32_t>(Code.size()));
        Sec.insert(Sec.end(), Code.begin(), Code.end());
      }
      appendSection(10, Sec);
    }

    return Out;
  }
};

// Build the comprehensive differential-testing Wasm module containing 12
// gas-metered kernel functions covering all supported loop shapes, predicates,
// memory proofs, and trap-safety fallbacks.
Bytes buildDifferentialSuiteWasm() {
  ModuleBuilder M;

  // 1. sum_ult_bottom(n: i32) -> i32: bottom-tested i <u n, step +1, cost 7
  {
    FuncDef F;
    F.Name = "sum_ult_bottom";
    F.Params = {kI32};
    F.Results = {kI32};
    F.Locals = {{2, kI32}}; // 1: i, 2: acc
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitI32Const(B, 0);
    B.push_back(kOpI32GtU);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 7);
    emitLocalGet(B, 2);
    emitLocalGet(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    emitLocalGet(B, 1);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 1);
    emitLocalGet(B, 0);
    B.push_back(kOpI32LtU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 2);
    M.addFunc(std::move(F));
  }

  // 2. sum_ule_top(start: i32, end: i32) -> i32: top-tested i <=u end (exit if
  //    i >u end), step +1, cost 11 in body
  {
    FuncDef F;
    F.Name = "sum_ule_top";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 2: acc
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32GtU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 11);
    emitLocalGet(B, 2);
    emitLocalGet(B, 0);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 0);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 2);
    M.addFunc(std::move(F));
  }

  // 3. sum_slt_step3(start: i32, end: i32) -> i32: signed <s, step +3, cost 9,
  //    bottom-tested (exercises negative start/end and step > 1)
  {
    FuncDef F;
    F.Name = "sum_slt_step3";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 2: acc
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32LtS);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 9);
    emitLocalGet(B, 2);
    emitLocalGet(B, 0);
    B.push_back(kOpI32Xor);
    emitI32Const(B, 31);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    emitLocalGet(B, 0);
    emitI32Const(B, 3);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 0);
    emitLocalGet(B, 1);
    B.push_back(kOpI32LtS);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 2);
    M.addFunc(std::move(F));
  }

  // 4. countdown_gt_u(n: i32) -> i32: bottom-tested rem >u 0, step -1, cost 5
  {
    FuncDef F;
    F.Name = "countdown_gt_u";
    F.Params = {kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 1: acc
    auto &B = F.Body;
    emitLocalGet(B, 0);
    emitI32Const(B, 0);
    B.push_back(kOpI32GtU);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 5);
    emitLocalGet(B, 1);
    emitLocalGet(B, 0);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 1);
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalTee(B, 0);
    emitI32Const(B, 0);
    B.push_back(kOpI32GtU);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 1);
    M.addFunc(std::move(F));
  }

  // 5. countdown_ne_tee(n: i32) -> i32: br_if (local.tee n (n - 1)), cost 13
  {
    FuncDef F;
    F.Name = "countdown_ne_tee";
    F.Params = {kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 1: acc
    auto &B = F.Body;
    emitLocalGet(B, 0);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 13);
    emitLocalGet(B, 1);
    emitLocalGet(B, 0);
    emitI32Const(B, 3);
    B.push_back(kOpI32Mul);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 1);
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalTee(B, 0);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 1);
    M.addFunc(std::move(F));
  }

  // 6. sum_i64_dual_gas(n: i64) -> i64: top-tested i64, header gas 17 + body
  //    gas 5 = 22/iter, writes global 0 on each completed iteration
  {
    FuncDef F;
    F.Name = "sum_i64_dual_gas";
    F.Params = {kI64};
    F.Results = {kI64};
    F.Locals = {{2, kI64}}; // 1: i, 2: acc
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 17);
    emitLocalGet(B, 1);
    emitLocalGet(B, 0);
    B.push_back(kOpI64GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 5);
    emitLocalGet(B, 2);
    emitLocalGet(B, 1);
    emitI64Const(B, 1);
    B.push_back(kOpI64Add);
    B.push_back(kOpI64Add);
    emitLocalTee(B, 2);
    B.push_back(kOpGlobalSet);
    writeU32(B, 0);
    emitLocalGet(B, 1);
    emitI64Const(B, 1);
    B.push_back(kOpI64Add);
    emitLocalSet(B, 1);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 2);
    M.addFunc(std::move(F));
  }

  // 7. memcpy_fwd_i32(dst: i32, src: i32, n: i32) -> i32: stepped pointers
  //    src += 4, dst += 4, i32.load + i32.store, cost 19/iter
  {
    FuncDef F;
    F.Name = "memcpy_fwd_i32";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{2, kI32}}; // 3: i, 4: csum
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 19);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    emitMemOp(B, kOpI32Load, 2, 0);
    emitMemOp(B, kOpI32Store, 2, 0);
    emitLocalGet(B, 4);
    emitLocalGet(B, 0);
    emitMemOp(B, kOpI32Load, 2, 0);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 4);
    emitLocalGet(B, 0);
    emitI32Const(B, 4);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 0);
    emitLocalGet(B, 1);
    emitI32Const(B, 4);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 1);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 4);
    M.addFunc(std::move(F));
  }

  // 8. memcpy_bwd_i8(dst: i32, src: i32, n: i32) -> i32: backward overlapping
  //    byte copy (dst -= 1, src -= 1, countdown != 0), cost 11/iter
  {
    FuncDef F;
    F.Name = "memcpy_bwd_i8";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 3: csum
    auto &B = F.Body;
    emitLocalGet(B, 2);
    B.push_back(kOpIf);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitGas(B, 11);
    emitLocalGet(B, 0);
    emitLocalGet(B, 1);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    emitMemOp(B, kOpI32Store8, 0, 0);
    emitLocalGet(B, 3);
    emitLocalGet(B, 0);
    emitMemOp(B, kOpI32Load8U, 0, 0);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    emitLocalGet(B, 0);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalSet(B, 0);
    emitLocalGet(B, 1);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalSet(B, 1);
    emitLocalGet(B, 2);
    emitI32Const(B, 1);
    B.push_back(kOpI32Sub);
    emitLocalTee(B, 2);
    B.push_back(kOpBrIf);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 3);
    M.addFunc(std::move(F));
  }

  // 9. dot_indexed(baseA: i32, baseB: i32, n: i32) -> i32:
  //    baseA + (i << 2) and baseB + (i << 2), cost 23/iter
  {
    FuncDef F;
    F.Name = "dot_indexed";
    F.Params = {kI32, kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{2, kI32}}; // 3: i, 4: acc
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 3);
    emitLocalGet(B, 2);
    B.push_back(kOpI32LtU);
    B.push_back(kOpI32Eqz);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 23);
    emitLocalGet(B, 4);
    emitLocalGet(B, 0);
    emitLocalGet(B, 3);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load, 2, 0);
    emitLocalGet(B, 1);
    emitLocalGet(B, 3);
    emitI32Const(B, 2);
    B.push_back(kOpI32Shl);
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load, 2, 0);
    B.push_back(kOpI32Mul);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 4);
    emitLocalGet(B, 3);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 4);
    M.addFunc(std::move(F));
  }

  // 10. mem_large_offset(base: i32, n: i32) -> i32: memarg offset 0x80000004
  //     (> INT32_MAX, always OOB on 1-page memory; exercises large-offset
  //     extraction & OOB trap priority)
  {
    FuncDef F;
    F.Name = "mem_large_offset";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{2, kI32}}; // 2: i, 3: acc
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 2);
    emitLocalGet(B, 1);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 7);
    emitLocalGet(B, 3);
    emitLocalGet(B, 0);
    emitLocalGet(B, 2);
    B.push_back(kOpI32Add);
    emitMemOp(B, kOpI32Load, 2, 0x80000004u);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 3);
    emitLocalGet(B, 2);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 3);
    M.addFunc(std::move(F));
  }

  // 11. div_trap_priority(n: i32, zero_at: i32) -> i32: trapping i32.div_s
  //     inside counted loop (MUST NOT be batched)
  {
    FuncDef F;
    F.Name = "div_trap_priority";
    F.Params = {kI32, kI32};
    F.Results = {kI32};
    F.Locals = {{2, kI32}}; // 2: i, 3: acc
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 2);
    emitLocalGet(B, 0);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, 100);
    emitLocalGet(B, 3);
    emitI32Const(B, 1000);
    emitLocalGet(B, 1);
    emitLocalGet(B, 2);
    B.push_back(kOpI32Sub);
    B.push_back(kOpI32DivS);
    B.push_back(kOpI32Add);
    emitLocalTee(B, 3);
    B.push_back(kOpI64ExtendI32U);
    B.push_back(kOpGlobalSet);
    writeU32(B, 0);
    emitLocalGet(B, 2);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 2);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 3);
    M.addFunc(std::move(F));
  }

  // 12. huge_gas_overflow(n: i32) -> i32: cost = (UINT64_MAX / 16) + 1
  //     (K * C overflows uint64_t -> MUST NOT be batched)
  {
    FuncDef F;
    F.Name = "huge_gas_overflow";
    F.Params = {kI32};
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // 1: i
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, 1);
    emitLocalGet(B, 0);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    emitGas(B, (std::numeric_limits<uint64_t>::max() / 16u) + 1u);
    emitLocalGet(B, 1);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, 1);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, 1);
    M.addFunc(std::move(F));
  }

  return M.finish();
}

// Build a module with intentionally unsafe / ineligible loops to verify
// DwasmGasBatch strictly rejects every one of them (NumBatched == 0).
Bytes buildRejectSuiteWasm() {
  ModuleBuilder M;

  // Helper empty callee (func 1) for testing call rejection
  {
    FuncDef F;
    F.Name = "helper_noop";
    M.addFunc(std::move(F));
  }

  auto makeTopLoop = [&](const std::string &Name, std::vector<uint8_t> Params,
                         std::vector<std::pair<uint32_t, uint8_t>> ExtraLocals,
                         const Bytes &LoopInner, uint64_t GasCost = 10,
                         bool DynamicGas = false) {
    FuncDef F;
    F.Name = Name;
    F.Params = std::move(Params);
    F.Results = {kI32};
    F.Locals = {{1, kI32}}; // IV at idx = Params.size()
    for (auto L : ExtraLocals) {
      F.Locals.push_back(L);
    }
    const uint32_t IVIdx = static_cast<uint32_t>(F.Params.size());
    auto &B = F.Body;
    B.push_back(kOpBlock);
    B.push_back(kVoid);
    B.push_back(kOpLoop);
    B.push_back(kVoid);
    emitLocalGet(B, IVIdx);
    emitLocalGet(B, 0);
    B.push_back(kOpI32GeU);
    B.push_back(kOpBrIf);
    writeU32(B, 1);
    if (DynamicGas) {
      emitLocalGet(B, 1);
      B.push_back(kOpCall);
      writeU32(B, 0);
    } else {
      emitGas(B, GasCost);
    }
    B.insert(B.end(), LoopInner.begin(), LoopInner.end());
    emitLocalGet(B, IVIdx);
    emitI32Const(B, 1);
    B.push_back(kOpI32Add);
    emitLocalSet(B, IVIdx);
    B.push_back(kOpBr);
    writeU32(B, 0);
    B.push_back(kOpEnd);
    B.push_back(kOpEnd);
    emitLocalGet(B, IVIdx);
    M.addFunc(std::move(F));
  };

  // 1. div_s
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    emitLocalGet(Inner, 2);
    Inner.push_back(kOpI32DivS);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_div_s", {kI32, kI32}, {}, Inner);
  }
  // 2. div_u
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    emitLocalGet(Inner, 2);
    Inner.push_back(kOpI32DivU);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_div_u", {kI32, kI32}, {}, Inner);
  }
  // 3. rem_s
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    emitLocalGet(Inner, 2);
    Inner.push_back(kOpI32RemS);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_rem_s", {kI32, kI32}, {}, Inner);
  }
  // 4. rem_u
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    emitLocalGet(Inner, 2);
    Inner.push_back(kOpI32RemU);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_rem_u", {kI32, kI32}, {}, Inner);
  }
  // 5. trunc_f64_s
  {
    Bytes Inner;
    Inner.push_back(kOpF64Const);
    for (int I = 0; I < 8; ++I) {
      Inner.push_back(0);
    }
    Inner.push_back(kOpI32TruncF64S);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_trunc_f64_s", {kI32}, {}, Inner);
  }
  // 6. guest call
  {
    Bytes Inner;
    Inner.push_back(kOpCall);
    writeU32(Inner, 1);
    makeTopLoop("reject_call", {kI32}, {}, Inner);
  }
  // 7. memory.grow
  {
    Bytes Inner;
    emitI32Const(Inner, 0);
    Inner.push_back(kOpMemoryGrow);
    Inner.push_back(0);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_mem_grow", {kI32}, {}, Inner);
  }
  // 8. dynamic gas cost
  makeTopLoop("reject_dynamic_gas", {kI32, kI64}, {}, {}, 0, true);
  // 9. u64 batch overflow
  makeTopLoop("reject_gas_overflow", {kI32}, {}, {},
              (std::numeric_limits<uint64_t>::max() / 16u) + 1u);
  // 10. zero gas cost
  makeTopLoop("reject_zero_gas", {kI32}, {}, {}, 0);
  // 11. indirect non-affine memory address load(load(i))
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    emitMemOp(Inner, kOpI32Load, 2, 0);
    emitMemOp(Inner, kOpI32Load, 2, 0);
    Inner.push_back(kOpDrop);
    makeTopLoop("reject_indirect_mem", {kI32}, {}, Inner);
  }
  // 12. multi-branch body (if/else inside loop)
  {
    Bytes Inner;
    emitLocalGet(Inner, 1);
    Inner.push_back(kOpIf);
    Inner.push_back(kVoid);
    emitGas(Inner, 3);
    Inner.push_back(kOpElse);
    emitGas(Inner, 5);
    Inner.push_back(kOpEnd);
    makeTopLoop("reject_branching_body", {kI32}, {}, Inner);
  }

  return M.finish();
}

} // namespace wasm_enc

// ============================================================================
// Helper to compile a single Wasm function to dMIR and verify + dump
// ============================================================================

struct MirCompileResult {
  std::string Dump;
  uint32_t NumBlocks = 0;
  uint32_t NumBatched = 0;
  bool VerifiedBeforePeep = false;
  bool VerifiedAfterDCE = false;
};

MirCompileResult compileFuncToMIR(const std::vector<uint8_t> &WasmBytes,
                                  const char *ExportName,
                                  bool DisableMemMap = false) {
  RuntimeConfig Cfg;
  Cfg.Mode = RunMode::InterpMode; // Load module without running JIT yet
  Cfg.DisableWasmMemoryMap = DisableMemMap;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Cfg);
  EXPECT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("test_mir", WasmBytes.data(), WasmBytes.size());
  EXPECT_TRUE(bool(ModRet));
  zen::runtime::Module *WasmMod = *ModRet;

  uint32_t ExportFuncIdx = 0;
  EXPECT_TRUE(WasmMod->getExportFunc(ExportName, ExportFuncIdx)) << ExportName;
  const uint32_t InternalIdx = ExportFuncIdx - WasmMod->getNumImportFunctions();

  WasmFrontendContext Ctx(*WasmMod);
  Ctx.initialize();
  MModule MMod(Ctx);
  buildAllMIRFuncTypes(Ctx, MMod, *WasmMod);
  TypeEntry *FT = WasmMod->getFunctionType(ExportFuncIdx);
  CodeEntry *CE = WasmMod->getCodeEntry(ExportFuncIdx);
  Ctx.setCurFunc(InternalIdx, FT, CE);

  MFunction MFunc(Ctx, InternalIdx);
  MFunc.setFunctionType(MMod.getFuncType(InternalIdx));
  FunctionMirBuilder Builder(Ctx, MFunc, false);
  EXPECT_TRUE(Builder.compile(&Ctx));

  MirCompileResult Res;
  Res.NumBatched = Builder.getNumBatchedGasLoops();
  {
    std::string Errs;
    llvm::raw_string_ostream ErrOS(Errs);
    MVerifier V1(MMod, MFunc, ErrOS);
    Res.VerifiedBeforePeep = V1.verify();
    EXPECT_TRUE(Res.VerifiedBeforePeep) << ExportName << " pre-peep: " << Errs;
  }

  MIRPeephole Peep;
  Peep.runOnMFunction(MFunc);
  DeadMBasicBlockElim DCE;
  DCE.runOnMFunction(MFunc);

  {
    std::string Errs;
    llvm::raw_string_ostream ErrOS(Errs);
    MVerifier V2(MMod, MFunc, ErrOS);
    Res.VerifiedAfterDCE = V2.verify();
    EXPECT_TRUE(Res.VerifiedAfterDCE) << ExportName << " post-DCE: " << Errs;
  }

  Res.NumBlocks = MFunc.getNumBasicBlocks();
  llvm::raw_string_ostream OS(Res.Dump);
  MFunc.print(OS);
  finishLitmus(MFunc);
  return Res;
}

} // namespace

// ============================================================================
// Pillar 1: Direct MIR Transformation, Rejection Safety & Determinism Tests
// ============================================================================

TEST(DwasmGasBatch, BatchesAllEligibleLoopsAndPassesVerifier) {
  const auto Wasm = wasm_enc::buildDifferentialSuiteWasm();
  const char *Eligible[] = {
      "sum_ult_bottom",   "sum_ule_top",      "sum_slt_step3",
      "countdown_gt_u",   "countdown_ne_tee", "sum_i64_dual_gas",
      "memcpy_fwd_i32",   "memcpy_bwd_i8",    "dot_indexed",
      "mem_large_offset",
  };
  for (bool DisableMemMap : {false, true}) {
    for (const char *Name : Eligible) {
      auto Res = compileFuncToMIR(Wasm, Name, DisableMemMap);
      EXPECT_TRUE(Res.VerifiedBeforePeep) << Name;
      EXPECT_TRUE(Res.VerifiedAfterDCE) << Name;
      EXPECT_EQ(Res.NumBatched, 1u)
          << "Expected DwasmGasBatch to fire on " << Name
          << " (DisableMemMap=" << DisableMemMap << ")\n"
          << Res.Dump;
    }
  }
}

TEST(DwasmGasBatch, RejectsAllUnsafeOrIneligibleLoops) {
  const auto RejectWasm = wasm_enc::buildRejectSuiteWasm();
  const char *Rejected[] = {
      "reject_div_s",    "reject_div_u",        "reject_rem_s",
      "reject_rem_u",    "reject_trunc_f64_s",  "reject_call",
      "reject_mem_grow", "reject_dynamic_gas",  "reject_gas_overflow",
      "reject_zero_gas", "reject_indirect_mem", "reject_branching_body",
  };
  for (const char *Name : Rejected) {
    auto Res = compileFuncToMIR(RejectWasm, Name, false);
    EXPECT_TRUE(Res.VerifiedBeforePeep) << Name;
    EXPECT_TRUE(Res.VerifiedAfterDCE) << Name;
    EXPECT_EQ(Res.NumBatched, 0u) << Name << "\n" << Res.Dump;
  }

  // Also verify div_trap_priority and huge_gas_overflow in the differential
  // suite are untouched (never batched).
  const auto DiffWasm = wasm_enc::buildDifferentialSuiteWasm();
  auto DivRes = compileFuncToMIR(DiffWasm, "div_trap_priority", false);
  EXPECT_TRUE(DivRes.VerifiedBeforePeep && DivRes.VerifiedAfterDCE);
  EXPECT_EQ(DivRes.NumBatched, 0u) << DivRes.Dump;
  auto OverflowRes = compileFuncToMIR(DiffWasm, "huge_gas_overflow", false);
  EXPECT_TRUE(OverflowRes.VerifiedBeforePeep && OverflowRes.VerifiedAfterDCE);
  EXPECT_EQ(OverflowRes.NumBatched, 0u) << OverflowRes.Dump;
}

TEST(DwasmGasBatch, DeterministicMIRAcrossRepeatedAndConcurrentCompiles) {
  const auto Wasm = wasm_enc::buildDifferentialSuiteWasm();
  const char *Targets[] = {"sum_ult_bottom", "sum_i64_dual_gas",
                           "memcpy_fwd_i32", "memcpy_bwd_i8", "dot_indexed"};
  for (const char *Name : Targets) {
    auto ST1 = compileFuncToMIR(Wasm, Name, false);
    auto ST2 = compileFuncToMIR(Wasm, Name, false);
    ASSERT_EQ(ST1.Dump, ST2.Dump) << "ST1 != ST2 for " << Name;

    std::string MT1;
    std::string MT2;
    std::thread T1([&] { MT1 = compileFuncToMIR(Wasm, Name, false).Dump; });
    std::thread T2([&] { MT2 = compileFuncToMIR(Wasm, Name, false).Dump; });
    T1.join();
    T2.join();
    ASSERT_EQ(ST1.Dump, MT1) << "ST1 != MT1 for " << Name;
    ASSERT_EQ(ST1.Dump, MT2) << "ST1 != MT2 for " << Name;
  }
}

// ============================================================================
// Pillar 2: Bounded Exhaustive Mathematical Semantic Verifier (> 200k cases)
// ============================================================================

TEST(DwasmGasBatch, ExhaustiveIVAndRangeProofModelVerifier) {
  auto evalPredU32 = [](CmpInstruction::Predicate P, uint32_t A,
                        uint32_t B) -> bool {
    const int32_t SA = static_cast<int32_t>(A);
    const int32_t SB = static_cast<int32_t>(B);
    switch (P) {
    case CmpInstruction::ICMP_ULT:
      return A < B;
    case CmpInstruction::ICMP_ULE:
      return A <= B;
    case CmpInstruction::ICMP_UGT:
      return A > B;
    case CmpInstruction::ICMP_UGE:
      return A >= B;
    case CmpInstruction::ICMP_SLT:
      return SA < SB;
    case CmpInstruction::ICMP_SLE:
      return SA <= SB;
    case CmpInstruction::ICMP_SGT:
      return SA > SB;
    case CmpInstruction::ICMP_SGE:
      return SA >= SB;
    case CmpInstruction::ICMP_NE:
      return A != B;
    default:
      return false;
    }
  };

  auto batchGuardAdmitsU32 = [&](CmpInstruction::Predicate P, int32_t Step,
                                 bool NeedBottom, uint32_t K, uint32_t V,
                                 uint32_t N) -> bool {
    const bool StepPos = Step > 0;
    const uint32_t StepMag =
        StepPos ? static_cast<uint32_t>(Step) : static_cast<uint32_t>(-Step);
    const uint32_t StepSpan = K * StepMag;
    if (P != CmpInstruction::ICMP_NE) {
      if (!evalPredU32(P, V, N)) {
        return false;
      }
    }
    const uint32_t Diff = StepPos ? (N - V) : (V - N);
    const bool StrictGt =
        NeedBottom &&
        (P == CmpInstruction::ICMP_ULT || P == CmpInstruction::ICMP_SLT ||
         P == CmpInstruction::ICMP_UGT || P == CmpInstruction::ICMP_SGT ||
         P == CmpInstruction::ICMP_NE);
    return StrictGt ? (Diff > StepSpan) : (Diff >= StepSpan);
  };

  const uint32_t Ks[] = {8, 16, 32, 64};
  const int32_t PosSteps[] = {1, 2, 3, 4, 8};
  const int32_t NegSteps[] = {-1, -2, -3, -4, -8};
  const CmpInstruction::Predicate PosPreds[] = {
      CmpInstruction::ICMP_ULT, CmpInstruction::ICMP_ULE,
      CmpInstruction::ICMP_SLT, CmpInstruction::ICMP_SLE,
      CmpInstruction::ICMP_NE};
  const CmpInstruction::Predicate NegPreds[] = {
      CmpInstruction::ICMP_UGT, CmpInstruction::ICMP_UGE,
      CmpInstruction::ICMP_SGT, CmpInstruction::ICMP_SGE,
      CmpInstruction::ICMP_NE};

  const std::vector<uint32_t> EdgeVals = {
      0u,          1u,          2u,          7u,          8u,
      9u,          15u,         16u,         17u,         31u,
      32u,         33u,         63u,         64u,         65u,
      127u,        128u,        129u,        0x7fffffc0u, 0x7ffffffeu,
      0x7fffffffu, 0x80000000u, 0x80000001u, 0x80000040u, 0xffffffc0u,
      0xfffffff0u, 0xfffffffeu, 0xffffffffu,
  };

  uint64_t TotalIVChecks = 0;
  uint64_t TotalIVAdmitted = 0;

  auto runIVSweep = [&](const CmpInstruction::Predicate *Preds, size_t NumPreds,
                        const int32_t *Steps, size_t NumSteps) {
    for (uint32_t K : Ks) {
      for (size_t PI = 0; PI < NumPreds; ++PI) {
        const auto Pred = Preds[PI];
        for (size_t SI = 0; SI < NumSteps; ++SI) {
          const int32_t Step = Steps[SI];
          const uint32_t StepU = static_cast<uint32_t>(Step);
          for (bool NeedBottom : {false, true}) {
            for (uint32_t V : EdgeVals) {
              for (uint32_t N : EdgeVals) {
                ++TotalIVChecks;
                if (!batchGuardAdmitsU32(Pred, Step, NeedBottom, K, V, N)) {
                  continue;
                }
                ++TotalIVAdmitted;
                // Exact reference verification: every single iteration in the
                // K-step batch MUST satisfy continue_cond, and the fast loop
                // target VEnd = V + K * Step MUST be reached on iteration K
                // (never earlier!).
                const uint32_t VEnd = V + K * StepU;
                uint32_t Cur = V;
                for (uint32_t T = 0; T < K; ++T) {
                  const uint32_t Next = Cur + StepU;
                  const uint32_t Tested = NeedBottom ? Next : Cur;
                  ASSERT_TRUE(evalPredU32(Pred, Tested, N))
                      << "IV guard false positive! K=" << K << " Pred=" << Pred
                      << " Step=" << Step << " Bottom=" << NeedBottom
                      << " V=" << V << " N=" << N << " T=" << T;
                  Cur = Next;
                  if (T + 1 < K) {
                    ASSERT_NE(Cur, VEnd) << "Premature VEnd collision!";
                  } else {
                    ASSERT_EQ(Cur, VEnd);
                  }
                }
              }
            }
          }
        }
      }
    }
  };

  runIVSweep(PosPreds, 5, PosSteps, 5);
  runIVSweep(NegPreds, 5, NegSteps, 5);
  EXPECT_GE(TotalIVChecks, 150000u);
  EXPECT_GT(TotalIVAdmitted, 10000u);

  // Exhaustive memory range proof model verifier (> 50,000 cases).
  const uint64_t MemSizes[] = {0, 1, 4, 64, 128, 65536};
  const int64_t Strides[] = {-8, -4, -1, 0, 1, 4, 8};
  const uint64_t Offsets[] = {
      0, 1, 4, 16, 65532, 0x7fffffffULL, 0x80000000ULL, 0xfffffffcULL};
  const uint32_t AccessSizes[] = {1, 2, 4, 8};
  const std::vector<uint32_t> Addrs = {
      0u,          1u,          3u,          4u,          31u,
      32u,         60u,         63u,         64u,         124u,
      128u,        65400u,      65500u,      65532u,      65535u,
      0x7fffffffu, 0x80000000u, 0xfffffff0u, 0xfffffffcu, 0xffffffffu};

  uint64_t TotalMemChecks = 0;
  uint64_t TotalMemAdmitted = 0;
  for (uint32_t K : {8u, 16u, 32u}) {
    for (uint64_t MemSize : MemSizes) {
      for (int64_t Stride : Strides) {
        for (uint64_t Off : Offsets) {
          for (uint32_t Sz : AccessSizes) {
            const uint64_t EndOff = Off + Sz;
            for (uint32_t Addr0 : Addrs) {
              ++TotalMemChecks;
              bool Admitted = false;
              if (Stride >= 0) {
                const uint64_t TotalAdd =
                    uint64_t(K - 1) * static_cast<uint64_t>(Stride) + EndOff;
                Admitted = (uint64_t(Addr0) + TotalAdd) <= MemSize;
              } else {
                const uint64_t Span =
                    uint64_t(K - 1) * static_cast<uint64_t>(-Stride);
                Admitted = (uint64_t(Addr0) >= Span) &&
                           ((uint64_t(Addr0) + EndOff) <= MemSize);
              }
              if (!Admitted) {
                continue;
              }
              ++TotalMemAdmitted;
              // Every single Wasm iteration t in [0, K-1] must be strictly
              // in-bounds under exact Wasm32 wrap32 + unbounded offset + size.
              for (uint32_t T = 0; T < K; ++T) {
                const uint32_t AddrT = static_cast<uint32_t>(
                    uint32_t(Addr0) +
                    T * static_cast<uint32_t>(static_cast<int32_t>(Stride)));
                const uint64_t EndT = uint64_t(AddrT) + Off + Sz;
                ASSERT_LE(EndT, MemSize)
                    << "Memory range proof false positive! K=" << K
                    << " MemSize=" << MemSize << " Stride=" << Stride
                    << " Off=" << Off << " Sz=" << Sz << " Addr0=" << Addr0
                    << " T=" << T;
              }
            }
          }
        }
      }
    }
  }
  EXPECT_GE(TotalMemChecks, 50000u);
  EXPECT_GT(TotalMemAdmitted, 1000u);
}

// ============================================================================
// Pillar 3: >10,000 Real DTVM Multi-Engine Differential Executions
// ============================================================================

namespace {

struct EngineRunner {
  std::string Label;
  std::unique_ptr<Runtime> RT;
  zen::runtime::Module *Mod = nullptr;
  Isolation *Iso = nullptr;
  Instance *Inst = nullptr;
  std::vector<uint8_t> InitMem;

  EngineRunner(std::string Label, RuntimeConfig Cfg,
               const std::vector<uint8_t> &WasmBytes)
      : Label(std::move(Label)) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    RT = Runtime::newRuntime(Cfg);
    EXPECT_NE(RT, nullptr) << this->Label;
    auto ModRet =
        RT->loadModule("diff_mod", WasmBytes.data(), WasmBytes.size());
    EXPECT_TRUE(bool(ModRet)) << this->Label;
    Mod = *ModRet;
    Iso = RT->createManagedIsolation();
    EXPECT_NE(Iso, nullptr) << this->Label;
    auto InstRet = Iso->createInstance(*Mod, 1000000);
    EXPECT_TRUE(bool(InstRet)) << this->Label;
    Inst = *InstRet;

    // Deterministic non-zero initial linear memory pattern (64 KiB).
    const auto &Mem = Inst->getDefaultMemoryInst();
    InitMem.resize(Mem.MemSize);
    for (size_t I = 0; I < InitMem.size(); ++I) {
      InitMem[I] = static_cast<uint8_t>((I * 131u + 17u) & 0xffu);
    }
  }

  ~EngineRunner() {
    if (Iso && Inst) {
      Iso->deleteInstance(Inst);
    }
    if (RT && Iso) {
      RT->deleteManagedIsolation(Iso);
    }
    if (RT && Mod) {
      RT->unloadModule(Mod);
    }
  }

  struct ExecResult {
    bool Ok = false;
    ErrorCode Err = ErrorCode::NoError;
    uint64_t RetBits = 0;
    uint64_t GasLeft = 0;
    uint64_t Global0 = 0;
    std::vector<uint8_t> MemSnapshot;
  };

  ExecResult run(uint32_t FuncIdx, const std::vector<TypedValue> &Args,
                 uint64_t GasBudget, bool CaptureMem) {
    auto &Mem = Inst->getDefaultMemoryInst();
    if (CaptureMem) {
      std::memcpy(Mem.MemBase, InitMem.data(), InitMem.size());
    }
    uint64_t Zero = 0;
    std::memcpy(Inst->getGlobalAddr(0), &Zero, sizeof(Zero));
    Inst->clearError();
    Inst->setGas(GasBudget);

    std::vector<TypedValue> Results;
    const bool Ok = RT->callWasmFunction(*Inst, FuncIdx, Args, Results);

    ExecResult R;
    R.Ok = Ok && !Inst->hasError();
    R.Err = Inst->hasError() ? Inst->getError().getCode() : ErrorCode::NoError;
    R.GasLeft = Inst->getGas();
    std::memcpy(&R.Global0, Inst->getGlobalAddr(0), sizeof(R.Global0));
    if (R.Ok && !Results.empty()) {
      if (Results[0].Type == WASMType::I64) {
        R.RetBits = static_cast<uint64_t>(Results[0].Value.I64);
      } else {
        R.RetBits = static_cast<uint32_t>(Results[0].Value.I32);
      }
    }
    if (CaptureMem) {
      R.MemSnapshot.assign(Mem.MemBase, Mem.MemBase + Mem.MemSize);
    }
    return R;
  }
};

TypedValue tvI32(uint32_t V) {
  return TypedValue(UntypedValue(static_cast<int32_t>(V)), WASMType::I32);
}

TypedValue tvI64(uint64_t V) {
  return TypedValue(UntypedValue(static_cast<int64_t>(V)), WASMType::I64);
}

} // namespace

TEST(DwasmGasBatch, DifferentialMultiEngineExactSemantics) {
  const auto Wasm = wasm_enc::buildDifferentialSuiteWasm();

  std::vector<std::unique_ptr<EngineRunner>> Engines;
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::InterpMode;
    Engines.push_back(std::make_unique<EngineRunner>("interp", Cfg, Wasm));
  }
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::SinglepassMode;
    Cfg.DisableWasmMemoryMap = false;
    Engines.push_back(
        std::make_unique<EngineRunner>("singlepass.guarded", Cfg, Wasm));
  }
  {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::SinglepassMode;
    Cfg.DisableWasmMemoryMap = true;
    Engines.push_back(
        std::make_unique<EngineRunner>("singlepass.soft", Cfg, Wasm));
  }
#endif
  for (bool SoftMem : {false, true}) {
    const std::string Suffix = SoftMem ? ".soft" : ".guarded";
    {
      RuntimeConfig Cfg;
      Cfg.Mode = RunMode::MultipassMode;
      Cfg.DisableMultipassMultithread = true;
      Cfg.DisableMultipassGreedyRA = false;
      Cfg.DisableWasmMemoryMap = SoftMem;
      Engines.push_back(std::make_unique<EngineRunner>(
          "multipass.eager.greedy" + Suffix, Cfg, Wasm));
    }
    {
      RuntimeConfig Cfg;
      Cfg.Mode = RunMode::MultipassMode;
      Cfg.DisableMultipassMultithread = true;
      Cfg.DisableMultipassGreedyRA = true;
      Cfg.DisableWasmMemoryMap = SoftMem;
      Engines.push_back(std::make_unique<EngineRunner>(
          "multipass.eager.fast" + Suffix, Cfg, Wasm));
    }
    {
      RuntimeConfig Cfg;
      Cfg.Mode = RunMode::MultipassMode;
      Cfg.EnableMultipassLazy = true;
      Cfg.NumMultipassThreads = 2;
      Cfg.DisableWasmMemoryMap = SoftMem;
      Engines.push_back(std::make_unique<EngineRunner>(
          "multipass.lazy.mt" + Suffix, Cfg, Wasm));
    }
  }

  EngineRunner &Ref = *Engines[0];
  auto getIdx = [&](const char *Name) -> uint32_t {
    uint32_t Idx = 0;
    EXPECT_TRUE(Ref.Mod->getExportFunc(Name, Idx)) << Name;
    return Idx;
  };

  uint64_t TotalExecutions = 0;
  auto checkCase = [&](const char *Name, uint32_t FuncIdx,
                       const std::vector<TypedValue> &Args, uint64_t GasBudget,
                       bool CheckMem) {
    const auto Expected = Ref.run(FuncIdx, Args, GasBudget, CheckMem);
    ++TotalExecutions;
    for (size_t E = 1; E < Engines.size(); ++E) {
      const auto Got = Engines[E]->run(FuncIdx, Args, GasBudget, CheckMem);
      ++TotalExecutions;
      ASSERT_EQ(Got.Ok, Expected.Ok)
          << Name << " engine=" << Engines[E]->Label << " gas=" << GasBudget;
      ASSERT_EQ(Got.Err, Expected.Err)
          << Name << " engine=" << Engines[E]->Label << " gas=" << GasBudget;
      ASSERT_EQ(Got.GasLeft, Expected.GasLeft)
          << Name << " engine=" << Engines[E]->Label << " gas=" << GasBudget;
      ASSERT_EQ(Got.Global0, Expected.Global0)
          << Name << " engine=" << Engines[E]->Label << " gas=" << GasBudget;
      if (Expected.Ok) {
        ASSERT_EQ(Got.RetBits, Expected.RetBits)
            << Name << " engine=" << Engines[E]->Label << " gas=" << GasBudget;
      }
      if (CheckMem) {
        ASSERT_EQ(Got.MemSnapshot, Expected.MemSnapshot)
            << Name << " memory mismatch engine=" << Engines[E]->Label
            << " gas=" << GasBudget;
      }
    }
  };

  constexpr uint32_t K = DwasmGasBatch::kDefaultBatchFactor;
  const std::vector<uint32_t> BoundaryNs = {
      0, 1, 2, 15, 16, 17, K - 1, K, K + 1, 2 * K - 1, 2 * K, 2 * K + 1, 100};

  auto gasGridFor = [&](uint64_t N, uint64_t C) {
    std::vector<uint64_t> Gs = {0, 1};
    if (C > 1) {
      Gs.push_back(C - 1);
    }
    Gs.push_back(C);
    Gs.push_back(C + 1);
    Gs.push_back((K - 1) * C);
    Gs.push_back(K * C - 1);
    Gs.push_back(K * C);
    Gs.push_back(K * C + 1);
    Gs.push_back(2 * K * C - 1);
    Gs.push_back(2 * K * C);
    if (N > 0) {
      Gs.push_back(N * C - 1);
      Gs.push_back(N * C);
      Gs.push_back(N * C + C - 1);
      Gs.push_back(N * C + C);
    }
    Gs.push_back(100000);
    std::sort(Gs.begin(), Gs.end());
    Gs.erase(std::unique(Gs.begin(), Gs.end()), Gs.end());
    return Gs;
  };

  // 1. sum_ult_bottom (cost 7)
  {
    const uint32_t Idx = getIdx("sum_ult_bottom");
    for (uint32_t N : BoundaryNs) {
      for (uint64_t G : gasGridFor(N, 7)) {
        checkCase("sum_ult_bottom", Idx, {tvI32(N)}, G, false);
      }
    }
  }

  // 2. sum_ule_top (cost 11), including start > end and near UINT32_MAX
  {
    const uint32_t Idx = getIdx("sum_ule_top");
    const std::pair<uint32_t, uint32_t> Pairs[] = {
        {0, 0},
        {5, 3},
        {0, 31},
        {0, 32},
        {0, 33},
        {10, 74},
        {0xfffffff0u, 0xfffffffeu},
        {0xffffffd0u, 0xfffffffeu},
        {0xffffffd0u, 0xffffffffu},
    };
    for (auto [S, E] : Pairs) {
      const uint64_t Trips = (S <= E) ? (uint64_t(E) - S + 1) : 0;
      for (uint64_t G : gasGridFor(Trips, 11)) {
        checkCase("sum_ule_top", Idx, {tvI32(S), tvI32(E)}, G, false);
      }
    }
  }

  // 3. sum_slt_step3 (cost 9), including negative ranges and INT32_MAX edge
  {
    const uint32_t Idx = getIdx("sum_slt_step3");
    const std::pair<int32_t, int32_t> Pairs[] = {
        {0, 0},
        {10, -5},
        {-200, 100},
        {-50, 50},
        {INT32_MIN, INT32_MIN + 200},
        {INT32_MAX - 120, INT32_MAX},
        {INT32_MAX - 5, INT32_MAX},
    };
    for (auto [S, E] : Pairs) {
      for (uint64_t G : gasGridFor(64, 9)) {
        checkCase(
            "sum_slt_step3", Idx,
            {tvI32(static_cast<uint32_t>(S)), tvI32(static_cast<uint32_t>(E))},
            G, false);
      }
    }
  }

  // 4. countdown_gt_u (cost 5) and 5. countdown_ne_tee (cost 13)
  {
    const uint32_t IdxGt = getIdx("countdown_gt_u");
    const uint32_t IdxNe = getIdx("countdown_ne_tee");
    for (uint32_t N : BoundaryNs) {
      for (uint64_t G : gasGridFor(N, 5)) {
        checkCase("countdown_gt_u", IdxGt, {tvI32(N)}, G, false);
      }
      for (uint64_t G : gasGridFor(N, 13)) {
        checkCase("countdown_ne_tee", IdxNe, {tvI32(N)}, G, false);
      }
    }
  }

  // 6. sum_i64_dual_gas (header 17 + body 5 = 22/iter, writes global 0)
  {
    const uint32_t Idx = getIdx("sum_i64_dual_gas");
    for (uint32_t N : BoundaryNs) {
      auto Gs = gasGridFor(N, 22);
      // Include exact boundary between header gas (17) and body gas (5)!
      Gs.push_back(16);
      Gs.push_back(17);
      Gs.push_back(21);
      Gs.push_back(K * 22 + 16);
      Gs.push_back(K * 22 + 17);
      Gs.push_back(N * 22 + 16);
      Gs.push_back(N * 22 + 17);
      for (uint64_t G : Gs) {
        checkCase("sum_i64_dual_gas", Idx, {tvI64(N)}, G, false);
      }
    }
  }

  // 7. memcpy_fwd_i32 (cost 19): in-bounds, overlapping, exact-end, OOB at
  //    first/middle/last element of batch, and uint32 wraparound!
  {
    const uint32_t Idx = getIdx("memcpy_fwd_i32");
    struct MemCase {
      uint32_t Dst;
      uint32_t Src;
      uint32_t N;
    };
    const MemCase Cases[] = {
        {0, 256, 0},
        {0, 256, 1},
        {0, 256, K - 1},
        {0, 256, K},
        {0, 256, K + 1},
        {0, 256, 2 * K + 6},
        {104, 100, 2 * K + 6},     // Overlapping forward self-propagation!
        {65536 - 4 * K, 0, K},     // Exact last byte in bounds (65536)
        {65536 - 4 * K + 1, 0, K}, // OOB on LAST element of batch 1!
        {65536 - 4 * (K / 2), 0, 2 * K}, // OOB mid-batch 1!
        {65536 - 4 * (K + K / 2), 0,
         2 * K},                    // Batch 1 ok, batch 2 OOB mid-batch!
        {0, 65536 - 4 * 10, K + 8}, // Src OOB mid-batch!
        {65536, 0, K + 8},          // OOB on very first element!
        {0xfffffff0u, 0, K + 8},    // uint32 wraparound on dst!
        {0, 0xfffffff4u, K + 8},    // uint32 wraparound on src!
    };
    for (const auto &C : Cases) {
      for (uint64_t G :
           {uint64_t(0), uint64_t(18), uint64_t(19), uint64_t(10 * 19),
            uint64_t((K - 1) * 19), uint64_t(K * 19 - 1), uint64_t(K * 19),
            uint64_t((K + K / 2) * 19), uint64_t(100000)}) {
        checkCase("memcpy_fwd_i32", Idx,
                  {tvI32(C.Dst), tvI32(C.Src), tvI32(C.N)}, G, true);
      }
    }
  }

  // 8. memcpy_bwd_i8 (cost 11): backward overlapping copy + underflow to
  //    0xffffffff + OOB at start/mid/end of batch!
  {
    const uint32_t Idx = getIdx("memcpy_bwd_i8");
    struct BwdCase {
      uint32_t Dst;
      uint32_t Src;
      uint32_t N;
    };
    const BwdCase Cases[] = {
        {300, 200, 0},
        {300, 200, 1},
        {300, 200, K - 1},
        {300, 200, K},
        {300, 200, K + 1},
        {243, 239, 2 * K + 12}, // Overlapping backward copy across 2 batches!
        {K - 1, 2 * K, K},      // Exact landing on byte 0 (no underflow!)
        {K - 2, 2 * K,
         K}, // Underflows 0 -> 0xffffffff on LAST iter of batch 1!
        {K + 16, K + 16, 2 * K}, // Batch 1 ok, batch 2 underflows mid-batch!
        {65535, 65535, 2 * K},   // Starts at exact last valid byte
        {65536, 100, 2 * K},     // OOB on iter 0!
        {100, 65536, 2 * K},     // Src OOB on iter 0!
    };
    for (const auto &C : Cases) {
      for (uint64_t G :
           {uint64_t(0), uint64_t(10), uint64_t(11), uint64_t((K - 1) * 11),
            uint64_t(K * 11 - 1), uint64_t(K * 11), uint64_t((K + 16) * 11),
            uint64_t(100000)}) {
        checkCase("memcpy_bwd_i8", Idx,
                  {tvI32(C.Dst), tvI32(C.Src), tvI32(C.N)}, G, true);
      }
    }
  }

  // 9. dot_indexed (cost 23): baseA + (i << 2), baseB + (i << 2), including
  //    wrap32 on base + (i << 2)!
  {
    const uint32_t Idx = getIdx("dot_indexed");
    struct DotCase {
      uint32_t BaseA;
      uint32_t BaseB;
      uint32_t N;
    };
    const DotCase Cases[] = {
        {0, 1024, 0},
        {0, 1024, K},
        {0, 1024, 2 * K + 1},
        {65536 - 4 * (K + 8), 0, K + 8},     // Exact in-bounds end
        {65536 - 4 * (K + 8) + 1, 0, K + 8}, // OOB on last element
        {0xfffffff8u, 0, K + 8},             // Wraps past 0 on iter 2!
    };
    for (const auto &C : Cases) {
      for (uint64_t G : {uint64_t(0), uint64_t(23), uint64_t(K * 23 - 1),
                         uint64_t(K * 23), uint64_t(100000)}) {
        checkCase("dot_indexed", Idx,
                  {tvI32(C.BaseA), tvI32(C.BaseB), tvI32(C.N)}, G, false);
      }
    }
  }

  // 10. mem_large_offset (> INT32_MAX offset)
  {
    const uint32_t Idx = getIdx("mem_large_offset");
    for (uint32_t Base : {0u, 100u, 0x80000000u}) {
      for (uint64_t G :
           {uint64_t(0), uint64_t(6), uint64_t(7), uint64_t(500)}) {
        checkCase("mem_large_offset", Idx, {tvI32(Base), tvI32(2 * K)}, G,
                  false);
      }
    }
  }

  // 11. div_trap_priority (div_s trap priority vs OutOfGas)
  {
    const uint32_t Idx = getIdx("div_trap_priority");
    for (uint32_t ZeroAt : {0u, 5u, K - 1, K, K + 8, 2 * K + 10}) {
      for (uint64_t G :
           {uint64_t(0), uint64_t(99), uint64_t(100), uint64_t(500),
            uint64_t(600), uint64_t(K * 100 - 1), uint64_t(K * 100),
            uint64_t((K + 8) * 100), uint64_t(20000)}) {
        checkCase("div_trap_priority", Idx, {tvI32(2 * K), tvI32(ZeroAt)}, G,
                  false);
      }
    }
  }

  // 12. huge_gas_overflow (cost near UINT64_MAX / 16)
  {
    const uint32_t Idx = getIdx("huge_gas_overflow");
    const uint64_t C = (std::numeric_limits<uint64_t>::max() / 16u) + 1u;
    for (uint64_t G : {uint64_t(0), uint64_t(10000), C - 1, C, C + 1, 2 * C - 1,
                       2 * C, std::numeric_limits<uint64_t>::max()}) {
      checkCase("huge_gas_overflow", Idx, {tvI32(64)}, G, false);
    }
  }

  EXPECT_GE(TotalExecutions, 10000u)
      << "Expected >= 10,000 real DTVM VM differential executions";
  std::fprintf(stderr,
               "[dwasmGasBatchTests] Verified %llu real DTVM VM differential "
               "executions across %zu engine configs with 0 discrepancies.\n",
               static_cast<unsigned long long>(TotalExecutions),
               Engines.size());
}
