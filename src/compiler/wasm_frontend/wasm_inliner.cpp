// Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/wasm_frontend/wasm_inliner.h"
#include "common/enums.h"
#include "common/operators.h"
#include "compiler/wasm_frontend/wasm_mir_compiler.h"
#include "runtime/module.h"
#include "utils/wasm.h"
#include <algorithm>

namespace COMPILER {

using WasmOpcode = zen::common::Opcode;
using zen::common::BinaryOperator;
using zen::common::CompareOperator;
using zen::common::getWASMBlockTypeFromOpcode;
using zen::common::UnaryOperator;
using zen::common::WASMType;
using zen::runtime::CodeEntry;
using zen::runtime::TypeEntry;
using zen::utils::readFixedNumber;
using zen::utils::readSafeLEBNumber;
using zen::utils::skipCurrentBlock;

namespace {

bool isValidInlineBlockType(WASMType Ty) {
  switch (Ty) {
  case WASMType::VOID:
  case WASMType::I32:
  case WASMType::I64:
  case WASMType::F32:
  case WASMType::F64:
    return true;
  default:
    return false;
  }
}

bool isFuncActive(uint32_t FuncIdx, const uint32_t *ActiveFuncs,
                  uint32_t ActiveCount) {
  for (uint32_t I = 0; I < ActiveCount; ++I) {
    if (ActiveFuncs[I] == FuncIdx) {
      return true;
    }
  }
  return false;
}

bool skipMemArg(const uint8_t *&Ip, const uint8_t *IpEnd) {
  uint32_t Align = 0;
  uint32_t Offset = 0;
  if (Ip >= IpEnd) {
    return false;
  }
  Ip = readSafeLEBNumber(Ip, IpEnd, Align);
  if (Ip >= IpEnd) {
    return false;
  }
  Ip = readSafeLEBNumber(Ip, IpEnd, Offset);
  return Ip <= IpEnd;
}

} // namespace

WasmInliner::CalleeInlineInfo
WasmInliner::analyzeCallee(const runtime::Module &Mod, uint32_t ModuleFuncIdx,
                           const InlineLimits &Limits,
                           const uint32_t *ActiveFuncs, uint32_t ActiveCount) {
  CalleeInlineInfo Info;
  if (Limits.RemainingDepth == 0) {
    return Info;
  }
  if (ModuleFuncIdx < Mod.getNumImportFunctions() ||
      ModuleFuncIdx >= Mod.getNumTotalFunctions()) {
    return Info;
  }
  if (ModuleFuncIdx == Mod.getGasFuncIdx()) {
    return Info;
  }
  if (isFuncActive(ModuleFuncIdx, ActiveFuncs, ActiveCount)) {
    return Info;
  }

  const TypeEntry *FuncType = Mod.getFunctionType(ModuleFuncIdx);
  const CodeEntry *FuncCode = Mod.getCodeEntry(ModuleFuncIdx);
  if (!FuncType || !FuncCode || !FuncCode->CodePtr) {
    return Info;
  }
#ifdef ZEN_ENABLE_WASM_SIMD
  if (FuncType->NumReturns == 1 && FuncType->ReturnTypes[0] == WASMType::V128)
    return Info;
  for (uint32_t I = 0; I < FuncType->NumParams; ++I)
    if (FuncType->getParamTypes()[I] == WASMType::V128)
      return Info;
  for (uint32_t I = 0; I < FuncCode->NumLocals; ++I)
    if (static_cast<WASMType>(FuncCode->LocalTypes[I]) == WASMType::V128)
      return Info;
#endif
  if (FuncType->NumReturns > 1) {
    return Info;
  }
  const uint32_t CodeSize = FuncCode->CodeSize;
  const bool CanUseLoopBonus = Limits.InLoop && Limits.RemainingDepth >= 1;
  const uint32_t EffectiveMaxCodeSize =
      CanUseLoopBonus ? std::max(Limits.MaxCodeSize, Limits.MaxLoopCodeSize)
                      : Limits.MaxCodeSize;
  const uint32_t EffectiveMaxRemaining =
      CanUseLoopBonus
          ? std::max(Limits.MaxRemainingBytes, Limits.MaxLoopRemainingBytes)
          : Limits.MaxRemainingBytes;
  // Cap depth to 1 for callees larger than the default cold limit so nested
  // expansion is impossible even if future rules relax the call check.
  const uint32_t EffectiveRemainingDepth =
      (CodeSize > MaxCalleeCodeSize) ? 1u : Limits.RemainingDepth;
  if (CodeSize == 0 || CodeSize > EffectiveMaxCodeSize ||
      CodeSize > EffectiveMaxRemaining) {
    return Info;
  }
  const uint32_t NumLocals =
      uint32_t(FuncType->NumParams) + FuncCode->NumLocals;
  if (NumLocals > Limits.MaxLocals) {
    return Info;
  }
  if (ActiveCount >= MaxInlineDepth + 1) {
    return Info;
  }

  uint32_t NextActive[MaxInlineDepth + 1];
  for (uint32_t I = 0; I < ActiveCount; ++I) {
    NextActive[I] = ActiveFuncs[I];
  }
  NextActive[ActiveCount] = ModuleFuncIdx;

  uint32_t TotalBytes = CodeSize;
  bool UsesMemory = false;
  bool HasCalls = false;
  bool StraightLine = true;
  uint32_t BlockDepth = 0;

  const uint8_t *Ip = FuncCode->CodePtr;
  const uint8_t *IpEnd = Ip + CodeSize;

  while (Ip < IpEnd) {
    uint8_t Op = *Ip++;
    switch (Op) {
    case WasmOpcode::NOP:
    case WasmOpcode::DROP:
    case WasmOpcode::DROP_64:
    case WasmOpcode::SELECT:
    case WasmOpcode::SELECT_64:
      break;

    case WasmOpcode::UNREACHABLE:
      Ip = skipCurrentBlock(Ip, IpEnd);
      if (!Ip) {
        return Info;
      }
      break;

    case WasmOpcode::RETURN:
      StraightLine = false;
      Ip = skipCurrentBlock(Ip, IpEnd);
      if (!Ip) {
        return Info;
      }
      break;

    case WasmOpcode::BLOCK:
    case WasmOpcode::IF: {
      StraightLine = false;
      if (Ip >= IpEnd) {
        return Info;
      }
      WASMType BlockType = getWASMBlockTypeFromOpcode(*Ip++);
      if (!isValidInlineBlockType(BlockType)) {
        return Info;
      }
      ++BlockDepth;
      break;
    }

    case WasmOpcode::ELSE:
      StraightLine = false;
      if (BlockDepth == 0) {
        return Info;
      }
      break;

    case WasmOpcode::END:
      if (BlockDepth == 0) {
        if (Ip != IpEnd) {
          return Info;
        }
        const bool IsLoopBonusCallee =
            Limits.InLoop && StraightLine && !HasCalls;
        const uint32_t FinalMaxCodeSize =
            IsLoopBonusCallee
                ? std::max(Limits.MaxCodeSize, Limits.MaxLoopCodeSize)
                : Limits.MaxCodeSize;
        const uint32_t FinalMaxRemaining =
            IsLoopBonusCallee ? std::max(Limits.MaxRemainingBytes,
                                         Limits.MaxLoopRemainingBytes)
                              : Limits.MaxRemainingBytes;
        if (CodeSize > FinalMaxCodeSize || TotalBytes > FinalMaxRemaining) {
          return Info;
        }
        Info.Eligible = true;
        Info.UsesMemory = UsesMemory;
        Info.HasCalls = HasCalls;
        Info.StraightLine = StraightLine;
        Info.OwnCodeSize = CodeSize;
        Info.TotalCodeSize = TotalBytes;
        return Info;
      }
      --BlockDepth;
      break;

    case WasmOpcode::BR: {
      StraightLine = false;
      if (Ip >= IpEnd) {
        return Info;
      }
      uint32_t Level = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Level);
      if (Level > BlockDepth) {
        return Info;
      }
      Ip = skipCurrentBlock(Ip, IpEnd);
      if (!Ip) {
        return Info;
      }
      break;
    }

    case WasmOpcode::BR_IF: {
      StraightLine = false;
      if (Ip >= IpEnd) {
        return Info;
      }
      uint32_t Level = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Level);
      if (Level > BlockDepth) {
        return Info;
      }
      break;
    }

    case WasmOpcode::CALL: {
      StraightLine = false;
      if (EffectiveRemainingDepth <= 1 || CodeSize > Limits.MaxCodeSize ||
          TotalBytes > Limits.MaxRemainingBytes || Ip >= IpEnd) {
        return Info;
      }
      uint32_t TargetIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, TargetIdx);
      InlineLimits InnerLimits;
      InnerLimits.MaxCodeSize = Limits.MaxCodeSize;
      InnerLimits.MaxRemainingBytes = Limits.MaxRemainingBytes - TotalBytes;
      InnerLimits.RemainingDepth = EffectiveRemainingDepth - 1;
      InnerLimits.MaxLocals = Limits.MaxLocals;
      InnerLimits.InLoop = false;
      InnerLimits.HasConstArg = false;
      InnerLimits.MaxLoopCodeSize = 0;
      InnerLimits.MaxLoopRemainingBytes = 0;
      CalleeInlineInfo InnerInfo = analyzeCallee(Mod, TargetIdx, InnerLimits,
                                                 NextActive, ActiveCount + 1);
      if (!InnerInfo.Eligible) {
        return Info;
      }
      HasCalls = true;
      UsesMemory |= InnerInfo.UsesMemory;
      TotalBytes += InnerInfo.TotalCodeSize;
      if (TotalBytes > Limits.MaxRemainingBytes) {
        return Info;
      }
      break;
    }

    case WasmOpcode::GET_LOCAL:
    case WasmOpcode::SET_LOCAL:
    case WasmOpcode::TEE_LOCAL: {
      if (Ip >= IpEnd) {
        return Info;
      }
      uint32_t LocalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, LocalIdx);
      if (LocalIdx >= NumLocals) {
        return Info;
      }
      break;
    }

    case WasmOpcode::GET_GLOBAL:
    case WasmOpcode::SET_GLOBAL: {
      if (Ip >= IpEnd) {
        return Info;
      }
      uint32_t GlobalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, GlobalIdx);
      break;
    }

    case WasmOpcode::I32_LOAD:
    case WasmOpcode::I32_LOAD8_S:
    case WasmOpcode::I32_LOAD8_U:
    case WasmOpcode::I32_LOAD16_S:
    case WasmOpcode::I32_LOAD16_U:
    case WasmOpcode::I64_LOAD:
    case WasmOpcode::I64_LOAD8_S:
    case WasmOpcode::I64_LOAD8_U:
    case WasmOpcode::I64_LOAD16_S:
    case WasmOpcode::I64_LOAD16_U:
    case WasmOpcode::I64_LOAD32_S:
    case WasmOpcode::I64_LOAD32_U:
    case WasmOpcode::F32_LOAD:
    case WasmOpcode::F64_LOAD:
    case WasmOpcode::I32_STORE:
    case WasmOpcode::I32_STORE8:
    case WasmOpcode::I32_STORE16:
    case WasmOpcode::I64_STORE:
    case WasmOpcode::I64_STORE8:
    case WasmOpcode::I64_STORE16:
    case WasmOpcode::I64_STORE32:
    case WasmOpcode::F32_STORE:
    case WasmOpcode::F64_STORE:
      if (!skipMemArg(Ip, IpEnd)) {
        return Info;
      }
      UsesMemory = true;
      break;

    case WasmOpcode::MEMORY_SIZE: {
      if (Ip >= IpEnd) {
        return Info;
      }
      uint32_t MemIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, MemIdx);
      break;
    }

    case WasmOpcode::I32_CONST: {
      if (Ip >= IpEnd) {
        return Info;
      }
      int32_t Val = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Val);
      break;
    }
    case WasmOpcode::I64_CONST: {
      if (Ip >= IpEnd) {
        return Info;
      }
      int64_t Val = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Val);
      break;
    }
    case WasmOpcode::F32_CONST: {
      if (Ip + sizeof(float) > IpEnd) {
        return Info;
      }
      float Val = 0;
      Ip = readFixedNumber(Ip, IpEnd, Val);
      break;
    }
    case WasmOpcode::F64_CONST: {
      if (Ip + sizeof(double) > IpEnd) {
        return Info;
      }
      double Val = 0;
      Ip = readFixedNumber(Ip, IpEnd, Val);
      break;
    }

    case WasmOpcode::I32_EQZ:
    case WasmOpcode::I32_EQ:
    case WasmOpcode::I32_NE:
    case WasmOpcode::I32_LT_S:
    case WasmOpcode::I32_LT_U:
    case WasmOpcode::I32_GT_S:
    case WasmOpcode::I32_GT_U:
    case WasmOpcode::I32_LE_S:
    case WasmOpcode::I32_LE_U:
    case WasmOpcode::I32_GE_S:
    case WasmOpcode::I32_GE_U:
    case WasmOpcode::I64_EQZ:
    case WasmOpcode::I64_EQ:
    case WasmOpcode::I64_NE:
    case WasmOpcode::I64_LT_S:
    case WasmOpcode::I64_LT_U:
    case WasmOpcode::I64_GT_S:
    case WasmOpcode::I64_GT_U:
    case WasmOpcode::I64_LE_S:
    case WasmOpcode::I64_LE_U:
    case WasmOpcode::I64_GE_S:
    case WasmOpcode::I64_GE_U:
    case WasmOpcode::F32_EQ:
    case WasmOpcode::F32_NE:
    case WasmOpcode::F32_LT:
    case WasmOpcode::F32_GT:
    case WasmOpcode::F32_LE:
    case WasmOpcode::F32_GE:
    case WasmOpcode::F64_EQ:
    case WasmOpcode::F64_NE:
    case WasmOpcode::F64_LT:
    case WasmOpcode::F64_GT:
    case WasmOpcode::F64_LE:
    case WasmOpcode::F64_GE:
    case WasmOpcode::I32_CLZ:
    case WasmOpcode::I32_CTZ:
    case WasmOpcode::I32_POPCNT:
    case WasmOpcode::I32_ADD:
    case WasmOpcode::I32_SUB:
    case WasmOpcode::I32_MUL:
    case WasmOpcode::I32_DIV_S:
    case WasmOpcode::I32_DIV_U:
    case WasmOpcode::I32_REM_S:
    case WasmOpcode::I32_REM_U:
    case WasmOpcode::I32_AND:
    case WasmOpcode::I32_OR:
    case WasmOpcode::I32_XOR:
    case WasmOpcode::I32_SHL:
    case WasmOpcode::I32_SHR_S:
    case WasmOpcode::I32_SHR_U:
    case WasmOpcode::I32_ROTL:
    case WasmOpcode::I32_ROTR:
    case WasmOpcode::I64_CLZ:
    case WasmOpcode::I64_CTZ:
    case WasmOpcode::I64_POPCNT:
    case WasmOpcode::I64_ADD:
    case WasmOpcode::I64_SUB:
    case WasmOpcode::I64_MUL:
    case WasmOpcode::I64_DIV_S:
    case WasmOpcode::I64_DIV_U:
    case WasmOpcode::I64_REM_S:
    case WasmOpcode::I64_REM_U:
    case WasmOpcode::I64_AND:
    case WasmOpcode::I64_OR:
    case WasmOpcode::I64_XOR:
    case WasmOpcode::I64_SHL:
    case WasmOpcode::I64_SHR_S:
    case WasmOpcode::I64_SHR_U:
    case WasmOpcode::I64_ROTL:
    case WasmOpcode::I64_ROTR:
    case WasmOpcode::F32_ABS:
    case WasmOpcode::F32_NEG:
    case WasmOpcode::F32_CEIL:
    case WasmOpcode::F32_FLOOR:
    case WasmOpcode::F32_TRUNC:
    case WasmOpcode::F32_NEAREST:
    case WasmOpcode::F32_SQRT:
    case WasmOpcode::F32_ADD:
    case WasmOpcode::F32_SUB:
    case WasmOpcode::F32_MUL:
    case WasmOpcode::F32_DIV:
    case WasmOpcode::F32_MIN:
    case WasmOpcode::F32_MAX:
    case WasmOpcode::F32_COPYSIGN:
    case WasmOpcode::F64_ABS:
    case WasmOpcode::F64_NEG:
    case WasmOpcode::F64_CEIL:
    case WasmOpcode::F64_FLOOR:
    case WasmOpcode::F64_TRUNC:
    case WasmOpcode::F64_NEAREST:
    case WasmOpcode::F64_SQRT:
    case WasmOpcode::F64_ADD:
    case WasmOpcode::F64_SUB:
    case WasmOpcode::F64_MUL:
    case WasmOpcode::F64_DIV:
    case WasmOpcode::F64_MIN:
    case WasmOpcode::F64_MAX:
    case WasmOpcode::F64_COPYSIGN:
    case WasmOpcode::I32_WRAP_I64:
    case WasmOpcode::I32_TRUNC_S_F32:
    case WasmOpcode::I32_TRUNC_U_F32:
    case WasmOpcode::I32_TRUNC_S_F64:
    case WasmOpcode::I32_TRUNC_U_F64:
    case WasmOpcode::I64_EXTEND_S_I32:
    case WasmOpcode::I64_EXTEND_U_I32:
    case WasmOpcode::I64_TRUNC_S_F32:
    case WasmOpcode::I64_TRUNC_U_F32:
    case WasmOpcode::I64_TRUNC_S_F64:
    case WasmOpcode::I64_TRUNC_U_F64:
    case WasmOpcode::F32_CONVERT_S_I32:
    case WasmOpcode::F32_CONVERT_U_I32:
    case WasmOpcode::F32_CONVERT_S_I64:
    case WasmOpcode::F32_CONVERT_U_I64:
    case WasmOpcode::F32_DEMOTE_F64:
    case WasmOpcode::F64_CONVERT_S_I32:
    case WasmOpcode::F64_CONVERT_U_I32:
    case WasmOpcode::F64_CONVERT_S_I64:
    case WasmOpcode::F64_CONVERT_U_I64:
    case WasmOpcode::F64_PROMOTE_F32:
    case WasmOpcode::I32_REINTERPRET_F32:
    case WasmOpcode::I64_REINTERPRET_F64:
    case WasmOpcode::F32_REINTERPRET_I32:
    case WasmOpcode::F64_REINTERPRET_I64:
    case WasmOpcode::I32_EXTEND8_S:
    case WasmOpcode::I32_EXTEND16_S:
    case WasmOpcode::I64_EXTEND8_S:
    case WasmOpcode::I64_EXTEND16_S:
    case WasmOpcode::I64_EXTEND32_S:
      break;

    default:
      // Reject LOOP, BR_TABLE, CALL_INDIRECT, MEMORY_GROW, and extensions.
      return Info;
    }
  }

  return Info;
}

bool WasmInliner::emitInlineBody(FunctionMirBuilder &Builder,
                                 uint32_t ModuleFuncIdx,
                                 const std::vector<Variable *> &CalleeVars,
                                 WASMType RetType, Variable *&OutResultVar,
                                 bool &OutHasResult) {
  using Operand = FunctionMirBuilder::Operand;
  using BlockInfo = FunctionMirBuilder::BlockInfo;
  using ArgumentInfo = FunctionMirBuilder::ArgumentInfo;

  const runtime::Module &Mod = Builder.getWasmMod();
  const CodeEntry *FuncCode = Mod.getCodeEntry(ModuleFuncIdx);
  ZEN_ASSERT(FuncCode && FuncCode->CodePtr);

  std::vector<Operand> Stack;
  Stack.reserve(16);

  auto Push = [&](Operand Op) {
    ZEN_ASSERT(Op.getType() != WASMType::VOID);
    Stack.push_back(Op);
  };
  auto Pop = [&]() -> Operand {
    ZEN_ASSERT(!Stack.empty());
    Operand Op = Stack.back();
    Stack.pop_back();
    return Op;
  };
  auto GetTop = [&]() -> Operand {
    ZEN_ASSERT(!Stack.empty());
    return Stack.back();
  };

#define EMIT_LOAD(DestType, SrcType, Sext)                                     \
  do {                                                                         \
    uint32_t Align = 0;                                                        \
    uint32_t Offset = 0;                                                       \
    Ip = readSafeLEBNumber(Ip, IpEnd, Align);                                  \
    Ip = readSafeLEBNumber(Ip, IpEnd, Offset);                                 \
    Operand Base = Pop();                                                      \
    Push(Builder.template handleLoad<DestType, SrcType, Sext>(Base, Offset,    \
                                                              Align));         \
  } while (0)

#define EMIT_STORE(DestType)                                                   \
  do {                                                                         \
    uint32_t Align = 0;                                                        \
    uint32_t Offset = 0;                                                       \
    Ip = readSafeLEBNumber(Ip, IpEnd, Align);                                  \
    Ip = readSafeLEBNumber(Ip, IpEnd, Offset);                                 \
    Operand Value = Pop();                                                     \
    Operand Base = Pop();                                                      \
    Builder.template handleStore<DestType>(Value, Base, Offset, Align);        \
  } while (0)

#define EMIT_CMP_EQZ(Type)                                                     \
  do {                                                                         \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleCompareOp<Type, CompareOperator::CO_EQZ>(      \
        LHS, Operand()));                                                      \
  } while (0)

#define EMIT_CMP(Type, Opr)                                                    \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleCompareOp<Type, Opr>(LHS, RHS));               \
  } while (0)

#define EMIT_BIN(Type, Opr)                                                    \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleBinaryOp<Type, Opr>(LHS, RHS));                \
  } while (0)

#define EMIT_IDIV(Type, Opr)                                                   \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleIDiv<Type, Opr>(LHS, RHS));                    \
  } while (0)

#define EMIT_SHIFT(Type, Opr)                                                  \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleShift<Type, Opr>(LHS, RHS));                   \
  } while (0)

#define EMIT_BITCOUNT(Type, Opr)                                               \
  Push(Builder.template handleBitCountOp<Type, Opr>(Pop()))

#define EMIT_FP_UNARY(Type, Opr)                                               \
  Push(Builder.template handleUnaryOp<Type, Opr>(Pop()))

#define EMIT_FDIV(Type, Opr)                                                   \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleFDiv<Type, Opr>(LHS, RHS));                    \
  } while (0)

#define EMIT_FMINMAX(Type, Opr)                                                \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleFloatMinMax<Type, Opr>(LHS, RHS));             \
  } while (0)

#define EMIT_FCOPYSIGN(Type)                                                   \
  do {                                                                         \
    Operand RHS = Pop();                                                       \
    Operand LHS = Pop();                                                       \
    Push(Builder.template handleFloatCopysign<Type>(LHS, RHS));                \
  } while (0)

#define EMIT_FLOAT_TO_INT(DestType, SrcType, Sext)                             \
  Push(Builder.template handleFloatToInt<DestType, SrcType, Sext>(Pop()))

#define EMIT_INT_EXTEND(DestType, SrcType, Sext)                               \
  Push(Builder.template handleIntExtend<DestType, SrcType, Sext>(Pop()))

#define EMIT_CONVERT(DestType, SrcType, Sext)                                  \
  Push(Builder.template handleConvert<DestType, SrcType, Sext>(Pop()))

#define EMIT_BITCAST(DestType, SrcType)                                        \
  Push(Builder.template handleBitcast<DestType, SrcType>(Pop()))

  // Enter isolated exit block for the inlined callee.
  Builder.handleBlock(RetType, 0);
  uint32_t InnerDepth = 0;

  const uint8_t *Ip = FuncCode->CodePtr;
  const uint8_t *IpEnd = Ip + FuncCode->CodeSize;
  OutResultVar = nullptr;
  OutHasResult = false;

  while (Ip < IpEnd) {
    BlockInfo &CurBlock = Builder.getCurrentBlockInfo();
    uint8_t Op = *Ip++;

    switch (Op) {
    case WasmOpcode::NOP:
      break;

    case WasmOpcode::UNREACHABLE:
      Builder.handleUnreachable();
      Ip = skipCurrentBlock(Ip, IpEnd);
      ZEN_ASSERT(Ip);
      CurBlock.setReachable(false);
      break;

    case WasmOpcode::BLOCK: {
      WASMType BlockType = getWASMBlockTypeFromOpcode(*Ip++);
      Builder.handleBlock(BlockType, static_cast<uint32_t>(Stack.size()));
      ++InnerDepth;
      break;
    }

    case WasmOpcode::IF: {
      WASMType BlockType = getWASMBlockTypeFromOpcode(*Ip++);
      Operand Cond = Pop();
      Builder.handleIf(Cond, BlockType, static_cast<uint32_t>(Stack.size()));
      ++InnerDepth;
      break;
    }

    case WasmOpcode::ELSE: {
      const BlockInfo &Info = Builder.getCurrentBlockInfo();
      if (Info.getType() != WASMType::VOID && Info.reachable()) {
        Builder.makeAssignment(Info.getType(), Info.getResult(), Pop());
      }
      Builder.handleElse(Info);
      Builder.getCurrentBlockInfo().setReachable(true);
      break;
    }

    case WasmOpcode::END: {
      const BlockInfo &Info = Builder.getCurrentBlockInfo();
      Operand BlockResult = Info.getResult();
      if (Info.getType() != WASMType::VOID && Info.reachable()) {
        Builder.makeAssignment(Info.getType(), BlockResult, Pop());
      }
      while (Stack.size() > Info.getStackSize()) {
        Stack.pop_back();
      }
      Builder.handleEnd(Info);
      if (InnerDepth == 0) {
        if (BlockResult.getType() != WASMType::VOID) {
          OutResultVar = BlockResult.getVar();
          OutHasResult = true;
        }
        return true;
      }
      if (BlockResult.getType() != WASMType::VOID) {
        Push(BlockResult);
      }
      --InnerDepth;
      break;
    }

    case WasmOpcode::BR: {
      uint32_t Level = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Level);
      const BlockInfo &Info = Builder.getBlockInfo(Level);
      if (Info.getType() != WASMType::VOID) {
        Builder.makeAssignment(Info.getType(), Info.getResult(), GetTop());
      }
      Builder.handleBranch(Level, Info);
      Ip = skipCurrentBlock(Ip, IpEnd);
      ZEN_ASSERT(Ip);
      CurBlock.setReachable(false);
      break;
    }

    case WasmOpcode::BR_IF: {
      uint32_t Level = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Level);
      Operand Cond = Pop();
      const BlockInfo &Info = Builder.getBlockInfo(Level);
      if (Info.getType() != WASMType::VOID) {
        Builder.makeAssignment(Info.getType(), Info.getResult(), GetTop());
      }
      Builder.handleBranchIf(Cond, Level, Info);
      break;
    }

    case WasmOpcode::RETURN: {
      const BlockInfo &ExitInfo = Builder.getBlockInfo(InnerDepth);
      if (RetType != WASMType::VOID) {
        Builder.makeAssignment(RetType, ExitInfo.getResult(), Pop());
      }
      Builder.handleBranch(InnerDepth, ExitInfo);
      Ip = skipCurrentBlock(Ip, IpEnd);
      ZEN_ASSERT(Ip);
      CurBlock.setReachable(false);
      break;
    }

    case WasmOpcode::CALL: {
      uint32_t TargetIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, TargetIdx);
      const TypeEntry *TargetType = Mod.getFunctionType(TargetIdx);
      ZEN_ASSERT(TargetType);
      ArgumentInfo ArgInfo(TargetType);
      std::vector<Operand> CallArgs(TargetType->NumParams);
      for (uint32_t I = TargetType->NumParams; I > 0; --I) {
        CallArgs[I - 1] = Pop();
      }
      Operand Res =
          Builder.handleCall(TargetIdx, 0, false, false, ArgInfo, CallArgs);
      if (TargetType->NumReturns > 0) {
        Push(Res);
      }
      break;
    }

    case WasmOpcode::DROP:
    case WasmOpcode::DROP_64:
      Pop();
      break;

    case WasmOpcode::SELECT:
    case WasmOpcode::SELECT_64: {
      Operand Cond = Pop();
      Operand RHS = Pop();
      Operand LHS = Pop();
      Push(Builder.handleSelect(Cond, LHS, RHS));
      break;
    }

    case WasmOpcode::GET_LOCAL: {
      uint32_t LocalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, LocalIdx);
      Push(Builder.handleGetLocalVar(CalleeVars[LocalIdx]));
      break;
    }

    case WasmOpcode::SET_LOCAL: {
      uint32_t LocalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, LocalIdx);
      Builder.handleSetLocalVar(CalleeVars[LocalIdx], Pop());
      break;
    }

    case WasmOpcode::TEE_LOCAL: {
      uint32_t LocalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, LocalIdx);
      Builder.handleSetLocalVar(CalleeVars[LocalIdx], GetTop());
      break;
    }

    case WasmOpcode::GET_GLOBAL: {
      uint32_t GlobalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, GlobalIdx);
      Push(Builder.handleGetGlobal(GlobalIdx));
      break;
    }

    case WasmOpcode::SET_GLOBAL: {
      uint32_t GlobalIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, GlobalIdx);
      Builder.handleSetGlobal(GlobalIdx, Pop());
      break;
    }

    case WasmOpcode::I32_LOAD:
      EMIT_LOAD(WASMType::I32, WASMType::I32, false);
      break;
    case WasmOpcode::I32_LOAD8_S:
      EMIT_LOAD(WASMType::I32, WASMType::I8, true);
      break;
    case WasmOpcode::I32_LOAD8_U:
      EMIT_LOAD(WASMType::I32, WASMType::I8, false);
      break;
    case WasmOpcode::I32_LOAD16_S:
      EMIT_LOAD(WASMType::I32, WASMType::I16, true);
      break;
    case WasmOpcode::I32_LOAD16_U:
      EMIT_LOAD(WASMType::I32, WASMType::I16, false);
      break;
    case WasmOpcode::I64_LOAD:
      EMIT_LOAD(WASMType::I64, WASMType::I64, false);
      break;
    case WasmOpcode::I64_LOAD8_S:
      EMIT_LOAD(WASMType::I64, WASMType::I8, true);
      break;
    case WasmOpcode::I64_LOAD8_U:
      EMIT_LOAD(WASMType::I64, WASMType::I8, false);
      break;
    case WasmOpcode::I64_LOAD16_S:
      EMIT_LOAD(WASMType::I64, WASMType::I16, true);
      break;
    case WasmOpcode::I64_LOAD16_U:
      EMIT_LOAD(WASMType::I64, WASMType::I16, false);
      break;
    case WasmOpcode::I64_LOAD32_S:
      EMIT_LOAD(WASMType::I64, WASMType::I32, true);
      break;
    case WasmOpcode::I64_LOAD32_U:
      EMIT_LOAD(WASMType::I64, WASMType::I32, false);
      break;
    case WasmOpcode::F32_LOAD:
      EMIT_LOAD(WASMType::F32, WASMType::F32, false);
      break;
    case WasmOpcode::F64_LOAD:
      EMIT_LOAD(WASMType::F64, WASMType::F64, false);
      break;

    case WasmOpcode::I32_STORE:
      EMIT_STORE(WASMType::I32);
      break;
    case WasmOpcode::I32_STORE8:
      EMIT_STORE(WASMType::I8);
      break;
    case WasmOpcode::I32_STORE16:
      EMIT_STORE(WASMType::I16);
      break;
    case WasmOpcode::I64_STORE:
      EMIT_STORE(WASMType::I64);
      break;
    case WasmOpcode::I64_STORE8:
      EMIT_STORE(WASMType::I8);
      break;
    case WasmOpcode::I64_STORE16:
      EMIT_STORE(WASMType::I16);
      break;
    case WasmOpcode::I64_STORE32:
      EMIT_STORE(WASMType::I32);
      break;
    case WasmOpcode::F32_STORE:
      EMIT_STORE(WASMType::F32);
      break;
    case WasmOpcode::F64_STORE:
      EMIT_STORE(WASMType::F64);
      break;

    case WasmOpcode::MEMORY_SIZE: {
      uint32_t MemIdx = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, MemIdx);
      Push(Builder.handleMemorySize());
      break;
    }

    case WasmOpcode::I32_CONST: {
      int32_t Val = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Val);
      Push(Builder.template handleConst<WASMType::I32>(Val));
      break;
    }
    case WasmOpcode::I64_CONST: {
      int64_t Val = 0;
      Ip = readSafeLEBNumber(Ip, IpEnd, Val);
      Push(Builder.template handleConst<WASMType::I64>(Val));
      break;
    }
    case WasmOpcode::F32_CONST: {
      float Val = 0;
      Ip = readFixedNumber(Ip, IpEnd, Val);
      Push(Builder.template handleConst<WASMType::F32>(Val));
      break;
    }
    case WasmOpcode::F64_CONST: {
      double Val = 0;
      Ip = readFixedNumber(Ip, IpEnd, Val);
      Push(Builder.template handleConst<WASMType::F64>(Val));
      break;
    }

    case WasmOpcode::I32_EQZ:
      EMIT_CMP_EQZ(WASMType::I32);
      break;
    case WasmOpcode::I32_EQ:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_EQ);
      break;
    case WasmOpcode::I32_NE:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_NE);
      break;
    case WasmOpcode::I32_LT_S:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_LT_S);
      break;
    case WasmOpcode::I32_LT_U:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_LT_U);
      break;
    case WasmOpcode::I32_GT_S:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_GT_S);
      break;
    case WasmOpcode::I32_GT_U:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_GT_U);
      break;
    case WasmOpcode::I32_LE_S:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_LE_S);
      break;
    case WasmOpcode::I32_LE_U:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_LE_U);
      break;
    case WasmOpcode::I32_GE_S:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_GE_S);
      break;
    case WasmOpcode::I32_GE_U:
      EMIT_CMP(WASMType::I32, CompareOperator::CO_GE_U);
      break;

    case WasmOpcode::I64_EQZ:
      EMIT_CMP_EQZ(WASMType::I64);
      break;
    case WasmOpcode::I64_EQ:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_EQ);
      break;
    case WasmOpcode::I64_NE:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_NE);
      break;
    case WasmOpcode::I64_LT_S:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_LT_S);
      break;
    case WasmOpcode::I64_LT_U:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_LT_U);
      break;
    case WasmOpcode::I64_GT_S:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_GT_S);
      break;
    case WasmOpcode::I64_GT_U:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_GT_U);
      break;
    case WasmOpcode::I64_LE_S:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_LE_S);
      break;
    case WasmOpcode::I64_LE_U:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_LE_U);
      break;
    case WasmOpcode::I64_GE_S:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_GE_S);
      break;
    case WasmOpcode::I64_GE_U:
      EMIT_CMP(WASMType::I64, CompareOperator::CO_GE_U);
      break;

    case WasmOpcode::F32_EQ:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_EQ);
      break;
    case WasmOpcode::F32_NE:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_NE);
      break;
    case WasmOpcode::F32_LT:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_LT);
      break;
    case WasmOpcode::F32_GT:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_GT);
      break;
    case WasmOpcode::F32_LE:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_LE);
      break;
    case WasmOpcode::F32_GE:
      EMIT_CMP(WASMType::F32, CompareOperator::CO_GE);
      break;

    case WasmOpcode::F64_EQ:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_EQ);
      break;
    case WasmOpcode::F64_NE:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_NE);
      break;
    case WasmOpcode::F64_LT:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_LT);
      break;
    case WasmOpcode::F64_GT:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_GT);
      break;
    case WasmOpcode::F64_LE:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_LE);
      break;
    case WasmOpcode::F64_GE:
      EMIT_CMP(WASMType::F64, CompareOperator::CO_GE);
      break;

    case WasmOpcode::I32_CLZ:
      EMIT_BITCOUNT(WASMType::I32, UnaryOperator::UO_CLZ);
      break;
    case WasmOpcode::I32_CTZ:
      EMIT_BITCOUNT(WASMType::I32, UnaryOperator::UO_CTZ);
      break;
    case WasmOpcode::I32_POPCNT:
      EMIT_BITCOUNT(WASMType::I32, UnaryOperator::UO_POPCNT);
      break;

    case WasmOpcode::I32_ADD:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_ADD);
      break;
    case WasmOpcode::I32_SUB:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_SUB);
      break;
    case WasmOpcode::I32_MUL:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_MUL);
      break;
    case WasmOpcode::I32_DIV_S:
      EMIT_IDIV(WASMType::I32, BinaryOperator::BO_DIV_S);
      break;
    case WasmOpcode::I32_DIV_U:
      EMIT_IDIV(WASMType::I32, BinaryOperator::BO_DIV_U);
      break;
    case WasmOpcode::I32_REM_S:
      EMIT_IDIV(WASMType::I32, BinaryOperator::BO_REM_S);
      break;
    case WasmOpcode::I32_REM_U:
      EMIT_IDIV(WASMType::I32, BinaryOperator::BO_REM_U);
      break;
    case WasmOpcode::I32_AND:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_AND);
      break;
    case WasmOpcode::I32_OR:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_OR);
      break;
    case WasmOpcode::I32_XOR:
      EMIT_BIN(WASMType::I32, BinaryOperator::BO_XOR);
      break;
    case WasmOpcode::I32_SHL:
      EMIT_SHIFT(WASMType::I32, BinaryOperator::BO_SHL);
      break;
    case WasmOpcode::I32_SHR_S:
      EMIT_SHIFT(WASMType::I32, BinaryOperator::BO_SHR_S);
      break;
    case WasmOpcode::I32_SHR_U:
      EMIT_SHIFT(WASMType::I32, BinaryOperator::BO_SHR_U);
      break;
    case WasmOpcode::I32_ROTL:
      EMIT_SHIFT(WASMType::I32, BinaryOperator::BO_ROTL);
      break;
    case WasmOpcode::I32_ROTR:
      EMIT_SHIFT(WASMType::I32, BinaryOperator::BO_ROTR);
      break;

    case WasmOpcode::I64_CLZ:
      EMIT_BITCOUNT(WASMType::I64, UnaryOperator::UO_CLZ);
      break;
    case WasmOpcode::I64_CTZ:
      EMIT_BITCOUNT(WASMType::I64, UnaryOperator::UO_CTZ);
      break;
    case WasmOpcode::I64_POPCNT:
      EMIT_BITCOUNT(WASMType::I64, UnaryOperator::UO_POPCNT);
      break;

    case WasmOpcode::I64_ADD:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_ADD);
      break;
    case WasmOpcode::I64_SUB:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_SUB);
      break;
    case WasmOpcode::I64_MUL:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_MUL);
      break;
    case WasmOpcode::I64_DIV_S:
      EMIT_IDIV(WASMType::I64, BinaryOperator::BO_DIV_S);
      break;
    case WasmOpcode::I64_DIV_U:
      EMIT_IDIV(WASMType::I64, BinaryOperator::BO_DIV_U);
      break;
    case WasmOpcode::I64_REM_S:
      EMIT_IDIV(WASMType::I64, BinaryOperator::BO_REM_S);
      break;
    case WasmOpcode::I64_REM_U:
      EMIT_IDIV(WASMType::I64, BinaryOperator::BO_REM_U);
      break;
    case WasmOpcode::I64_AND:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_AND);
      break;
    case WasmOpcode::I64_OR:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_OR);
      break;
    case WasmOpcode::I64_XOR:
      EMIT_BIN(WASMType::I64, BinaryOperator::BO_XOR);
      break;
    case WasmOpcode::I64_SHL:
      EMIT_SHIFT(WASMType::I64, BinaryOperator::BO_SHL);
      break;
    case WasmOpcode::I64_SHR_S:
      EMIT_SHIFT(WASMType::I64, BinaryOperator::BO_SHR_S);
      break;
    case WasmOpcode::I64_SHR_U:
      EMIT_SHIFT(WASMType::I64, BinaryOperator::BO_SHR_U);
      break;
    case WasmOpcode::I64_ROTL:
      EMIT_SHIFT(WASMType::I64, BinaryOperator::BO_ROTL);
      break;
    case WasmOpcode::I64_ROTR:
      EMIT_SHIFT(WASMType::I64, BinaryOperator::BO_ROTR);
      break;

    case WasmOpcode::F32_ABS:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_ABS);
      break;
    case WasmOpcode::F32_NEG:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_NEG);
      break;
    case WasmOpcode::F32_CEIL:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_CEIL);
      break;
    case WasmOpcode::F32_FLOOR:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_FLOOR);
      break;
    case WasmOpcode::F32_TRUNC:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_TRUNC);
      break;
    case WasmOpcode::F32_NEAREST:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_NEAREST);
      break;
    case WasmOpcode::F32_SQRT:
      EMIT_FP_UNARY(WASMType::F32, UnaryOperator::UO_SQRT);
      break;
    case WasmOpcode::F32_ADD:
      EMIT_BIN(WASMType::F32, BinaryOperator::BO_ADD);
      break;
    case WasmOpcode::F32_SUB:
      EMIT_BIN(WASMType::F32, BinaryOperator::BO_SUB);
      break;
    case WasmOpcode::F32_MUL:
      EMIT_BIN(WASMType::F32, BinaryOperator::BO_MUL);
      break;
    case WasmOpcode::F32_DIV:
      EMIT_FDIV(WASMType::F32, BinaryOperator::BO_DIV);
      break;
    case WasmOpcode::F32_MIN:
      EMIT_FMINMAX(WASMType::F32, BinaryOperator::BO_MIN);
      break;
    case WasmOpcode::F32_MAX:
      EMIT_FMINMAX(WASMType::F32, BinaryOperator::BO_MAX);
      break;
    case WasmOpcode::F32_COPYSIGN:
      EMIT_FCOPYSIGN(WASMType::F32);
      break;

    case WasmOpcode::F64_ABS:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_ABS);
      break;
    case WasmOpcode::F64_NEG:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_NEG);
      break;
    case WasmOpcode::F64_CEIL:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_CEIL);
      break;
    case WasmOpcode::F64_FLOOR:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_FLOOR);
      break;
    case WasmOpcode::F64_TRUNC:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_TRUNC);
      break;
    case WasmOpcode::F64_NEAREST:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_NEAREST);
      break;
    case WasmOpcode::F64_SQRT:
      EMIT_FP_UNARY(WASMType::F64, UnaryOperator::UO_SQRT);
      break;
    case WasmOpcode::F64_ADD:
      EMIT_BIN(WASMType::F64, BinaryOperator::BO_ADD);
      break;
    case WasmOpcode::F64_SUB:
      EMIT_BIN(WASMType::F64, BinaryOperator::BO_SUB);
      break;
    case WasmOpcode::F64_MUL:
      EMIT_BIN(WASMType::F64, BinaryOperator::BO_MUL);
      break;
    case WasmOpcode::F64_DIV:
      EMIT_FDIV(WASMType::F64, BinaryOperator::BO_DIV);
      break;
    case WasmOpcode::F64_MIN:
      EMIT_FMINMAX(WASMType::F64, BinaryOperator::BO_MIN);
      break;
    case WasmOpcode::F64_MAX:
      EMIT_FMINMAX(WASMType::F64, BinaryOperator::BO_MAX);
      break;
    case WasmOpcode::F64_COPYSIGN:
      EMIT_FCOPYSIGN(WASMType::F64);
      break;

    case WasmOpcode::I32_WRAP_I64:
      Push(Builder.handleIntTrunc(Pop()));
      break;
    case WasmOpcode::I32_TRUNC_S_F32:
      EMIT_FLOAT_TO_INT(WASMType::I32, WASMType::F32, true);
      break;
    case WasmOpcode::I32_TRUNC_U_F32:
      EMIT_FLOAT_TO_INT(WASMType::I32, WASMType::F32, false);
      break;
    case WasmOpcode::I32_TRUNC_S_F64:
      EMIT_FLOAT_TO_INT(WASMType::I32, WASMType::F64, true);
      break;
    case WasmOpcode::I32_TRUNC_U_F64:
      EMIT_FLOAT_TO_INT(WASMType::I32, WASMType::F64, false);
      break;

    case WasmOpcode::I64_EXTEND_S_I32:
      EMIT_INT_EXTEND(WASMType::I64, WASMType::I32, true);
      break;
    case WasmOpcode::I64_EXTEND_U_I32:
      EMIT_INT_EXTEND(WASMType::I64, WASMType::I32, false);
      break;
    case WasmOpcode::I64_TRUNC_S_F32:
      EMIT_FLOAT_TO_INT(WASMType::I64, WASMType::F32, true);
      break;
    case WasmOpcode::I64_TRUNC_U_F32:
      EMIT_FLOAT_TO_INT(WASMType::I64, WASMType::F32, false);
      break;
    case WasmOpcode::I64_TRUNC_S_F64:
      EMIT_FLOAT_TO_INT(WASMType::I64, WASMType::F64, true);
      break;
    case WasmOpcode::I64_TRUNC_U_F64:
      EMIT_FLOAT_TO_INT(WASMType::I64, WASMType::F64, false);
      break;

    case WasmOpcode::F32_CONVERT_S_I32:
      EMIT_CONVERT(WASMType::F32, WASMType::I32, true);
      break;
    case WasmOpcode::F32_CONVERT_U_I32:
      EMIT_CONVERT(WASMType::F32, WASMType::I32, false);
      break;
    case WasmOpcode::F32_CONVERT_S_I64:
      EMIT_CONVERT(WASMType::F32, WASMType::I64, true);
      break;
    case WasmOpcode::F32_CONVERT_U_I64:
      EMIT_CONVERT(WASMType::F32, WASMType::I64, false);
      break;
    case WasmOpcode::F32_DEMOTE_F64:
      EMIT_CONVERT(WASMType::F32, WASMType::F64, false);
      break;

    case WasmOpcode::F64_CONVERT_S_I32:
      EMIT_CONVERT(WASMType::F64, WASMType::I32, true);
      break;
    case WasmOpcode::F64_CONVERT_U_I32:
      EMIT_CONVERT(WASMType::F64, WASMType::I32, false);
      break;
    case WasmOpcode::F64_CONVERT_S_I64:
      EMIT_CONVERT(WASMType::F64, WASMType::I64, true);
      break;
    case WasmOpcode::F64_CONVERT_U_I64:
      EMIT_CONVERT(WASMType::F64, WASMType::I64, false);
      break;
    case WasmOpcode::F64_PROMOTE_F32:
      EMIT_CONVERT(WASMType::F64, WASMType::F32, false);
      break;

    case WasmOpcode::I32_REINTERPRET_F32:
      EMIT_BITCAST(WASMType::I32, WASMType::F32);
      break;
    case WasmOpcode::I64_REINTERPRET_F64:
      EMIT_BITCAST(WASMType::I64, WASMType::F64);
      break;
    case WasmOpcode::F32_REINTERPRET_I32:
      EMIT_BITCAST(WASMType::F32, WASMType::I32);
      break;
    case WasmOpcode::F64_REINTERPRET_I64:
      EMIT_BITCAST(WASMType::F64, WASMType::I64);
      break;

    case WasmOpcode::I32_EXTEND8_S:
      EMIT_INT_EXTEND(WASMType::I32, WASMType::I8, true);
      break;
    case WasmOpcode::I32_EXTEND16_S:
      EMIT_INT_EXTEND(WASMType::I32, WASMType::I16, true);
      break;
    case WasmOpcode::I64_EXTEND8_S:
      EMIT_INT_EXTEND(WASMType::I64, WASMType::I8, true);
      break;
    case WasmOpcode::I64_EXTEND16_S:
      EMIT_INT_EXTEND(WASMType::I64, WASMType::I16, true);
      break;
    case WasmOpcode::I64_EXTEND32_S:
      EMIT_INT_EXTEND(WASMType::I64, WASMType::I32, true);
      break;

    default:
      ZEN_UNREACHABLE();
    }
  }

#undef EMIT_BITCAST
#undef EMIT_CONVERT
#undef EMIT_INT_EXTEND
#undef EMIT_FLOAT_TO_INT
#undef EMIT_FCOPYSIGN
#undef EMIT_FMINMAX
#undef EMIT_FDIV
#undef EMIT_FP_UNARY
#undef EMIT_BITCOUNT
#undef EMIT_SHIFT
#undef EMIT_IDIV
#undef EMIT_BIN
#undef EMIT_CMP
#undef EMIT_CMP_EQZ
#undef EMIT_STORE
#undef EMIT_LOAD

  ZEN_UNREACHABLE();
  return false;
}

} // namespace COMPILER
