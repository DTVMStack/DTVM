// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/interpreter.h"
#include "action/hook.h"
#include "action/interp_opcode.h"
#ifdef ZEN_ENABLE_WASM_SIMD
#include "action/simd.h"
#endif
#include "common/errors.h"
#include "entrypoint/entrypoint.h"
#include "runtime/instance.h"
#include "utils/logging.h"
#include "utils/wasm.h"
#include <bitset>
#include <cmath>
#include <limits>
#include <type_traits>

namespace zen::action {

using namespace common;
using namespace utils;
using namespace runtime;

[[gnu::noinline, noreturn]] static void throwTrap(ErrorCode Code) {
  throw getError(Code);
}

//
// local_ptr <-----> frame <-----> control stack <----> value stack
InterpFrame *InterpreterExecContext::allocFrame(FunctionInstance *FuncInst,
                                                uint32_t *LocalPtr) {
  InterpStack *Stack = getInterpStack();
  uint32_t LocalSize = FuncInst->NumLocalCells << 2;
  uint32_t ControlSize = FuncInst->MaxBlockDepth * sizeof(BlockInfo);
  // check stack overflow
  if (ZEN_UNLIKELY(Stack->top() + LocalSize + sizeof(InterpFrame) +
                       FuncInst->MaxStackSize + ControlSize >=
                   Stack->TopBoundary)) {
    return nullptr;
  }

  // alloc locals
  if (LocalSize > 0) {
    if (LocalSize <= 16) {
      uint32_t *P = reinterpret_cast<uint32_t *>(Stack->top());
      for (uint32_t I = 0; I < FuncInst->NumLocalCells; ++I) {
        P[I] = 0;
      }
    } else {
      std::memset(Stack->top(), 0, LocalSize);
    }
    Stack->Top += LocalSize;
  }

  // alloc Frame (all fields initialized below)
  InterpFrame *Frame = (InterpFrame *)Stack->Top;
  Stack->Top += sizeof(InterpFrame);

  // alloc control stack
  Frame->CtrlStackPtr = Frame->CtrlBasePtr = (BlockInfo *)Stack->top();
  Stack->Top += ControlSize;
  Frame->CtrlBoundary = (BlockInfo *)Stack->top();

  // alloc value stack
  Frame->ValueStackPtr = Frame->ValueBasePtr = (uint32_t *)Stack->top();
  Stack->Top += FuncInst->MaxStackSize;
  Frame->ValueBoundary = (uint32_t *)Stack->top();

  Frame->LocalPtr = LocalPtr;
  Frame->FuncInst = FuncInst;
  Frame->Ip = FuncInst->CodePtr;
  Frame->PrevFrame = getCurFrame();

  setCurFrame(Frame);
#ifdef ZEN_ENABLE_DWASM
  runtime::Instance *Inst = getInstance();
  uint32_t CurFuncStackCost =
      (FuncInst->NumParamCells + FuncInst->NumLocalCells) << 2;
  Inst->updateStackCost(CurFuncStackCost);
  if (ZEN_UNLIKELY(Inst->getStackCost() > PresetReservedStackSize)) {
    throwTrap(ErrorCode::DWasmCallStackExceed);
  }
#endif // ZEN_ENABLE_DWASM
  return Frame;
}

void InterpreterExecContext::freeFrame(FunctionInstance *FuncInst,
                                       InterpFrame *Frame) {
  uint8_t *NewTop = reinterpret_cast<uint8_t *>(Frame);
  uint32_t LocalSize = FuncInst->NumLocalCells << 2;
  NewTop -= LocalSize;

  InterpFrame::interpAssert(NewTop >= Stack->Bottom);
  Stack->Top = NewTop;

#ifdef ZEN_ENABLE_DWASM
  uint32_t CurFuncStackCost =
      (FuncInst->NumParamCells + FuncInst->NumLocalCells) << 2;
  getInstance()->updateStackCost(-CurFuncStackCost);
#endif // ZEN_ENABLE_DWASM
}

enum BinaryOperator {
  BO_ADD,
  BO_SUB,
  BO_MUL,
  BO_DIV,
  BO_DIV_S,
  BO_EQ,
  BO_NE,
  BO_LT,
  BO_GT,
  BO_LE,
  BO_GE,
  BO_REM_S,
  BO_REM_U,
  BO_AND,
  BO_OR,
  BO_XOR,
  BO_SHL,
  BO_SHR,
  BO_ROTL,
  BO_ROTR,
  BO_MIN,
  BO_MAX,
  BO_COPYSIGN,

  BC_CLZ,
  BC_CTZ,
  BC_POP_COUNT_I32,
  BC_POP_COUNT_I64,

  BM_SQRT,
  BM_FLOOR,
  BM_CEIL,
  BM_TRUNC,
  BM_NEAREST,
  BM_ABS,
  BM_NEG_F32,
  BM_NEG_F64
};

template <typename T, typename std::enable_if<!std::is_floating_point<T>::value,
                                              int>::type = 0>
[[gnu::always_inline]] inline T CanonNaN(T Val) {
  return Val;
}

template <typename T, typename std::enable_if<std::is_floating_point<T>::value,
                                              int>::type = 0>
[[gnu::always_inline]] inline T CanonNaN(T Val) {
  if (ZEN_UNLIKELY(std::isnan(Val))) {
    return std::numeric_limits<T>::quiet_NaN();
  }
  return Val;
}

template <typename T, BinaryOperator Op> struct BinaryOpHelper {
public:
  T operator()(T LHS, T RHS);
};

template <typename T> struct BinaryOpHelper<T, BO_DIV_S> {
public:
  [[gnu::always_inline]] inline T operator()(T LHS, T RHS) {
    if constexpr (sizeof(T) == 8) {
      if (ZEN_UNLIKELY(LHS == (static_cast<int64_t>(0x1ULL << 63)) &&
                       RHS == -1)) {
        throwTrap(ErrorCode::IntegerOverflow);
      }
    } else {
      static_assert(sizeof(T) == 4);
      if (ZEN_UNLIKELY(LHS == (static_cast<int32_t>(0x1U << 31)) &&
                       RHS == -1)) {
        throwTrap(ErrorCode::IntegerOverflow);
      }
    }
    if (ZEN_UNLIKELY(RHS == 0)) {
      throwTrap(ErrorCode::IntegerDivByZero);
    }
    return LHS / RHS;
  }
};

template <typename T> struct BinaryOpHelper<T, BO_DIV> {
public:
  [[gnu::always_inline]] inline T operator()(T LHS, T RHS) {
    if constexpr (!std::is_floating_point<T>::value) {
      if (ZEN_UNLIKELY(RHS == 0)) {
        throwTrap(ErrorCode::IntegerDivByZero);
      }
      return LHS / RHS;
    } else {
      // We need to know whether RHS/LHS is exactly 0, so we should not use
      // approximate judgments like num < 1e-6
      // 0.0 / 0.0 is NaN
      // 1e-10 / 0.0 is +∞
      // -1e-10 / 0.0 is -∞
      if (ZEN_UNLIKELY(RHS == 0)) {
        return std::isnan(LHS) || LHS == 0
                   ? std::numeric_limits<T>::quiet_NaN()
                   : ((std::signbit(LHS) ^ std::signbit(RHS))
                          ? -std::numeric_limits<T>::infinity()
                          : std::numeric_limits<T>::infinity());
      }
      return CanonNaN(LHS / RHS);
    }
  }
};

template <typename T> struct BinaryOpHelper<T, BO_REM_S> {
public:
  [[gnu::always_inline]] inline T operator()(T LHS, T RHS) {
    if constexpr (sizeof(T) == 8) {
      if (ZEN_UNLIKELY(LHS == (static_cast<int64_t>(0x1ULL << 63)) &&
                       RHS == -1)) {
        return 0;
      }
    } else {
      static_assert(sizeof(T) == 4);
      if (ZEN_UNLIKELY(LHS == (static_cast<int32_t>(0x1U << 31)) &&
                       RHS == -1)) {
        return 0;
      }
    }

    if (ZEN_UNLIKELY(RHS == 0)) {
      throwTrap(ErrorCode::IntegerDivByZero);
    }

    return LHS % RHS;
  }
};

template <typename T> struct BinaryOpHelper<T, BO_REM_U> {
public:
  [[gnu::always_inline]] inline T operator()(T LHS, T RHS) {
    if (ZEN_UNLIKELY(RHS == 0)) {
      throwTrap(ErrorCode::IntegerDivByZero);
    }
    return LHS % RHS;
  }
};

template <typename T> struct BinaryOpHelper<T, BO_ROTL> {
public:
  T operator()(T LHS, T RHS) {
    constexpr uint32_t TypeBitNum = sizeof(T) << 3;
    RHS = RHS % TypeBitNum;
    constexpr uint32_t Mask = TypeBitNum - 1;
    RHS &= Mask;
    return (LHS << RHS) | (LHS >> ((0 - RHS) & Mask));
  }
};

template <typename T> struct BinaryOpHelper<T, BO_ROTR> {
public:
  T operator()(T LHS, T RHS) {
    constexpr uint32_t TypeBitNum = sizeof(T) << 3;
    RHS = RHS % TypeBitNum;
    constexpr uint32_t Mask = TypeBitNum - 1;
    RHS &= Mask;
    return (LHS >> RHS) | (LHS << ((0 - RHS) & Mask));
  }
};

template <typename T> struct BinaryOpHelper<T, BO_MIN> {
public:
  T operator()(T LHS, T RHS) {
    if (std::isnan(LHS) || std::isnan(RHS)) {
      return std::numeric_limits<T>::quiet_NaN();
    }
    if (LHS == 0 && RHS == 0) {
      return std::signbit(LHS) ? LHS : RHS;
    }
    return std::min(LHS, RHS);
  }
};

template <typename T> struct BinaryOpHelper<T, BO_MAX> {
public:
  T operator()(T LHS, T RHS) {
    if (std::isnan(LHS) || std::isnan(RHS)) {
      return std::numeric_limits<T>::quiet_NaN();
    }
    if (LHS == 0 && RHS == 0) {
      return std::signbit(LHS) ? RHS : LHS;
    }
    return std::max(LHS, RHS);
  }
};

template <typename T> struct BinaryOpHelper<T, BO_COPYSIGN> {
public:
  T operator()(T LHS, T RHS) {
    return std::signbit(RHS) ? -std::fabs(LHS) : std::fabs(LHS);
  }
};

#define DECL_BINOP_IMPL(Opr, Operation)                                        \
  template <typename T> struct BinaryOpHelper<T, BO_##Opr> {                   \
  public:                                                                      \
    T operator()(T LHS, T RHS) { return CanonNaN(LHS Operation RHS); }         \
  };

DECL_BINOP_IMPL(ADD, +)
DECL_BINOP_IMPL(SUB, -)
DECL_BINOP_IMPL(MUL, *)
DECL_BINOP_IMPL(AND, &)
DECL_BINOP_IMPL(OR, |)
DECL_BINOP_IMPL(XOR, ^)
DECL_BINOP_IMPL(SHL, <<)
DECL_BINOP_IMPL(SHR, >>)
#undef DECL_BINOP_IMPL

#define DECL_COMPARE_IMPL(Opr, Operation)                                      \
  template <typename T> struct BinaryOpHelper<T, BO_##Opr> {                   \
  public:                                                                      \
    int32_t operator()(T LHS, T RHS) { return LHS Operation RHS; }             \
  };

DECL_COMPARE_IMPL(EQ, ==)
DECL_COMPARE_IMPL(NE, !=)
DECL_COMPARE_IMPL(LT, <)
DECL_COMPARE_IMPL(GT, >)
DECL_COMPARE_IMPL(LE, <=)
DECL_COMPARE_IMPL(GE, >=)
#undef DECL_COMPARE_IMPL

class BaseInterpreterImpl {
private:
  InterpreterExecContext &Context;

public:
  BaseInterpreterImpl(InterpreterExecContext &Context) : Context(Context) {}
  template <bool Controlled> void interpret();

private:
  struct CacheValue {
    const uint8_t *ElsePtr = nullptr;
    const uint8_t *EndPtr = nullptr;
  };
  static constexpr size_t FastBlockCacheSize = 256;
  struct FastBlockEntry {
    const uint8_t *Key = nullptr;
    const uint8_t *ElsePtr = nullptr;
    const uint8_t *EndPtr = nullptr;
  };
  FastBlockEntry FastBlockCache[FastBlockCacheSize];
  std::unordered_map<const uint8_t *, CacheValue> BlockAddrCache;
  // Each interpreter invocation owns its host-call scratch, including when a
  // host function enters another Wasm invocation on the same thread.
  std::vector<TypedValue> NativeArgs;
  std::vector<TypedValue> NativeResults;

  struct InterpState {
    const uint8_t *Ip;
    const uint8_t *IpEnd;
    InterpFrame *Frame;
    uint32_t *ValStackPtr;
    BlockInfo *ControlStackPtr;
    uint32_t *LocalPtr;
    FunctionInstance *FuncInst;
  };

  static inline size_t fastBlockCacheIdx(const uint8_t *Start) {
    return (reinterpret_cast<uintptr_t>(Start) >> 1) & (FastBlockCacheSize - 1);
  }

  [[gnu::noinline]] CacheValue findBlockAddrSlow(const uint8_t *Start,
                                                 const uint8_t *End) {
    auto It = BlockAddrCache.find(Start);
    if (It != BlockAddrCache.end()) {
      const CacheValue &CV = It->second;
      FastBlockCache[fastBlockCacheIdx(Start)] = {Start, CV.ElsePtr, CV.EndPtr};
      return CV;
    }

    const uint8_t *Ptr = Start;
    int32_t BlockDepth = 1;

    std::unordered_map<int32_t, const uint8_t *> BlockStartPtrs;

    BlockStartPtrs[0] = Start;

    while (Ptr < End) {
      uint8_t Opcode = *Ptr++;
      switch (Opcode) {
      case UNREACHABLE:
      case NOP:
        break;
      case BLOCK:
      case LOOP:
      case IF:
        // process type
        Ptr = skipBlockType(Ptr, End);
        BlockStartPtrs[BlockDepth] = Ptr;
        BlockDepth++;
        break;
      case ELSE: {
        BlockAddrCache[BlockStartPtrs[BlockDepth - 1]].ElsePtr = Ptr - 1;
        break;
      }
      case BR:
      case BR_IF:
        Ptr = skipLEBNumber<int32_t>(Ptr, End);
        break;
      case BR_TABLE: {
        uint32_t NumTargets = 0;
        Ptr = readSafeLEBNumber(Ptr, End, NumTargets);
        for (uint32_t I = 0; I <= NumTargets; ++I) {
          Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        }
        break;
      }
      case END: {
        BlockAddrCache[BlockStartPtrs[BlockDepth - 1]].EndPtr = Ptr - 1;
        if (--BlockDepth == 0) {
          const CacheValue &CV = BlockAddrCache[BlockStartPtrs[0]];
          FastBlockCache[fastBlockCacheIdx(Start)] = {Start, CV.ElsePtr,
                                                      CV.EndPtr};
          return CV;
        }
        break;
      }
#ifdef ZEN_ENABLE_WASM_SIMD
      case SIMD_PREFIX:
        simd::decode(Ptr, End);
        break;
      case DROP_128:
      case SELECT_128:
#endif
      case DROP:
      case DROP_64:
      case SELECT:
      case SELECT_64:
        break;
      case SELECT_T: {
        uint32_t NumTypes = 0;
        Ptr = readSafeLEBNumber(Ptr, End, NumTypes);
        Ptr =
            (static_cast<size_t>(End - Ptr) >= NumTypes) ? Ptr + NumTypes : End;
        break;
      }
      case GET_GLOBAL_64:
      case SET_GLOBAL_64: {
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      }
      case GET_LOCAL32_DIRECT:
      case GET_LOCAL64_DIRECT:
      case SET_LOCAL32_DIRECT:
      case SET_LOCAL64_DIRECT:
      case TEE_LOCAL32_DIRECT:
      case TEE_LOCAL64_DIRECT:
      case BR_LOOP0:
      case BR_IF_LOOP0:
      case F64_MUL_ADD:
      case F64_MUL_SUB:
        ++Ptr;
        break;
      case I32_CONST_RAW2:
      case I32_NE_BR_IF:
      case I32_EQ_BR_IF:
      case I32_LT_S_BR_IF:
      case I32_LT_U_BR_IF:
      case I64_NE_BR_IF:
      case I64_GE_U_BR_IF:
      case I64_LT_U_BR_IF:
        Ptr += 2;
        break;
      case LOCAL_COPY32:
      case LOCAL_COPY64:
      case CONST_SET_LOCAL32_I8:
      case CONST_SET_LOCAL64_I8:
      case I32_CONST_RAW3:
      case F64_MUL_ADD_SET_LOCAL64:
        Ptr += 3;
        break;
      case LOCAL_ADD_LOCAL_I32:
      case I32_CONST_RAW4:
      case LOCAL_SHL_IMM8_I32:
      case LOCAL_ADD_LOCAL_I64:
      case ADD_LOCAL_TEE_I64:
      case ADD_LOCAL_SET_I64:
      case LOCAL_SUB_IMM8_I64:
      case LOCAL_SHR_U_IMM8_I64:
      case LOCAL_LT_U_LOCAL_I64:
      case LOCAL_EQ_LOCAL_I64:
      case AND_IMM8_SET_I64:
        Ptr += 4;
        break;
      case LOCAL_ADD_LOCAL_SET_I32:
      case LOCAL_ADD_LOCAL_TEE_I32:
      case LOCAL_ADD_IMM8_SET_I32:
      case LOCAL_ADD_IMM8_TEE_I32:
      case LOCAL_ADD_LOCAL_SET_I64:
      case LOCAL_ADD_LOCAL_TEE_I64:
      case LOCAL_ADD_IMM8_SET_I64:
      case LOCAL_SUB_IMM8_SET_I64:
      case LOCAL_AND_IMM8_SET_I64:
      case LOCAL_ROTL_IMM8_SET_I64:
        Ptr += 6;
        break;
      case I64_CONST_RAW8:
      case LOCAL_ADD_IMM8_TEE_BR_LOOP:
        Ptr += 8;
        break;
      case I64_CONST_RAW_N:
      case I32_CONST_NE_BR_LOOPN:
      case LOCAL_ADD_IMM8_TEE_NE_CONST_BR_LOOP:
        Ptr += *Ptr;
        break;
      case LOCAL_ADD_CONST_I32:
        Ptr += 2;
        Ptr = skipLEBNumber<int32_t>(Ptr, End) + 1;
        break;
      case LOCAL_LOAD32:
      case LOCAL_LOAD64:
      case F64_MUL_ADD_STORE:
      case TEE_LOCAL64_STORE64:
        Ptr += 2;
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      case LOCAL_ADD_LOCAL_LOAD32:
      case LOCAL_ADD_LOCAL_LOAD64:
        Ptr += 5;
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      case GET_LOCAL:
      case SET_LOCAL:
      case TEE_LOCAL:
      case GET_GLOBAL:
      case SET_GLOBAL:
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      case I32_CONST:
        Ptr = skipLEBNumber<int32_t>(Ptr, End);
        break;
      case I64_CONST:
        Ptr = skipLEBNumber<int64_t>(Ptr, End);
        break;
      case F32_CONST:
        Ptr += sizeof(float);
        break;
      case F64_CONST:
        Ptr += sizeof(double);
        break;
      case I32_EQZ:
      case I32_EQ:
      case I32_NE:
      case I32_LT_S:
      case I32_LT_U:
      case I32_GT_S:
      case I32_GT_U:
      case I32_LE_S:
      case I32_LE_U:
      case I32_GE_S:
      case I32_GE_U:
      case I64_EQZ:
      case I64_EQ:
      case I64_NE:
      case I64_LT_S:
      case I64_LT_U:
      case I64_GT_S:
      case I64_GT_U:
      case I64_LE_S:
      case I64_LE_U:
      case I64_GE_S:
      case I64_GE_U:
      case F32_EQ:
      case F32_NE:
      case F32_LT:
      case F32_GT:
      case F32_LE:
      case F32_GE:
      case F64_EQ:
      case F64_NE:
      case F64_LT:
      case F64_GT:
      case F64_LE:
      case F64_GE:
      case I32_CLZ:
      case I32_CTZ:
      case I32_POPCNT:
      case I32_ADD:
      case I32_SUB:
      case I32_MUL:
      case I32_DIV_S:
      case I32_DIV_U:
      case I32_REM_S:
      case I32_REM_U:
      case I32_AND:
      case I32_OR:
      case I32_XOR:
      case I32_SHL:
      case I32_SHR_S:
      case I32_SHR_U:
      case I32_ROTL:
      case I32_ROTR:
      case I64_CLZ:
      case I64_CTZ:
      case I64_POPCNT:
      case I64_ADD:
      case I64_SUB:
      case I64_MUL:
      case I64_DIV_S:
      case I64_DIV_U:
      case I64_REM_S:
      case I64_REM_U:
      case I64_AND:
      case I64_OR:
      case I64_XOR:
      case I64_SHL:
      case I64_SHR_S:
      case I64_SHR_U:
      case I64_ROTL:
      case I64_ROTR:
      case F32_ABS:
      case F32_NEG:
      case F32_CEIL:
      case F32_FLOOR:
      case F32_TRUNC:
      case F32_NEAREST:
      case F32_SQRT:
      case F32_ADD:
      case F32_SUB:
      case F32_MUL:
      case F32_DIV:
      case F32_MIN:
      case F32_MAX:
      case F32_COPYSIGN:
      case F64_ABS:
      case F64_NEG:
      case F64_CEIL:
      case F64_FLOOR:
      case F64_TRUNC:
      case F64_NEAREST:
      case F64_SQRT:
      case F64_ADD:
      case F64_SUB:
      case F64_MUL:
      case F64_DIV:
      case F64_MIN:
      case F64_MAX:
      case F64_COPYSIGN:
      case I32_WRAP_I64:
      case I32_TRUNC_S_F32:
      case I32_TRUNC_U_F32:
      case I32_TRUNC_S_F64:
      case I32_TRUNC_U_F64:
      case I64_EXTEND_S_I32:
      case I64_EXTEND_U_I32:
      case I64_TRUNC_S_F32:
      case I64_TRUNC_U_F32:
      case I64_TRUNC_S_F64:
      case I64_TRUNC_U_F64:
      case F32_CONVERT_S_I32:
      case F32_CONVERT_U_I32:
      case F32_CONVERT_S_I64:
      case F32_CONVERT_U_I64:
      case F32_DEMOTE_F64:
      case F64_CONVERT_S_I32:
      case F64_CONVERT_U_I32:
      case F64_CONVERT_S_I64:
      case F64_CONVERT_U_I64:
      case F64_PROMOTE_F32:
      case I32_REINTERPRET_F32:
      case I64_REINTERPRET_F64:
      case F32_REINTERPRET_I32:
      case F64_REINTERPRET_I64:
      case I32_EXTEND8_S:
      case I32_EXTEND16_S:
      case I64_EXTEND8_S:
      case I64_EXTEND16_S:
      case I64_EXTEND32_S:
        break;
      case I32_LOAD:
      case I64_LOAD:
      case F32_LOAD:
      case F64_LOAD:
      case I32_LOAD8_S:
      case I32_LOAD8_U:
      case I32_LOAD16_S:
      case I32_LOAD16_U:
      case I64_LOAD8_S:
      case I64_LOAD8_U:
      case I64_LOAD16_S:
      case I64_LOAD16_U:
      case I64_LOAD32_S:
      case I64_LOAD32_U:
      case I32_STORE:
      case I64_STORE:
      case F32_STORE:
      case F64_STORE:
      case I32_STORE8:
      case I32_STORE16:
      case I64_STORE8:
      case I64_STORE16:
      case I64_STORE32:
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        Ptr = skipLEBNumber<uint64_t>(Ptr, End);
        break;
      case MEMORY_SIZE:
      case MEMORY_GROW:
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      case RETURN:
        break;
      case REF_IS_NULL:
        break;
      case REF_NULL:
      case REF_FUNC:
      case CALL_REF:
      case TABLE_GET:
      case TABLE_SET:
      case CALL: {
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      }
      case CALL_INDIRECT: {
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        Ptr = skipLEBNumber<uint32_t>(Ptr, End);
        break;
      }
      case PREFIX_FC: {
        uint32_t SubOp = 0;
        Ptr = readSafeLEBNumber(Ptr, End, SubOp);
        switch (static_cast<WasmFCOpcode>(SubOp)) {
        case WasmFCOpcode::I32_TRUNC_SAT_F32_S:
        case WasmFCOpcode::I32_TRUNC_SAT_F32_U:
        case WasmFCOpcode::I32_TRUNC_SAT_F64_S:
        case WasmFCOpcode::I32_TRUNC_SAT_F64_U:
        case WasmFCOpcode::I64_TRUNC_SAT_F32_S:
        case WasmFCOpcode::I64_TRUNC_SAT_F32_U:
        case WasmFCOpcode::I64_TRUNC_SAT_F64_S:
        case WasmFCOpcode::I64_TRUNC_SAT_F64_U:
          break;
        case WasmFCOpcode::MEMORY_INIT:
        case WasmFCOpcode::MEMORY_COPY:
        case WasmFCOpcode::TABLE_INIT:
        case WasmFCOpcode::TABLE_COPY:
          Ptr = skipLEBNumber<uint32_t>(Ptr, End);
          Ptr = skipLEBNumber<uint32_t>(Ptr, End);
          break;
        case WasmFCOpcode::DATA_DROP:
        case WasmFCOpcode::MEMORY_FILL:
        case WasmFCOpcode::TABLE_SIZE:
        case WasmFCOpcode::TABLE_GROW:
        case WasmFCOpcode::TABLE_FILL:
        case WasmFCOpcode::ELEM_DROP:
          Ptr = skipLEBNumber<uint32_t>(Ptr, End);
          break;
        default:
          ZEN_LOG_ERROR("unimplemented 0xfc sub-opcode : 0x%x", SubOp);
          ZEN_ASSERT_TODO();
          break;
        }
        break;
      }
      default:
        ZEN_LOG_ERROR("unimplemented opcode : 0x%x", Opcode);
        ZEN_ASSERT_TODO();
        break;
      }
    }

    return {};
  }

  void updateFrame(InterpState &S, bool IsReturn);

  void syncFrame(const InterpState &S);

  [[gnu::noinline]] bool callFuncInst(FunctionInstance *FuncInstCallee,
                                      InterpState &S);

  [[gnu::noinline]] bool handleCallIndirect(InterpState &S, const Module *Mod,
                                            Instance *ModInst);

  [[gnu::noinline]] void handleBrTable(InterpState &S);

  [[gnu::noinline]] uint32_t *handleMemoryGrow(MemoryInstance *Memory,
                                               Instance *ModInst,
                                               InterpFrame *Frame,
                                               uint32_t *ValStackPtr);

  template <bool Sign, BinaryOperator Opr, typename SignedT, typename UnsignedT,
            typename WasmReturnType>
  WasmReturnType handleCheckedArithmeticImpl(WasmReturnType LHS,
                                             WasmReturnType RHS) {
    if constexpr (Sign && Opr == BinaryOperator::BO_ADD) {
      SignedT Result = 0;
      if (__builtin_add_overflow((SignedT)LHS, (SignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>(Result);
    } else if constexpr (Sign && Opr == BinaryOperator::BO_SUB) {
      SignedT Result = 0;
      if (__builtin_sub_overflow((SignedT)LHS, (SignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>(Result);
    } else if constexpr (Sign && Opr == BinaryOperator::BO_MUL) {
      SignedT Result = 0;
      if (__builtin_mul_overflow((SignedT)LHS, (SignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>(Result);
    } else if constexpr (!Sign && Opr == BinaryOperator::BO_ADD) {
      UnsignedT Result = 0;
      if (__builtin_add_overflow((UnsignedT)LHS, (UnsignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>((UnsignedT)Result);
    } else if constexpr (!Sign && Opr == BinaryOperator::BO_SUB) {
      UnsignedT Result = 0;
      if (__builtin_sub_overflow((UnsignedT)LHS, (UnsignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>((UnsignedT)Result);
    } else if constexpr (!Sign && Opr == BinaryOperator::BO_MUL) {
      UnsignedT Result = 0;
      if (__builtin_mul_overflow((UnsignedT)LHS, (UnsignedT)RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<WasmReturnType>((UnsignedT)Result);
    } else {
      // unreachable
      ZEN_ABORT();
    }
  }

  // return high 64bit of the 128bit result if success
  // otherwise raise integer overflow trap
  template <bool Sign, BinaryOperator Opr>
  int64_t handleCheckedI128ArithmeticImpl(int64_t LHSLo, int64_t LHSHi,
                                          int64_t RHSLo, int64_t RHSHi) {
    if constexpr (Sign && Opr == BinaryOperator::BO_ADD) {
      __int128_t LHS =
          (((__int128_t)LHSHi) << 64) + (__int128_t)((uint64_t)LHSLo);
      __int128_t RHS =
          (((__int128_t)RHSHi) << 64) + (__int128_t)((uint64_t)RHSLo);
      __int128_t Result = 0;
      if (__builtin_add_overflow(LHS, RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<int64_t>(Result >> 64);
    } else if constexpr (Sign && Opr == BinaryOperator::BO_SUB) {
      __int128_t LHS =
          (((__int128_t)LHSHi) << 64) + (__int128_t)((uint64_t)LHSLo);
      __int128_t RHS =
          (((__int128_t)RHSHi) << 64) + (__int128_t)((uint64_t)RHSLo);
      __int128_t Result = 0;
      if (__builtin_sub_overflow(LHS, RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<int64_t>(Result >> 64);
    } else if constexpr (!Sign && Opr == BinaryOperator::BO_ADD) {
      __uint128_t LHS =
          (((__uint128_t)((uint64_t)LHSHi)) << 64) + (uint64_t)LHSLo;
      __uint128_t RHS =
          (((__uint128_t)((uint64_t)RHSHi)) << 64) + (uint64_t)RHSLo;
      __uint128_t Result = 0;
      if (__builtin_add_overflow(LHS, RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<int64_t>(Result >> 64);
    } else if constexpr (!Sign && Opr == BinaryOperator::BO_SUB) {
      __uint128_t LHS =
          (((__uint128_t)((uint64_t)LHSHi)) << 64) + (uint64_t)LHSLo;
      __uint128_t RHS =
          (((__uint128_t)((uint64_t)RHSHi)) << 64) + (uint64_t)RHSLo;
      __uint128_t Result = 0;
      if (__builtin_sub_overflow(LHS, RHS, &Result)) {
        throw getError(ErrorCode::IntegerOverflow);
      }
      return static_cast<int64_t>(Result >> 64);
    } else {
      // unreachable
      ZEN_ABORT();
    }
  }

  template <bool Sign, WASMType Type, BinaryOperator Opr>
  void handleCheckedArithmetic() {
    InterpFrame *Frame = Context.getCurFrame();
    uint32_t *&ValStackPtr = Frame->ValueStackPtr; // must be reference
    if constexpr (Type == WASMType::I8) {
      auto RHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto LHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto Res =
          handleCheckedArithmeticImpl<Sign, Opr, int8_t, uint8_t, int32_t>(LHS,
                                                                           RHS);
      Frame->valuePush<int32_t>(ValStackPtr, Res);
    } else if constexpr (Type == WASMType::I16) {
      auto RHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto LHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto Res =
          handleCheckedArithmeticImpl<Sign, Opr, int16_t, uint16_t, int32_t>(
              LHS, RHS);
      Frame->valuePush<int32_t>(ValStackPtr, Res);
    } else if constexpr (Type == WASMType::I32) {
      auto RHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto LHS = Frame->valuePop<int32_t>(ValStackPtr);
      auto Res =
          handleCheckedArithmeticImpl<Sign, Opr, int32_t, uint32_t, int32_t>(
              LHS, RHS);
      Frame->valuePush<int32_t>(ValStackPtr, Res);
    } else if constexpr (Type == WASMType::I64) {
      auto RHS = Frame->valuePop<int64_t>(ValStackPtr);
      auto LHS = Frame->valuePop<int64_t>(ValStackPtr);
      auto Res =
          handleCheckedArithmeticImpl<Sign, Opr, int64_t, uint64_t, int64_t>(
              LHS, RHS);
      Frame->valuePush<int64_t>(ValStackPtr, Res);
    } else {
      ZEN_ABORT();
    }
  }

  template <bool Sign, BinaryOperator Opr> void handleCheckedI128Arithmetic() {
    InterpFrame *Frame = Context.getCurFrame();
    uint32_t *&ValStackPtr = Frame->ValueStackPtr; // must use reference
    auto RHSHi = Frame->valuePop<int64_t>(ValStackPtr);
    auto RHSLo = Frame->valuePop<int64_t>(ValStackPtr);
    auto LHSHi = Frame->valuePop<int64_t>(ValStackPtr);
    auto LHSLo = Frame->valuePop<int64_t>(ValStackPtr);
    auto Res =
        handleCheckedI128ArithmeticImpl<Sign, Opr>(LHSLo, LHSHi, RHSLo, RHSHi);
    Frame->valuePush<int64_t>(ValStackPtr, Res);
  }

  template <typename T, BinaryOperator Op>
  [[gnu::noinline]] static uint32_t *binaryOpMathSlow(InterpFrame *Frame,
                                                      uint32_t *ValStackPtr) {
    T Val = Frame->valuePop<T>(ValStackPtr);
    switch (Op) {
    case BM_SQRT:
      Frame->valuePush<T>(ValStackPtr, CanonNaN(std::sqrt(Val)));
      break;
    case BM_FLOOR:
      Frame->valuePush<T>(ValStackPtr, CanonNaN(std::floor(Val)));
      break;
    case BM_CEIL:
      Frame->valuePush<T>(ValStackPtr, CanonNaN(std::ceil(Val)));
      break;
    case BM_TRUNC:
      Frame->valuePush<T>(ValStackPtr, CanonNaN(std::trunc(Val)));
      break;
    case BM_NEAREST:
      Frame->valuePush<T>(ValStackPtr, CanonNaN(std::rint(Val)));
      break;
    default:
      ZEN_ABORT();
    }
    return ValStackPtr;
  }

  template <typename T, BinaryOperator Op>
  [[gnu::always_inline]] static inline void
  binaryOpMath(InterpFrame *Frame, uint32_t *&ValStackPtr) {
    if constexpr (Op == BM_ABS) {
      T Val = Frame->valuePop<T>(ValStackPtr);
      Frame->valuePush<T>(ValStackPtr, std::fabs(Val));
    } else if constexpr (Op == BM_NEG_F32) {
      uint32_t U32 = Frame->valuePop<uint32_t>(ValStackPtr);
      Frame->valuePush<uint32_t>(ValStackPtr, U32 ^ (1u << 31));
    } else if constexpr (Op == BM_NEG_F64) {
      uint64_t U64 = Frame->valuePop<uint64_t>(ValStackPtr);
      Frame->valuePush<uint64_t>(ValStackPtr, U64 ^ (1ull << 63));
    } else {
      ValStackPtr = binaryOpMathSlow<T, Op>(Frame, ValStackPtr);
    }
  }

  template <typename DstType, typename SrcType>
  [[gnu::always_inline]] static inline void binaryOpCV(InterpFrame *Frame,
                                                       uint32_t *&ValStackPtr) {
    SrcType Val = Frame->valuePop<DstType>(ValStackPtr);
    Frame->valuePush<DstType>(ValStackPtr, Val);
  }

  template <typename T>
  [[gnu::always_inline]] static inline void
  binaryOpNEZ(InterpFrame *Frame, uint32_t *&ValStackPtr) {
    T Val = Frame->valuePop<T>(ValStackPtr);
    Frame->valuePush<int32_t>(ValStackPtr, Val == 0);
  }

  template <typename T, BinaryOperator Op>
  [[gnu::noinline]] static uint32_t *binaryOpCount(InterpFrame *Frame,
                                                   uint32_t *ValStackPtr) {
    T Val = Frame->valuePop<T>(ValStackPtr);
    uint32_t Num = 0;
    constexpr uint32_t TypeBitNum = sizeof(T) << 3;
#if defined(__GNUC__)
    switch (Op) {
    case BC_CLZ:
      if constexpr (sizeof(T) == 4) {
        Num = Val == 0 ? TypeBitNum : static_cast<uint32_t>(__builtin_clz(Val));
      } else {
        Num =
            Val == 0 ? TypeBitNum : static_cast<uint32_t>(__builtin_clzll(Val));
      }
      break;
    case BC_CTZ:
      if constexpr (sizeof(T) == 4) {
        Num = Val == 0 ? TypeBitNum : static_cast<uint32_t>(__builtin_ctz(Val));
      } else {
        Num =
            Val == 0 ? TypeBitNum : static_cast<uint32_t>(__builtin_ctzll(Val));
      }
      break;
    case BC_POP_COUNT_I32:
      Num = static_cast<uint32_t>(__builtin_popcount(Val));
      break;
    case BC_POP_COUNT_I64:
      Num = static_cast<uint32_t>(__builtin_popcountll(Val));
      break;
    default:
      ZEN_ABORT();
    }
    Frame->valuePush<T>(ValStackPtr, Num);
#else
    switch (Op) {
    case BC_CLZ: {
      std::bitset<64> ValBits(Val);
      if (ValBits.none()) {
        Num = TypeBitNum;
      } else {
        uint32_t Idx = (TypeBitNum - 1);
        while (!ValBits.test(Idx)) {
          Num++;
          Idx--;
        }
      }
      Frame->valuePush<T>(ValStackPtr, Num);
      break;
    }
    case BC_CTZ: {
      std::bitset<64> ValBits(Val);
      if (ValBits.none()) {
        Num = TypeBitNum;
      } else {
        uint32_t Idx = 0;
        while (!ValBits.test(Idx) && Idx <= TypeBitNum) {
          Num++;
          Idx++;
        }
      }
      Frame->valuePush<T>(ValStackPtr, Num);
      break;
    }
    case BC_POP_COUNT_I32:
      Frame->valuePush<T>(ValStackPtr, std::bitset<32>(Val).count());
      break;
    case BC_POP_COUNT_I64:
      Frame->valuePush<T>(ValStackPtr, std::bitset<64>(Val).count());
      break;
    default:
      ZEN_ABORT();
    }
#endif
    return ValStackPtr;
  }

  template <typename T>
  [[gnu::always_inline]] static inline void selectOp(InterpFrame *Frame,
                                                     uint32_t *&ValStackPtr) {
    uint32_t Cond = Frame->valuePop<uint32_t>(ValStackPtr);
    T V1 = Frame->valuePop<T>(ValStackPtr);
    T V2 = Frame->valuePop<T>(ValStackPtr);
    Frame->valuePush<T>(ValStackPtr, Cond ? V2 : V1);
  }

  template <typename T, BinaryOperator Op>
  [[gnu::always_inline]] static inline void binaryOp(InterpFrame *Frame,
                                                     uint32_t *&ValStackPtr) {
    T RHS = Frame->valuePop<T>(ValStackPtr);
    T LHS = Frame->valuePop<T>(ValStackPtr);

    auto Ret = BinaryOpHelper<T, Op>()(LHS, RHS);
    Frame->valuePush<decltype(Ret)>(ValStackPtr, Ret);
  }

  template <typename T> struct LEBResult {
    const uint8_t *Ip;
    T Value;
  };

  template <typename T>
  [[gnu::noinline]] static LEBResult<T> readFastLEBSlow(const uint8_t *Ip,
                                                        const uint8_t *IpEnd) {
    T Val;
    Ip = readSafeLEBNumberSlow(Ip, IpEnd, Val);
    return {Ip, Val};
  }

  template <typename T>
  [[gnu::always_inline]] static inline const uint8_t *
  readFastLEB(const uint8_t *Ip, const uint8_t *IpEnd, T &Value) {
    InterpFrame::interpAssert(Ip < IpEnd);
    const uint8_t First = *Ip;
    if (ZEN_LIKELY(First < 0x80)) {
      if constexpr (std::is_signed<T>::value) {
        Value = static_cast<T>(static_cast<int32_t>(First ^ 0x40) - 0x40);
      } else {
        Value = static_cast<T>(First);
      }
      return Ip + 1;
    }
    LEBResult<T> Res = readFastLEBSlow<T>(Ip, IpEnd);
    Value = Res.Value;
    return Res.Ip;
  }

  struct MemOffset {
    const uint8_t *Ip;
    uint32_t Offset;
  };

  [[gnu::noinline]] static MemOffset
  readMemoryOffsetSlow(const uint8_t *Ip, const uint8_t *IpEnd) {
    uint32_t Align, Offset;
    Ip = readSafeLEBNumber(Ip, IpEnd, Align);
    Ip = readSafeLEBNumber(Ip, IpEnd, Offset);
    return {Ip, Offset};
  }

  [[gnu::always_inline]] static inline const uint8_t *
  readMemoryOffsetFast(const uint8_t *Ip, const uint8_t *IpEnd,
                       uint32_t &Offset) {
    InterpFrame::interpAssert(IpEnd - Ip >= 2);
    if (ZEN_LIKELY(((Ip[0] | Ip[1]) & 0x80) == 0)) {
      Offset = Ip[1];
      return Ip + 2;
    }
    MemOffset Res = readMemoryOffsetSlow(Ip, IpEnd);
    Offset = Res.Offset;
    return Res.Ip;
  }

  // The backing store is at most 4 GiB. Check both components before
  // narrowing so the existing widened bounds check cannot wrap.
  [[gnu::noinline]] static void
  readMemory64Address(const uint8_t *&Ip, const uint8_t *IpEnd,
                      InterpFrame *Frame, uint32_t *&ValStackPtr,
                      uint32_t &Addr, uint32_t &Offset) {
    uint32_t Align;
    uint64_t WideOffset;
    Ip = readSafeLEBNumber(Ip, IpEnd, Align);
    Ip = readSafeLEBNumber(Ip, IpEnd, WideOffset);
    const uint64_t WideAddr = Frame->valuePop<uint64_t>(ValStackPtr);
    if (WideAddr > UINT32_MAX || WideOffset > UINT32_MAX) {
      throwTrap(ErrorCode::OutOfBoundsMemory);
    }
    Addr = static_cast<uint32_t>(WideAddr);
    Offset = static_cast<uint32_t>(WideOffset);
  }

  static inline void readMemoryAddress(const uint8_t *&Ip, const uint8_t *IpEnd,
                                       InterpFrame *Frame,
                                       uint32_t *&ValStackPtr, bool Memory64,
                                       uint32_t &Addr, uint32_t &Offset) {
    if (ZEN_UNLIKELY(Memory64)) {
      readMemory64Address(Ip, IpEnd, Frame, ValStackPtr, Addr, Offset);
    } else {
      Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
      Addr = Frame->valuePop<uint32_t>(ValStackPtr);
    }
  }

  template <typename SrcType, typename DestType>
  [[gnu::always_inline]] static inline void
  storeOp(uint8_t *MemBase, const uint8_t *&Ip, const uint8_t *IpEnd,
          InterpFrame *Frame, uint32_t *&ValStackPtr, uint64_t LinearMemSize,
          bool Memory64) {
    uint32_t Addr, Offset;
    SrcType Val = Frame->valuePop<SrcType>(ValStackPtr);
    readMemoryAddress(Ip, IpEnd, Frame, ValStackPtr, Memory64, Addr, Offset);
    if (ZEN_UNLIKELY((uint64_t)Offset + sizeof(DestType) + Addr >
                     LinearMemSize)) {
      throwTrap(ErrorCode::OutOfBoundsMemory);
    }
    uint8_t *Start = MemBase + Offset + Addr;
#ifdef ZEN_ENABLE_DEBUG_INTERP
    ZEN_LOG_DEBUG("StoreOp, addr: %d, offset: %d, value: %llu", Addr, Offset,
                  Val);
#endif
    DestType Trunc = static_cast<DestType>(Val);
    std::memcpy(Start, &Trunc, sizeof(DestType));
  }

  template <typename DestType, typename SrcType>
  [[gnu::always_inline]] static inline void
  loadOp(uint8_t *MemBase, const uint8_t *&Ip, const uint8_t *IpEnd,
         InterpFrame *Frame, uint32_t *&ValStackPtr, uint64_t LinearMemSize,
         bool Memory64) {
    uint32_t Addr, Offset;
    readMemoryAddress(Ip, IpEnd, Frame, ValStackPtr, Memory64, Addr, Offset);
    pushMemoryValue<DestType, SrcType>(MemBase, Frame, ValStackPtr,
                                       LinearMemSize, Addr, Offset);
  }

  template <typename DestType, typename SrcType>
  [[gnu::always_inline]] static inline void
  pushMemoryValue(uint8_t *MemBase, InterpFrame *Frame, uint32_t *&ValStackPtr,
                  uint64_t LinearMemSize, uint32_t Addr, uint32_t Offset) {
    if (ZEN_UNLIKELY((uint64_t)Offset + sizeof(SrcType) + Addr >
                     LinearMemSize)) {
      throwTrap(ErrorCode::OutOfBoundsMemory);
    }
    uint8_t *Start = MemBase + Offset + Addr;
    SrcType Raw;
    std::memcpy(&Raw, Start, sizeof(SrcType));
#ifdef ZEN_ENABLE_DEBUG_INTERP
    ZEN_LOG_DEBUG("LoadOp, addr: %d, offset: %d, value: %llu", Addr, Offset,
                  Raw);
#endif
    Frame->valuePush<DestType>(ValStackPtr, static_cast<DestType>(Raw));
  }

  template <typename TargetType, typename SrcType, bool IsSigned>
  [[gnu::noinline]] static uint32_t *truncate(InterpFrame *Frame,
                                              uint32_t *ValStackPtr) {
    static_assert(sizeof(TargetType) == 4 || sizeof(TargetType) == 8);
    auto Src = Frame->valuePop<SrcType>(ValStackPtr);
    if (ZEN_UNLIKELY(std::isnan(Src))) {
      throwTrap(ErrorCode::InvalidConversionToInteger);
    }
    auto Min = FloatAttr<SrcType>::template toIntMin<TargetType, IsSigned>();

    auto Max = FloatAttr<SrcType>::template toIntMax<TargetType, IsSigned>();
    if (ZEN_UNLIKELY(Src <= Min || Src >= Max)) {
      throwTrap(ErrorCode::IntegerOverflow);
    }

    if (IsSigned) {
      Frame->valuePush<TargetType>(
          ValStackPtr, static_cast<TargetType>(static_cast<int64_t>(Src)));
    } else {
      Frame->valuePush<TargetType>(
          ValStackPtr, static_cast<TargetType>(static_cast<uint64_t>(Src)));
    }
    return ValStackPtr;
  }

  template <typename TargetType, typename SrcType, bool IsSigned>
  [[gnu::noinline]] static uint32_t *truncateSat(InterpFrame *Frame,
                                                 uint32_t *ValStackPtr) {
    static_assert(sizeof(TargetType) == 4 || sizeof(TargetType) == 8);
    using UnsignedT = std::make_unsigned_t<TargetType>;
    auto Src = Frame->valuePop<SrcType>(ValStackPtr);
    if constexpr (IsSigned) {
      constexpr SrcType MinBound = sizeof(TargetType) == 4
                                       ? static_cast<SrcType>(-0x1p31)
                                       : static_cast<SrcType>(-0x1p63);
      constexpr SrcType MaxBound = sizeof(TargetType) == 4
                                       ? static_cast<SrcType>(0x1p31)
                                       : static_cast<SrcType>(0x1p63);
      TargetType Result;
      if (ZEN_UNLIKELY(std::isnan(Src))) {
        Result = 0;
      } else if (ZEN_UNLIKELY(Src <= MinBound)) {
        Result = std::numeric_limits<TargetType>::min();
      } else if (ZEN_UNLIKELY(Src >= MaxBound)) {
        Result = std::numeric_limits<TargetType>::max();
      } else {
        Result = static_cast<TargetType>(Src);
      }
      Frame->valuePush<TargetType>(ValStackPtr, Result);
    } else {
      constexpr SrcType MaxBound = sizeof(TargetType) == 4
                                       ? static_cast<SrcType>(0x1p32)
                                       : static_cast<SrcType>(0x1p64);
      UnsignedT Result;
      if (ZEN_UNLIKELY(!(Src > static_cast<SrcType>(0)))) {
        Result = 0;
      } else if (ZEN_UNLIKELY(Src >= MaxBound)) {
        Result = std::numeric_limits<UnsignedT>::max();
      } else {
        Result = static_cast<UnsignedT>(Src);
      }
      Frame->valuePush<UnsignedT>(ValStackPtr, Result);
    }
    return ValStackPtr;
  }

  template <typename TargetType, typename SrcType>
  [[gnu::always_inline]] static inline void convert(InterpFrame *Frame,
                                                    uint32_t *&ValStackPtr) {
    auto Value = static_cast<TargetType>(Frame->valuePop<SrcType>(ValStackPtr));
    if constexpr (std::is_floating_point_v<SrcType>) {
      Value = CanonNaN(Value);
    }
    Frame->valuePush<TargetType>(ValStackPtr, Value);
  }

  [[gnu::always_inline]] static inline void
  copyReturnValues(uint32_t *Dst, const uint32_t *Src, uint32_t NumCells) {
    if (NumCells == 1) {
      *Dst = *Src;
    } else if (NumCells == 2) {
      uint64_t Val;
      std::memcpy(&Val, Src, sizeof(Val));
      std::memcpy(Dst, &Val, sizeof(Val));
    } else if (NumCells != 0) {
      std::memmove(Dst, Src, NumCells << 2);
    }
  }
};

void BaseInterpreterImpl::updateFrame(InterpState &S, bool IsReturn) {
  // update frame
  S.Ip = S.Frame->Ip;
  S.IpEnd = S.Frame->FuncInst->CodePtr + S.Frame->FuncInst->CodeSize;
  S.ValStackPtr = S.Frame->ValueStackPtr;
  if (IsReturn) {
    S.ValStackPtr -= S.FuncInst->NumParamCells;
    S.ValStackPtr += S.FuncInst->NumReturnCells;
  }
  S.ControlStackPtr = S.Frame->CtrlStackPtr;

  S.LocalPtr = (uint32_t *)S.Frame->LocalPtr;
  S.FuncInst = S.Frame->FuncInst;
}

void BaseInterpreterImpl::syncFrame(const InterpState &S) {
  S.Frame->Ip = S.Ip;
  S.Frame->ValueStackPtr = S.ValStackPtr;
  S.Frame->CtrlStackPtr = S.ControlStackPtr;
}

bool BaseInterpreterImpl::callFuncInst(FunctionInstance *Callee,
                                       InterpState &S) {
  ZEN_ASSERT(Callee != nullptr);
  if (ZEN_LIKELY(Callee->Kind == FunctionKind::ByteCode)) {
    // Save caller frame state
    InterpFrame *PrevFrame = S.Frame;
    PrevFrame->Ip = S.Ip;
    PrevFrame->ValueStackPtr = S.ValStackPtr;
    PrevFrame->CtrlStackPtr = S.ControlStackPtr;

    InterpStack *Stack = Context.getInterpStack();
    uint32_t NumLocalCells = Callee->NumLocalCells;
    uint32_t LocalSize = NumLocalCells << 2;
    uint32_t ControlSize = Callee->MaxBlockDepth * sizeof(BlockInfo);
    uint8_t *StackTop = Stack->Top;
    uint8_t *NewTop = StackTop + LocalSize + sizeof(InterpFrame) + ControlSize +
                      Callee->MaxStackSize;
    if (ZEN_UNLIKELY(NewTop >= Stack->TopBoundary)) {
      throwTrap(ErrorCode::CallStackExhausted);
    }

    uint32_t *CalleeLocalPtr = S.ValStackPtr - Callee->NumParamCells;
    InterpFrame *NewFrame =
        reinterpret_cast<InterpFrame *>(StackTop + LocalSize);
    BlockInfo *CtrlBase = reinterpret_cast<BlockInfo *>(NewFrame + 1);
    uint32_t *ValBase = reinterpret_cast<uint32_t *>(
        reinterpret_cast<uint8_t *>(CtrlBase) + ControlSize);
    Stack->Top = NewTop;

    NewFrame->CtrlStackPtr = NewFrame->CtrlBasePtr = CtrlBase;
    NewFrame->CtrlBoundary = reinterpret_cast<BlockInfo *>(ValBase);
    NewFrame->ValueStackPtr = NewFrame->ValueBasePtr = ValBase;
    NewFrame->ValueBoundary = reinterpret_cast<uint32_t *>(NewTop);
    NewFrame->LocalPtr = CalleeLocalPtr;
    NewFrame->FuncInst = Callee;
    NewFrame->Ip = Callee->CodePtr;
    NewFrame->PrevFrame = PrevFrame;
    Context.setCurFrame(NewFrame);

#ifdef ZEN_ENABLE_DWASM
    runtime::Instance *Inst = Context.getInstance();
    uint32_t CurFuncStackCost = (Callee->NumParamCells + NumLocalCells) << 2;
    Inst->updateStackCost(CurFuncStackCost);
    if (ZEN_UNLIKELY(Inst->getStackCost() > PresetReservedStackSize)) {
      throwTrap(ErrorCode::DWasmCallStackExceed);
    }
#endif // ZEN_ENABLE_DWASM

    // Zero callee's non-parameter locals once
    if (NumLocalCells > 0) {
      uint32_t *Locals = CalleeLocalPtr + Callee->NumParamCells;
      if (NumLocalCells <= 4) {
        for (uint32_t I = 0; I < NumLocalCells; ++I) {
          Locals[I] = 0;
        }
      } else {
        std::memset(Locals, 0, LocalSize);
      }
    }

    const uint8_t *CalleeIp = Callee->CodePtr;
    const uint8_t *CalleeIpEnd = CalleeIp + Callee->CodeSize;
    NewFrame->blockPush(CtrlBase, CalleeIpEnd - 1, ValBase,
                        Callee->NumReturnCells, LABEL_FUNCTION);

    S.Ip = CalleeIp;
    S.IpEnd = CalleeIpEnd;
    S.Frame = NewFrame;
    S.ValStackPtr = ValBase;
    S.ControlStackPtr = CtrlBase;
    S.LocalPtr = CalleeLocalPtr;
    S.FuncInst = Callee;
    return false;
  }

  if (Callee->Kind == FunctionKind::Native) {
    // Prepare slots to pass arguments
    int32_t ParamCount = Callee->NumParams;
    WASMType *ParamTypes = Callee->getParamTypes();
    auto &Args = NativeArgs;
    Args.resize(ParamCount);

    for (int32_t I = ParamCount - 1; I >= 0; --I) {
      WASMType Type = ParamTypes[I];
      Args[I].Type = Type;
      UntypedValue &Value = Args[I].Value;
      switch (Type) {
      case WASMType::I32:
        Value.I32 = S.Frame->valuePop<int32_t>(S.ValStackPtr);
        break;
      case WASMType::I64:
        Value.I64 = S.Frame->valuePop<int64_t>(S.ValStackPtr);
        break;
      case WASMType::F32:
        Value.F32 = S.Frame->valuePop<float>(S.ValStackPtr);
        break;
      case WASMType::F64:
        Value.F64 = S.Frame->valuePop<double>(S.ValStackPtr);
        break;
      default:
        ZEN_ASSERT_TODO();
      }
    }

    // Prepare slots to receive the return values.
    size_t ReturnCount = Callee->FuncType->NumReturns;
    auto &Result = NativeResults;
    Result.resize(ReturnCount);
    for (size_t I = 0; I < ReturnCount; ++I) {
      Result[I].Type = Callee->FuncType->getReturnTypes()[I];
    }

    Instance *Inst = Context.getInstance();
#ifdef ZEN_ENABLE_DWASM
    if (ZEN_UNLIKELY(Inst->getStackCost() >= PresetReservedStackSize)) {
      // check call stack depth between hostapi call
      throwTrap(ErrorCode::DWasmCallStackExceed);
    }
    Inst->setInHostAPI(true);
#endif // ZEN_ENABLE_DWASM

    entrypoint::callNativeGeneral(Inst, GenericFunctionPointer(Callee->CodePtr),
                                  Args, Result,
                                  Inst->getRuntime()->getMemAllocator(), true);

#ifdef ZEN_ENABLE_DWASM
    Inst->setInHostAPI(false);
#endif // ZEN_ENABLE_DWASM

    const Error &Err = Inst->getError();
    if (ZEN_UNLIKELY(!Err.isEmpty())) {
      throw Err;
    }

    // Extract and push the return values to the stack
    for (size_t I = 0; I < ReturnCount; I++) {
      UntypedValue &Value = Result[I].Value;
      switch (Result[I].Type) {
      case WASMType::I32:
        S.Frame->valuePush<int32_t>(S.ValStackPtr, Value.I32);
        break;
      case WASMType::I64:
        S.Frame->valuePush<int64_t>(S.ValStackPtr, Value.I64);
        break;
      case WASMType::F32:
        S.Frame->valuePush<float>(S.ValStackPtr, Value.F32);
        break;
      case WASMType::F64:
        S.Frame->valuePush<double>(S.ValStackPtr, Value.F64);
        break;
      default:
        ZEN_ASSERT_TODO();
      }
    }
    return true;
  }

  ZEN_ASSERT_TODO();
}

bool BaseInterpreterImpl::handleCallIndirect(InterpState &S, const Module *Mod,
                                             Instance *ModInst) {
  uint32_t TypeIdx = 0, TableIdx = 0;
  S.Ip = readSafeLEBNumber(S.Ip, S.IpEnd, TypeIdx);
  S.Ip = readSafeLEBNumber(S.Ip, S.IpEnd, TableIdx);
  auto *ExpectedFuncType = Mod->getDeclaredType(TypeIdx);

  int32_t IndirectFuncIdx = S.Frame->valuePop<int32_t>(S.ValStackPtr);
  TableInstance *Table = ModInst->getTableInst(TableIdx);
  if (ZEN_UNLIKELY(IndirectFuncIdx < 0 ||
                   (uint32_t)IndirectFuncIdx >= Table->CurSize)) {
    throwTrap(ErrorCode::UndefinedElement);
  }
  uint32_t FuncIdx = Table->Elements[IndirectFuncIdx];
#ifdef ZEN_ENABLE_DEBUG_INTERP
  ZEN_LOG_DEBUG("fidx: %d", FuncIdx);
#endif
  if (ZEN_UNLIKELY(FuncIdx == (uint32_t)-1)) {
    throwTrap(ErrorCode::UninitializedElement);
  }
  auto *FuncInstCallee = ModInst->getFunctionInst(FuncIdx);
  ZEN_ASSERT(FuncInstCallee);
  auto *ActualFuncType = FuncInstCallee->FuncType;
  if (ZEN_UNLIKELY(!TypeEntry::isEqual(ActualFuncType, ExpectedFuncType))) {
    throwTrap(ErrorCode::IndirectCallTypeMismatch);
  }
  return callFuncInst(FuncInstCallee, S);
}

// WebAssembly 2.0 Core Specification (Multi-Value Proposal): pack ParamCells
// in the upper 16 bits and ReturnCells in the lower 16 bits of
// BlockInfo::CellNum so MVP single-value/void blocks stay bit-identical without
// growing BlockInfo or changing interpreter.h.
[[gnu::noinline]] static uint32_t readBlockCellPackSlow(const uint8_t *&Ip,
                                                        const uint8_t *IpEnd,
                                                        const Module *Mod) {
  uint64_t Result = 0;
  uint32_t Shift = 0;
  uint32_t Count = 0;
  uint8_t ByteVal = 0;
  while (Ip < IpEnd && Count < 5) {
    ByteVal = *Ip++;
    Result |= static_cast<uint64_t>(ByteVal & 0x7fu) << Shift;
    Shift += 7;
    ++Count;
    if ((ByteVal & 0x80u) == 0) {
      break;
    }
  }
  if (Count == 5) {
    if ((ByteVal & 0x10u) != 0) {
      Result |= (~uint64_t(0) << Shift);
    }
  } else if ((ByteVal & 0x40u) != 0) {
    Result |= (~uint64_t(0) << Shift);
  }
  int64_t TypeIdx = static_cast<int64_t>(Result);
  InterpFrame::interpAssert(TypeIdx >= 0 &&
                            static_cast<uint64_t>(TypeIdx) <= UINT32_MAX &&
                            Mod->isValidType(static_cast<uint32_t>(TypeIdx)));
  const TypeEntry *TE = Mod->getDeclaredType(static_cast<uint32_t>(TypeIdx));
  return (static_cast<uint32_t>(TE->NumParamCells) << 16) |
         static_cast<uint32_t>(TE->NumReturnCells);
}

[[gnu::always_inline]] static inline uint32_t
readBlockCellPack(const uint8_t *&Ip, const uint8_t *IpEnd, const Module *Mod) {
  uint8_t First = *Ip;
  if (First == 0x40u) {
    ++Ip;
    return 0;
  }
  if (First == 0x7fu || First == 0x7du || First == 0x70 || First == 0x6f) {
    ++Ip;
    return 1;
  }
  if (First == 0x7eu || First == 0x7cu) {
    ++Ip;
    return 2;
  }
#ifdef ZEN_ENABLE_WASM_SIMD
  if (First == 0x7b) {
    ++Ip;
    return 4;
  }
#endif
  return readBlockCellPackSlow(Ip, IpEnd, Mod);
}

[[gnu::always_inline]] static inline void
interpBlockPop(BlockInfo *&ControlStackPtr, uint32_t *&ValStackPtr,
               const uint8_t *&Ip, int32_t Depth, InterpFrame *Frame) {
  InterpFrame::interpAssert(ControlStackPtr - (Depth + 1) >=
                            Frame->CtrlBasePtr);
  uint32_t *ValStackPtrOld = ValStackPtr;
  ControlStackPtr -= Depth;
  BlockInfo *CurBlock = ControlStackPtr - 1;
  ValStackPtr = CurBlock->ValueStackPtr;
  Ip = CurBlock->TargetAddr;
  const uint32_t Packed = CurBlock->CellNum;
  const uint32_t CopyCells =
      (CurBlock->LabelType == LABEL_LOOP) ? (Packed >> 16) : (Packed & 0xffffu);
  if (CopyCells == 1) {
    *ValStackPtr = *(ValStackPtrOld - 1);
    ValStackPtr += 1;
  } else if (CopyCells == 2) {
    uint64_t Val;
    std::memcpy(&Val, ValStackPtrOld - 2, sizeof(Val));
    std::memcpy(ValStackPtr, &Val, sizeof(Val));
    ValStackPtr += 2;
  } else if (CopyCells != 0) {
    std::memmove(ValStackPtr, ValStackPtrOld - CopyCells, CopyCells << 2);
    ValStackPtr += CopyCells;
  }
}

void BaseInterpreterImpl::handleBrTable(InterpState &S) {
  uint32_t Count;
  S.Ip = readSafeLEBNumber(S.Ip, S.IpEnd, Count);
  uint32_t LabelIdx =
      std::min(Count, S.Frame->valuePop<uint32_t>(S.ValStackPtr));
  for (uint32_t I = 0; I < LabelIdx; I++) {
    S.Ip = skipLEBNumber<uint8_t>(S.Ip, S.IpEnd);
  }
  uint32_t Depth;
  S.Ip = readSafeLEBNumber(S.Ip, S.IpEnd, Depth);
  interpBlockPop(S.ControlStackPtr, S.ValStackPtr, S.Ip, Depth, S.Frame);
}

uint32_t *BaseInterpreterImpl::handleMemoryGrow(MemoryInstance *Memory,
                                                Instance *ModInst,
                                                InterpFrame *Frame,
                                                uint32_t *ValStackPtr) {
  uint32_t GrowOldPageCount = Memory->CurPages;
  if (ModInst->getModule()->isMemory64()) {
    const uint64_t Delta = Frame->valuePop<uint64_t>(ValStackPtr);
    const bool Grew =
        Delta <= Memory->MaxPages &&
        ModInst->growLinearMemory(0, static_cast<uint32_t>(Delta));
    Frame->valuePush<uint64_t>(ValStackPtr,
                               Grew ? GrowOldPageCount : UINT64_MAX);
    return ValStackPtr;
  }
  uint32_t GrowPageCount = Frame->valuePop<uint32_t>(ValStackPtr);

  if (ModInst->growLinearMemory(0, GrowPageCount)) {
    Frame->valuePush<uint32_t>(ValStackPtr, GrowOldPageCount);
  } else {
    Frame->valuePush<int32_t>(ValStackPtr, -1);
  }
  return ValStackPtr;
}

#if defined(__GNUC__) && !defined(ZEN_ENABLE_DEBUG_INTERP) &&                  \
    !defined(ZEN_ENABLE_SGX)
#define ZEN_THREADED_WASM_INTERPRETER
#endif

template <bool Controlled>
#if defined(ZEN_THREADED_WASM_INTERPRETER) && !defined(__clang__)
// GCC must keep the targets and the base label in the same section.
__attribute__((optimize("no-reorder-blocks-and-partition")))
#endif
void BaseInterpreterImpl::interpret() {
#ifdef ZEN_THREADED_WASM_INTERPRETER
  static_assert(static_cast<uint8_t>(LOCAL_LOAD64) ==
                static_cast<uint8_t>(UNUSED_0x06));
  static_assert(static_cast<uint8_t>(LOCAL_COPY32) ==
                static_cast<uint8_t>(UNUSED_0x07));
  static_assert(static_cast<uint8_t>(LOCAL_COPY64) ==
                static_cast<uint8_t>(UNUSED_0x15));
  static_assert(static_cast<uint8_t>(I64_GE_U_BR_IF) ==
                static_cast<uint8_t>(UNUSED_0x27));
  static_assert(PREFIX_FC == 0xfc);
  static_assert([] {
    constexpr uint8_t Values[] = {
#define DEFINE_WASM_OPCODE(Name, Value, Text) Value,
#include "common/wasm_defs/opcode.def"
#undef DEFINE_WASM_OPCODE
#define ZEN_INTERP_OPCODE_TABLE_ONLY
#define DEFINE_INTERP_OPCODE(Name, Value) Value,
#include "action/interp_opcode.def"
#undef DEFINE_INTERP_OPCODE
#undef ZEN_INTERP_OPCODE_TABLE_ONLY
    };
    for (size_t I = 0; I < sizeof(Values); ++I) {
      if (Values[I] != I)
        return false;
    }
    return true;
  }());
  const auto *Invalid = static_cast<const char *>(&&InvalidOpcode);
  // opcode.def lists bytes in order. Reserved bytes land on InvalidOpcode
  // except the prepared slots checked above. Raw 0xfc
  // dispatches to PREFIX_FC. Relative offsets need no relocations.
  static const int32_t OpcodeOffsets[256] = {
#define DEFINE_INTERP_OPCODE(Name, Value)                                      \
  static_cast<int32_t>(static_cast<const char *>(&&Handle_##Name) -            \
                       static_cast<const char *>(&&InvalidOpcode)),
#define DEFINE_WASM_OPCODE(Name, Value, Text) DEFINE_INTERP_OPCODE(Name, Value)
#define PREPARED_SLOT(Value, Name)                                             \
  (static_cast<uint8_t>(Value) == static_cast<uint8_t>(Name)                   \
       ? static_cast<int32_t>(static_cast<const char *>(&&Handle_##Name) -     \
                              static_cast<const char *>(&&InvalidOpcode))      \
       : 0)
#define DEFINE_WASM_RESERVED_OPCODE(Name, Value, Text)                         \
  (PREPARED_SLOT(Value, I64_GE_U_BR_IF) + PREPARED_SLOT(Value, LOCAL_LOAD64) + \
   PREPARED_SLOT(Value, LOCAL_COPY32) + PREPARED_SLOT(Value, LOCAL_COPY64)),
#include "common/wasm_defs/opcode.def"
#undef DEFINE_WASM_RESERVED_OPCODE
#undef PREPARED_SLOT
#undef DEFINE_WASM_OPCODE
#define ZEN_INTERP_OPCODE_TABLE_ONLY
#include "action/interp_opcode.def"
#undef ZEN_INTERP_OPCODE_TABLE_ONLY
#undef DEFINE_INTERP_OPCODE
  };
#define SWITCH(Ip)
#define CASE(Op) Handle_##Op
#define DEFAULT InvalidOpcode
  // The computed jump stays within the dispatch loop. Keep live handler
  // temporaries trivially destructible at dispatch sites.
#define BREAK                                                                  \
  do {                                                                         \
    InterpFrame::interpAssert(Ip < IpEnd);                                     \
    if constexpr (Controlled) {                                                \
      CheckDispatch();                                                         \
    }                                                                          \
    uint8_t NextOp = *Ip++;                                                    \
    goto *(Invalid + OpcodeOffsets[NextOp]);                                   \
  } while (false)
#else
#define SWITCH(Ip) switch (Opcode = *Ip++)
#define CASE(Op) case Op
#define DEFAULT default
#ifdef ZEN_ENABLE_DEBUG_INTERP
#define BREAK                                                                  \
  ZEN_LOG_DEBUG("opcode: %s", getOpcodeString(Opcode));                        \
  break
#else
#define BREAK break
#endif // ZEN_ENABLE_DEBUG_INTERP
#endif
  InterpFrame *Frame = Context.getCurFrame();
  ZEN_ASSERT(Frame != nullptr);
  const uint8_t *Ip = Frame->Ip;
  const uint8_t *IpEnd = Ip + Frame->FuncInst->CodeSize;
  uint32_t *ValStackPtr = Frame->ValueStackPtr;
  BlockInfo *ControlStackPtr = Frame->CtrlStackPtr;
  uint32_t *LocalPtr = (uint32_t *)Frame->LocalPtr;
  FunctionInstance *FuncInst = Frame->FuncInst;
  Instance *ModInst = Context.getInstance();
  const Module *Mod = ModInst->getModule();
  MemoryInstance *Memory = nullptr;
  uint64_t LinearMemSize = 0;
  uint8_t *MemBase = nullptr;
  if (ModInst->hasMemory()) {
    Memory = &(ModInst->getDefaultMemoryInst());
    LinearMemSize = Memory->MemSize;
    MemBase = Memory->MemBase;
  }

#ifndef ZEN_THREADED_WASM_INTERPRETER
  uint8_t Opcode;
#endif

  Frame->blockPush(ControlStackPtr, IpEnd - 1, ValStackPtr,
                   FuncInst->NumReturnCells, LABEL_FUNCTION);

  // Branches to non-loop labels and ELSE dispatch END for interpreter
  // bookkeeping. Native branches jump past it, so only charge fallthrough END.
  bool SkipTargetEnd = false;
  auto CheckDispatch = [ModInst, &SkipTargetEnd] {
    if (SkipTargetEnd) {
      SkipTargetEnd = false;
      return;
    }
    ErrorCode Err = ModInst->checkExecutionControls();
    if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
      throwTrap(Err);
    }
  };

  // A directly invoked import has no CALL opcode to charge.
  if (FuncInst->Kind == FunctionKind::Native) {
    if constexpr (Controlled) {
      CheckDispatch();
    }
    InterpState S{Ip,       IpEnd,   Frame, ValStackPtr, ControlStackPtr,
                  LocalPtr, FuncInst};
    callFuncInst(FuncInst, S);
    return;
  }

  while (Ip < IpEnd) {
#ifndef ZEN_THREADED_WASM_INTERPRETER
    if constexpr (Controlled) {
      CheckDispatch();
    }
#endif
    SWITCH(Ip) {
#ifdef ZEN_THREADED_WASM_INTERPRETER
      BREAK;
#endif
      CASE(UNREACHABLE) : { throwTrap(ErrorCode::Unreachable); }
      CASE(NOP) : { BREAK; }
#ifdef ZEN_ENABLE_WASM_SIMD
      CASE(SIMD_PREFIX) : {
        auto Inst = simd::decode(Ip, IpEnd);
        simd::execute(Inst, ValStackPtr, MemBase, LinearMemSize);
        BREAK;
      }
      CASE(DROP_128) : {
        Frame->valuePop<V128>(ValStackPtr);
        BREAK;
      }
      CASE(SELECT_128) : {
        selectOp<V128>(Frame, ValStackPtr);
        BREAK;
      }
#endif
      CASE(SELECT) : {
        selectOp<int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(SELECT_64) : {
        selectOp<int64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(SELECT_T) : {
        uint32_t NumTypes = 0;
        Ip = readFastLEB(Ip, IpEnd, NumTypes);
        InterpFrame::interpAssert(NumTypes == 1 && Ip < IpEnd);
        WASMType ValType = getWASMValTypeFromOpcode(*Ip++);
#ifdef ZEN_ENABLE_WASM_SIMD
        if (ValType == WASMType::V128) {
          selectOp<V128>(Frame, ValStackPtr);
          BREAK;
        }
#endif
        if (ValType == WASMType::I64 || ValType == WASMType::F64) {
          selectOp<int64_t>(Frame, ValStackPtr);
        } else {
          selectOp<int32_t>(Frame, ValStackPtr);
        }
        BREAK;
      }
      CASE(BLOCK) : {
        uint32_t Packed = readBlockCellPack(Ip, IpEnd, Mod);
        const FastBlockEntry &Entry = FastBlockCache[fastBlockCacheIdx(Ip)];
        const uint8_t *EndAddr = ZEN_LIKELY(Entry.Key == Ip)
                                     ? Entry.EndPtr
                                     : findBlockAddrSlow(Ip, IpEnd).EndPtr;
        Frame->blockPush(ControlStackPtr, EndAddr, ValStackPtr - (Packed >> 16),
                         Packed, LABEL_BLOCK);
        BREAK;
      }
      CASE(LOOP) : {
        uint32_t Packed = readBlockCellPack(Ip, IpEnd, Mod);
        Frame->blockPush(ControlStackPtr, Ip, ValStackPtr - (Packed >> 16),
                         Packed, LABEL_LOOP);
        BREAK;
      }
      CASE(BR) : {
        uint32_t Depth;
        Ip = readFastLEB(Ip, IpEnd, Depth);
        interpBlockPop(ControlStackPtr, ValStackPtr, Ip, Depth, Frame);
        if constexpr (Controlled) {
          SkipTargetEnd = (ControlStackPtr - 1)->LabelType != LABEL_LOOP;
        }
        BREAK;
      }
      CASE(BR_IF) : {
        uint32_t Depth;
        Ip = readFastLEB(Ip, IpEnd, Depth);
        uint32_t Cond = Frame->valuePop<int32_t>(ValStackPtr);
        if (Cond) {
          interpBlockPop(ControlStackPtr, ValStackPtr, Ip, Depth, Frame);
          if constexpr (Controlled) {
            SkipTargetEnd = (ControlStackPtr - 1)->LabelType != LABEL_LOOP;
          }
        }
        BREAK;
      }
      CASE(BR_TABLE) : {
        InterpState S{Ip,       IpEnd,   Frame, ValStackPtr, ControlStackPtr,
                      LocalPtr, FuncInst};
        handleBrTable(S);
        Ip = S.Ip;
        ValStackPtr = S.ValStackPtr;
        ControlStackPtr = S.ControlStackPtr;
        if constexpr (Controlled) {
          SkipTargetEnd = (ControlStackPtr - 1)->LabelType != LABEL_LOOP;
        }
        BREAK;
      }
      CASE(DROP) : {
        Frame->valuePop<int32_t>(ValStackPtr);
        BREAK;
      }
      CASE(DROP_64) : {
        Frame->valuePop<int64_t>(ValStackPtr);
        BREAK;
      }
      CASE(IF) : {
        uint32_t Packed = readBlockCellPack(Ip, IpEnd, Mod);
        uint32_t Cond = Frame->valuePop<int32_t>(ValStackPtr);
        const FastBlockEntry &Entry = FastBlockCache[fastBlockCacheIdx(Ip)];
        const uint8_t *ElseAddr;
        const uint8_t *EndAddr;
        if (ZEN_LIKELY(Entry.Key == Ip)) {
          ElseAddr = Entry.ElsePtr;
          EndAddr = Entry.EndPtr;
        } else {
          CacheValue CV = findBlockAddrSlow(Ip, IpEnd);
          ElseAddr = CV.ElsePtr;
          EndAddr = CV.EndPtr;
        }
        if (Cond) {
          Frame->blockPush(ControlStackPtr, EndAddr,
                           ValStackPtr - (Packed >> 16), Packed, LABEL_IF);
        } else {
          if (ElseAddr == nullptr) {
            // Balanced if without else: ParamCells == ReturnCells are already
            // sitting at the top of the value stack.
            Ip = EndAddr + 1;
          } else {
            Frame->blockPush(ControlStackPtr, EndAddr,
                             ValStackPtr - (Packed >> 16), Packed, LABEL_IF);
            Ip = ElseAddr + 1;
          }
        }
        BREAK;
      }
      CASE(ELSE) : {
        if constexpr (Controlled) {
          SkipTargetEnd = true;
        }
        Ip = (ControlStackPtr - 1)->TargetAddr;
        BREAK;
      }
      CASE(GET_GLOBAL_64) : {
        uint32_t GlobalIdx;
        Ip = readFastLEB(Ip, IpEnd, GlobalIdx);
        uint8_t *GlobalAddr = ModInst->getGlobalAddr(GlobalIdx);
        int64_t Val;
        std::memcpy(&Val, GlobalAddr, sizeof(Val));
        Frame->valuePush<int64_t>(ValStackPtr, Val);
        BREAK;
      }
      CASE(SET_GLOBAL_64) : {
        uint32_t GlobalIdx;
        Ip = readFastLEB(Ip, IpEnd, GlobalIdx);
        uint8_t *GlobalAddr = ModInst->getGlobalAddr(GlobalIdx);
        int64_t Val = Frame->valuePop<int64_t>(ValStackPtr);
        std::memcpy(GlobalAddr, &Val, sizeof(Val));
        BREAK;
      }
      CASE(GET_LOCAL32_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valuePush<uint32_t>(
            ValStackPtr, Frame->valueGet<uint32_t>(ValStackPtr, Slot));
        BREAK;
      }
      CASE(GET_LOCAL64_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valuePush<uint64_t>(
            ValStackPtr, Frame->valueGet<uint64_t>(ValStackPtr, Slot));
        BREAK;
      }
      CASE(SET_LOCAL32_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valueSet<uint32_t>(ValStackPtr, Slot,
                                  Frame->valuePop<uint32_t>(ValStackPtr));
        BREAK;
      }
      CASE(SET_LOCAL64_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valueSet<uint64_t>(ValStackPtr, Slot,
                                  Frame->valuePop<uint64_t>(ValStackPtr));
        BREAK;
      }
      CASE(TEE_LOCAL32_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valueSet<uint32_t>(ValStackPtr, Slot,
                                  Frame->valuePeek<uint32_t>(ValStackPtr));
        BREAK;
      }
      CASE(TEE_LOCAL64_DIRECT) : {
        uint32_t *Slot = LocalPtr + *Ip++;
        Frame->valueSet<uint64_t>(ValStackPtr, Slot,
                                  Frame->valuePeek<uint64_t>(ValStackPtr));
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_I32) : {
        uint32_t Lhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Rhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 4;
        Frame->valuePush<uint32_t>(ValStackPtr, Lhs + Rhs);
        BREAK;
      }
      CASE(LOCAL_ADD_CONST_I32) : {
        uint32_t Lhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        Ip += 2;
        int32_t Rhs;
        Ip = readFastLEB(Ip, IpEnd, Rhs);
        ++Ip;
        Frame->valuePush<uint32_t>(ValStackPtr,
                                   Lhs + static_cast<uint32_t>(Rhs));
        BREAK;
      }
      CASE(LOCAL_LOAD32) : {
        uint32_t Addr =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        Ip += 2;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        pushMemoryValue<uint32_t, uint32_t>(MemBase, Frame, ValStackPtr,
                                            LinearMemSize, Addr, Offset);
        BREAK;
      }
      CASE(LOCAL_LOAD64) : {
        uint32_t Addr =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        Ip += 2;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        pushMemoryValue<uint64_t, uint64_t>(MemBase, Frame, ValStackPtr,
                                            LinearMemSize, Addr, Offset);
        BREAK;
      }
      CASE(LOCAL_COPY32) : {
        uint32_t Val = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[1], Val);
        Ip += 3;
        BREAK;
      }
      CASE(LOCAL_COPY64) : {
        uint64_t Val = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[1], Val);
        Ip += 3;
        BREAK;
      }
      CASE(CONST_SET_LOCAL32_I8) : {
        int32_t Val = static_cast<int8_t>(Ip[0]);
        Frame->valueSet<int32_t>(ValStackPtr, LocalPtr + Ip[1], Val);
        Ip += 3;
        BREAK;
      }
      CASE(CONST_SET_LOCAL64_I8) : {
        int64_t Val = static_cast<int8_t>(Ip[0]);
        Frame->valueSet<int64_t>(ValStackPtr, LocalPtr + Ip[1], Val);
        Ip += 3;
        BREAK;
      }
      CASE(I32_CONST_RAW2) : {
        int16_t Raw;
        std::memcpy(&Raw, Ip, sizeof(Raw));
        Ip += 2;
        Frame->valuePush<int32_t>(ValStackPtr, static_cast<int32_t>(Raw));
        BREAK;
      }
      CASE(I32_CONST_RAW3) : {
        uint32_t U32 = static_cast<uint32_t>(Ip[0]) |
                       (static_cast<uint32_t>(Ip[1]) << 8) |
                       (static_cast<uint32_t>(
                            static_cast<int32_t>(static_cast<int8_t>(Ip[2])))
                        << 16);
        Ip += 3;
        Frame->valuePush<int32_t>(ValStackPtr, static_cast<int32_t>(U32));
        BREAK;
      }
      CASE(I32_CONST_RAW4) : {
        int32_t Raw;
        std::memcpy(&Raw, Ip, sizeof(Raw));
        Ip += 4;
        Frame->valuePush<int32_t>(ValStackPtr, Raw);
        BREAK;
      }
      CASE(LOCAL_ADD_IMM8_TEE_NE_CONST_BR_LOOP) : {
        uint32_t Next =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]) +
            static_cast<uint32_t>(
                static_cast<int32_t>(static_cast<int8_t>(Ip[2])));
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[3], Next);
        int32_t Limit;
        std::memcpy(&Limit, Ip + 4, sizeof(Limit));
        if (ZEN_LIKELY(Next != static_cast<uint32_t>(Limit))) {
          BlockInfo *CurBlock = ControlStackPtr - 1;
          ValStackPtr = CurBlock->ValueStackPtr;
          Ip = CurBlock->TargetAddr;
        } else {
          Ip += Ip[0];
        }
        BREAK;
      }
      CASE(I64_CONST_RAW8) : {
        int64_t Raw;
        std::memcpy(&Raw, Ip, sizeof(Raw));
        Ip += 8;
        Frame->valuePush<int64_t>(ValStackPtr, Raw);
        BREAK;
      }
      CASE(I64_CONST_RAW_N) : {
        uint8_t Skip = Ip[0];
        int64_t Raw;
        std::memcpy(&Raw, Ip + 1, sizeof(Raw));
        Ip += Skip;
        Frame->valuePush<int64_t>(ValStackPtr, Raw);
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_SET_I32) : {
        uint32_t Lhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Rhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]);
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[2], Lhs + Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_TEE_I32) : {
        uint32_t Res =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]) +
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]);
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[2], Res);
        Frame->valuePush<uint32_t>(ValStackPtr, Res);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_ADD_IMM8_SET_I32) : {
        uint32_t Lhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Rhs = static_cast<uint32_t>(
            static_cast<int32_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[2], Lhs + Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_ADD_IMM8_TEE_I32) : {
        uint32_t Res =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]) +
            static_cast<uint32_t>(
                static_cast<int32_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[2], Res);
        Frame->valuePush<uint32_t>(ValStackPtr, Res);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_LOAD32) : {
        uint32_t Addr =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]) +
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 5;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        pushMemoryValue<uint32_t, uint32_t>(MemBase, Frame, ValStackPtr,
                                            LinearMemSize, Addr, Offset);
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_LOAD64) : {
        uint32_t Addr =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]) +
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 5;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        pushMemoryValue<uint64_t, uint64_t>(MemBase, Frame, ValStackPtr,
                                            LinearMemSize, Addr, Offset);
        BREAK;
      }
      CASE(LOCAL_SHL_IMM8_I32) : {
        uint32_t Lhs = Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Shift = Ip[1];
        Ip += 4;
        Frame->valuePush<uint32_t>(ValStackPtr, Lhs << Shift);
        BREAK;
      }
      CASE(F64_MUL_SUB) : {
        double C = Frame->valuePop<double>(ValStackPtr);
        double B = Frame->valuePop<double>(ValStackPtr);
        double A = Frame->valuePop<double>(ValStackPtr);
        double Prod = CanonNaN(B * C);
        double Diff = CanonNaN(A - Prod);
        Frame->valuePush<double>(ValStackPtr, Diff);
        ++Ip;
        BREAK;
      }
      CASE(F64_MUL_ADD_STORE) : {
        Ip += 2;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        double C = Frame->valuePop<double>(ValStackPtr);
        double B = Frame->valuePop<double>(ValStackPtr);
        double A = Frame->valuePop<double>(ValStackPtr);
        uint32_t Addr = Frame->valuePop<uint32_t>(ValStackPtr);
        double Prod = CanonNaN(B * C);
        double Sum = CanonNaN(A + Prod);
        if (ZEN_UNLIKELY((uint64_t)Offset + sizeof(double) + Addr >
                         LinearMemSize)) {
          throwTrap(ErrorCode::OutOfBoundsMemory);
        }
        std::memcpy(MemBase + Offset + Addr, &Sum, sizeof(double));
        BREAK;
      }
      CASE(TEE_LOCAL64_STORE64) : {
        uint8_t Cell = Ip[0];
        Ip += 2;
        uint32_t Offset;
        Ip = readMemoryOffsetFast(Ip, IpEnd, Offset);
        uint64_t Val = Frame->valuePop<uint64_t>(ValStackPtr);
        uint32_t Addr = Frame->valuePop<uint32_t>(ValStackPtr);
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Cell, Val);
        if (ZEN_UNLIKELY((uint64_t)Offset + sizeof(uint64_t) + Addr >
                         LinearMemSize)) {
          throwTrap(ErrorCode::OutOfBoundsMemory);
        }
        std::memcpy(MemBase + Offset + Addr, &Val, sizeof(uint64_t));
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 4;
        Frame->valuePush<uint64_t>(ValStackPtr, Lhs + Rhs);
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_SET_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[1]);
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Lhs + Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_ADD_LOCAL_TEE_I64) : {
        uint64_t Res =
            Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]) +
            Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[1]);
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Res);
        Frame->valuePush<uint64_t>(ValStackPtr, Res);
        Ip += 6;
        BREAK;
      }
      CASE(ADD_LOCAL_TEE_I64) : {
        uint64_t Res = Frame->valuePeek<uint64_t>(ValStackPtr) +
                       Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        std::memcpy(ValStackPtr - 2, &Res, sizeof(Res));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[1], Res);
        Ip += 4;
        BREAK;
      }
      CASE(ADD_LOCAL_SET_I64) : {
        uint64_t Lhs = Frame->valuePop<uint64_t>(ValStackPtr);
        uint64_t Rhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[1], Lhs + Rhs);
        Ip += 4;
        BREAK;
      }
      CASE(LOCAL_ADD_IMM8_SET_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Lhs + Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_SUB_IMM8_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int8_t>(Ip[1])));
        Ip += 4;
        Frame->valuePush<uint64_t>(ValStackPtr, Lhs - Rhs);
        BREAK;
      }
      CASE(LOCAL_SUB_IMM8_SET_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Lhs - Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_AND_IMM8_SET_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Lhs & Rhs);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_SHR_U_IMM8_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Shift = Ip[1];
        Ip += 4;
        Frame->valuePush<uint64_t>(ValStackPtr, Lhs >> Shift);
        BREAK;
      }
      CASE(LOCAL_ROTL_IMM8_SET_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint32_t Shift = Ip[1];
        uint64_t Res = (Lhs << Shift) | (Lhs >> ((0u - Shift) & 63u));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[2], Res);
        Ip += 6;
        BREAK;
      }
      CASE(LOCAL_LT_U_LOCAL_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 4;
        Frame->valuePush<int32_t>(ValStackPtr, Lhs < Rhs);
        BREAK;
      }
      CASE(LOCAL_EQ_LOCAL_I64) : {
        uint64_t Lhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[0]);
        uint64_t Rhs = Frame->valueGet<uint64_t>(ValStackPtr, LocalPtr + Ip[1]);
        Ip += 4;
        Frame->valuePush<int32_t>(ValStackPtr, Lhs == Rhs);
        BREAK;
      }
      CASE(AND_IMM8_SET_I64) : {
        uint64_t Lhs = Frame->valuePop<uint64_t>(ValStackPtr);
        uint64_t Rhs = static_cast<uint64_t>(
            static_cast<int64_t>(static_cast<int8_t>(Ip[0])));
        Frame->valueSet<uint64_t>(ValStackPtr, LocalPtr + Ip[1], Lhs & Rhs);
        Ip += 4;
        BREAK;
      }
      CASE(BR_LOOP0) : {
        BlockInfo *CurBlock = ControlStackPtr - 1;
        ValStackPtr = CurBlock->ValueStackPtr;
        Ip = CurBlock->TargetAddr;
        BREAK;
      }
      CASE(BR_IF_LOOP0) : {
        uint32_t Cond = Frame->valuePop<uint32_t>(ValStackPtr);
        if (Cond) {
          BlockInfo *CurBlock = ControlStackPtr - 1;
          ValStackPtr = CurBlock->ValueStackPtr;
          Ip = CurBlock->TargetAddr;
        } else {
          ++Ip;
        }
        BREAK;
      }
      CASE(LOCAL_ADD_IMM8_TEE_BR_LOOP) : {
        uint32_t Next =
            Frame->valueGet<uint32_t>(ValStackPtr, LocalPtr + Ip[0]) +
            static_cast<uint32_t>(
                static_cast<int32_t>(static_cast<int8_t>(Ip[1])));
        Frame->valueSet<uint32_t>(ValStackPtr, LocalPtr + Ip[2], Next);
        if (ZEN_LIKELY(Next != 0)) {
          BlockInfo *CurBlock = ControlStackPtr - 1;
          ValStackPtr = CurBlock->ValueStackPtr;
          Ip = CurBlock->TargetAddr;
        } else {
          Ip += 8;
        }
        BREAK;
      }
      CASE(I32_CONST_NE_BR_LOOPN) : {
        int32_t Imm;
        std::memcpy(&Imm, Ip + 1, sizeof(Imm));
        uint32_t Lhs = Frame->valuePop<uint32_t>(ValStackPtr);
        if (Lhs != static_cast<uint32_t>(Imm)) {
          BlockInfo *CurBlock = ControlStackPtr - 1;
          ValStackPtr = CurBlock->ValueStackPtr;
          Ip = CurBlock->TargetAddr;
        } else {
          Ip += Ip[0];
        }
        BREAK;
      }
      CASE(I32_NE_BR_IF) : {
        int32_t Rhs = Frame->valuePop<int32_t>(ValStackPtr);
        int32_t Lhs = Frame->valuePop<int32_t>(ValStackPtr);
        if (Lhs != Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I32_EQ_BR_IF) : {
        int32_t Rhs = Frame->valuePop<int32_t>(ValStackPtr);
        int32_t Lhs = Frame->valuePop<int32_t>(ValStackPtr);
        if (Lhs == Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I32_LT_S_BR_IF) : {
        int32_t Rhs = Frame->valuePop<int32_t>(ValStackPtr);
        int32_t Lhs = Frame->valuePop<int32_t>(ValStackPtr);
        if (Lhs < Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I32_LT_U_BR_IF) : {
        uint32_t Rhs = Frame->valuePop<uint32_t>(ValStackPtr);
        uint32_t Lhs = Frame->valuePop<uint32_t>(ValStackPtr);
        if (Lhs < Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I64_NE_BR_IF) : {
        int64_t Rhs = Frame->valuePop<int64_t>(ValStackPtr);
        int64_t Lhs = Frame->valuePop<int64_t>(ValStackPtr);
        if (Lhs != Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I64_GE_U_BR_IF) : {
        uint64_t Rhs = Frame->valuePop<uint64_t>(ValStackPtr);
        uint64_t Lhs = Frame->valuePop<uint64_t>(ValStackPtr);
        if (Lhs >= Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(I64_LT_U_BR_IF) : {
        uint64_t Rhs = Frame->valuePop<uint64_t>(ValStackPtr);
        uint64_t Lhs = Frame->valuePop<uint64_t>(ValStackPtr);
        if (Lhs < Rhs) {
          uint32_t Depth = Ip[0];
          Frame->blockPop(ControlStackPtr, ValStackPtr, Ip, Depth);
        } else {
          Ip += 2;
        }
        BREAK;
      }
      CASE(F64_MUL_ADD) : {
        double C = Frame->valuePop<double>(ValStackPtr);
        double B = Frame->valuePop<double>(ValStackPtr);
        double A = Frame->valuePop<double>(ValStackPtr);
        double Prod = CanonNaN(B * C);
        double Sum = CanonNaN(A + Prod);
        Frame->valuePush<double>(ValStackPtr, Sum);
        ++Ip;
        BREAK;
      }
      CASE(F64_MUL_ADD_SET_LOCAL64) : {
        double C = Frame->valuePop<double>(ValStackPtr);
        double B = Frame->valuePop<double>(ValStackPtr);
        double A = Frame->valuePop<double>(ValStackPtr);
        double Prod = CanonNaN(B * C);
        double Sum = CanonNaN(A + Prod);
        Frame->valueSet<double>(ValStackPtr, LocalPtr + Ip[0], Sum);
        Ip += 3;
        BREAK;
      }
      CASE(GET_LOCAL) : {
        uint32_t LocalIdx;
        Ip = readFastLEB(Ip, IpEnd, LocalIdx);
        WASMType LocalType = FuncInst->getLocalType(LocalIdx);
        uint32_t LocalOffset = FuncInst->getLocalOffset(LocalIdx);

        switch (LocalType) {
        case WASMType::F32:
        case WASMType::FUNCREF:
        case WASMType::EXTERNREF:
        case WASMType::I32:
          Frame->valuePush<int32_t>(
              ValStackPtr,
              Frame->valueGet<int32_t>(ValStackPtr, LocalPtr + LocalOffset));
          break;
        case WASMType::F64:
        case WASMType::I64:
          Frame->valuePush<int64_t>(
              ValStackPtr,
              Frame->valueGet<int64_t>(ValStackPtr, LocalPtr + LocalOffset));
          break;
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128: {
          Frame->valuePush(
              ValStackPtr,
              Frame->valueGet<V128>(ValStackPtr, LocalPtr + LocalOffset));
          break;
        }
#endif
        default:
          ZEN_ASSERT_TODO();
          break;
        }
        BREAK;
      }
      CASE(SET_LOCAL) : {
        uint32_t LocalIdx;
        Ip = readFastLEB(Ip, IpEnd, LocalIdx);
        WASMType LocalType = FuncInst->getLocalType(LocalIdx);
        uint32_t LocalOffset = FuncInst->getLocalOffset(LocalIdx);

        switch (LocalType) {
        case WASMType::F32:
        case WASMType::FUNCREF:
        case WASMType::EXTERNREF:
        case WASMType::I32:
          Frame->valueSet<int32_t>(ValStackPtr, LocalPtr + LocalOffset,
                                   Frame->valuePop<int32_t>(ValStackPtr));
          break;
        case WASMType::F64:
        case WASMType::I64:
          Frame->valueSet<int64_t>(ValStackPtr, LocalPtr + LocalOffset,
                                   Frame->valuePop<int64_t>(ValStackPtr));
          break;
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128: {
          Frame->valueSet(ValStackPtr, LocalPtr + LocalOffset,
                          Frame->valuePop<V128>(ValStackPtr));
          break;
        }
#endif
        default:
          ZEN_ASSERT_TODO();
        }
        BREAK;
      }
      CASE(TEE_LOCAL) : {
        uint32_t LocalIdx;
        Ip = readFastLEB(Ip, IpEnd, LocalIdx);
        WASMType LocalType = FuncInst->getLocalType(LocalIdx);
        uint32_t LocalOffset = FuncInst->getLocalOffset(LocalIdx);

        switch (LocalType) {
        case WASMType::F32:
        case WASMType::FUNCREF:
        case WASMType::EXTERNREF:
        case WASMType::I32:
          Frame->valueSet<int32_t>(ValStackPtr, LocalPtr + LocalOffset,
                                   Frame->valuePeek<int32_t>(ValStackPtr));
          break;
        case WASMType::F64:
        case WASMType::I64:
          Frame->valueSet<int64_t>(ValStackPtr, LocalPtr + LocalOffset,
                                   Frame->valuePeek<int64_t>(ValStackPtr));
          break;
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128: {
          Frame->valueSet(ValStackPtr, LocalPtr + LocalOffset,
                          Frame->valuePeek<V128>(ValStackPtr));
          break;
        }
#endif
        default:
          ZEN_ASSERT_TODO();
        }
        BREAK;
      }
      CASE(GET_GLOBAL) : {
        uint32_t GlobalIdx;
        Ip = readFastLEB(Ip, IpEnd, GlobalIdx);
        uint8_t *GlobalAddr = ModInst->getGlobalAddr(GlobalIdx);
        WASMType GlobalType = ModInst->getGlobalType(GlobalIdx);
        switch (GlobalType) {
        case WASMType::FUNCREF:
        case WASMType::EXTERNREF:
        case WASMType::I32:
        case WASMType::F32: {
          int32_t Val;
          std::memcpy(&Val, GlobalAddr, sizeof(Val));
          Frame->valuePush<int32_t>(ValStackPtr, Val);
          break;
        }
        case WASMType::I64:
        case WASMType::F64: {
          int64_t Val;
          std::memcpy(&Val, GlobalAddr, sizeof(Val));
          Frame->valuePush<int64_t>(ValStackPtr, Val);
          break;
        }
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128: {
          V128 Value;
          std::memcpy(&Value, GlobalAddr, sizeof(Value));
          Frame->valuePush(ValStackPtr, Value);
          break;
        }
#endif
        default:
          ZEN_ASSERT_TODO();
        }
        BREAK;
      }
      CASE(SET_GLOBAL) : {
        uint32_t GlobalIdx;
        Ip = readFastLEB(Ip, IpEnd, GlobalIdx);
        uint8_t *GlobalAddr = ModInst->getGlobalAddr(GlobalIdx);
        WASMType GlobalType = ModInst->getGlobalType(GlobalIdx);
        switch (GlobalType) {
        case WASMType::FUNCREF:
        case WASMType::EXTERNREF:
        case WASMType::I32:
        case WASMType::F32: {
          int32_t Val = Frame->valuePop<int32_t>(ValStackPtr);
          std::memcpy(GlobalAddr, &Val, sizeof(Val));
          break;
        }
        case WASMType::I64:
        case WASMType::F64: {
          int64_t Val = Frame->valuePop<int64_t>(ValStackPtr);
          std::memcpy(GlobalAddr, &Val, sizeof(Val));
          break;
        }
#ifdef ZEN_ENABLE_WASM_SIMD
        case WASMType::V128: {
          auto Value = Frame->valuePop<V128>(ValStackPtr);
          std::memcpy(GlobalAddr, &Value, sizeof(Value));
          break;
        }
#endif
        default:
          ZEN_ASSERT_TODO();
        }
        BREAK;
      }
      CASE(F32_CONST) : {
        float F32Const;
        std::memcpy(&F32Const, Ip, sizeof(F32Const));
        Ip += sizeof(F32Const);
        Frame->valuePush<float>(ValStackPtr, F32Const);
        BREAK;
      }
      CASE(I32_CONST) : {
        int32_t I32Const;
        Ip = readFastLEB(Ip, IpEnd, I32Const);
        Frame->valuePush<int32_t>(ValStackPtr, I32Const);
        BREAK;
      }
      CASE(F64_CONST) : {
        double F64Const;
        std::memcpy(&F64Const, Ip, sizeof(F64Const));
        Ip += sizeof(F64Const);
        Frame->valuePush<double>(ValStackPtr, F64Const);
        BREAK;
      }
      CASE(I64_CONST) : {
        int64_t I64Const;
        Ip = readFastLEB(Ip, IpEnd, I64Const);
        Frame->valuePush<int64_t>(ValStackPtr, I64Const);
        BREAK;
      }
      CASE(MEMORY_GROW) : {
        uint32_t MemIdx;
        Ip = readFastLEB(Ip, IpEnd, MemIdx);
        ValStackPtr = handleMemoryGrow(Memory, ModInst, Frame, ValStackPtr);
        LinearMemSize = Memory->MemSize;
        MemBase = Memory->MemBase;
        BREAK;
      }
      CASE(MEMORY_SIZE) : {
        uint32_t MemIdx;
        Ip = readFastLEB(Ip, IpEnd, MemIdx);
        if (Mod->isMemory64()) {
          Frame->valuePush<uint64_t>(ValStackPtr, Memory->CurPages);
        } else {
          Frame->valuePush(ValStackPtr, Memory->CurPages);
        }
        BREAK;
      }
      CASE(F32_STORE) : CASE(I32_STORE) : {
        storeOp<uint32_t, uint32_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                    LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(F64_STORE) : CASE(I64_STORE) : {
        storeOp<uint64_t, uint64_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                    LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_STORE8) : {
        storeOp<uint32_t, uint8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_STORE16) : {
        storeOp<uint32_t, uint16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                    LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_STORE8) : {
        storeOp<uint64_t, uint8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_STORE16) : {
        storeOp<uint64_t, uint16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                    LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_STORE32) : {
        storeOp<uint64_t, uint32_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                    LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(F32_LOAD) : CASE(I32_LOAD) : {
        loadOp<uint32_t, uint32_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(F64_LOAD) : CASE(I64_LOAD) : {
        loadOp<uint64_t, uint64_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_LOAD8_S) : {
        loadOp<uint32_t, int8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                 LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_LOAD8_U) : {
        loadOp<uint32_t, uint8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                  LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_LOAD16_S) : {
        loadOp<uint32_t, int16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                  LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I32_LOAD16_U) : {
        loadOp<uint32_t, uint16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD8_S) : {
        loadOp<uint64_t, int8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                 LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD8_U) : {
        loadOp<uint64_t, uint8_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                  LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD16_S) : {
        loadOp<uint64_t, int16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                  LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD16_U) : {
        loadOp<uint64_t, uint16_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD32_S) : {
        loadOp<uint64_t, int32_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                  LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LOAD32_U) : {
        loadOp<uint64_t, uint32_t>(MemBase, Ip, IpEnd, Frame, ValStackPtr,
                                   LinearMemSize, Mod->isMemory64());
        BREAK;
      }
      CASE(I64_LT_U) : {
        binaryOp<uint64_t, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_EQZ) : {
        binaryOpNEZ<int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_EQ) : {
        binaryOp<int32_t, BO_EQ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_NE) : {
        binaryOp<int32_t, BO_NE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_NE) : {
        binaryOp<int64_t, BO_NE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_NE) : {
        binaryOp<float, BO_NE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_NE) : {
        binaryOp<double, BO_NE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_LT_S) : {
        binaryOp<int32_t, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_LT_U) : {
        binaryOp<uint32_t, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_GT_S) : {
        binaryOp<int32_t, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_GT_U) : {
        binaryOp<uint32_t, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_LE_S) : {
        binaryOp<int32_t, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_LE_U) : {
        binaryOp<uint32_t, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_GE_S) : {
        binaryOp<int32_t, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_GE_U) : {
        binaryOp<uint32_t, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EQZ) : {
        binaryOpNEZ<int64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EQ) : {
        binaryOp<int64_t, BO_EQ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_LT_S) : {
        binaryOp<int64_t, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_GT_S) : {
        binaryOp<int64_t, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_GT_U) : {
        binaryOp<uint64_t, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_LE_S) : {
        binaryOp<int64_t, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_LE_U) : {
        binaryOp<uint64_t, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_GE_S) : {
        binaryOp<int64_t, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_GE_U) : {
        binaryOp<uint64_t, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_EQ) : {
        binaryOp<float, BO_EQ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_NEG) : {
        binaryOpMath<float, BM_NEG_F32>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_LT) : {
        binaryOp<float, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_GT) : {
        binaryOp<float, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_LE) : {
        binaryOp<float, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_GE) : {
        binaryOp<float, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_EQ) : {
        binaryOp<double, BO_EQ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_NEG) : {
        binaryOpMath<double, BM_NEG_F64>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_LT) : {
        binaryOp<double, BO_LT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_GT) : {
        binaryOp<double, BO_GT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_LE) : {
        binaryOp<double, BO_LE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_GE) : {
        binaryOp<double, BO_GE>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_CLZ) : {
        ValStackPtr = binaryOpCount<uint32_t, BC_CLZ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_CTZ) : {
        ValStackPtr = binaryOpCount<uint32_t, BC_CTZ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_POPCNT) : {
        ValStackPtr =
            binaryOpCount<uint32_t, BC_POP_COUNT_I32>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_ADD) : {
        binaryOp<int32_t, BO_ADD>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_SUB) : {
        binaryOp<int32_t, BO_SUB>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_MUL) : {
        binaryOp<int32_t, BO_MUL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_DIV_S) : {
        binaryOp<int32_t, BO_DIV_S>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_DIV_U) : {
        binaryOp<uint32_t, BO_DIV>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_REM_S) : {
        binaryOp<int32_t, BO_REM_S>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_REM_U) : {
        binaryOp<uint32_t, BO_REM_U>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_AND) : {
        binaryOp<int32_t, BO_AND>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_OR) : {
        binaryOp<int32_t, BO_OR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_XOR) : {
        binaryOp<int32_t, BO_XOR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_SHL) : {
        binaryOp<int32_t, BO_SHL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_SHR_S) : {
        binaryOp<int32_t, BO_SHR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_SHR_U) : {
        binaryOp<uint32_t, BO_SHR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_ROTL) : {
        binaryOp<uint32_t, BO_ROTL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_ROTR) : {
        binaryOp<uint32_t, BO_ROTR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_CLZ) : {
        ValStackPtr = binaryOpCount<uint64_t, BC_CLZ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_CTZ) : {
        ValStackPtr = binaryOpCount<uint64_t, BC_CTZ>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_POPCNT) : {
        ValStackPtr =
            binaryOpCount<uint64_t, BC_POP_COUNT_I64>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_ADD) : {
        binaryOp<int64_t, BO_ADD>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_SUB) : {
        binaryOp<int64_t, BO_SUB>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_MUL) : {
        binaryOp<int64_t, BO_MUL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_DIV_S) : {
        binaryOp<int64_t, BO_DIV_S>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_DIV_U) : {
        binaryOp<uint64_t, BO_DIV>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_REM_S) : {
        binaryOp<int64_t, BO_REM_S>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_REM_U) : {
        binaryOp<uint64_t, BO_REM_U>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_AND) : {
        binaryOp<int64_t, BO_AND>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_ABS) : {
        binaryOpMath<float, BM_ABS>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_CEIL) : {
        binaryOpMath<float, BM_CEIL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_FLOOR) : {
        binaryOpMath<float, BM_FLOOR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_TRUNC) : {
        binaryOpMath<float, BM_TRUNC>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_NEAREST) : {
        binaryOpMath<float, BM_NEAREST>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_SQRT) : {
        binaryOpMath<float, BM_SQRT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_ADD) : {
        binaryOp<float, BO_ADD>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_SUB) : {
        binaryOp<float, BO_SUB>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_MUL) : {
        binaryOp<float, BO_MUL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_DIV) : {
        binaryOp<float, BO_DIV>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_MIN) : {
        binaryOp<float, BO_MIN>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_MAX) : {
        binaryOp<float, BO_MAX>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_COPYSIGN) : {
        binaryOp<float, BO_COPYSIGN>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_ABS) : {
        binaryOpMath<double, BM_ABS>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_CEIL) : {
        binaryOpMath<double, BM_CEIL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_FLOOR) : {
        binaryOpMath<double, BM_FLOOR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_TRUNC) : {
        binaryOpMath<double, BM_TRUNC>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_NEAREST) : {
        binaryOpMath<double, BM_NEAREST>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_SQRT) : {
        binaryOpMath<double, BM_SQRT>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_ADD) : {
        binaryOp<double, BO_ADD>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_SUB) : {
        binaryOp<double, BO_SUB>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_MUL) : {
        binaryOp<double, BO_MUL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_DIV) : {
        binaryOp<double, BO_DIV>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_MIN) : {
        binaryOp<double, BO_MIN>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_MAX) : {
        binaryOp<double, BO_MAX>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_COPYSIGN) : {
        binaryOp<double, BO_COPYSIGN>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_WRAP_I64) : {
        Frame->valuePush<int32_t>(
            ValStackPtr, Frame->valuePop<int64_t>(ValStackPtr) & 0xFFFFFFFF);
        BREAK;
      }
      CASE(I32_TRUNC_S_F32) : {
        ValStackPtr = truncate<int32_t, float, true>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_TRUNC_U_F32) : {
        ValStackPtr = truncate<int32_t, float, false>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_TRUNC_S_F64) : {
        ValStackPtr = truncate<int32_t, double, true>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_TRUNC_U_F64) : {
        ValStackPtr = truncate<int32_t, double, false>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EXTEND_S_I32) : {
        convert<int64_t, int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EXTEND_U_I32) : {
        convert<int64_t, uint32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_TRUNC_S_F32) : {
        ValStackPtr = truncate<int64_t, float, true>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_TRUNC_U_F32) : {
        ValStackPtr = truncate<int64_t, float, false>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_TRUNC_S_F64) : {
        ValStackPtr = truncate<int64_t, double, true>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_TRUNC_U_F64) : {
        ValStackPtr = truncate<int64_t, double, false>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_CONVERT_S_I32) : {
        convert<float, int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_CONVERT_U_I32) : {
        convert<float, uint32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_CONVERT_S_I64) : {
        convert<float, int64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_CONVERT_U_I64) : {
        convert<float, uint64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F32_DEMOTE_F64) : {
        convert<float, double>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_CONVERT_S_I32) : {
        convert<double, int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_CONVERT_U_I32) : {
        convert<double, uint32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_CONVERT_S_I64) : {
        convert<double, int64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_CONVERT_U_I64) : {
        convert<double, uint64_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(F64_PROMOTE_F32) : {
        convert<double, float>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_REINTERPRET_F32)
          : CASE(I64_REINTERPRET_F64)
          : CASE(F32_REINTERPRET_I32) : CASE(F64_REINTERPRET_I64) : {
        BREAK;
      }
      CASE(I32_EXTEND8_S) : {
        binaryOpCV<int32_t, int8_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EXTEND8_S) : {
        binaryOpCV<int64_t, int8_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I32_EXTEND16_S) : {
        binaryOpCV<int32_t, int16_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EXTEND16_S) : {
        binaryOpCV<int64_t, int16_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_EXTEND32_S) : {
        binaryOpCV<int64_t, int32_t>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_OR) : {
        binaryOp<int64_t, BO_OR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_XOR) : {
        binaryOp<int64_t, BO_XOR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_SHL) : {
        binaryOp<int64_t, BO_SHL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_SHR_S) : {
        binaryOp<int64_t, BO_SHR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_SHR_U) : {
        binaryOp<uint64_t, BO_SHR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_ROTL) : {
        binaryOp<uint64_t, BO_ROTL>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(I64_ROTR) : {
        binaryOp<uint64_t, BO_ROTR>(Frame, ValStackPtr);
        BREAK;
      }
      CASE(RETURN) : {
        uint32_t RetCells = FuncInst->NumReturnCells;
        uint32_t ParamCells = FuncInst->NumParamCells;
        uint32_t LocalCells = FuncInst->NumLocalCells;
        InterpStack *Stack = Context.getInterpStack();
        uint8_t *NewTop =
            reinterpret_cast<uint8_t *>(Frame) - (LocalCells << 2);
        InterpFrame::interpAssert(NewTop >= Stack->Bottom);
        Stack->Top = NewTop;
#ifdef ZEN_ENABLE_DWASM
        ModInst->updateStackCost(-((ParamCells + LocalCells) << 2));
#endif // ZEN_ENABLE_DWASM
        InterpFrame *PrevFrame = Frame->PrevFrame;
        ValStackPtr -= RetCells;
        copyReturnValues(LocalPtr, ValStackPtr, RetCells);
        if (ZEN_UNLIKELY(PrevFrame == nullptr || !PrevFrame->Ip)) {
          return;
        }
        Frame = PrevFrame;
        Context.setCurFrame(Frame);
        Ip = Frame->Ip;
        FuncInst = Frame->FuncInst;
        IpEnd = FuncInst->CodePtr + FuncInst->CodeSize;
        ValStackPtr = Frame->ValueStackPtr - ParamCells + RetCells;
        ControlStackPtr = Frame->CtrlStackPtr;
        LocalPtr = (uint32_t *)Frame->LocalPtr;
        BREAK;
      }
      CASE(CALL_REF) : CASE(CALL) : {
        const bool ByRef = Ip[-1] == CALL_REF;
        uint32_t FuncIdx;
        Ip = readFastLEB(Ip, IpEnd, FuncIdx);
        if (ZEN_UNLIKELY(ByRef)) {
          const uint32_t TypeIdx = FuncIdx;
          const auto Ref = Frame->valuePop<uint32_t>(ValStackPtr);
          if (!Ref)
            throwTrap(ErrorCode::UninitializedElement);
          FuncIdx = Ref - 1;
          if (!Mod->isValidFunc(FuncIdx) ||
              !TypeEntry::isEqual(Mod->getFunctionType(FuncIdx),
                                  Mod->getDeclaredType(TypeIdx)))
            throwTrap(ErrorCode::IndirectCallTypeMismatch);
        }
#ifdef ZEN_ENABLE_DEBUG_INTERP
        ZEN_LOG_DEBUG("fidx: %d", FuncIdx);
#endif
        if (ZEN_UNLIKELY(FuncIdx == Mod->getGasFuncIdx())) {
          uint64_t Delta = Frame->valuePop<uint64_t>(ValStackPtr);
          uint64_t GasLeft = ModInst->getGas();
          if (ZEN_UNLIKELY(GasLeft < Delta)) {
            ModInst->setGas(0);
            throwTrap(ErrorCode::GasLimitExceeded);
          }
          ModInst->setGas(GasLeft - Delta);

          BREAK;
        }
#if defined(ZEN_THREADED_WASM_INTERPRETER) ||                                  \
    !defined(ZEN_ENABLE_CHECKED_ARITHMETIC)
        // The checked arithmetic hook breaks out before a normal call.
        do {
#endif
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
          Frame->ValueStackPtr = ValStackPtr;
#define HANDLE_CHECKED_ARITHMETIC_CALL_POSTHOOK                                \
  ValStackPtr = Frame->ValueStackPtr;

          HANDLE_CHECKED_ARITHMETIC_CALL(Mod, FuncIdx)
#undef HANDLE_CHECKED_ARITHMETIC_CALL_POSTHOOK
#endif // ZEN_ENABLE_CHECKED_ARITHMETIC

          FunctionInstance *FuncInstCallee = ModInst->getFunctionInst(FuncIdx);
          InterpState S{Ip,       IpEnd,   Frame, ValStackPtr, ControlStackPtr,
                        LocalPtr, FuncInst};
          bool WasNative = callFuncInst(FuncInstCallee, S);
          Ip = S.Ip;
          IpEnd = S.IpEnd;
          Frame = S.Frame;
          ValStackPtr = S.ValStackPtr;
          ControlStackPtr = S.ControlStackPtr;
          LocalPtr = S.LocalPtr;
          FuncInst = S.FuncInst;
          if (ZEN_UNLIKELY(WasNative && Memory != nullptr)) {
            LinearMemSize = Memory->MemSize;
            MemBase = Memory->MemBase;
          }
#if defined(ZEN_THREADED_WASM_INTERPRETER) ||                                  \
    !defined(ZEN_ENABLE_CHECKED_ARITHMETIC)
        } while (false);
#endif
        BREAK;
      }
      // References use zero for null on the stack and in locals/globals.
      // Tables retain raw indices with UINT32_MAX for null.
      CASE(REF_NULL) : {
        ++Ip;
        Frame->valuePush<uint32_t>(ValStackPtr, 0);
        BREAK;
      }
      CASE(REF_FUNC) : {
        uint32_t Index;
        Ip = readFastLEB(Ip, IpEnd, Index);
        Frame->valuePush<uint32_t>(ValStackPtr, Index + 1);
        BREAK;
      }
      CASE(REF_IS_NULL) : {
        auto Value = Frame->valuePop<uint32_t>(ValStackPtr);
        Frame->valuePush<uint32_t>(ValStackPtr, Value == 0);
        BREAK;
      }
      CASE(TABLE_GET) : {
        uint32_t Index;
        Ip = readFastLEB(Ip, IpEnd, Index);
        auto *Table = ModInst->getTableInst(Index);
        uint32_t Offset = Frame->valuePop<uint32_t>(ValStackPtr);
        if (Offset >= Table->CurSize)
          throwTrap(ErrorCode::UndefinedElement);
        Frame->valuePush<uint32_t>(ValStackPtr, Table->Elements[Offset] + 1);
        BREAK;
      }
      CASE(TABLE_SET) : {
        uint32_t Index;
        Ip = readFastLEB(Ip, IpEnd, Index);
        auto *Table = ModInst->getTableInst(Index);
        uint32_t Value = Frame->valuePop<uint32_t>(ValStackPtr);
        uint32_t Offset = Frame->valuePop<uint32_t>(ValStackPtr);
        if (Offset >= Table->CurSize)
          throwTrap(ErrorCode::UndefinedElement);
        Table->Elements[Offset] = Value - 1;
        BREAK;
      }
      CASE(CALL_INDIRECT) : {
        InterpState S{Ip,       IpEnd,   Frame, ValStackPtr, ControlStackPtr,
                      LocalPtr, FuncInst};
        bool WasNative = handleCallIndirect(S, Mod, ModInst);
        Ip = S.Ip;
        IpEnd = S.IpEnd;
        Frame = S.Frame;
        ValStackPtr = S.ValStackPtr;
        ControlStackPtr = S.ControlStackPtr;
        LocalPtr = S.LocalPtr;
        FuncInst = S.FuncInst;
        if (ZEN_UNLIKELY(WasNative && Memory != nullptr)) {
          LinearMemSize = Memory->MemSize;
          MemBase = Memory->MemBase;
        }
        BREAK;
      }
      CASE(END) : {
        if (ZEN_LIKELY(ControlStackPtr > Frame->CtrlBasePtr + 1)) {
          Frame->blockPop(ControlStackPtr);
        } else {
          // return
          uint32_t RetCells = FuncInst->NumReturnCells;
          uint32_t ParamCells = FuncInst->NumParamCells;
          uint32_t LocalCells = FuncInst->NumLocalCells;
          InterpStack *Stack = Context.getInterpStack();
          uint8_t *NewTop =
              reinterpret_cast<uint8_t *>(Frame) - (LocalCells << 2);
          InterpFrame::interpAssert(NewTop >= Stack->Bottom);
          Stack->Top = NewTop;
#ifdef ZEN_ENABLE_DWASM
          ModInst->updateStackCost(-((ParamCells + LocalCells) << 2));
#endif // ZEN_ENABLE_DWASM
          InterpFrame *PrevFrame = Frame->PrevFrame;
          ValStackPtr -= RetCells;
          // copy return value to value stack of prev_frame, frame may
          // be overwrited
          copyReturnValues(LocalPtr, ValStackPtr, RetCells);
          Frame = PrevFrame;
          Context.setCurFrame(Frame);

          if (ZEN_UNLIKELY(Frame == nullptr)) {
            return;
          }

          Ip = Frame->Ip;
          FuncInst = Frame->FuncInst;
          IpEnd = FuncInst->CodePtr + FuncInst->CodeSize;
          ValStackPtr = Frame->ValueStackPtr - ParamCells + RetCells;
          ControlStackPtr = Frame->CtrlStackPtr;
          LocalPtr = (uint32_t *)Frame->LocalPtr;
        }
        BREAK;
      }
      CASE(PREFIX_FC) : {
        uint32_t SubOp = 0;
        Ip = readFastLEB(Ip, IpEnd, SubOp);
        switch (static_cast<WasmFCOpcode>(SubOp)) {
        case WasmFCOpcode::I32_TRUNC_SAT_F32_S:
          ValStackPtr = truncateSat<int32_t, float, true>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I32_TRUNC_SAT_F32_U:
          ValStackPtr = truncateSat<int32_t, float, false>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I32_TRUNC_SAT_F64_S:
          ValStackPtr = truncateSat<int32_t, double, true>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I32_TRUNC_SAT_F64_U:
          ValStackPtr = truncateSat<int32_t, double, false>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I64_TRUNC_SAT_F32_S:
          ValStackPtr = truncateSat<int64_t, float, true>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I64_TRUNC_SAT_F32_U:
          ValStackPtr = truncateSat<int64_t, float, false>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I64_TRUNC_SAT_F64_S:
          ValStackPtr = truncateSat<int64_t, double, true>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::I64_TRUNC_SAT_F64_U:
          ValStackPtr = truncateSat<int64_t, double, false>(Frame, ValStackPtr);
          break;
        case WasmFCOpcode::MEMORY_INIT: {
          uint32_t DataIdx = 0;
          Ip = readFastLEB(Ip, IpEnd, DataIdx);
          ++Ip; // memidx (0x00)
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Src = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          ErrorCode Err = ModInst->memoryInit(DataIdx, Dst, Src, Len);
          if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
            throwTrap(Err);
          }
          break;
        }
        case WasmFCOpcode::DATA_DROP: {
          uint32_t DataIdx = 0;
          Ip = readFastLEB(Ip, IpEnd, DataIdx);
          ModInst->dataDrop(DataIdx);
          break;
        }
        case WasmFCOpcode::MEMORY_COPY: {
          Ip += 2; // dstmem (0x00), srcmem (0x00)
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Src = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          ErrorCode Err = ModInst->memoryCopy(Dst, Src, Len);
          if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
            throwTrap(Err);
          }
          break;
        }
        case WasmFCOpcode::MEMORY_FILL: {
          ++Ip; // memidx (0x00)
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Val = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          ErrorCode Err = ModInst->memoryFill(Dst, Val, Len);
          if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
            throwTrap(Err);
          }
          break;
        }
        case WasmFCOpcode::TABLE_INIT: {
          uint32_t ElemIdx = 0;
          uint32_t TableIdx = 0;
          Ip = readFastLEB(Ip, IpEnd, ElemIdx);
          Ip = readFastLEB(Ip, IpEnd, TableIdx);
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Src = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          ErrorCode Err = ModInst->tableInit(TableIdx, ElemIdx, Dst, Src, Len);
          if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
            throwTrap(Err);
          }
          break;
        }
        case WasmFCOpcode::ELEM_DROP: {
          uint32_t ElemIdx = 0;
          Ip = readFastLEB(Ip, IpEnd, ElemIdx);
          ModInst->elemDrop(ElemIdx);
          break;
        }
        case WasmFCOpcode::TABLE_SIZE: {
          uint32_t Index;
          Ip = readFastLEB(Ip, IpEnd, Index);
          Frame->valuePush<uint32_t>(ValStackPtr,
                                     ModInst->getTableInst(Index)->CurSize);
          break;
        }
        case WasmFCOpcode::TABLE_GROW: {
          uint32_t Index;
          Ip = readFastLEB(Ip, IpEnd, Index);
          uint32_t Delta = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Value = Frame->valuePop<uint32_t>(ValStackPtr);
          Frame->valuePush<uint32_t>(
              ValStackPtr, ModInst->tableGrow(Index, Delta, Value - 1));
          break;
        }
        case WasmFCOpcode::TABLE_FILL: {
          uint32_t Index;
          Ip = readFastLEB(Ip, IpEnd, Index);
          auto *Table = ModInst->getTableInst(Index);
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Value = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          if (uint64_t(Dst) + Len > Table->CurSize)
            throwTrap(ErrorCode::UndefinedElement);
          std::fill_n(Table->Elements + Dst, Len, Value - 1);
          break;
        }
        case WasmFCOpcode::TABLE_COPY: {
          uint32_t DstTable = 0;
          uint32_t SrcTable = 0;
          Ip = readFastLEB(Ip, IpEnd, DstTable);
          Ip = readFastLEB(Ip, IpEnd, SrcTable);
          uint32_t Len = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Src = Frame->valuePop<uint32_t>(ValStackPtr);
          uint32_t Dst = Frame->valuePop<uint32_t>(ValStackPtr);
          ErrorCode Err = ModInst->tableCopy(DstTable, SrcTable, Dst, Src, Len);
          if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
            throwTrap(Err);
          }
          break;
        }
        default:
          ZEN_LOG_ERROR("unimplemented 0xfc sub-opcode: 0x%x", SubOp);
          ZEN_ASSERT_TODO();
          return;
        }
        BREAK;
      }
    DEFAULT : {
#ifdef ZEN_THREADED_WASM_INTERPRETER
      ZEN_LOG_ERROR("unimplemented opcode: 0x%x", Ip[-1]);
#else
      ZEN_LOG_ERROR("unimplemented opcode: 0x%x", Opcode);
#endif
      ZEN_ASSERT_TODO();
      return;
    }
    }
    // TODO: write back ValueStackPtr, Ip, CtrlStackPtr to Frame
  }
}

#undef BREAK
#undef DEFAULT
#undef CASE
#undef SWITCH
#undef ZEN_THREADED_WASM_INTERPRETER

void BaseInterpreter::interpret() {
  BaseInterpreterImpl Impl(Context);
  if (Context.getInstance()->hasExecutionControls()) {
    Impl.interpret<true>();
  } else {
    Impl.interpret<false>();
  }
}

} // namespace zen::action
