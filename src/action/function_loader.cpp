// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/function_loader.h"
#include "action/interp_opcode.h"
#include "runtime/runtime.h"
#ifdef ZEN_ENABLE_WASM_SIMD
#include "action/simd.h"
#endif
#include "utils/others.h"
#include "utils/wasm.h"

namespace zen::action {

using namespace common;
using namespace runtime;
using namespace utils;

bool FunctionLoader::ControlBlockType::isBalanced() const {
  ZEN_ASSERT(!TypeVariant.valueless_by_exception());
  if (TypeVariant.index() == 0) {
    return std::get<WASMType>(TypeVariant) == WASMType::VOID;
  }
  const TypeEntry *Type = std::get<const TypeEntry *>(TypeVariant);
  uint32_t NumParamTypes = Type->NumParams;
  uint32_t NumReturnTypes = Type->NumReturns;
  const WASMType *ParamTypes = Type->getParamTypes();
  const WASMType *ReturnTypes = Type->getReturnTypes();
  return NumParamTypes == NumReturnTypes &&
         std::memcmp(ParamTypes, ReturnTypes,
                     NumParamTypes * sizeof(WASMType)) == 0;
}

std::pair<uint32_t, const WASMType *>
FunctionLoader::ControlBlockType::getParamTypes() const {
  ZEN_ASSERT(!TypeVariant.valueless_by_exception());
  if (TypeVariant.index() == 0) {
    return {0, nullptr};
  }
  const TypeEntry *Type = std::get<const TypeEntry *>(TypeVariant);
  return {Type->NumParams, Type->getParamTypes()};
}

std::pair<uint32_t, const WASMType *>
FunctionLoader::ControlBlockType::getReturnTypes() const {
  ZEN_ASSERT(!TypeVariant.valueless_by_exception());
  if (TypeVariant.index() == 0) {
    const WASMType *TypeAddr = std::get_if<WASMType>(&TypeVariant);
    ZEN_ASSERT(TypeAddr);
    uint32_t NumReturns = *TypeAddr == WASMType::VOID ? 0 : 1;
    return {NumReturns, NumReturns ? TypeAddr : nullptr};
  }
  const TypeEntry *Type = std::get<const TypeEntry *>(TypeVariant);
  return {
      static_cast<uint32_t>(Type->NumReturns),
      Type->getReturnTypes(),
  };
}

std::string FunctionLoader::getTypeErrorMsg(WASMType ExpectedType,
                                            WASMType ActualType) {
  std::string ErrMsg;
  ErrMsg += "expect ";
  ErrMsg += getWASMTypeString(ExpectedType);
  ErrMsg += " but got ";
  ErrMsg += getWASMTypeString(ActualType);
  return ErrMsg;
}

bool FunctionLoader::checkMemoryAlign(uint8_t Opcode, uint32_t Align) {
  static constexpr uint8_t Aligns[] = {
#define DEFINE_WASM_OPCODE(NAME, OPCODE, TEXT, ALIGN) ALIGN,
#include "common/wasm_defs/opcode_loadstore.def"
#undef DEFINE_WASM_OPCODE
  };
  ZEN_ASSERT(Opcode >= I32_LOAD);
  ZEN_ASSERT(Opcode <= I64_STORE32);
  return Align <= Aligns[Opcode - I32_LOAD];
}

void FunctionLoader::pushBlock(common::LabelType LabelType,
                               ControlBlockType BlockType, const Byte *StartPtr,
                               uint8_t OuterUnreachableBit) {
  ControlBlocks.emplace_back(ControlBlock{
      OuterUnreachableBit,
      0,
      0,
      LabelType,
      BlockType,
      StartPtr,
      nullptr,
      nullptr,
      StackSize,
      static_cast<uint32_t>(ValueTypes.size()),
#ifdef ZEN_ENABLE_DWASM
      0,
#endif
  });
  // Save cast because ControlBlocks.size() < UINT32_MAX
  uint32_t CurStackDepth = static_cast<uint32_t>(ControlBlocks.size());
  MaxBlockDepth = std::max(MaxBlockDepth, CurStackDepth);
}

WASMType FunctionLoader::popValueType(WASMType Type) {
  const ControlBlock &Block = ControlBlocks.back();

  ZEN_ASSERT(ValueTypes.size() >= Block.InitNumValues);
  if (ValueTypes.size() == Block.InitNumValues) {
    if (Block.UnreachableState & 1u) {
      return WASMType::ANY;
    }
    throw getError(ErrorCode::TypeMismatchStackSize);
  }

  if (ValueTypes.back() == WASMType::ANY) {
    // ZEN_ASSERT(Type != WASMType::ANY);
    if (Type == WASMType::ANY) {
      throw getError(ErrorCode::TypeMismatch);
    }
  } else if (Type == WASMType::ANY) {
    Type = ValueTypes.back();
  } else if (ValueTypes.back() != Type) {
    const std::string &ErrMsg = getTypeErrorMsg(Type, ValueTypes.back());
    throw getErrorWithExtraMessage(ErrorCode::TypeMismatch, ErrMsg);
  }

  uint32_t TypeSize = getWASMTypeSize(Type);
  if (subOverflow(StackSize, TypeSize, StackSize)) {
    throw getError(ErrorCode::TypeMismatchStackSize);
  }
  ValueTypes.pop_back();
  if (Type == WASMType::FUNCREF)
    forgetFunctionRefsAbove(ValueTypes.size());

  return Type;
}

void FunctionLoader::pushBlockParamTypes() {
  ZEN_ASSERT(!ControlBlocks.empty());
  ControlBlock &Block = ControlBlocks.back();
  const auto [NumParamTypes, ParamTypes] = Block.BlockType.getParamTypes();
  if (NumParamTypes > 0 && ParamTypes) {
    for (uint32_t I = 0; I < NumParamTypes; ++I) {
      pushValueType(ParamTypes[I]);
    }
  }
}

void FunctionLoader::checkTopTypes(ControlBlock &Block, uint32_t NumTypes,
                                   const WASMType *Types, bool IsBranch) {
  uint32_t AvailStackSize;
  if (subOverflow(StackSize, Block.InitStackSize, AvailStackSize)) {
    throw getError(ErrorCode::TypeMismatchStackSize);
  }

  if (Block.UnreachableState & 1u) {
    for (int32_t I = static_cast<int32_t>(NumTypes) - 1; I >= 0; --I) {
      popValueType(Types[I]);
    }

    for (uint32_t I = 0; I < NumTypes; ++I) {
      pushValueType(Types[I]);
    }

    if (ValueTypes.size() - Block.InitNumValues < NumTypes ||
        (!IsBranch && (ValueTypes.size() - Block.InitNumValues != NumTypes))) {
      throw getError(ErrorCode::TypeMismatchStackSize);
    }

    const size_t Base = ValueTypes.size() - NumTypes;
    for (uint32_t I = 0; I < NumTypes; ++I) {
      if (ValueTypes[Base + I] != Types[I]) {
        throw getErrorWithExtraMessage(
            ErrorCode::TypeMismatch,
            getTypeErrorMsg(Types[I], ValueTypes[Base + I]));
      }
    }

    return;
  }

  /* Check stack cell num equals return cell num */
  uint32_t NumReturnCells = 0;
  for (uint32_t I = 0; I < NumTypes; ++I) {
    NumReturnCells += getWASMTypeCellNum(Types[I]);
  }

  if (AvailStackSize >> 2 != NumReturnCells) {
    throw getError(ErrorCode::TypeMismatchStackSize);
  }

  checkTargetBlockStack(NumTypes, Types, AvailStackSize);
}

void FunctionLoader::checkTargetBlockStack(uint32_t NumTypes,
                                           const WASMType *Types,
                                           uint32_t AvailStackSize) {
  auto Value = ValueTypes.rbegin();
  for (int32_t I = static_cast<int32_t>(NumTypes) - 1; I >= 0; --I) {
    WASMType RetType = Types[I];
    uint32_t TypeSize = getWASMTypeSize(RetType);
    if (TypeSize > AvailStackSize) {
      throw getError(ErrorCode::TypeMismatchExpectDataStackEmpty);
    }
    WASMType Type = *Value++;
    if (Type != RetType) {
      throw getErrorWithExtraMessage(ErrorCode::TypeMismatch,
                                     getTypeErrorMsg(RetType, Type));
    }
    AvailStackSize -= TypeSize;
  }
  // Block results and br_if fallthrough values have the label's types.
  forgetFunctionRefsAbove(ValueTypes.size() - NumTypes);
}

void FunctionLoader::checkBlockStack() {
  ZEN_ASSERT(!ControlBlocks.empty());
  ControlBlock &Block = ControlBlocks.back();
  ControlBlockType BlockType = Block.BlockType;
  const auto [NumReturnTypes, ReturnTypes] = BlockType.getReturnTypes();
  checkTopTypes(Block, NumReturnTypes, ReturnTypes, false);
}

const FunctionLoader::ControlBlock &FunctionLoader::checkBranch() {
  uint32_t Depth = readU32();
  if (ControlBlocks.size() <= Depth) {
    throw getError(ErrorCode::UnknownLabel);
  }

  const auto &TargetBlock = ControlBlocks[ControlBlocks.size() - Depth - 1];
  const ControlBlockType &BlockType = TargetBlock.BlockType;

  uint32_t NumTypes = 0;
  const WASMType *Types;
  if (TargetBlock.LabelType == LABEL_LOOP) {
    std::tie(NumTypes, Types) = BlockType.getParamTypes();
  } else {
    std::tie(NumTypes, Types) = BlockType.getReturnTypes();
  }

  const ControlBlock &CurBlock = ControlBlocks.back();
  if (CurBlock.UnreachableState & 1u) {
    for (int32_t I = static_cast<int32_t>(NumTypes) - 1; I >= 0; --I) {
      popValueType(Types[I]);
    }

    for (uint32_t I = 0; I < NumTypes; ++I) {
      pushValueType(Types[I]);
    }

    return TargetBlock;
  }

  uint32_t AvailStackSize = StackSize - CurBlock.InitStackSize;
  checkTargetBlockStack(NumTypes, Types, AvailStackSize);

  return TargetBlock;
}

#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
static constexpr uint32_t MinIntLoopLocalDepth = 1;
#endif

namespace {

enum InterpTokenKind : uint8_t {
  TOK_NONE = 0,
  TOK_GET_LOCAL32,
  TOK_GET_LOCAL64,
  TOK_I32_CONST,
  TOK_I64_CONST,
  TOK_LOCAL_ADD_LOCAL_I32,
  TOK_LOCAL_ADD_IMM8_I32,
  TOK_LOCAL_ADD_LOCAL_I64,
  TOK_LOCAL_ADD_IMM8_I64,
  TOK_LOCAL_SUB_IMM8_I64,
  TOK_LOCAL_AND_IMM8_I64,
  TOK_LOCAL_ROTL_IMM8_I64,
  TOK_ADD_LOCAL_I64,
  TOK_AND_IMM8_I64,
  TOK_I32_NE,
  TOK_I32_EQ,
  TOK_I32_LT_S,
  TOK_I32_LT_U,
  TOK_I64_NE,
  TOK_I64_GE_U,
  TOK_I64_LT_U,
  TOK_F64_MUL,
  TOK_F64_MUL_ADD,
  TOK_TEE_LOCAL64,
  TOK_LOCAL_ADD_IMM8_TEE_I32,
};

constexpr bool isInterpFusionOpcode(uint8_t Opcode) {
  constexpr auto Mask = []() {
    std::array<uint64_t, 4> Bits{};
    constexpr uint8_t Ops[] = {
        BR,        BR_IF,    GET_LOCAL, SET_LOCAL, TEE_LOCAL, I32_LOAD,
        I64_LOAD,  F32_LOAD, F64_LOAD,  I64_STORE, F64_STORE, I32_CONST,
        I64_CONST, I32_EQ,   I32_NE,    I32_LT_S,  I32_LT_U,  I64_EQ,
        I64_NE,    I64_LT_U, I64_GE_U,  I32_ADD,   I32_SHL,   I64_ADD,
        I64_SUB,   I64_AND,  I64_SHR_U, I64_ROTL,  F64_ADD,   F64_SUB,
        F64_MUL,
    };
    for (uint8_t Op : Ops) {
      Bits[Op >> 6] |= (1ULL << (Op & 63));
    }
    return Bits;
  }();
  return (Mask[Opcode >> 6] & (1ULL << (Opcode & 63))) != 0;
}

// Mirror LazyInitialRAPolicy structural thresholds for O(1) lazy selection.
constexpr uint32_t SummaryFPLoopDepth = 2;
constexpr uint32_t SummaryWordLoopDepth = 3;
constexpr uint8_t SummaryWordLoadThreshold = 2;
constexpr uint32_t SummaryMinLoopCarriedLocals = 4;
constexpr uint32_t SummaryMaxLoopCarriedVars = 64;

enum LoopRegionFlag : uint8_t {
  LRF_FP = 1u << 0,
  LRF_CALL = 1u << 1,
  LRF_WORD_STORE = 1u << 2,
  LRF_OTHER_MEM = 1u << 3,
};

// Indexed by (Opcode - I32_LOAD) for opcodes [I32_LOAD..I64_STORE32]:
// 0 = WordLoad, 1 = WordStore, 2 = OtherMemory.
constexpr std::array<uint8_t, 23> MemOpKindTable = {
    0, // 0x28 I32_LOAD
    0, // 0x29 I64_LOAD
    2, // 0x2a F32_LOAD
    2, // 0x2b F64_LOAD
    2, // 0x2c I32_LOAD8_S
    2, // 0x2d I32_LOAD8_U
    2, // 0x2e I32_LOAD16_S
    2, // 0x2f I32_LOAD16_U
    2, // 0x30 I64_LOAD8_S
    2, // 0x31 I64_LOAD8_U
    2, // 0x32 I64_LOAD16_S
    2, // 0x33 I64_LOAD16_U
    0, // 0x34 I64_LOAD32_S
    0, // 0x35 I64_LOAD32_U
    1, // 0x36 I32_STORE
    1, // 0x37 I64_STORE
    2, // 0x38 F32_STORE
    2, // 0x39 F64_STORE
    2, // 0x3a I32_STORE8
    2, // 0x3b I32_STORE16
    2, // 0x3c I64_STORE8
    2, // 0x3d I64_STORE16
    1, // 0x3e I64_STORE32
};

inline uint16_t saturateU16(uint32_t V) {
  return V > UINT16_MAX ? UINT16_MAX : static_cast<uint16_t>(V);
}

inline uint32_t popcount64(uint64_t X) {
#if defined(__GNUC__) || defined(__clang__)
  return static_cast<uint32_t>(__builtin_popcountll(X));
#else
  uint32_t Count = 0;
  while (X) {
    X &= X - 1;
    ++Count;
  }
  return Count;
#endif
}

#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
inline bool isCheckedArithmeticFunc(const Module &Mod, uint32_t CalleeIdx) {
#define DEFINE_ARITH_FIELD(field)                                              \
  if (CalleeIdx == Mod.field##_func) {                                         \
    return true;                                                               \
  }
#include "common/arithmetic.def"
#undef DEFINE_ARITH_FIELD
  return false;
}
#endif

} // namespace

bool FunctionLoader::checkSingleLoopCarriedCandidate(
    const Byte *LoopStart) const {
  const uint8_t *P = reinterpret_cast<const uint8_t *>(LoopStart);
  const uint8_t *const E = reinterpret_cast<const uint8_t *>(End);
  const uint32_t NumParams = FuncTypeEntry.NumParams;
  const WASMType *ParamTypes = FuncTypeEntry.getParamTypes();
  const WASMType *LocalTypes = FuncCodeEntry.LocalTypes;
  uint64_t ReadOnEntry = 0;
  uint64_t Assigned = 0;
  uint32_t InnerBlocks = 0;
  auto ReadU32 = [&](uint32_t &Out) {
    P = utils::readSafeLEBNumber(P, E, Out);
  };
  auto SkipLEB = [&]() {
    while (P < E && (*P++ & 0x80u) != 0) {
    }
  };
  while (P < E) {
    const uint8_t Op = *P++;
    switch (Op) {
    case NOP:
    case DROP:
    case DROP_64:
      break;
    case BLOCK:
      P = utils::skipBlockType(P, E);
      if (P >= E) {
        return false;
      }
      ++InnerBlocks;
      break;
    case GET_LOCAL:
    case SET_LOCAL:
    case TEE_LOCAL: {
      uint32_t Idx = 0;
      ReadU32(Idx);
      const WASMType Type =
          Idx < NumParams ? ParamTypes[Idx] : LocalTypes[Idx - NumParams];
      if (Type == WASMType::F32 || Type == WASMType::F64) {
        return false;
      }
      if (Idx < SummaryMaxLoopCarriedVars) {
        const uint64_t Bit = uint64_t(1) << Idx;
        if (Op == GET_LOCAL) {
          ReadOnEntry |= Bit & ~Assigned;
        } else {
          Assigned |= Bit;
        }
      }
      break;
    }
    case I32_CONST:
    case I64_CONST:
      SkipLEB();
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
    case I64_GT_S:
    case I64_LT_U:
    case I64_GT_U:
    case I64_LE_S:
    case I64_LE_U:
    case I64_GE_S:
    case I64_GE_U:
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
    case I32_WRAP_I64:
    case I64_EXTEND_S_I32:
    case I64_EXTEND_U_I32:
    case I32_EXTEND8_S:
    case I32_EXTEND16_S:
    case I64_EXTEND8_S:
    case I64_EXTEND16_S:
    case I64_EXTEND32_S:
      break;
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
    case CALL: {
      uint32_t CalleeIdx = 0;
      ReadU32(CalleeIdx);
      if (!Mod.hasCheckedArithmeticImports() ||
          !isCheckedArithmeticFunc(Mod, CalleeIdx)) {
        return false;
      }
      break;
    }
#endif
    case BR_IF: {
      uint32_t Depth = 0;
      ReadU32(Depth);
      return Depth == InnerBlocks &&
             popcount64(ReadOnEntry & Assigned) >= SummaryMinLoopCarriedLocals;
    }
    default:
      return false;
    }
  }
  return false;
}

WASMType FunctionLoader::readLocal([[maybe_unused]] uint8_t Opcode) {
  const Byte *Immediate = Ptr;
  uint32_t LocalIdx = readU32();
  uint32_t NumParams = FuncTypeEntry.NumParams;
  // The overflow has been checked in module loader
  if (LocalIdx >= NumParams + FuncCodeEntry.NumLocals) {
    throw getError(ErrorCode::UnknownLocal);
  }
  const bool IsParameter = LocalIdx < NumParams;
  const uint32_t Index = LocalIdx - NumParams;
  const WASMType Type = IsParameter ? FuncTypeEntry.getParamTypes()[LocalIdx]
                                    : FuncCodeEntry.LocalTypes[Index];
  LastLocalDirect = false;
  if (PrepareInterpreter && Ptr == Immediate + 1) {
    const uint32_t LocalCell = FuncCodeEntry.LocalOffsets[LocalIdx];
    if (LocalCell < 256 && getWASMTypeCellNum(Type) <= 2) {
      LastLocalDirect = true;
      LastLocalCell = static_cast<uint8_t>(LocalCell);
      LastLocalWide = getWASMTypeCellNum(Type) == 2 ? 1 : 0;
    }
  }
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
  if (!IsParameter && LoopDepth != 0 &&
      (ControlBlocks.back().UnreachableState & 1u) == 0) {
    const bool IsFloat = Type == WASMType::F32 || Type == WASMType::F64;
    if (!IsFloat && (!TrackIntLoopLocals || LoopDepth < MinIntLoopLocalDepth)) {
      return Type;
    }
    if (LoopLocalUses.empty()) {
      LoopLocalUses.resize(FuncCodeEntry.NumLocals);
    }
    LoopLocalUse &Use = LoopLocalUses[Index];
    if (!IsFloat && Opcode == GET_LOCAL && LoopDepth > Use.WriteDepth) {
      Use.ReadBeforeWriteDepth = std::max(Use.ReadBeforeWriteDepth, LoopDepth);
    }
    uint32_t &Depth = Opcode == GET_LOCAL ? Use.ReadDepth : Use.WriteDepth;
    Depth = std::max(Depth, LoopDepth);
    // Each access consumes at least one byte of the bounded function body.
    ZEN_STATIC_ASSERT(PresetMaxFunctionSize < UINT32_MAX);
    ++Use.Accesses;
  }
#endif
  return Type;
}

void FunctionLoader::emitInterpreterPatch(uint32_t Offset, const uint8_t *Data,
                                          uint8_t Length) {
  ZEN_ASSERT(Length <= sizeof(InterpreterPatch::Data));
  InterpreterPatch Patch;
  Patch.Offset = Offset;
  Patch.Length = Length;
  std::memcpy(Patch.Data, Data, Length);
  InterpreterPatches.push_back(Patch);
}

void FunctionLoader::pushInterpToken(const InterpToken &Tok) {
  if (InterpWindowLen == 4) {
    InterpWindow[0] = InterpWindow[1];
    InterpWindow[1] = InterpWindow[2];
    InterpWindow[2] = InterpWindow[3];
    InterpWindow[3] = Tok;
  } else {
    InterpWindow[InterpWindowLen++] = Tok;
  }
}

void FunctionLoader::recordInterpreterInstruction(
    const Byte *OpcodePtr, const Byte *NextPtr, uint8_t Opcode, int64_t ImmVal,
    uint8_t BranchTargetIsLoop, uint32_t PatchStart) {
  const uint32_t Offset = static_cast<uint32_t>(
      reinterpret_cast<const uint8_t *>(OpcodePtr) - FuncCodeEntry.CodePtr);
  const uint32_t EndOffset = static_cast<uint32_t>(
      reinterpret_cast<const uint8_t *>(NextPtr) - FuncCodeEntry.CodePtr);
  const uint32_t InstLen = EndOffset - Offset;

  auto HasPrev1 = [&]() {
    return InterpWindowLen >= 1 &&
           InterpWindow[InterpWindowLen - 1].EndOffset == Offset;
  };
  auto HasPrev2 = [&]() {
    return InterpWindowLen >= 2 &&
           InterpWindow[InterpWindowLen - 1].EndOffset == Offset &&
           InterpWindow[InterpWindowLen - 2].EndOffset ==
               InterpWindow[InterpWindowLen - 1].Offset;
  };
  auto HasPrev3 = [&]() {
    return InterpWindowLen >= 3 &&
           InterpWindow[InterpWindowLen - 1].EndOffset == Offset &&
           InterpWindow[InterpWindowLen - 2].EndOffset ==
               InterpWindow[InterpWindowLen - 1].Offset &&
           InterpWindow[InterpWindowLen - 3].EndOffset ==
               InterpWindow[InterpWindowLen - 2].Offset;
  };

  switch (Opcode) {
  case GET_LOCAL: {
    if (LastLocalDirect) {
      uint8_t Bytes[2] = {
          static_cast<uint8_t>(GET_LOCAL32_DIRECT + LastLocalWide),
          LastLocalCell};
      emitInterpreterPatch(Offset, Bytes, 2);
      pushInterpToken({Offset, EndOffset, PatchStart,
                       LastLocalWide ? TOK_GET_LOCAL64 : TOK_GET_LOCAL32,
                       LastLocalCell, 0, 0});
    } else {
      InterpWindowLen = 0;
    }
    return;
  }
  case SET_LOCAL: {
    if (!LastLocalDirect) {
      InterpWindowLen = 0;
      return;
    }
    if (HasPrev1()) {
      const InterpToken &P = InterpWindow[InterpWindowLen - 1];
      uint8_t Bytes[4];
      if (!LastLocalWide) {
        if (P.Kind == TOK_GET_LOCAL32) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_COPY32;
          Bytes[1] = P.Aux0;
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_I32_CONST && P.Aux0 == 2) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = CONST_SET_LOCAL32_I8;
          Bytes[1] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ADD_LOCAL_I32) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_LOCAL_SET_I32;
          Bytes[1] = P.Aux0;
          Bytes[2] = P.Aux1;
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ADD_IMM8_I32) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_IMM8_SET_I32;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
      } else {
        if (P.Kind == TOK_GET_LOCAL64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_COPY64;
          Bytes[1] = P.Aux0;
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_I64_CONST && P.Aux0 == 2) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = CONST_SET_LOCAL64_I8;
          Bytes[1] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ADD_LOCAL_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_LOCAL_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = P.Aux1;
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_ADD_LOCAL_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = ADD_LOCAL_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ADD_IMM8_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_IMM8_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_SUB_IMM8_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_SUB_IMM8_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_AND_IMM8_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_AND_IMM8_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ROTL_IMM8_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ROTL_IMM8_SET_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(P.Imm & 63);
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_AND_IMM8_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = AND_IMM8_SET_I64;
          Bytes[1] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_F64_MUL_ADD) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = F64_MUL_ADD_SET_LOCAL64;
          Bytes[1] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 2);
          InterpWindowLen = 0;
          return;
        }
      }
    }
    uint8_t Bytes[2] = {
        static_cast<uint8_t>(SET_LOCAL32_DIRECT + LastLocalWide),
        LastLocalCell};
    emitInterpreterPatch(Offset, Bytes, 2);
    InterpWindowLen = 0;
    return;
  }
  case TEE_LOCAL: {
    if (!LastLocalDirect) {
      InterpWindowLen = 0;
      return;
    }
    if (HasPrev1()) {
      const InterpToken &P = InterpWindow[InterpWindowLen - 1];
      uint8_t Bytes[4];
      if (!LastLocalWide) {
        if (P.Kind == TOK_LOCAL_ADD_LOCAL_I32) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_LOCAL_TEE_I32;
          Bytes[1] = P.Aux0;
          Bytes[2] = P.Aux1;
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_LOCAL_ADD_IMM8_I32) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_IMM8_TEE_I32;
          Bytes[1] = P.Aux0;
          Bytes[2] = static_cast<uint8_t>(static_cast<int8_t>(P.Imm));
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindow[InterpWindowLen - 1] = {
              P.Offset, EndOffset,     P.PatchStart, TOK_LOCAL_ADD_IMM8_TEE_I32,
              P.Aux0,   LastLocalCell, P.Imm};
          return;
        }
      } else {
        if (P.Kind == TOK_LOCAL_ADD_LOCAL_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = LOCAL_ADD_LOCAL_TEE_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = P.Aux1;
          Bytes[3] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
        if (P.Kind == TOK_ADD_LOCAL_I64) {
          InterpreterPatches.resize(P.PatchStart);
          Bytes[0] = ADD_LOCAL_TEE_I64;
          Bytes[1] = P.Aux0;
          Bytes[2] = LastLocalCell;
          emitInterpreterPatch(P.Offset, Bytes, 3);
          InterpWindowLen = 0;
          return;
        }
      }
    }
    uint8_t Bytes[2] = {
        static_cast<uint8_t>(TEE_LOCAL32_DIRECT + LastLocalWide),
        LastLocalCell};
    emitInterpreterPatch(Offset, Bytes, 2);
    if (LastLocalWide) {
      pushInterpToken({Offset, EndOffset, PatchStart, TOK_TEE_LOCAL64,
                       LastLocalCell, 0, 0});
    } else {
      InterpWindowLen = 0;
    }
    return;
  }
  case I32_CONST: {
    int32_t V32 = static_cast<int32_t>(ImmVal);
    if (InstLen == 3) {
      int16_t Raw = static_cast<int16_t>(V32);
      uint8_t Bytes[3];
      Bytes[0] = I32_CONST_RAW2;
      std::memcpy(&Bytes[1], &Raw, sizeof(Raw));
      emitInterpreterPatch(Offset, Bytes, 3);
    } else if (InstLen == 4) {
      uint32_t U32 = static_cast<uint32_t>(V32);
      uint8_t Bytes[4] = {I32_CONST_RAW3, static_cast<uint8_t>(U32 & 0xff),
                          static_cast<uint8_t>((U32 >> 8) & 0xff),
                          static_cast<uint8_t>((U32 >> 16) & 0xff)};
      emitInterpreterPatch(Offset, Bytes, 4);
    } else if (InstLen == 5) {
      uint8_t Bytes[5];
      Bytes[0] = I32_CONST_RAW4;
      std::memcpy(&Bytes[1], &V32, sizeof(V32));
      emitInterpreterPatch(Offset, Bytes, 5);
    }
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I32_CONST,
                     static_cast<uint8_t>(InstLen), 0, V32});
    return;
  }
  case I64_CONST: {
    if (InstLen == 9) {
      uint8_t Bytes[9];
      Bytes[0] = I64_CONST_RAW8;
      std::memcpy(&Bytes[1], &ImmVal, sizeof(ImmVal));
      emitInterpreterPatch(Offset, Bytes, 9);
    } else if (InstLen == 10 || InstLen == 11) {
      uint8_t Bytes[10];
      Bytes[0] = I64_CONST_RAW_N;
      Bytes[1] = static_cast<uint8_t>(InstLen - 1);
      std::memcpy(&Bytes[2], &ImmVal, sizeof(ImmVal));
      emitInterpreterPatch(Offset, Bytes, 10);
    }
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I64_CONST,
                     static_cast<uint8_t>(InstLen), 0, ImmVal});
    return;
  }
  case I32_ADD: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL32 && T1.Kind == TOK_GET_LOCAL32) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_ADD_LOCAL_I32, T0.Aux0, T1.Aux0};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
        InterpWindow[InterpWindowLen - 2] = {T0.Offset,
                                             EndOffset,
                                             T0.PatchStart,
                                             TOK_LOCAL_ADD_LOCAL_I32,
                                             T0.Aux0,
                                             T1.Aux0,
                                             0};
        --InterpWindowLen;
        return;
      }
      if (T0.Kind == TOK_GET_LOCAL32 && T1.Kind == TOK_I32_CONST) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[2] = {LOCAL_ADD_CONST_I32, T0.Aux0};
        emitInterpreterPatch(T0.Offset, Bytes, 2);
        if (T1.Aux0 == 2) {
          InterpWindow[InterpWindowLen - 2] = {
              T0.Offset, EndOffset, T0.PatchStart, TOK_LOCAL_ADD_IMM8_I32,
              T0.Aux0,   0,         T1.Imm};
          --InterpWindowLen;
        } else {
          InterpWindowLen = 0;
        }
        return;
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I32_SHL: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL32 && T1.Kind == TOK_I32_CONST &&
          T1.Aux0 == 2) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_SHL_IMM8_I32, T0.Aux0,
                            static_cast<uint8_t>(T1.Imm & 31)};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_ADD: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_GET_LOCAL64) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_ADD_LOCAL_I64, T0.Aux0, T1.Aux0};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
        InterpWindow[InterpWindowLen - 2] = {T0.Offset,
                                             EndOffset,
                                             T0.PatchStart,
                                             TOK_LOCAL_ADD_LOCAL_I64,
                                             T0.Aux0,
                                             T1.Aux0,
                                             0};
        --InterpWindowLen;
        return;
      }
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_I64_CONST &&
          T1.Aux0 == 2) {
        InterpWindow[InterpWindowLen - 2] = {
            T0.Offset, EndOffset, T0.PatchStart, TOK_LOCAL_ADD_IMM8_I64,
            T0.Aux0,   0,         T1.Imm};
        --InterpWindowLen;
        return;
      }
    }
    if (HasPrev1() &&
        InterpWindow[InterpWindowLen - 1].Kind == TOK_GET_LOCAL64) {
      InterpToken &P = InterpWindow[InterpWindowLen - 1];
      P.EndOffset = EndOffset;
      P.Kind = TOK_ADD_LOCAL_I64;
      return;
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_SUB: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_I64_CONST &&
          T1.Aux0 == 2) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_SUB_IMM8_I64, T0.Aux0,
                            static_cast<uint8_t>(static_cast<int8_t>(T1.Imm))};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
        InterpWindow[InterpWindowLen - 2] = {
            T0.Offset, EndOffset, T0.PatchStart, TOK_LOCAL_SUB_IMM8_I64,
            T0.Aux0,   0,         T1.Imm};
        --InterpWindowLen;
        return;
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_AND: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_I64_CONST &&
          T1.Aux0 == 2) {
        InterpWindow[InterpWindowLen - 2] = {
            T0.Offset, EndOffset, T0.PatchStart, TOK_LOCAL_AND_IMM8_I64,
            T0.Aux0,   0,         T1.Imm};
        --InterpWindowLen;
        return;
      }
    }
    if (HasPrev1() && InterpWindow[InterpWindowLen - 1].Kind == TOK_I64_CONST &&
        InterpWindow[InterpWindowLen - 1].Aux0 == 2) {
      InterpToken &P = InterpWindow[InterpWindowLen - 1];
      P.EndOffset = EndOffset;
      P.Kind = TOK_AND_IMM8_I64;
      return;
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_SHR_U: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_I64_CONST &&
          T1.Aux0 == 2) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_SHR_U_IMM8_I64, T0.Aux0,
                            static_cast<uint8_t>(T1.Imm & 63)};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_ROTL: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_I64_CONST &&
          T1.Aux0 == 2) {
        InterpWindow[InterpWindowLen - 2] = {
            T0.Offset, EndOffset, T0.PatchStart, TOK_LOCAL_ROTL_IMM8_I64,
            T0.Aux0,   0,         T1.Imm};
        --InterpWindowLen;
        return;
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_LT_U: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_GET_LOCAL64) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_LT_U_LOCAL_I64, T0.Aux0, T1.Aux0};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
        InterpWindowLen = 0;
        return;
      }
    }
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I64_LT_U, 0, 0, 0});
    return;
  }
  case I64_EQ: {
    if (HasPrev2()) {
      const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
      const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
      if (T0.Kind == TOK_GET_LOCAL64 && T1.Kind == TOK_GET_LOCAL64) {
        InterpreterPatches.resize(T0.PatchStart);
        uint8_t Bytes[3] = {LOCAL_EQ_LOCAL_I64, T0.Aux0, T1.Aux0};
        emitInterpreterPatch(T0.Offset, Bytes, 3);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I32_NE:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I32_NE, 0, 0, 0});
    return;
  case I32_EQ:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I32_EQ, 0, 0, 0});
    return;
  case I32_LT_S:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I32_LT_S, 0, 0, 0});
    return;
  case I32_LT_U:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I32_LT_U, 0, 0, 0});
    return;
  case I64_NE:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I64_NE, 0, 0, 0});
    return;
  case I64_GE_U:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_I64_GE_U, 0, 0, 0});
    return;
  case F64_MUL:
    pushInterpToken({Offset, EndOffset, PatchStart, TOK_F64_MUL, 0, 0, 0});
    return;
  case F64_ADD: {
    if (HasPrev1() && InterpWindow[InterpWindowLen - 1].Kind == TOK_F64_MUL) {
      InterpToken &P = InterpWindow[InterpWindowLen - 1];
      InterpreterPatches.resize(P.PatchStart);
      uint8_t Byte0 = F64_MUL_ADD;
      emitInterpreterPatch(P.Offset, &Byte0, 1);
      P.EndOffset = EndOffset;
      P.Kind = TOK_F64_MUL_ADD;
      return;
    }
    InterpWindowLen = 0;
    return;
  }
  case F64_SUB: {
    if (HasPrev1() && InterpWindow[InterpWindowLen - 1].Kind == TOK_F64_MUL) {
      InterpToken &P = InterpWindow[InterpWindowLen - 1];
      InterpreterPatches.resize(P.PatchStart);
      uint8_t Byte0 = F64_MUL_SUB;
      emitInterpreterPatch(P.Offset, &Byte0, 1);
    }
    InterpWindowLen = 0;
    return;
  }
  case I32_LOAD:
  case F32_LOAD:
  case I64_LOAD:
  case F64_LOAD: {
    const bool Wide = (Opcode == I64_LOAD || Opcode == F64_LOAD);
    if (HasPrev1()) {
      const InterpToken &P = InterpWindow[InterpWindowLen - 1];
      if (P.Kind == TOK_LOCAL_ADD_LOCAL_I32) {
        InterpreterPatches.resize(P.PatchStart);
        uint8_t Bytes[3] = {static_cast<uint8_t>(Wide ? LOCAL_ADD_LOCAL_LOAD64
                                                      : LOCAL_ADD_LOCAL_LOAD32),
                            P.Aux0, P.Aux1};
        emitInterpreterPatch(P.Offset, Bytes, 3);
      } else if (P.Kind == TOK_GET_LOCAL32) {
        InterpreterPatches.resize(P.PatchStart);
        uint8_t Bytes[2] = {
            static_cast<uint8_t>(Wide ? LOCAL_LOAD64 : LOCAL_LOAD32), P.Aux0};
        emitInterpreterPatch(P.Offset, Bytes, 2);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case I64_STORE:
  case F64_STORE: {
    if (HasPrev1()) {
      const InterpToken &P = InterpWindow[InterpWindowLen - 1];
      if (Opcode == F64_STORE && P.Kind == TOK_F64_MUL_ADD) {
        InterpreterPatches.resize(P.PatchStart);
        uint8_t Byte0 = F64_MUL_ADD_STORE;
        emitInterpreterPatch(P.Offset, &Byte0, 1);
      } else if (P.Kind == TOK_TEE_LOCAL64) {
        InterpreterPatches.resize(P.PatchStart);
        uint8_t Bytes[2] = {TEE_LOCAL64_STORE64, P.Aux0};
        emitInterpreterPatch(P.Offset, Bytes, 2);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  case BR: {
    if (InstLen == 2 && BranchTargetIsLoop &&
        to_underlying(*(OpcodePtr + 1)) == 0) {
      uint8_t Byte0 = BR_LOOP0;
      emitInterpreterPatch(Offset, &Byte0, 1);
    }
    InterpWindowLen = 0;
    return;
  }
  case BR_IF: {
    if (InstLen == 2) {
      uint8_t DepthByte = to_underlying(*(OpcodePtr + 1));
      if (DepthByte == 0 && BranchTargetIsLoop) {
        if (HasPrev3()) {
          const InterpToken &T0 = InterpWindow[InterpWindowLen - 3];
          const InterpToken &T1 = InterpWindow[InterpWindowLen - 2];
          const InterpToken &T2 = InterpWindow[InterpWindowLen - 1];
          if (T0.Kind == TOK_LOCAL_ADD_IMM8_TEE_I32 &&
              T1.Kind == TOK_I32_CONST && T2.Kind == TOK_I32_NE) {
            uint32_t TotalLen = EndOffset - T0.Offset;
            if (TotalLen >= 12 && TotalLen <= 16) {
              int32_t Limit = static_cast<int32_t>(T1.Imm);
              InterpreterPatches.resize(T0.PatchStart);
              uint8_t Bytes[9];
              Bytes[0] = LOCAL_ADD_IMM8_TEE_NE_CONST_BR_LOOP;
              Bytes[1] = static_cast<uint8_t>(TotalLen - 1);
              Bytes[2] = T0.Aux0;
              Bytes[3] = static_cast<uint8_t>(static_cast<int8_t>(T0.Imm));
              Bytes[4] = T0.Aux1;
              std::memcpy(&Bytes[5], &Limit, sizeof(Limit));
              emitInterpreterPatch(T0.Offset, Bytes, 9);
              InterpWindowLen = 0;
              return;
            }
          }
        }
        if (HasPrev2()) {
          const InterpToken &T0 = InterpWindow[InterpWindowLen - 2];
          const InterpToken &T1 = InterpWindow[InterpWindowLen - 1];
          if (T0.Kind == TOK_I32_CONST && T1.Kind == TOK_I32_NE) {
            uint32_t TotalLen = EndOffset - T0.Offset;
            int32_t V32 = static_cast<int32_t>(T0.Imm);
            if (TotalLen >= 6 && TotalLen <= 9) {
              InterpreterPatches.resize(T0.PatchStart);
              uint8_t Bytes[6];
              Bytes[0] = I32_CONST_NE_BR_LOOPN;
              Bytes[1] = static_cast<uint8_t>(TotalLen - 1);
              std::memcpy(&Bytes[2], &V32, sizeof(V32));
              emitInterpreterPatch(T0.Offset, Bytes, 6);
              InterpWindowLen = 0;
              return;
            }
          }
        }
        if (HasPrev1() && InterpWindow[InterpWindowLen - 1].Kind ==
                              TOK_LOCAL_ADD_IMM8_TEE_I32) {
          const InterpToken &P = InterpWindow[InterpWindowLen - 1];
          InterpreterPatches.resize(P.PatchStart);
          uint8_t Bytes[4] = {LOCAL_ADD_IMM8_TEE_BR_LOOP, P.Aux0,
                              static_cast<uint8_t>(static_cast<int8_t>(P.Imm)),
                              P.Aux1};
          emitInterpreterPatch(P.Offset, Bytes, 4);
          InterpWindowLen = 0;
          return;
        }
      }
      if (HasPrev1()) {
        const InterpToken &P = InterpWindow[InterpWindowLen - 1];
        uint8_t FusedOp = 0;
        switch (P.Kind) {
        case TOK_I32_NE:
          FusedOp = I32_NE_BR_IF;
          break;
        case TOK_I32_EQ:
          FusedOp = I32_EQ_BR_IF;
          break;
        case TOK_I32_LT_S:
          FusedOp = I32_LT_S_BR_IF;
          break;
        case TOK_I32_LT_U:
          FusedOp = I32_LT_U_BR_IF;
          break;
        case TOK_I64_NE:
          FusedOp = I64_NE_BR_IF;
          break;
        case TOK_I64_GE_U:
          FusedOp = I64_GE_U_BR_IF;
          break;
        case TOK_I64_LT_U:
          FusedOp = I64_LT_U_BR_IF;
          break;
        default:
          break;
        }
        if (FusedOp != 0) {
          InterpreterPatches.resize(P.PatchStart);
          uint8_t Bytes[2] = {FusedOp, DepthByte};
          emitInterpreterPatch(P.Offset, Bytes, 2);
          InterpWindowLen = 0;
          return;
        }
      }
      if (DepthByte == 0 && BranchTargetIsLoop) {
        uint8_t Byte0 = BR_IF_LOOP0;
        emitInterpreterPatch(Offset, &Byte0, 1);
      }
    }
    InterpWindowLen = 0;
    return;
  }
  default:
    InterpWindowLen = 0;
    return;
  }
}

#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
void FunctionLoader::selectLoopLocals() {
  struct RankedLocal {
    uint32_t Depth = 0;
    uint32_t Accesses = 0;
    uint16_t Index = Module::NoLoopLocal;

    bool ranksBefore(const RankedLocal &Other) const {
      if (Depth != Other.Depth) {
        return Depth > Other.Depth;
      }
      if (Accesses != Other.Accesses) {
        return Accesses > Other.Accesses;
      }
      return Index < Other.Index;
    }
  };

  RankedLocal BestF64;
  std::array<RankedLocal, Module::NoLoopLocals.Int.size()> BestInt;
  std::array<RankedLocal, Module::FloatLoopLocalIndices{}.size()> BestF32;
  for (uint32_t I = 0; I < LoopLocalUses.size(); ++I) {
    const auto &Use = LoopLocalUses[I];
    uint32_t Depth = std::min(Use.ReadDepth, Use.WriteDepth);
    const auto Type = FuncCodeEntry.LocalTypes[I];
    if (Type == WASMType::I32 || Type == WASMType::I64) {
      Depth = std::min(Depth, Use.ReadBeforeWriteDepth);
      RankedLocal Candidate{Depth, Use.Accesses, static_cast<uint16_t>(I)};
      if (Depth >= MinIntLoopLocalDepth) {
        for (auto &Selected : BestInt) {
          if (Candidate.ranksBefore(Selected)) {
            std::swap(Candidate, Selected);
          }
        }
      }
      continue;
    }
    if (Depth == 0) {
      continue;
    }

    RankedLocal Candidate{Depth, Use.Accesses, static_cast<uint16_t>(I)};
    if (Type == WASMType::F64) {
      if (Candidate.ranksBefore(BestF64)) {
        BestF64 = Candidate;
      }
      continue;
    }

    for (RankedLocal &Selected : BestF32) {
      if (Candidate.ranksBefore(Selected)) {
        std::swap(Candidate, Selected);
      }
      if (Candidate.Depth == 0) {
        break;
      }
    }
  }

  auto Selected = Module::NoLoopLocals;
  for (size_t I = 0; I < BestInt.size(); ++I) {
    Selected.Int[I] = BestInt[I].Index;
  }
  if (BestF64.Depth != 0) {
    Selected.Float[0] = BestF64.Index;
  } else if (BestF32[0].Depth != 0) {
    for (size_t I = 0; I < Selected.Float.size(); ++I) {
      Selected.Float[I] = BestF32[I].Index;
    }
  } else if (BestInt[0].Depth == 0) {
    return;
  }
  Mod.setLoopLocals(FuncIdx - Mod.getNumImportFunctions(), Selected);
}
#endif

size_t FunctionLoader::load([[maybe_unused]] size_t InterpreterByteBudget) {
#if defined(__GNUC__) && !defined(ZEN_ENABLE_DEBUG_INTERP) &&                  \
    !defined(ZEN_ENABLE_SGX)
  constexpr size_t MaxPreparedBodySize = 256 * 1024;
  PrepareInterpreter =
      Mod.getRuntime()->getConfig().Mode == RunMode::InterpMode &&
      Mod.getControlledMode() != RunMode::InterpMode &&
      FuncCodeEntry.CodeSize <= MaxPreparedBodySize &&
      FuncCodeEntry.CodeSize <= InterpreterByteBudget;
#endif
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
  TrackLoopLocals =
      FuncCodeEntry.NumLocals != 0 &&
      Mod.getRuntime()->getConfig().Mode == RunMode::SinglepassMode;
  TrackIntLoopLocals = TrackLoopLocals && !Mod.checkUseSoftLinearMemoryCheck();
#endif
#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_ENABLE_MULTIPASS_JIT) && \
    defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
  const auto &Config = Mod.getRuntime()->getConfig();
  uint16_t KeyLocal = Module::NoLoopLocal;
  uint32_t KeyLoop = 0;
  // Recognize a comparison with an optional constant mask. Look ahead
  // only for placement, leaving decoding and validation to the loader.
  auto IsComparisonKey = [](auto P, auto Limit) {
    if (to_underlying(*P) == I32_CONST) {
      ++P;
      for (unsigned I = 0; I < 5 && P < Limit; ++I) {
        if (to_underlying(*P++) < 128) {
          if (Limit - P < 2 || to_underlying(*P++) != I32_AND)
            return false;
          return to_underlying(*P) == I32_EQ || to_underlying(*P) == I32_NE;
        }
      }
      return false;
    }
    return to_underlying(*P) == I32_EQ || to_underlying(*P) == I32_NE;
  };
  bool FindCursor = Config.Mode == RunMode::MultipassMode &&
                    Config.EnableMultipassLazy && FuncCodeEntry.NumLocals;
#endif
  const WASMType AddressType = Mod.isMemory64() ? WASMType::I64 : WASMType::I32;
  // Prepared memory opcodes assume memory32 stack slots and offsets.
  bool EligibleForPreparation = PrepareInterpreter && !Mod.isMemory64();
  bool SmallLoopCallFunc =
      EligibleForPreparation && FuncCodeEntry.CodeSize <= 64 &&
      std::memchr(Ptr, LOOP, FuncCodeEntry.CodeSize) != nullptr &&
      std::memchr(Ptr, CALL, FuncCodeEntry.CodeSize) != nullptr;
  PrepareInterpreter = SmallLoopCallFunc;
  uint32_t InterpreterLoops = 0;
  bool ShouldCommitPrepared = false;
  InterpWindowLen = 0;

  // Prove preservation of base and size, never the contents. This is an
  // all-instructions proof independent of the reachability heuristics.
  bool PreservesMemoryLayout = true;
  uint32_t SummaryFlags = FunctionSummary::FS_none;
  uint32_t SummaryLoopCount = 0;
  uint32_t SummaryLoopDepth = 0;
  uint32_t SummaryMaxLoopDepth = 0;
  uint32_t SummaryMemCounters[3] = {};
  uint32_t SummaryFloatOps = 0;
  uint32_t SummaryIntArith = 0;
  const Byte *SingleLoopStart = nullptr;

  pushBlock(LABEL_FUNCTION, ControlBlockType(&FuncTypeEntry), Ptr, 0);
#ifdef ZEN_ENABLE_DWASM
  uint32_t NumOpcodes = 0;
#endif
  while (Ptr < End) {
    const Byte *OpcodePtr = Ptr;
    const uint8_t Unreach = ControlBlocks.back().UnreachableState;
    const bool Reachable = (Unreach & 1u) == 0;
    const bool SummaryReachable = Unreach == 0;
    int64_t ImmVal = 0;
    uint8_t BranchTargetIsLoop = 0;
    uint8_t Opcode = to_underlying(readByte());
    switch (Opcode) {
    case UNREACHABLE:
      resetStack();
      setStackPolymorphic(true);
      break;
    case NOP:
      break;
    case IF:
      popValueType(WASMType::I32);
      [[fallthrough]];
    case BLOCK:
    case LOOP: {
      BlockTypeDesc Desc = readBlockType();
      ControlBlockType BlockType = Desc.FuncType
                                       ? ControlBlockType(Desc.FuncType)
                                       : ControlBlockType(Desc.ValType);
      if (Desc.FuncType != nullptr) {
        // Interpreter fusion assumes MVP single-byte blocktypes and zero-param
        // blocks; disable preparation for the entire function once an s33
        // blocktype is encountered.
        EligibleForPreparation = false;
        SmallLoopCallFunc = false;
        PrepareInterpreter = false;
        ShouldCommitPrepared = false;
        InterpreterPatches.clear();
        InterpWindowLen = 0;
        const uint32_t NumParamTypes = Desc.FuncType->NumParams;
        const WASMType *ParamTypes = Desc.FuncType->getParamTypes();
        for (int32_t I = static_cast<int32_t>(NumParamTypes) - 1; I >= 0; --I) {
          popValueType(ParamTypes[I]);
        }
      }
      auto BlockLabelTy = static_cast<LabelType>(LABEL_BLOCK + Opcode - BLOCK);
      pushBlock(BlockLabelTy, BlockType, Ptr,
                Unreach ? uint8_t(2u) : uint8_t(0));
      if (ZEN_UNLIKELY(Opcode == LOOP && SummaryReachable)) {
        SummaryFlags |= FunctionSummary::FS_has_loop;
        if (++SummaryLoopCount == 1) {
          SingleLoopStart = Ptr;
        }
        ++SummaryLoopDepth;
        if (SummaryLoopDepth > SummaryMaxLoopDepth) {
          SummaryMaxLoopDepth = SummaryLoopDepth;
        }
      }
      if (EligibleForPreparation && Opcode == LOOP) {
        ++InterpreterLoops;
        PrepareInterpreter = true;
        ShouldCommitPrepared = true;
      }
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
      if (BlockLabelTy == LABEL_LOOP && TrackLoopLocals) {
        ++LoopDepth;
      }
#endif

      pushBlockParamTypes();
      break;
    }
    case ELSE: {
      ControlBlock &Block = ControlBlocks.back();
      if (Block.LabelType != LABEL_IF || Block.ElsePtr != nullptr) {
        throw getError(ErrorCode::ElseMismatchIf);
      }
      checkBlockStack();
      Block.ElsePtr = Ptr - 1;
      resetStack();
      setStackPolymorphic(false);
      pushBlockParamTypes();
      break;
    }
    case BR: {
      const ControlBlock &Target = checkBranch();
      BranchTargetIsLoop = Target.LabelType == LABEL_LOOP ? 1 : 0;
      resetStack();
      setStackPolymorphic(true);
      break;
    }
    case BR_IF: {
      popValueType(WASMType::I32);
      const ControlBlock &Target = checkBranch();
      BranchTargetIsLoop = Target.LabelType == LABEL_LOOP ? 1 : 0;
      break;
    }
    case BR_TABLE: {
      uint32_t NumTargets = readU32();

      popValueType(WASMType::I32);

      // Verify all target labels exist and agree on branch arity/types before
      // checking the operand stack, so a wider later target reports
      // TypeMismatchBrTableTargets instead of stack underflow.
      uint32_t ExpectedNumTypes = 0;
      const WASMType *ExpectedTypes = nullptr;
      for (uint64_t I = 0; I <= static_cast<uint64_t>(NumTargets); ++I) {
        uint32_t Depth = readU32();
        if (ControlBlocks.size() <= Depth) {
          throw getError(ErrorCode::UnknownLabel);
        }
        const ControlBlock &TargetBlock =
            ControlBlocks[ControlBlocks.size() - Depth - 1];
        const LabelType TargetLabelType = TargetBlock.LabelType;
        const ControlBlockType &TargetBlockType = TargetBlock.BlockType;
        uint32_t ActualNumTypes = 0;
        const WASMType *ActualTypes = nullptr;
        std::tie(ActualNumTypes, ActualTypes) =
            TargetLabelType == LABEL_LOOP ? TargetBlockType.getParamTypes()
                                          : TargetBlockType.getReturnTypes();
        if (I == 0) {
          ExpectedNumTypes = ActualNumTypes;
          ExpectedTypes = ActualTypes;
        } else if ((ExpectedNumTypes != ActualNumTypes) ||
                   (ExpectedNumTypes != 0 &&
                    std::memcmp(ExpectedTypes, ActualTypes,
                                ExpectedNumTypes * sizeof(WASMType)) != 0)) {
          throw getError(ErrorCode::TypeMismatchBrTableTargets);
        }
      }

      const ControlBlock &CurBlock = ControlBlocks.back();
      if (CurBlock.UnreachableState & 1u) {
        for (int32_t I = static_cast<int32_t>(ExpectedNumTypes) - 1; I >= 0;
             --I) {
          popValueType(ExpectedTypes[I]);
        }
        for (uint32_t I = 0; I < ExpectedNumTypes; ++I) {
          pushValueType(ExpectedTypes[I]);
        }
      } else {
        uint32_t AvailStackSize = StackSize - CurBlock.InitStackSize;
        checkTargetBlockStack(ExpectedNumTypes, ExpectedTypes, AvailStackSize);
      }

      resetStack();
      setStackPolymorphic(true);
      break;
    }
    case END: {
      ControlBlock &Block = ControlBlocks.back();
      checkBlockStack();
#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
      if (Block.LabelType == LABEL_LOOP && TrackLoopLocals) {
        --LoopDepth;
      }
#endif

      // block in if satisfies param types == return types
      if (Block.LabelType == LABEL_IF && !Block.ElsePtr) {
        if (!Block.BlockType.isBalanced()) {
          throw getError(ErrorCode::TypeMismatchElseMissing);
        }
      }

      if (EligibleForPreparation && Block.LabelType == LABEL_LOOP) {
        if (--InterpreterLoops == 0 && !SmallLoopCallFunc) {
          PrepareInterpreter = false;
          InterpWindowLen = 0;
        }
      }
      if (Block.LabelType == LABEL_FUNCTION) {
        ZEN_ASSERT(ControlBlocks.size() == 1);
        popBlock();
        if (Ptr < End) {
          throw getError(ErrorCode::OpcodesRemainAfterEndOfFunction);
        }
      } else {
        const bool TrackLoopEnd =
            SummaryLoopDepth != 0 && (Block.UnreachableState & 2u) == 0;
        const LabelType EndedLabel = Block.LabelType;
        const uint8_t EndedRegionFlags = Block.LoopRegionFlags;
        const uint8_t EndedWordLoads = Block.LoopWordLoads;
        Block.EndPtr = Ptr - 1;
        popBlock();
        ZEN_ASSERT(!ControlBlocks.empty());
        if (ZEN_UNLIKELY(TrackLoopEnd)) {
          if (EndedLabel == LABEL_LOOP) {
            if (SummaryLoopDepth >= SummaryFPLoopDepth &&
                (EndedRegionFlags & LRF_FP) != 0 &&
                (EndedRegionFlags & LRF_CALL) == 0) {
              SummaryFlags |= FunctionSummary::FS_initial_greedy_fp;
            }
            if (SummaryLoopDepth == SummaryWordLoopDepth &&
                EndedWordLoads >= SummaryWordLoadThreshold &&
                (EndedRegionFlags & LRF_WORD_STORE) != 0 &&
                (EndedRegionFlags & (LRF_OTHER_MEM | LRF_CALL)) == 0) {
              SummaryFlags |= FunctionSummary::FS_initial_greedy_word;
            }
            --SummaryLoopDepth;
          }
          ControlBlock &Parent = ControlBlocks.back();
          Parent.LoopRegionFlags |= EndedRegionFlags;
          const uint32_t MergedLoads =
              uint32_t(Parent.LoopWordLoads) + EndedWordLoads;
          Parent.LoopWordLoads = MergedLoads >= SummaryWordLoadThreshold
                                     ? SummaryWordLoadThreshold
                                     : static_cast<uint8_t>(MergedLoads);
        }
        // Do not reset StackPolymorphic here. If the outer block is already
        // unreachable (e.g., after an unreachable instruction), it should
        // remain unreachable after an inner block ends. This matches the
        // WebAssembly spec's stack polymorphism behavior.
      }

      break;
    }
    case GET_LOCAL: {
      WASMType LocalType = readLocal(Opcode);
#if defined(ZEN_ENABLE_SINGLEPASS_JIT) && defined(ZEN_ENABLE_MULTIPASS_JIT) && \
    defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
      // For a loop-carried pointer p = load(p + offset), keep the cursor
      // across the back edge. Match only compact immediates and leave all
      // decoding, validation and memory checks to the usual handlers.
      if (FindCursor && SummaryLoopDepth && SummaryReachable &&
          LocalType == WASMType::I32 && Ptr == OpcodePtr + 2 &&
          to_underlying(OpcodePtr[1]) >= FuncTypeEntry.NumParams && Ptr < End) {
        const uint16_t Local =
            to_underlying(OpcodePtr[1]) - FuncTypeEntry.NumParams;
        if (End - Ptr >= 5 && to_underlying(Ptr[0]) == I32_LOAD &&
            to_underlying(Ptr[1]) < 128 && to_underlying(Ptr[2]) < 128 &&
            (to_underlying(Ptr[3]) == SET_LOCAL ||
             to_underlying(Ptr[3]) == TEE_LOCAL) &&
            to_underlying(Ptr[4]) == to_underlying(OpcodePtr[1])) {
          auto Selected = Module::NoLoopLocals;
          Selected.Int[1] = Local;
          if (KeyLoop == SummaryLoopCount && KeyLocal != Local)
            Selected.Int[0] = KeyLocal;
          Mod.setLoopLocals(FuncIdx - Mod.getNumImportFunctions(), Selected);
          FindCursor = false;
        } else if (!Mod.checkUseSoftLinearMemoryCheck() &&
                   IsComparisonKey(Ptr, End)) {
          // This is a placement hint only. All writes still update the home.
          KeyLocal = Local;
          KeyLoop = SummaryLoopCount;
        }
      }
#endif
      pushValueType(LocalType);
      break;
    }
    case SET_LOCAL: {
      WASMType LocalType = readLocal(Opcode);
      popValueType(LocalType);
      break;
    }
    case TEE_LOCAL: {
      WASMType LocalType = readLocal(Opcode);
      popValueType(LocalType);
      pushValueType(LocalType);
      break;
    }
    case GET_GLOBAL: {
      uint32_t GlobalIdx = readU32();
      if (!Mod.isValidGlobal(GlobalIdx)) {
        throw getError(ErrorCode::UnknownGlobal);
      }
      // WebAssembly mutable-globals spec: imported globals share the global
      // index space with module-defined globals. ModuleLoader gates
      // IMPORT_GLOBAL (requiring ZEN_ENABLE_SPEC_TEST and
      // Features.MutableGlobals for mutable imports), keeping dWasm strictly
      // isolated.
      WASMType GlobalType = Mod.getGlobalType(GlobalIdx);
      pushValueType(GlobalType);
      FuncCodeEntry.Stats |= Module::SF_global;
      break;
    }
    case SET_GLOBAL: {
      uint32_t GlobalIdx = readU32();
      if (!Mod.isValidGlobal(GlobalIdx)) {
        throw getError(ErrorCode::UnknownGlobal);
      }
      // WebAssembly mutable-globals spec: global.set is permitted on mutable
      // imported or module-defined globals and rejected with GlobalIsImmutable
      // otherwise; ModuleLoader gates mutable imports behind
      // Features.MutableGlobals.
      WASMType GlobalType;
      if (GlobalIdx < Mod.getNumImportGlobals()) {
        const ImportGlobalEntry *Global = Mod.getImportGlobal(GlobalIdx);
        if (!Global->Mutable) {
          throw getError(ErrorCode::GlobalIsImmutable);
        }
        GlobalType = Global->Type;
      } else {
        uint32_t InternalGlobalIdx = GlobalIdx - Mod.getNumImportGlobals();
        const auto &Global = Mod.getInternalGlobal(InternalGlobalIdx);
        if (!Global.Mutable) {
          throw getError(ErrorCode::GlobalIsImmutable);
        }
        GlobalType = Global.Type;
      }
      popValueType(GlobalType);
      FuncCodeEntry.Stats |= Module::SF_global;
      break;
    }
    case MEMORY_SIZE: {
      if (!hasMemory()) {
        throw getError(ErrorCode::UnknownMemory);
      }

      uint8_t MemIdx = to_underlying(readByte());
      if (MemIdx != 0x00) {
        throw getError(ErrorCode::ZeroFlagExpected);
      }

      pushValueType(AddressType);

      FuncCodeEntry.Stats |= Module::SF_memory;
      if (SummaryReachable) {
        SummaryFlags |= FunctionSummary::FS_has_memory_access;
      }

      break;
    }
    case MEMORY_GROW: {
      PreservesMemoryLayout = false;
      if (!hasMemory()) {
        throw getError(ErrorCode::UnknownMemory);
      }

      uint8_t MemIdx = to_underlying(readByte());
      if (MemIdx != 0x00) {
        throw getError(ErrorCode::ZeroFlagExpected);
      }

      popAndPushValueType(1, AddressType, AddressType);

      FuncCodeEntry.Stats |= Module::SF_memory;
      if (SummaryReachable) {
        SummaryFlags |= FunctionSummary::FS_has_memory_access |
                        FunctionSummary::FS_has_memory_grow;
      }

      break;
    }
    case I32_CONST: {
      uint32_t I32 = readI32();
      ImmVal = static_cast<int32_t>(I32);
      pushValueType(WASMType::I32);
      break;
    }
    case I64_CONST: {
      uint64_t I64 = readI64();
      ImmVal = static_cast<int64_t>(I64);
      pushValueType(WASMType::I64);
      break;
    }
    case F32_CONST: {
      [[maybe_unused]] float F32 = readF32();
      pushValueType(WASMType::F32);
      break;
    }
    case F64_CONST: {
      [[maybe_unused]] double F64 = readF64();
      pushValueType(WASMType::F64);
      break;
    }
    case I32_EQZ:
      popAndPushValueType(1, WASMType::I32, WASMType::I32);
      break;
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
      popAndPushValueType(2, WASMType::I32, WASMType::I32);
      break;
    case I64_EQZ:
      popAndPushValueType(1, WASMType::I64, WASMType::I32);
      break;
    case I64_EQ:
    case I64_NE:
    case I64_LT_S:
    case I64_GT_S:
    case I64_LT_U:
    case I64_GT_U:
    case I64_LE_S:
    case I64_LE_U:
    case I64_GE_S:
    case I64_GE_U:
      popAndPushValueType(2, WASMType::I64, WASMType::I32);
      break;
    case F32_EQ:
    case F32_NE:
    case F32_LT:
    case F32_GT:
    case F32_LE:
    case F32_GE:
      popAndPushValueType(2, WASMType::F32, WASMType::I32);
      SummaryFloatOps += SummaryReachable;
      break;
    case F64_EQ:
    case F64_NE:
    case F64_LT:
    case F64_GT:
    case F64_LE:
    case F64_GE:
      popAndPushValueType(2, WASMType::F64, WASMType::I32);
      SummaryFloatOps += SummaryReachable;
      break;
    case I32_CLZ:
    case I32_CTZ:
    case I32_POPCNT:
      popAndPushValueType(1, WASMType::I32, WASMType::I32);
      SummaryIntArith += SummaryReachable;
      break;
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
      popAndPushValueType(2, WASMType::I32, WASMType::I32);
      SummaryIntArith += SummaryReachable;
      break;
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
      popAndPushValueType(2, WASMType::I64, WASMType::I64);
      SummaryIntArith += SummaryReachable;
      break;
    case I64_CLZ:
    case I64_CTZ:
    case I64_POPCNT:
      popAndPushValueType(1, WASMType::I64, WASMType::I64);
      SummaryIntArith += SummaryReachable;
      break;
    case F32_ABS:
    case F32_NEG:
    case F32_CEIL:
    case F32_FLOOR:
    case F32_TRUNC:
    case F32_NEAREST:
    case F32_SQRT:
      popAndPushValueType(1, WASMType::F32, WASMType::F32);
      SummaryFloatOps += SummaryReachable;
      break;
    case F32_ADD:
    case F32_SUB:
    case F32_MUL:
    case F32_DIV:
      if (ZEN_UNLIKELY(SummaryLoopDepth >= SummaryFPLoopDepth &&
                       SummaryReachable)) {
        ControlBlocks.back().LoopRegionFlags |= LRF_FP;
      }
      [[fallthrough]];
    case F32_MIN:
    case F32_MAX:
    case F32_COPYSIGN:
      popAndPushValueType(2, WASMType::F32, WASMType::F32);
      SummaryFloatOps += SummaryReachable;
      break;
    case F64_ABS:
    case F64_NEG:
    case F64_CEIL:
    case F64_FLOOR:
    case F64_TRUNC:
    case F64_NEAREST:
    case F64_SQRT:
      popAndPushValueType(1, WASMType::F64, WASMType::F64);
      SummaryFloatOps += SummaryReachable;
      break;
    case F64_ADD:
    case F64_SUB:
    case F64_MUL:
    case F64_DIV:
      if (ZEN_UNLIKELY(SummaryLoopDepth >= SummaryFPLoopDepth &&
                       SummaryReachable)) {
        ControlBlocks.back().LoopRegionFlags |= LRF_FP;
      }
      [[fallthrough]];
    case F64_MIN:
    case F64_MAX:
    case F64_COPYSIGN:
      popAndPushValueType(2, WASMType::F64, WASMType::F64);
      SummaryFloatOps += SummaryReachable;
      break;
    case I32_WRAP_I64:
      popAndPushValueType(1, WASMType::I64, WASMType::I32);
      break;
    case I32_TRUNC_S_F32:
    case I32_TRUNC_U_F32:
      popAndPushValueType(1, WASMType::F32, WASMType::I32);
      break;
    case I32_TRUNC_S_F64:
    case I32_TRUNC_U_F64:
      popAndPushValueType(1, WASMType::F64, WASMType::I32);
      break;
    case I64_EXTEND_S_I32:
    case I64_EXTEND_U_I32:
      popAndPushValueType(1, WASMType::I32, WASMType::I64);
      break;
    case I64_TRUNC_S_F32:
    case I64_TRUNC_U_F32:
      popAndPushValueType(1, WASMType::F32, WASMType::I64);
      break;
    case I64_TRUNC_S_F64:
    case I64_TRUNC_U_F64:
      popAndPushValueType(1, WASMType::F64, WASMType::I64);
      break;
    case F32_CONVERT_S_I32:
    case F32_CONVERT_U_I32:
      popAndPushValueType(1, WASMType::I32, WASMType::F32);
      break;
    case F32_CONVERT_S_I64:
    case F32_CONVERT_U_I64:
      popAndPushValueType(1, WASMType::I64, WASMType::F32);
      break;
    case F32_DEMOTE_F64:
      popAndPushValueType(1, WASMType::F64, WASMType::F32);
      break;
    case F64_CONVERT_S_I32:
    case F64_CONVERT_U_I32:
      popAndPushValueType(1, WASMType::I32, WASMType::F64);
      break;
    case F64_CONVERT_S_I64:
    case F64_CONVERT_U_I64:
      popAndPushValueType(1, WASMType::I64, WASMType::F64);
      break;
    case F64_PROMOTE_F32:
      popAndPushValueType(1, WASMType::F32, WASMType::F64);
      break;
    case I32_REINTERPRET_F32:
      popAndPushValueType(1, WASMType::F32, WASMType::I32);
      break;
    case I64_REINTERPRET_F64:
      popAndPushValueType(1, WASMType::F64, WASMType::I64);
      break;
    case F32_REINTERPRET_I32:
      popAndPushValueType(1, WASMType::I32, WASMType::F32);
      break;
    case F64_REINTERPRET_I64:
      popAndPushValueType(1, WASMType::I64, WASMType::F64);
      break;
    case I32_EXTEND8_S:
    case I32_EXTEND16_S:
      popAndPushValueType(1, WASMType::I32, WASMType::I32);
      break;
    case I64_EXTEND8_S:
    case I64_EXTEND16_S:
    case I64_EXTEND32_S:
      popAndPushValueType(1, WASMType::I64, WASMType::I64);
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
    case I64_STORE32: {
      if (!hasMemory()) {
        throw getError(ErrorCode::UnknownMemory);
      }

      uint32_t Align = readU32();
      // Reject indexed memory64 before consuming an index or masking bit 6.
      if (Mod.isMemory64() && (Align & 0x40)) {
        throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                       "indexed memory64 access");
      }
      if (Mod.isMemory64()) {
        readU64();
      } else {
        readU32();
      }
      if (!checkMemoryAlign(Opcode, Align)) {
        throw getError(ErrorCode::AlignMustLargerThanNatural);
      }

      switch (Opcode) {
      case I32_LOAD:
      case I32_LOAD8_S:
      case I32_LOAD8_U:
      case I32_LOAD16_S:
      case I32_LOAD16_U:
        popAndPushValueType(1, AddressType, WASMType::I32);
        break;
      case I64_LOAD:
      case I64_LOAD8_S:
      case I64_LOAD8_U:
      case I64_LOAD16_S:
      case I64_LOAD16_U:
      case I64_LOAD32_S:
      case I64_LOAD32_U:
        popAndPushValueType(1, AddressType, WASMType::I64);
        break;
      case F32_LOAD:
        popAndPushValueType(1, AddressType, WASMType::F32);
        break;
      case F64_LOAD:
        popAndPushValueType(1, AddressType, WASMType::F64);
        break;
      case I32_STORE:
      case I32_STORE8:
      case I32_STORE16:
        popValueType(WASMType::I32);
        popValueType(AddressType);
        break;
      case I64_STORE:
      case I64_STORE8:
      case I64_STORE16:
      case I64_STORE32:
        popValueType(WASMType::I64);
        popValueType(AddressType);
        break;
      case F32_STORE:
        popValueType(WASMType::F32);
        popValueType(AddressType);
        break;
      case F64_STORE:
        popValueType(WASMType::F64);
        popValueType(AddressType);
        break;
      }
      FuncCodeEntry.Stats |= Module::SF_memory;
      const uint8_t MemKind = MemOpKindTable[Opcode - I32_LOAD];
      SummaryMemCounters[MemKind] += SummaryReachable;
      if (ZEN_UNLIKELY(SummaryLoopDepth >= SummaryWordLoopDepth &&
                       SummaryReachable)) {
        if (MemKind == 0) {
          if (ControlBlocks.back().LoopWordLoads < SummaryWordLoadThreshold) {
            ++ControlBlocks.back().LoopWordLoads;
          }
        } else if (MemKind == 1) {
          ControlBlocks.back().LoopRegionFlags |= LRF_WORD_STORE;
        } else {
          ControlBlocks.back().LoopRegionFlags |= LRF_OTHER_MEM;
        }
      }
      break;
    }
#ifdef ZEN_ENABLE_WASM_SIMD
    case SIMD_PREFIX: {
      if (!Mod.getFeatures().SIMD || Mod.isMemory64())
        throw getError(ErrorCode::UnsupportedOpcode);
      auto *Ip = reinterpret_cast<const uint8_t *>(Ptr);
      auto Inst = simd::decode(Ip, reinterpret_cast<const uint8_t *>(End));
      Ptr = reinterpret_cast<const Byte *>(Ip);
      if (Inst.Width) {
        if (!hasMemory())
          throw getError(ErrorCode::UnknownMemory);
        FuncCodeEntry.Stats |= Module::SF_memory;
      }
      for (int I = 2; I >= 0; --I) {
        if (Inst.Args[I] != WASMType::VOID)
          popValueType(Inst.Args[I]);
      }
      if (Inst.Result != WASMType::VOID)
        pushValueType(Inst.Result);
      break;
    }
#endif
    case DROP: {
      WASMType Type = popValueType(WASMType::ANY);
      if (Type == WASMType::I64 || Type == WASMType::F64) {
        Byte *OpcodePtr = const_cast<Byte *>(Ptr - 1);
        *OpcodePtr = Byte(DROP_64);
      }
#ifdef ZEN_ENABLE_WASM_SIMD
      if (Type == WASMType::V128) {
        *const_cast<Byte *>(Ptr - 1) = Byte(DROP_128);
      }
#endif
      break;
    }
    case REF_NULL:
      Mod.requireReferenceTypes();
      pushValueType(readRefType());
      break;
    case REF_IS_NULL: {
      Mod.requireReferenceTypes();
      auto Type = popValueType(WASMType::ANY);
      if (Type != WASMType::ANY && !isReferenceType(Type))
        throw getError(ErrorCode::TypeMismatch);
      pushValueType(WASMType::I32);
      break;
    }
    case REF_FUNC: {
      Mod.requireReferenceTypes();
      uint32_t Index = readU32();
      if (Index >= Mod.DeclaredFunctions.size() ||
          !Mod.DeclaredFunctions[Index])
        throw getError(ErrorCode::UnknownFunction);
      pushValueType(WASMType::FUNCREF);
      FunctionRefs.push_back({ValueTypes.size(), Mod.getFunctionType(Index)});
      break;
    }
    case TABLE_GET:
    case TABLE_SET: {
      Mod.requireReferenceTypes();
      auto Type = Mod.getTableType(readU32());
      if (Opcode == TABLE_SET)
        popValueType(Type);
      popValueType(WASMType::I32);
      if (Opcode == TABLE_GET)
        pushValueType(Type);
      FuncCodeEntry.Stats |= Module::SF_table;
      break;
    }
    case SELECT: {
      popValueType(WASMType::I32);

      WASMType Type1 = popValueType(WASMType::ANY);
      WASMType Type2 = popValueType(WASMType::ANY);

      if (Type1 != Type2 && Type1 != WASMType::ANY && Type2 != WASMType::ANY) {
        throw getError(ErrorCode::TypeMismatchSelectStackEmpty);
      }

      WASMType Type = Type1 != WASMType::ANY ? Type1 : Type2;
      if (isReferenceType(Type))
        throw getError(ErrorCode::TypeMismatch);
      if (Type == WASMType::I64 || Type == WASMType::F64) {
        Byte *OpcodePtr = const_cast<Byte *>(Ptr - 1);
        *OpcodePtr = Byte(SELECT_64);
      }
#ifdef ZEN_ENABLE_WASM_SIMD
      if (Type == WASMType::V128) {
        *const_cast<Byte *>(Ptr - 1) = Byte(SELECT_128);
      }
#endif
      pushValueType(Type);

      break;
    }
    case SELECT_T: {
      InterpWindowLen = 0;
      if (!Mod.getFeatures().TypedSelect) {
        throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                       getOpcodeHexString(Opcode));
      }
      uint32_t NumTypes = readU32();
      if (NumTypes != 1) {
        throw getErrorWithExtraMessage(
            ErrorCode::TooManyReturns,
            "select instruction result arity must be 1");
      }
      WASMType ValType = readValType();
      popValueType(WASMType::I32);
      popValueType(ValType);
      popValueType(ValType);
      pushValueType(ValType);
      break;
    }
    case RETURN: {
      int32_t NumReturns = static_cast<int32_t>(FuncTypeEntry.NumReturns);
      for (int32_t I = NumReturns - 1; I >= 0; --I) {
        popValueType(FuncTypeEntry.getReturnTypes()[I]);
      }
      resetStack();
      setStackPolymorphic(true);
      break;
    }
    case CALL: {
      uint32_t CalleeIdx = readU32();
      if (!Mod.isValidFunc(CalleeIdx)) {
        throw getErrorWithExtraMessage(ErrorCode::UnknownFunction,
                                       '#' + std::to_string(CalleeIdx));
      }
      if (PrepareInterpreter && CalleeIdx == FuncIdx) {
        ShouldCommitPrepared = true;
      }
      const TypeEntry *CalleeFuncType = Mod.getFunctionType(CalleeIdx);
      int32_t NumParams = static_cast<int32_t>(CalleeFuncType->NumParams);
      for (int32_t I = NumParams; I > 0; --I) {
        const WASMType *ParamTypes = CalleeFuncType->getParamTypes();
        popValueType(ParamTypes[I - 1]);
      }
      for (uint32_t I = 0; I < CalleeFuncType->NumReturns; ++I) {
        pushValueType(CalleeFuncType->getReturnTypes()[I]);
      }
      // Only earlier internal functions have finalized summaries. Imports,
      // recursion and forward references remain unknown.
      if (PreservesMemoryLayout &&
          (CalleeIdx < Mod.getNumImportFunctions() || CalleeIdx >= FuncIdx ||
           !Mod.getCodeEntry(CalleeIdx)->Summary.preservesMemoryLayout()))
        PreservesMemoryLayout = false;
      if (SummaryReachable) {
        if (ZEN_UNLIKELY(CalleeIdx == Mod.getGasFuncIdx())) {
          SummaryFlags |= FunctionSummary::FS_has_gas_charge;
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
        } else if (ZEN_UNLIKELY(Mod.hasCheckedArithmeticImports() &&
                                isCheckedArithmeticFunc(Mod, CalleeIdx))) {
          SummaryFlags |= FunctionSummary::FS_has_checked_arithmetic;
#endif
        } else {
          SummaryFlags |= FunctionSummary::FS_has_call;
          if (ZEN_UNLIKELY(SummaryLoopDepth != 0)) {
            ControlBlocks.back().LoopRegionFlags |= LRF_CALL;
          }
        }
      }
      break;
    }
    case CALL_REF:
    case CALL_INDIRECT: {
      if (Opcode == CALL_REF)
        Mod.requireReferenceTypes();
      PreservesMemoryLayout = false;
      uint32_t TypeIdx = readU32();
      if (!Mod.isValidType(TypeIdx)) {
        throw getError(ErrorCode::UnknownTypeIdx);
      }

      TypeEntry *CalleeFuncType = Mod.getDeclaredType(TypeIdx);
      if (Opcode == CALL_REF) {
        TypeEntry *Signature = nullptr;
        if (!FunctionRefs.empty() &&
            FunctionRefs.back().Depth == ValueTypes.size())
          Signature = FunctionRefs.back().Signature;
        if (popValueType(WASMType::FUNCREF) != WASMType::ANY &&
            (!Signature || !TypeEntry::isEqual(Signature, CalleeFuncType)))
          throw getError(ErrorCode::TypeMismatch);
      } else {
        uint32_t TableIdx = 0;
        if (Mod.getFeatures().ReferenceTypes) {
          const auto *StartIndex = Ptr;
          TableIdx = readU32();
          if (TableIdx || Ptr != StartIndex + 1)
            Mod.requireReferenceTypes();
        } else if (readByte() != Byte(0)) {
          throw getError(ErrorCode::ZeroFlagExpected);
        }
        if (Mod.getTableType(TableIdx) != WASMType::FUNCREF)
          throw getError(ErrorCode::TypeMismatch);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_table;
      }

      int32_t NumParams = static_cast<int32_t>(CalleeFuncType->NumParams);
      for (int32_t I = NumParams; I > 0; --I) {
        const WASMType *ParamTypes = CalleeFuncType->getParamTypes();
        popValueType(ParamTypes[I - 1]);
      }

      for (uint32_t I = 0; I < CalleeFuncType->NumReturns; ++I) {
        pushValueType(CalleeFuncType->getReturnTypes()[I]);
      }
      if (SummaryReachable) {
        SummaryFlags |= FunctionSummary::FS_has_indirect_call;
        if (ZEN_UNLIKELY(SummaryLoopDepth != 0)) {
          ControlBlocks.back().LoopRegionFlags |= LRF_CALL;
        }
      }
      break;
    }
    case PREFIX_FC: {
      InterpWindowLen = 0;
      uint32_t SubOp = readU32();
      const auto &Features = Mod.getFeatures();
      switch (static_cast<WasmFCOpcode>(SubOp)) {
      case WasmFCOpcode::I32_TRUNC_SAT_F32_S:
      case WasmFCOpcode::I32_TRUNC_SAT_F32_U:
        if (!Features.NonTrappingFloatToInt) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:" + std::to_string(SubOp));
        }
        popAndPushValueType(1, WASMType::F32, WASMType::I32);
        SummaryFloatOps += SummaryReachable;
        break;
      case WasmFCOpcode::I32_TRUNC_SAT_F64_S:
      case WasmFCOpcode::I32_TRUNC_SAT_F64_U:
        if (!Features.NonTrappingFloatToInt) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:" + std::to_string(SubOp));
        }
        popAndPushValueType(1, WASMType::F64, WASMType::I32);
        SummaryFloatOps += SummaryReachable;
        break;
      case WasmFCOpcode::I64_TRUNC_SAT_F32_S:
      case WasmFCOpcode::I64_TRUNC_SAT_F32_U:
        if (!Features.NonTrappingFloatToInt) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:" + std::to_string(SubOp));
        }
        popAndPushValueType(1, WASMType::F32, WASMType::I64);
        SummaryFloatOps += SummaryReachable;
        break;
      case WasmFCOpcode::I64_TRUNC_SAT_F64_S:
      case WasmFCOpcode::I64_TRUNC_SAT_F64_U:
        if (!Features.NonTrappingFloatToInt) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:" + std::to_string(SubOp));
        }
        popAndPushValueType(1, WASMType::F64, WASMType::I64);
        SummaryFloatOps += SummaryReachable;
        break;
      case WasmFCOpcode::MEMORY_INIT: {
        if (!Features.BulkMemory || Mod.isMemory64()) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:memory.init");
        }
        if (!Mod.hasDataCount()) {
          throw getError(ErrorCode::DataCountRequired);
        }
        uint32_t DataIdx = readU32();
        if (DataIdx >= Mod.getDataCount()) {
          throw getError(ErrorCode::UnknownDataSegment);
        }
        uint8_t MemIdx = to_underlying(readByte());
        if (MemIdx != 0x00) {
          throw getError(ErrorCode::ZeroFlagExpected);
        }
        if (!hasMemory()) {
          throw getError(ErrorCode::UnknownMemory);
        }
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_memory;
        SummaryMemCounters[2] += SummaryReachable;
        if (SummaryReachable) {
          SummaryFlags |= FunctionSummary::FS_has_memory_access;
          ControlBlocks.back().LoopRegionFlags |= LRF_OTHER_MEM;
        }
        break;
      }
      case WasmFCOpcode::DATA_DROP: {
        if (!Features.BulkMemory) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:data.drop");
        }
        if (!Mod.hasDataCount()) {
          throw getError(ErrorCode::DataCountRequired);
        }
        uint32_t DataIdx = readU32();
        if (DataIdx >= Mod.getDataCount()) {
          throw getError(ErrorCode::UnknownDataSegment);
        }
        FuncCodeEntry.Stats |= Module::SF_memory;
        break;
      }
      case WasmFCOpcode::MEMORY_COPY: {
        if (!Features.BulkMemory || Mod.isMemory64()) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:memory.copy");
        }
        uint8_t DstMem = to_underlying(readByte());
        uint8_t SrcMem = to_underlying(readByte());
        if (DstMem != 0x00 || SrcMem != 0x00) {
          throw getError(ErrorCode::ZeroFlagExpected);
        }
        if (!hasMemory()) {
          throw getError(ErrorCode::UnknownMemory);
        }
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_memory;
        SummaryMemCounters[2] += SummaryReachable;
        if (SummaryReachable) {
          SummaryFlags |= FunctionSummary::FS_has_memory_access;
          ControlBlocks.back().LoopRegionFlags |= LRF_OTHER_MEM;
        }
        break;
      }
      case WasmFCOpcode::MEMORY_FILL: {
        if (!Features.BulkMemory || Mod.isMemory64()) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:memory.fill");
        }
        uint8_t MemIdx = to_underlying(readByte());
        if (MemIdx != 0x00) {
          throw getError(ErrorCode::ZeroFlagExpected);
        }
        if (!hasMemory()) {
          throw getError(ErrorCode::UnknownMemory);
        }
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_memory;
        SummaryMemCounters[2] += SummaryReachable;
        if (SummaryReachable) {
          SummaryFlags |= FunctionSummary::FS_has_memory_access;
          ControlBlocks.back().LoopRegionFlags |= LRF_OTHER_MEM;
        }
        break;
      }
      case WasmFCOpcode::TABLE_SIZE:
      case WasmFCOpcode::TABLE_GROW:
      case WasmFCOpcode::TABLE_FILL: {
        Mod.requireReferenceTypes();
        auto Type = Mod.getTableType(readU32());
        auto Op = static_cast<WasmFCOpcode>(SubOp);
        if (Op != WasmFCOpcode::TABLE_SIZE) {
          popValueType(WASMType::I32);
          popValueType(Type);
        }
        if (Op == WasmFCOpcode::TABLE_FILL)
          popValueType(WASMType::I32);
        else
          pushValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_table;
        break;
      }
      case WasmFCOpcode::TABLE_INIT: {
        if (!Features.BulkMemory) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:table.init");
        }
        uint32_t ElemIdx = readU32();
        uint32_t TableIdx = readU32();
        if (ElemIdx >= Mod.getNumElementSegments()) {
          throw getError(ErrorCode::UnknownElemSegment);
        }
        if (Mod.getTableType(TableIdx) !=
            Mod.getElemEntry(ElemIdx)->ElementType)
          throw getError(ErrorCode::TypeMismatch);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_table;
        break;
      }
      case WasmFCOpcode::ELEM_DROP: {
        if (!Features.BulkMemory) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:elem.drop");
        }
        uint32_t ElemIdx = readU32();
        if (ElemIdx >= Mod.getNumElementSegments()) {
          throw getError(ErrorCode::UnknownElemSegment);
        }
        FuncCodeEntry.Stats |= Module::SF_table;
        break;
      }
      case WasmFCOpcode::TABLE_COPY: {
        if (!Features.BulkMemory) {
          throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                         "0xfc:table.copy");
        }
        uint32_t DstTable = readU32();
        uint32_t SrcTable = readU32();
        if (Mod.getTableType(DstTable) != Mod.getTableType(SrcTable))
          throw getError(ErrorCode::TypeMismatch);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        popValueType(WASMType::I32);
        FuncCodeEntry.Stats |= Module::SF_table;
        break;
      }
      default:
        throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                       "0xfc:" + std::to_string(SubOp));
      }
      break;
    }
    default:
      throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                     getOpcodeHexString(Opcode));
    }

    if (PrepareInterpreter) {
      if (Reachable && isInterpFusionOpcode(Opcode)) {
        recordInterpreterInstruction(
            OpcodePtr, Ptr, Opcode, ImmVal, BranchTargetIsLoop,
            static_cast<uint32_t>(InterpreterPatches.size()));
      } else {
        InterpWindowLen = 0;
      }
    }

#ifdef ZEN_ENABLE_DWASM
    size_t CurBlockDepth = ControlBlocks.size();
    // check children blocks number
    if (Opcode >= BLOCK && Opcode <= IF) {
      ZEN_ASSERT(CurBlockDepth >= 2); // 1 for function body, 1 for the block
      ControlBlock &PreBlock = ControlBlocks[CurBlockDepth - 2];
      if (++PreBlock.NumChildBlocks > PresetMaxNumSameLevelBlocks) {
        throw getError(ErrorCode::DWasmBlockTooLarge);
      }
    }
    // check block nested depth
    if (CurBlockDepth > 1 + PresetMaxBlockDepth) {
      throw getError(ErrorCode::DWasmBlockNestedTooDeep);
    }
    // check func body children number
    if (++NumOpcodes > PresetMaxNumOpcodesOfFunction) {
      throw getError(ErrorCode::DWasmFuncBodyTooLarge);
    }
#endif
  }

#if defined(ZEN_ENABLE_DWASM) && defined(ZEN_ENABLE_JIT)
  FuncCodeEntry.JITStackCost += MaxStackSize * 8;
#endif

  if (ControlBlocks.size() > 0) {
    throw getError(ErrorCode::BlockStackNotEmptyAtEndOfFunction);
  }

  if (Ptr != End) {
    throw getError(ErrorCode::UnexpectedEnd);
  }

#if defined(ZEN_ENABLE_SINGLEPASS_JIT)
  selectLoopLocals();
#endif

  if ((SummaryMemCounters[0] | SummaryMemCounters[1] | SummaryMemCounters[2]) !=
      0) {
    SummaryFlags |= FunctionSummary::FS_has_memory_access;
  }
  const uint32_t NumWasmVars =
      FuncTypeEntry.NumParams + FuncCodeEntry.NumLocals;
  if (ZEN_UNLIKELY(SummaryLoopCount == 1 && SingleLoopStart != nullptr &&
                   (SummaryFlags & (FunctionSummary::FS_has_call |
                                    FunctionSummary::FS_has_indirect_call)) ==
                       0 &&
                   NumWasmVars >= SummaryMinLoopCarriedLocals &&
                   NumWasmVars < SummaryMaxLoopCarriedVars)) {
    if (checkSingleLoopCarriedCandidate(SingleLoopStart)) {
      SummaryFlags |= FunctionSummary::FS_initial_greedy_loop_carried;
    }
  }

  FunctionSummary &Summary = FuncCodeEntry.Summary;
  if (PreservesMemoryLayout)
    SummaryFlags |= FunctionSummary::FS_preserves_memory_layout;
  Summary.FlagBits = SummaryFlags;
  Summary.LoopCount = saturateU16(SummaryLoopCount);
  Summary.MaxLoopDepth = saturateU16(SummaryMaxLoopDepth);
  Summary.WordLoadCount = saturateU16(SummaryMemCounters[0]);
  Summary.WordStoreCount = saturateU16(SummaryMemCounters[1]);
  Summary.OtherMemoryCount = saturateU16(SummaryMemCounters[2]);
  Summary.FloatOpCount = saturateU16(SummaryFloatOps);
  Summary.IntArithCount = saturateU16(SummaryIntArith);
  Summary.Reserved = 0;

  FuncCodeEntry.MaxStackSize = MaxStackSize;
  FuncCodeEntry.MaxBlockDepth = MaxBlockDepth;
  if (ShouldCommitPrepared && !InterpreterPatches.empty()) {
    // Keep the validated body available to the JIT and share the prepared
    // copy read-only across interpreter instances.
    uint8_t *Body =
        Mod.copyInterpreterBody(FuncIdx - Mod.getNumImportFunctions());
    for (const auto &Patch : InterpreterPatches) {
      ZEN_ASSERT(Patch.Offset + Patch.Length <= FuncCodeEntry.CodeSize);
      uint8_t *Dst = Body + Patch.Offset;
      for (uint8_t I = 0; I < Patch.Length; ++I) {
        Dst[I] = Patch.Data[I];
      }
    }
    return FuncCodeEntry.CodeSize;
  }
  return 0;
}

} // namespace zen::action
