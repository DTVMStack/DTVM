// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/module_loader.h"
#include "action/function_loader.h"
#include "runtime/symbol_wrapper.h"
#include "utils/unicode.h"
#include "utils/wasm.h"

#include <algorithm>
#include <array>

#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
#include "action/hook.h"
#endif

namespace zen::action {

using namespace common;
using namespace runtime;
using namespace utils;

void HostModuleLoader::load() {
  ZEN_ASSERT(Mod.MainModDesc);
  const auto *MainModDesc = Mod.MainModDesc;
  uint32_t NumHostFunctions = 0;
  const NativeFuncDesc *HostFuntionList;

  // Judge if the host module is registered by C API
  if (MainModDesc->Functions) {
    HostFuntionList = MainModDesc->Functions;
    NumHostFunctions = MainModDesc->NumFunctions;
  } else {
    HostFuntionList = MainModDesc->_load_func(
        reinterpret_cast<VNMIEnv *>(&Mod._vnmi_env), NumHostFunctions);
  }

  if (!HostFuntionList) {
    throw getError(ErrorCode::HostFunctionArrayLoadFailed);
  }

  Mod.addFunctions(Mod.MainModDesc, HostFuntionList, NumHostFunctions);
}

void ModuleLoader::load() {
  if (!Start) {
    throw getError(ErrorCode::UnexpectedEnd);
  }

  // Set `End` if the module size is valid, otherwise throw error
  if (addOverflow(Start, ModuleSize, End)) {
    throw getError(ErrorCode::ModuleSizeTooLarge);
  }

  loadModuleHeader();

  loadModuleBody();

  linkHostImports();
  for (auto [Slot, Index] : ElementGlobals) {
    *Slot = static_cast<uint32_t>(
                Mod.ImportGlobalTable[Index].Host->Value.Value.I32) -
            1;
  }
}

WASMSymbol ModuleLoader::readName() {
  uint32_t NameLen = readU32();
  Bytes NameBytes = readBytes(NameLen);
  if (NameLen > common::PresetMaxNameLength) {
    throw getError(ErrorCode::TooLongName);
  }
  const auto *StringPtr = reinterpret_cast<const uint8_t *>(NameBytes.data());
  if (!validateUTF8String(StringPtr, NameBytes.length())) {
    throw getError(ErrorCode::InvalidUTF8Encoding);
  }
  const char *Name = reinterpret_cast<const char *>(NameBytes.data());
  WASMSymbol NameSymbol = Mod.newSymbol(Name, NameLen);
  if (NameSymbol == WASM_SYMBOL_NULL) {
    throw getError(ErrorCode::SymbolAllocFailed);
  }
  return NameSymbol;
}

ModuleLoader::Limits ModuleLoader::readLimits() {
  Byte Flag = readByte();
  if (Flag > Byte(0x01)) {
    throw getError(ErrorCode::InvalidLimitsFlag);
  }

  uint32_t Min = readU32();
  common::Optional<uint32_t> Max;
  // If has maximum, read and check it
  if (Flag == Byte(0x01)) {
    Max = readU32();
    if (Min > Max.value()) {
      throw getError(ErrorCode::SizeMinimumGreaterThenMaximum);
    }
  }
  return {Min, Max};
}

ModuleLoader::TableType ModuleLoader::readTableType() {
  WASMType RefType = readRefType();
  const auto &[MinTableSize, OptMaxTableSize] = readLimits();
  uint32_t MaxTableSize = OptMaxTableSize.value_or(PresetMaxTableSize);
  if (MinTableSize > PresetMaxTableSize || MaxTableSize > PresetMaxTableSize) {
    throw getError(ErrorCode::TableSizeTooLarge);
  }
  return {MinTableSize, OptMaxTableSize.value_or(UINT32_MAX), RefType};
}

ModuleLoader::MemoryType ModuleLoader::readMemoryType(bool Defined) {
  if (Defined && Ptr < End && (*Ptr == Byte(4) || *Ptr == Byte(5))) {
    if (!Mod.getFeatures().Memory64) {
      throw getError(ErrorCode::InvalidLimitsFlag);
    }
    if (Mod.getRuntime()->getConfig().Mode != RunMode::InterpMode) {
      throw getErrorWithExtraMessage(ErrorCode::InvalidLimitsFlag,
                                     "memory64 requires interpreter mode");
    }
    // The index type is module-wide until memories carry individual types.
    if (Mod.getNumTotalMemories() != 1) {
      throw getError(ErrorCode::TooManyMemories);
    }
    const bool HasMax = readByte() == Byte(5);
    const uint64_t Min = readU64();
    const uint64_t Max = HasMax ? readU64() : PresetMaxMemoryPages;
    if (Min > PresetMaxMemoryPages || Max > PresetMaxMemoryPages) {
      throw getError(ErrorCode::MemorySizeTooLarge);
    }
    if (Min > Max) {
      throw getError(ErrorCode::SizeMinimumGreaterThenMaximum);
    }
    Mod.Memory64 = true;
    return {static_cast<uint32_t>(Min), static_cast<uint32_t>(Max)};
  }

  const auto &[MinMemPages, OptMaxMemPages] = readLimits();
  uint32_t MaxMemPages = OptMaxMemPages.value_or(PresetMaxMemoryPages);
  if (MinMemPages > PresetMaxMemoryPages ||
      MaxMemPages > PresetMaxMemoryPages) {
    throw getError(ErrorCode::MemorySizeTooLarge);
  }
  return {MinMemPages, OptMaxMemPages.value_or(UINT32_MAX)};
}

ModuleLoader::GlobalType ModuleLoader::readGlobalType() {
  WASMType Type = readValType();
  Byte MutableFlag = readByte();
  if (MutableFlag > Byte(0x01)) {
    throw getError(ErrorCode::InvalidMutability);
  }
  return {Type, MutableFlag == Byte(0x01)};
}

static uint8_t getConstOpcodeForType(WASMType Type) {
  switch (Type) {
#ifdef ZEN_ENABLE_WASM_SIMD
  case WASMType::V128:
    return SIMD_PREFIX;
#endif
  case WASMType::I32:
    return I32_CONST;
  case WASMType::I64:
    return I64_CONST;
  case WASMType::F32:
    return F32_CONST;
  case WASMType::F64:
    return F64_CONST;
  default:
    ZEN_UNREACHABLE();
  }
}

std::pair<uint8_t, runtime::InitExpr>
ModuleLoader::readConstExpr(WASMType Type) {
#ifdef ZEN_ENABLE_WASM_SIMD
  auto ReadVector = [&]() {
    if (!Mod.getFeatures().SIMD || readU32() != 12)
      throw getError(ErrorCode::ConstExprRequired);
    InitExpr Value{};
    std::memcpy(&Value.Vec, readBytes(16).data(), 16);
    return Value;
  };
#endif
  if (isReferenceType(Type) || !Mod.getFeatures().ExtendedConst) {
    uint8_t Opcode = to_underlying(readByte());
    WASMType ActualType;
    InitExpr ConstExpr{};
    switch (Opcode) {
#ifdef ZEN_ENABLE_WASM_SIMD
    case SIMD_PREFIX:
      ActualType = WASMType::V128;
      ConstExpr = ReadVector();
      break;
#endif
    case REF_NULL:
      Mod.requireReferenceTypes();
      ActualType = readRefType();
      ConstExpr.I32 = 0;
      break;
    case REF_FUNC: {
      Mod.requireReferenceTypes();
      ActualType = WASMType::FUNCREF;
      uint32_t Index = readU32();
      declareFunction(Index);
      ConstExpr.I32 = Index + 1;
      break;
    }
    case I32_CONST:
      ActualType = WASMType::I32;
      ConstExpr.I32 = readI32();
      break;
    case I64_CONST:
      ActualType = WASMType::I64;
      ConstExpr.I64 = readI64();
      break;
    case F32_CONST:
      ActualType = WASMType::F32;
      ConstExpr.F32 = readF32();
      break;
    case F64_CONST:
      ActualType = WASMType::F64;
      ConstExpr.F64 = readF64();
      break;
    case GET_GLOBAL: {
      uint32_t GlobalIdx = readU32();
      if (!Mod.isValidImportGlobal(GlobalIdx)) {
        throw getError(ErrorCode::UnknownGlobal);
      }
      const ImportGlobalEntry &Global = Mod.ImportGlobalTable[GlobalIdx];
      // Ensure the global is immutable
      if (Global.Mutable) {
        throw getError(ErrorCode::ConstExprRequired);
      }
      ActualType = Global.Type;
      ConstExpr.GlobalIdx = GlobalIdx;
      break;
    }
    default:
      // TODO: Use more specific error code
      throw getError(ErrorCode::TypeMismatchOrConstExprRequired);
    }

    if (ActualType != Type) {
      throw getError(ErrorCode::TypeMismatch);
    }

    // TODO: Use more specific error code
    if (to_underlying(readByte()) != END) {
      throw getError(ErrorCode::TypeMismatchOrConstExprRequired);
    }

    return {Opcode, ConstExpr};
  }

  // Wasm 3.0 extended constant expressions: bounded sequence of literals,
  // immutable imported global.get, and i32/i64.{add,sub,mul} ending in END.
  struct ConstStackItem {
    WASMType Type;
    InitExpr Val;
  };
  std::array<ConstStackItem, MaxExtendedConstStack> Stack{};
  size_t StackLen = 0;
  size_t OpCount = 0;
  bool HasGlobalGet = false;
  const Byte *ExprStart = Ptr;

  auto PushItem = [&](WASMType ItemType, InitExpr Val) {
    if (StackLen >= Stack.size()) {
      throw getErrorWithExtraMessage(
          ErrorCode::TypeMismatchOrConstExprRequired,
          "extended const expression exceeds max stack depth");
    }
    Stack[StackLen++] = {ItemType, Val};
  };

  auto PopItem = [&](WASMType ExpectedType) -> InitExpr {
    if (StackLen == 0) {
      throw getError(ErrorCode::TypeMismatch);
    }
    ConstStackItem Item = Stack[--StackLen];
    if (Item.Type != ExpectedType) {
      throw getError(ErrorCode::TypeMismatch);
    }
    return Item.Val;
  };

  while (true) {
    uint8_t Opcode = to_underlying(readByte());
    if (Opcode == END) {
      break;
    }
    if (++OpCount > MaxExtendedConstOps) {
      throw getErrorWithExtraMessage(
          ErrorCode::TypeMismatchOrConstExprRequired,
          "extended const expression exceeds max instructions");
    }

    InitExpr Val{};
    switch (Opcode) {
#ifdef ZEN_ENABLE_WASM_SIMD
    case SIMD_PREFIX:
      PushItem(WASMType::V128, ReadVector());
      break;
#endif
    case I32_CONST:
      Val.I32 = readI32();
      PushItem(WASMType::I32, Val);
      break;
    case I64_CONST:
      Val.I64 = readI64();
      PushItem(WASMType::I64, Val);
      break;
    case F32_CONST:
      Val.F32 = readF32();
      PushItem(WASMType::F32, Val);
      break;
    case F64_CONST:
      Val.F64 = readF64();
      PushItem(WASMType::F64, Val);
      break;
    case GET_GLOBAL: {
      uint32_t GlobalIdx = readU32();
      if (!Mod.isValidImportGlobal(GlobalIdx)) {
        throw getError(ErrorCode::UnknownGlobal);
      }
      const ImportGlobalEntry &Global = Mod.ImportGlobalTable[GlobalIdx];
      // Ensure the global is immutable
      if (Global.Mutable) {
        throw getError(ErrorCode::ConstExprRequired);
      }
      HasGlobalGet = true;
      Val.GlobalIdx = GlobalIdx;
      PushItem(Global.Type, Val);
      break;
    }
    case I32_ADD:
    case I32_SUB:
    case I32_MUL: {
      InitExpr RHS = PopItem(WASMType::I32);
      InitExpr LHS = PopItem(WASMType::I32);
      if (!HasGlobalGet) {
        uint32_t A = static_cast<uint32_t>(LHS.I32);
        uint32_t B = static_cast<uint32_t>(RHS.I32);
        uint32_t R = Opcode == I32_ADD   ? (A + B)
                     : Opcode == I32_SUB ? (A - B)
                                         : (A * B);
        Val.I32 = static_cast<int32_t>(R);
      }
      PushItem(WASMType::I32, Val);
      break;
    }
    case I64_ADD:
    case I64_SUB:
    case I64_MUL: {
      InitExpr RHS = PopItem(WASMType::I64);
      InitExpr LHS = PopItem(WASMType::I64);
      if (!HasGlobalGet) {
        uint64_t A = static_cast<uint64_t>(LHS.I64);
        uint64_t B = static_cast<uint64_t>(RHS.I64);
        uint64_t R = Opcode == I64_ADD   ? (A + B)
                     : Opcode == I64_SUB ? (A - B)
                                         : (A * B);
        Val.I64 = static_cast<int64_t>(R);
      }
      PushItem(WASMType::I64, Val);
      break;
    }
    default:
      throw getError(ErrorCode::TypeMismatchOrConstExprRequired);
    }
  }

  if (StackLen != 1 || Stack[0].Type != Type) {
    throw getError(ErrorCode::TypeMismatch);
  }

  if (!HasGlobalGet) {
    return {getConstOpcodeForType(Type), Stack[0].Val};
  }
  if (OpCount == 1) {
    return {GET_GLOBAL, Stack[0].Val};
  }

  const size_t ExprOffset = static_cast<size_t>(ExprStart - Start);
  const size_t ExprLen = static_cast<size_t>(Ptr - ExprStart);
  if (ExprOffset > UINT32_MAX || ExprLen > UINT32_MAX) {
    throw getError(ErrorCode::ModuleSizeTooLarge);
  }
  InitExpr ExtendedExpr{};
  ExtendedExpr.Extended = {static_cast<uint32_t>(ExprOffset),
                           static_cast<uint32_t>(ExprLen)};
  return {InitExprKindExtendedConst, ExtendedExpr};
}

const void *
ModuleLoader::resolveImportFunction(WASMSymbol ModuleName, WASMSymbol FieldName,
                                    const TypeEntry &ExpectedFuncType) {
  Runtime *RT = Mod.getRuntime();
  ZEN_ASSERT(RT);

  auto ThrowError = [=](ErrorCode ErrCode, const std::string &DetailMsg) {
    const char *ModuleNameStr = RT->dumpSymbolString(ModuleName);
    const char *FieldNameStr = RT->dumpSymbolString(FieldName);
    const auto &ErrMsg = std::string("\"") + ModuleNameStr + '.' +
                         FieldNameStr + "\", " + DetailMsg;
    throw getErrorWithExtraMessage(ErrCode, ErrMsg);
  };

  if (RT->resolveHostImport(ModuleName, FieldName)) {
    ThrowError(ErrorCode::IncompatibleImportType, "expected function");
  }
  HostModule *HostMod = RT->resolveHostModule(ModuleName);
  if (!HostMod) {
    ThrowError(ErrorCode::UnknownImport, "module not found");
  }

  const auto &HostFuncs = HostMod->getHostFuntionList();
  const uint32_t NumHostFuncs = HostMod->getNumHostFunctions();
  uint32_t FoundIdx = NumHostFuncs;

  // Fast lookup, there is a precondition, which implies function order is
  // same with symbol order.
  if (NumHostFuncs && FieldName >= HostFuncs[0]->_name &&
      FieldName <= HostFuncs[NumHostFuncs - 1]->_name) {
    uint32_t NameIdx = FieldName - HostFuncs[0]->_name;
    if (NameIdx < NumHostFuncs && HostFuncs[NameIdx]->_name == FieldName) {
      FoundIdx = NameIdx;
    }
  }

  // Normal lookup
  if (FoundIdx == NumHostFuncs) {
    for (uint32_t I = 0; I < NumHostFuncs; ++I) {
      if (HostFuncs[I]->_isReserved) {
        continue;
      }
      if (HostFuncs[I]->_name == FieldName) {
        FoundIdx = I;
        break;
      }
    }
  }

  if (FoundIdx == NumHostFuncs) {
    ThrowError(ErrorCode::UnknownImport, "function not found");
  }

  const NativeFuncDesc *TargetHostFunc = HostFuncs[FoundIdx];
  const WASMType *ActualFuncType = TargetHostFunc->_func_type;
  uint32_t ActualNumReturns = TargetHostFunc->_ret_count;
  uint32_t ActualNumParams = TargetHostFunc->_param_count;
  uint32_t ExpectedNumReturns = ExpectedFuncType.NumReturns;
  uint32_t ExpectedNumParams = ExpectedFuncType.NumParams;

  if (ExpectedNumReturns != ActualNumReturns) {
    std::string DetailErrMsg = "return count mismatch (expected ";
    DetailErrMsg += std::to_string(ActualNumReturns);
    DetailErrMsg += ", acutal ";
    DetailErrMsg += std::to_string(ExpectedNumReturns);
    DetailErrMsg += ')';
    ThrowError(ErrorCode::IncompatibleImportType, DetailErrMsg);
  }
  if (ExpectedNumParams != ActualNumParams) {
    std::string DetailErrMsg = "param count mismatch (expected ";
    DetailErrMsg += std::to_string(ExpectedNumParams);
    DetailErrMsg += ", acutal ";
    DetailErrMsg += std::to_string(ActualNumParams);
    DetailErrMsg += ')';
    ThrowError(ErrorCode::IncompatibleImportType, DetailErrMsg);
  }

  for (uint32_t I = 0; I < ExpectedNumReturns; ++I) {
    WASMType ExpectedType = ExpectedFuncType.getReturnTypes()[I];
    WASMType ActualType = ActualFuncType[I + ActualNumParams];
    if (ExpectedType != ActualType) {
      std::string DetailErrMsg = "return type mismatch (expected ";
      DetailErrMsg += getWASMTypeString(ExpectedType);
      DetailErrMsg += ", acutal ";
      DetailErrMsg += getWASMTypeString(ActualType);
      DetailErrMsg += ')';
      ThrowError(ErrorCode::IncompatibleImportType, DetailErrMsg);
    }
  }

  const WASMType *ExpectedParamTypes = ExpectedFuncType.getParamTypes();
  for (uint32_t I = 0; I < ActualNumParams; ++I) {
    WASMType ExpectedType = ExpectedParamTypes[I];
    WASMType ActualType = ActualFuncType[I];
    if (ExpectedType != ActualType) {
      std::string DetailErrMsg = "param type mismatch (param index: ";
      DetailErrMsg += std::to_string(I);
      DetailErrMsg += ", expected ";
      DetailErrMsg += getWASMTypeString(ExpectedType);
      DetailErrMsg += ", acutal ";
      DetailErrMsg += getWASMTypeString(ActualType);
      DetailErrMsg += ')';
      ThrowError(ErrorCode::IncompatibleImportType, DetailErrMsg);
    }
  }

  return TargetHostFunc->_ptr;
}

void ModuleLoader::loadModuleHeader() {
  // Check magic number
  if (readPlainU32() != WasmMagicNumber) {
    throw getError(ErrorCode::MagicNotDetected);
  }

  // Check version
  if (readPlainU32() != WasmVersion) {
    throw getError(ErrorCode::UnknownBinaryVersion);
  }
}

void ModuleLoader::loadModuleBody() {
  SectionOrder LastSecOrder = SectionOrder::SEC_ORDER_CUSTOM;
  while (Ptr < End) {
    const auto [SecType, SecSize] = loadSectionHeader();

    if (SecType > SectionType::SEC_LAST) {
      throw getError(ErrorCode::InvalidSectionId);
    }
    // Ensure the order of sections
    if (SecType != SectionType::SEC_CUSTOM) {
      SectionOrder SecOrder = getSectionOrder(SecType);
      if (SecOrder <= LastSecOrder) {
        throw getError(ErrorCode::JunkAfterLastSection);
      }
      LastSecOrder = SecOrder;
    }
    if (HasNameSection && SecType != SectionType::SEC_CUSTOM) {
      throw getError(ErrorCode::InvalidNameSectionPosition);
    }

    const Byte *SecEnd;
    if (SecSize > PresetMaxSectionSize || addOverflow(Ptr, SecSize, SecEnd)) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    if (SecEnd > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }

    // Swap `SecEnd` and `End` and restore after loading current section
    std::swap(SecEnd, End);
    switch (SecType) {
    case SectionType::SEC_CUSTOM:
      loadCustomSection();
      break;
    case SectionType::SEC_TYPE:
      loadTypeSection();
      break;
    case SectionType::SEC_IMPORT:
      loadImportSection();
      break;
    case SectionType::SEC_FUNC:
      loadFunctionSection();
      break;
    case SectionType::SEC_TABLE:
      loadTableSection();
      break;
    case SectionType::SEC_MEMORY:
      loadMemorySection();
      break;
    case SectionType::SEC_GLOBAL:
      loadGlobalSection();
      break;
    case SectionType::SEC_EXPORT:
      loadExportSection();
      break;
    case SectionType::SEC_START:
      loadStartSection();
      break;
    case SectionType::SEC_ELEM:
      loadElementSection();
      break;
    case SectionType::SEC_DATACOUNT:
      loadDataCountSection();
      break;
    case SectionType::SEC_CODE:
      loadCodeSection();
      break;
    case SectionType::SEC_DATA:
      loadDataSection();
      break;
    default:
      ZEN_UNREACHABLE();
    }
    std::swap(SecEnd, End);

    if (Ptr != SecEnd) {
      throw getError(ErrorCode::SectionSizeMismath);
    }
  }

  // Check function number consistency
  if (Mod.NumInternalFunctions != Mod.NumCodeSegments) {
    throw getError(ErrorCode::FuncCodeInconsistent);
  }

  // Check data count consistency even when the Data section itself is omitted.
  if (Mod.hasDataCount() && Mod.NumDataSegments != Mod.getDataCount()) {
    throw getError(ErrorCode::DataSegAndDataCountInconsistent);
  }

  ZEN_ASSERT(Ptr == End);
}

void ModuleLoader::loadCustomSection() {
  SymbolWrapper Name(*Mod.getRuntime(), readName());
  switch (Name) {
  case WASM_SYMBOL_name:
    loadNameSection();
    break;
  case WASM_SYMBOL_dylink:
  default:
    // Skip unknown custom section
    Ptr = End;
    break;
  }
}

static bool compareTypeEntries(const TypeEntry *LHS, const TypeEntry *RHS) {
  if (LHS->NumParams != RHS->NumParams) {
    return LHS->NumParams < RHS->NumParams;
  }
  if (LHS->NumReturns != RHS->NumReturns) {
    return LHS->NumReturns < RHS->NumReturns;
  }
  int Params = std::memcmp(LHS->getParamTypes(), RHS->getParamTypes(),
                           sizeof(WASMType) * LHS->NumParams);
  if (Params != 0) {
    return Params < 0;
  }
  int Returns = std::memcmp(LHS->getReturnTypes(), RHS->getReturnTypes(),
                            sizeof(WASMType) * LHS->NumReturns);
  // Before sorting, every remaining entry holds its own declaration index.
  return Returns != 0 ? Returns < 0
                      : LHS->SmallestTypeIdx < RHS->SmallestTypeIdx;
}

void ModuleLoader::loadTypeSection() {
  uint32_t NumTypes = readU32();
  if (NumTypes > PresetMaxNumTypes) {
    throw getError(ErrorCode::TooManyTypes);
  }

  TypeEntry *Entry = Mod.initTypeTable(NumTypes);
  // Most modules declare few distinct signatures. Keep their first
  // occurrences in a bounded table and sort only entries outside it.
  std::array<TypeEntry *, 32> CommonTypes;
  size_t NumCommonTypes = 0;
  std::vector<TypeEntry *> RemainingTypes;
  for (uint32_t I = 0; I < NumTypes; ++I) {
    Byte Flag = readByte();
    if (Flag != Byte(0x60)) {
      throw getError(ErrorCode::InvalidFuncTypeFlag);
    }

    uint32_t NumParams = readU32();
    if (NumParams > PresetMaxNumParams) {
      throw getError(ErrorCode::TooManyParams);
    }

    uint32_t NumParamCells = 0;
    WASMType *ParamTypes = nullptr;
    if (NumParams > (__WORDSIZE / 8)) {
      ParamTypes = Entry->ParamTypes = Mod.initParamTypes(NumParams);
      // Record count before reading valtypes so destroyTypeTable frees on
      // error.
      Entry->NumParams = static_cast<uint16_t>(NumParams);
    } else {
      ParamTypes = Entry->ParamTypesVec;
    }
    for (uint32_t J = 0; J < NumParams; ++J) {
      WASMType Type = readValType();
      uint32_t NumCells = getWASMTypeCellNum(Type);
      if (addOverflow(NumParamCells, NumCells, NumParamCells)) {
        throw getError(ErrorCode::TooManyParams);
      }
      ParamTypes[J] = Type;
    }
    if (NumParamCells > PresetMaxNumParamCells) {
      throw getError(ErrorCode::TooManyParams);
    }

    const bool AllowMultiValue = Mod.getFeatures().MultiValue;
    const size_t MaxReturns =
        AllowMultiValue ? PresetMaxBlockReturns : PresetMaxMVPReturns;
    const size_t MaxReturnCells =
        AllowMultiValue ? PresetMaxBlockReturnCells : PresetMaxNumReturnCells;

    uint32_t NumReturns = readU32();
    if (NumReturns > MaxReturns) {
      throw getError(ErrorCode::TooManyReturns);
    }
    WASMType *ReturnTypes = nullptr;
    if (NumReturns > 2) {
      ReturnTypes = Entry->ExtReturnTypes = Mod.initParamTypes(NumReturns);
      // Record count before reading valtypes so destroyTypeTable frees on
      // error.
      Entry->NumReturns = static_cast<uint16_t>(NumReturns);
    } else {
      Entry->ExtReturnTypes = nullptr;
      ReturnTypes = Entry->ReturnTypes;
    }
    uint32_t NumReturnCells = 0;
    for (uint32_t J = 0; J < NumReturns; ++J) {
      WASMType Type = readValType();
      uint32_t NumCells = getWASMTypeCellNum(Type);
      if (addOverflow(NumReturnCells, NumCells, NumReturnCells)) {
        throw getError(ErrorCode::TooManyReturns);
      }
      ReturnTypes[J] = Type;
    }
    if (NumReturnCells > MaxReturnCells) {
      throw getError(ErrorCode::TooManyReturns);
    }

    Entry->NumParams = static_cast<uint16_t>(NumParams);
    Entry->NumParamCells = static_cast<uint16_t>(NumParamCells);
    Entry->NumReturns = static_cast<uint16_t>(NumReturns);
    Entry->NumReturnCells = static_cast<uint16_t>(NumReturnCells);
    Entry->SmallestTypeIdx = I;

    for (size_t J = 0; J < NumCommonTypes; ++J) {
      auto *Type = CommonTypes[J];
      if (TypeEntry::isEqual(Entry, Type)) {
        Entry->SmallestTypeIdx = Type->SmallestTypeIdx;
        break;
      }
    }
    if (Entry->SmallestTypeIdx == I) {
      if (NumCommonTypes < CommonTypes.size()) {
        CommonTypes[NumCommonTypes++] = Entry;
      } else {
        RemainingTypes.push_back(Entry);
      }
    }

    ++Entry;
  }

  std::sort(RemainingTypes.begin(), RemainingTypes.end(), compareTypeEntries);
  TypeEntry *CanonicalType = nullptr;
  for (auto *Type : RemainingTypes) {
    if (!CanonicalType || !TypeEntry::isEqual(CanonicalType, Type)) {
      CanonicalType = Type;
    }
    Type->SmallestTypeIdx = CanonicalType->SmallestTypeIdx;
  }
}

void ModuleLoader::loadImportSection() {
  uint32_t NumImports = readU32();
  if (NumImports > PresetMaxNumImports) {
    throw getError(ErrorCode::TooManyImports);
  }

  std::vector<ImportFunctionEntry> ImportFunctionTable;
  std::vector<ImportTableEntry> ImportTableTable;
  std::vector<ImportMemoryEntry> ImportMemoryTable;
  std::vector<ImportGlobalEntry> ImportGlobalTable;
  // Eliminate reallocations
  ImportFunctionTable.reserve(16);

  uint32_t GlobalOffset = 0;
  // Free these symbols if throw an error in for-loop
  std::vector<SymbolWrapper> ImportSymbols;

  for (uint32_t I = 0; I < NumImports; ++I) {
    try {
      ImportSymbols.emplace_back(*Mod.getRuntime(), readName());
      WASMSymbol ModuleName = ImportSymbols.back().get();
      ImportSymbols.emplace_back(*Mod.getRuntime(), readName());
      WASMSymbol FieldName = ImportSymbols.back().get();

      uint8_t ImportKind = to_underlying(readByte());
      if (Imports && ImportKind != IMPORT_FUNC && ImportKind != IMPORT_MEMORY) {
        throw getError(ErrorCode::UnsupportedImport);
      }
      switch (ImportKind) {
      case IMPORT_FUNC: {
        uint32_t TypeIdx = readU32();
        if (!Mod.isValidType(TypeIdx)) {
          throw getError(ErrorCode::UnknownTypeIdx);
        }
        TypeEntry *Type = Mod.getDeclaredType(TypeIdx);
        if (!Type) {
          throw getError(ErrorCode::UnknownTypeIdx);
        }

#ifdef ZEN_ENABLE_WASM_SIMD
        // Native call stubs do not have a vector calling convention.
        for (uint32_t J = 0; J < Type->NumParams; ++J) {
          if (Type->getParamTypes()[J] == WASMType::V128)
            throw getError(ErrorCode::InvalidType);
        }
        for (uint32_t J = 0; J < Type->NumReturns; ++J) {
          if (Type->getReturnTypes()[J] == WASMType::V128)
            throw getError(ErrorCode::InvalidType);
        }
#endif
        // The native import ABI only accepts numeric signatures.
        for (uint32_t J = 0; J < Type->NumParams; ++J)
          if (isReferenceType(Type->getParamTypes()[J]))
            throw getError(ErrorCode::UnsupportedImport);
        for (uint32_t J = 0; J < Type->NumReturns; ++J)
          if (isReferenceType(Type->getReturnTypes()[J]))
            throw getError(ErrorCode::UnsupportedImport);
        if (Imports) {
          auto *Target = Imports->function(ModuleName, FieldName, *Type);
          ImportFunctionTable.emplace_back(ModuleName, FieldName,
                                           Type->SmallestTypeIdx, Target);
          break;
        }
        const void *FuncPtr = nullptr;
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
        if (resolveCheckedArithmeticFunction(
                &Mod, ModuleName, FieldName,
                static_cast<uint32_t>(ImportFunctionTable.size()))) {
          Mod.HasCheckedArithmeticImports = true;
        } else {
#endif // ZEN_ENABLE_CHECKED_ARITHMETIC
          FuncPtr = resolveImportFunction(ModuleName, FieldName, *Type);
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
        }
#endif // ZEN_ENABLE_CHECKED_ARITHMETIC
        ImportFunctionTable.emplace_back(ModuleName, FieldName,
                                         Type->SmallestTypeIdx, FuncPtr);
        break;
      }
      case IMPORT_TABLE: {
        const auto [MinTableSize, MaxTableSize, RefType] = readTableType();
        ImportTableTable.emplace_back(ModuleName, FieldName, MinTableSize,
                                      MaxTableSize);
        ImportTableTable.back().ElementType = RefType;
        break;
      }
      case IMPORT_MEMORY: {
        const auto [MinMemPages, MaxMemPages] = readMemoryType(false);
        ImportMemoryTable.emplace_back(ModuleName, FieldName, MinMemPages,
                                       MaxMemPages);
        break;
      }
      case IMPORT_GLOBAL: {
        const auto [Type, Mutable] = readGlobalType();
        if (Mutable && !Mod.getFeatures().MutableGlobals) {
          throw getError(ErrorCode::InvalidMutability);
        }
        const uint32_t TypeSize = getWASMTypeSize(Type);
        const uint32_t Offset = ZEN_ALIGN(GlobalOffset, TypeSize);
        ImportGlobalTable.emplace_back(ModuleName, FieldName, Type, Mutable,
                                       Offset);
        if (addOverflow(Offset, TypeSize, GlobalOffset)) {
          throw getError(ErrorCode::TooManyGlobals);
        }
        break;
      }
      default:
        throw getError(ErrorCode::InvalidImportKind);
      }
    } catch (const Error &Err) {
      throw Err;
    }
  }

  Mod.GlobalVarSize = GlobalOffset;

  uint32_t NumImportFuncs = static_cast<uint32_t>(ImportFunctionTable.size());
  uint32_t NumImportTables = static_cast<uint32_t>(ImportTableTable.size());
  uint32_t NumImportMemories = static_cast<uint32_t>(ImportMemoryTable.size());
  uint32_t NumImportGlobals = static_cast<uint32_t>(ImportGlobalTable.size());

  if (NumImportFuncs > PresetMaxNumFunctions) {
    throw getError(ErrorCode::TooManyFunctions);
  }
  if (NumImportTables > tableLimit()) {
    throw getError(ErrorCode::TooManyTables);
  }
  if (NumImportMemories > PresetMaxNumMemories) {
    throw getError(ErrorCode::TooManyMemories);
  }
  if (NumImportGlobals > PresetMaxNumGlobals) {
    throw getError(ErrorCode::TooManyGlobals);
  }

  for (SymbolWrapper &Symbol : ImportSymbols) {
    Symbol.release();
  }

  ImportFunctionEntry *FuncTable = Mod.initImportFuncTable(NumImportFuncs);
  ImportTableEntry *TableTable = Mod.initImportTableTable(NumImportTables);
  ImportMemoryEntry *MemTable = Mod.initImportMemoryTable(NumImportMemories);
  ImportGlobalEntry *GlobalTable = Mod.initImportGlobalTable(NumImportGlobals);

  std::memcpy(FuncTable, ImportFunctionTable.data(),
              sizeof(ImportFunctionEntry) * NumImportFuncs);
  std::memcpy(TableTable, ImportTableTable.data(),
              sizeof(ImportTableEntry) * NumImportTables);
  std::memcpy(MemTable, ImportMemoryTable.data(),
              sizeof(ImportMemoryEntry) * NumImportMemories);
  std::memcpy(GlobalTable, ImportGlobalTable.data(),
              sizeof(ImportGlobalEntry) * NumImportGlobals);

  Mod.NumImportFunctions = NumImportFuncs;
  Mod.NumImportTables = NumImportTables;
  if (NumImportTables > 1)
    Mod.requireReferenceTypes();
  Mod.NumImportMemories = NumImportMemories;
  Mod.NumImportGlobals = NumImportGlobals;
}

void ModuleLoader::loadFunctionSection() {
  uint32_t NumFunctions = readU32();
  uint32_t TotalNumFunctions;
  if (addOverflow(NumFunctions, Mod.NumImportFunctions, TotalNumFunctions)) {
    throw getError(ErrorCode::TooManyFunctions);
  }
  if (TotalNumFunctions > PresetMaxNumFunctions) {
    throw getError(ErrorCode::TooManyFunctions);
  }

  FuncEntry *Entry = Mod.initFuncTable(NumFunctions);
  for (uint32_t I = 0; I < NumFunctions; ++I) {
    uint32_t TypeIdx = readU32();
    if (!Mod.isValidType(TypeIdx)) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }

    TypeEntry *Type = Mod.getDeclaredType(TypeIdx);
    if (!Type) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }

    Entry->OriginTypeIdx = TypeIdx;
    Entry->TypeIdx = Type->SmallestTypeIdx;

    ++Entry;
  }
}

void ModuleLoader::loadTableSection() {
  uint32_t NumTables = readU32();
  uint32_t TotalNumTables;
  if (addOverflow(NumTables, Mod.NumImportTables, TotalNumTables) ||
      TotalNumTables > tableLimit()) {
    throw getError(ErrorCode::TooManyTables);
  }

  if (TotalNumTables > 1)
    Mod.requireReferenceTypes();
  TableEntry *Entry = Mod.initTableTable(NumTables);
  for (uint32_t I = 0; I < NumTables; ++I) {
    const auto [MinTableSize, MaxTableSize, RefType] = readTableType();

    Entry->ElementType = RefType;
    Entry->InitSize = MinTableSize;
    Entry->MaxSize = std::min<uint32_t>(MaxTableSize, PresetMaxTableSize);

    ++Entry;
  }
}

void ModuleLoader::loadMemorySection() {
  uint32_t NumMemories = readU32();
  uint32_t TotalNumMemories;
  if (addOverflow(NumMemories, Mod.NumImportMemories, TotalNumMemories) ||
      TotalNumMemories > PresetMaxNumMemories) {
    throw getError(ErrorCode::TooManyMemories);
  }

  MemoryEntry *Entry = Mod.initMemoryTable(NumMemories);
  for (uint32_t I = 0; I < NumMemories; ++I) {
    const auto [MinMemPages, MaxMemPages] = readMemoryType(true);

    Entry->InitSize = MinMemPages;
    Entry->MaxSize = std::min<uint32_t>(MaxMemPages, PresetMaxMemoryPages);

    ++Entry;
  }
}

void ModuleLoader::loadGlobalSection() {
  uint32_t NumGlobals = readU32();
  uint32_t TotalNumGlobals;
  if (addOverflow(NumGlobals, Mod.NumImportGlobals, TotalNumGlobals) ||
      TotalNumGlobals > PresetMaxNumGlobals) {
    throw getError(ErrorCode::TooManyGlobals);
  }

  GlobalEntry *Entry = Mod.initGlobalTable(NumGlobals);
  uint32_t GlobalOffset = Mod.GlobalVarSize;
  for (uint32_t I = 0; I < NumGlobals; ++I) {
    const auto [Type, Mutable] = readGlobalType();
    const auto [ExprKind, Expr] = readConstExpr(Type);

    const uint32_t TypeSize = getWASMTypeSize(Type);
    Entry->Offset = ZEN_ALIGN(GlobalOffset, TypeSize);
    Entry->InitExprKind = ExprKind;
    Entry->InitExprVal = Expr;
    Entry->Type = Type;
    Entry->Mutable = Mutable;

    if (addOverflow(Entry->Offset, TypeSize, GlobalOffset)) {
      throw getError(ErrorCode::TooManyGlobals);
    }

    ++Entry;
  }

  Mod.GlobalVarSize = GlobalOffset;
}

void ModuleLoader::loadExportSection() {
  uint32_t NumExports = readU32();
  if (NumExports > PresetMaxNumExports) {
    throw getError(ErrorCode::TooManyExports);
  }

#ifdef ZEN_ENABLE_MULTIPASS_JIT
  auto EntrySymPtr = SymbolWrapper::newSymbol(*Mod.getRuntime(), Mod.EntryHint);
  WASMSymbol EntrySym =
      EntrySymPtr ? EntrySymPtr->get() : WASMSymbol(WASM_SYMBOL_NULL);
  uint32_t EntryFuncIdx = -1u;
#endif

  ExportEntry *Entry = Mod.initExportTable(NumExports);
  for (uint32_t I = 0; I < NumExports; ++I) {
    WASMSymbol Name = readName();
    Entry->Name = Name;
    if (!Mod.indexExport(I)) {
      throw getError(ErrorCode::DuplicateExportName);
    }

    uint8_t ExportKind = to_underlying(readByte());
    uint32_t ExportIdx = readU32();
    switch (ExportKind) {
    case EXPORT_FUNC:
      if (!Mod.isValidFunc(ExportIdx)) {
        throw getError(ErrorCode::UnknownFunction);
      }
      declareFunction(ExportIdx);
      if (Name == WASM_SYMBOL_func_gas) {
        TypeEntry *GasFuncType = Mod.getFunctionType(ExportIdx);
        if (GasFuncType->NumParams == 1 && GasFuncType->NumReturns == 0 &&
            GasFuncType->getParamTypes()[0] == WASMType::I64) {
          Mod.GasFuncIdx = ExportIdx;
        } else {
          throw getError(ErrorCode::InvalidGasFuncType);
        }
      }
#ifdef ZEN_ENABLE_MULTIPASS_JIT
      if (ZEN_LIKELY(ExportIdx >= Mod.NumImportFunctions)) {
        if (Name == EntrySym) {
          EntryFuncIdx = ExportIdx;
        } else {
          Mod.ExportedFuncIdxs.push_back(ExportIdx);
        }
      }
#endif
      break;
    case EXPORT_TABLE:
      if (!Mod.isValidTable(ExportIdx)) {
        throw getError(ErrorCode::UnknownTable);
      }
      break;
    case EXPORT_MEMORY:
      if (!Mod.isValidMem(ExportIdx)) {
        throw getError(ErrorCode::UnknownMemory);
      }
      break;
    case EXPORT_GLOBAL:
      if (!Mod.isValidGlobal(ExportIdx)) {
        throw getError(ErrorCode::UnknownGlobal);
      }
      break;
    default:
      throw getError(ErrorCode::InvalidExportKind);
    }

    Entry->Kind = ExportKind;
    Entry->ItemIdx = ExportIdx;

    ++Entry;
  }

#ifdef ZEN_ENABLE_MULTIPASS_JIT
  // Push the entry function index to the end of `ExportedFuncIdxs`
  if (EntryFuncIdx != -1u) {
    Mod.ExportedFuncIdxs.push_back(EntryFuncIdx);
  }
#endif
}

void ModuleLoader::loadStartSection() {
  uint32_t StartFuncIdx = readU32();

  if (!Mod.isValidFunc(StartFuncIdx)) {
    throw getError(ErrorCode::UnknownFunction);
  }

  // The type of start function must be `[] -> []`
  TypeEntry *Type = Mod.getFunctionType(StartFuncIdx);
  if (!Type || Type->NumParams != 0 || Type->NumReturns != 0) {
    throw getError(ErrorCode::InvalidStartFuncType);
  }

  Mod.StartFuncIdx = StartFuncIdx;
}

void ModuleLoader::declareFunction(uint32_t Index) {
  if (!Mod.isValidFunc(Index))
    throw getError(ErrorCode::UnknownFunction);
  if (!Mod.getFeatures().ReferenceTypes)
    return;
  if (Mod.DeclaredFunctions.empty())
    Mod.DeclaredFunctions.resize(Mod.getNumTotalFunctions());
  Mod.DeclaredFunctions[Index] = true;
}

void ModuleLoader::loadElementSection() {
  uint32_t NumElemSegments = readU32();
  if (NumElemSegments > PresetMaxNumElemSegments) {
    throw getError(ErrorCode::TooManyElemSegments);
  }

  const bool BulkMemory = Mod.getFeatures().BulkMemory;
  ElemEntry *Entry = Mod.initElemTable(NumElemSegments);
  for (uint32_t I = 0; I < NumElemSegments; ++I) {
    uint32_t Flag = readU32();
    if (Flag > 7)
      throw getError(ErrorCode::InvalidType);
    const bool Expressions = Flag & 4;
    if (Expressions)
      Mod.requireReferenceTypes();
    if (Flag != 0 && !BulkMemory && !Expressions) {
      throw getError(ErrorCode::UnknownTable);
    }
    const bool IsPassive = Flag & 1;
    const bool IsDeclarative = (Flag & 3) == 3;
    uint32_t TableIdx = (Flag & 3) == 2 ? readU32() : 0;
    uint8_t ExprKind = 0;
    InitExpr Expr{};
    if (!IsPassive) {
      if (!Mod.isValidTable(TableIdx))
        throw getError(ErrorCode::UnknownTable);
      std::tie(ExprKind, Expr) = readConstExpr(WASMType::I32);
    }
    auto Type = WASMType::FUNCREF;
    if (Flag & 3) {
      if (Expressions)
        Type = readRefType();
      else if (readByte() != Byte(0))
        throw getError(ErrorCode::InvalidType);
    }
    if (!IsPassive && Type != Mod.getTableType(TableIdx)) {
      throw getError(ErrorCode::TypeMismatch);
    }
    Entry->ElementType = Type;
    uint32_t NumFuncIdxs = readU32();
    if (NumFuncIdxs > static_cast<size_t>(End - Ptr))
      throw getError(ErrorCode::UnexpectedEnd);
    uint32_t *FuncIdxs = Mod.initFuncIdxTable(NumFuncIdxs, Entry);
    for (uint32_t J = 0; J < NumFuncIdxs; ++J) {
      if (!Expressions) {
        FuncIdxs[J] = readU32();
        declareFunction(FuncIdxs[J]);
        continue;
      }
      auto [Kind, Value] = readConstExpr(Type);
      if (Kind == GET_GLOBAL) {
        ElementGlobals.emplace_back(&FuncIdxs[J], Value.GlobalIdx);
      } else {
        FuncIdxs[J] = static_cast<uint32_t>(Value.I32) - 1;
      }
    }

    Entry->TableIdx = TableIdx;
    Entry->InitExprKind = ExprKind;
    Entry->IsPassive = IsPassive;
    Entry->IsDeclarative = IsDeclarative;
    Entry->InitExprVal = Expr;

    ++Entry;
  }
}

void ModuleLoader::loadDataCountSection() {
  if (!Mod.getFeatures().BulkMemory) {
    throw getErrorWithExtraMessage(ErrorCode::InvalidSectionId,
                                   "bulk-memory feature disabled");
  }
  Mod.DataCount = readU32();
}

void ModuleLoader::loadCodeSection() {
  uint32_t NumCodes = readU32();
  // Only check function number consistency, no need to check `NumCodes` range
  if (NumCodes != Mod.NumInternalFunctions) {
    throw getError(ErrorCode::FuncCodeInconsistent);
  }

  // Calculate the distance between callsite and callee in AArch64 singlepass
  uint32_t CodeOffset = 0;

  CodeEntry *Entry = Mod.initCodeTable(NumCodes);
  // Bound the total size of same-size interpreter copies per module.
  size_t InterpreterByteBudget = 16 * 1024 * 1024;
  FunctionLoader::Scratch LoaderScratch;
  uint32_t NumImportFunctions = Mod.getNumImportFunctions();
  uint32_t NumTotalFunctions = NumImportFunctions + NumCodes;
  for (uint32_t I = NumImportFunctions; I < NumTotalFunctions; ++I) {
    uint32_t CodeSize = readU32();
    if (CodeSize > PresetMaxFunctionSize) {
      throw getError(ErrorCode::FunctionSizeTooLarge);
    }

    // Include `vec(locals) expr`
    const Byte *CodePtrStart = Ptr;
    uint32_t NumLocals = 0;
    uint32_t NumLocalCells = 0;
    uint32_t NumLocalVectors = readU32();
    const Byte *PrevPtr = Ptr;

    // First pass to get the total number and cells of locals
    for (uint32_t J = 0; J < NumLocalVectors; ++J) {
      // Number of same type locals
      uint32_t NumSameLocals = readU32();
      if (addOverflow(NumLocals, NumSameLocals, NumLocals)) {
        throw getError(ErrorCode::TooManyLocals);
      }

      WASMType Type = readValType();
      uint32_t NumCells = getWASMTypeCellNum(Type);

      uint32_t NumSameLocalCells;
      if (mulOverflow(NumSameLocals, NumCells, NumSameLocalCells) ||
          addOverflow(NumLocalCells, NumSameLocalCells, NumLocalCells)) {
        throw getError(ErrorCode::TooManyLocals);
      }
    }

    if (NumLocals > PresetMaxFunctionLocals ||
        NumLocalCells > PresetMaxFunctionLocalCells) {
      throw getError(ErrorCode::TooManyLocals);
    }

    WASMType *LocalTypes = Mod.initLocalTypes(NumLocals);
    WASMType *LocalTypesPtr = LocalTypes;
    Ptr = PrevPtr;

    // Second pass to set the local types
    for (uint32_t J = 0; J < NumLocalVectors; ++J) {
      uint32_t NumSameLocals = readU32();
      WASMType Type = readValType();
      std::memset(LocalTypesPtr, to_underlying(Type), NumSameLocals);
      if (addOverflow(LocalTypesPtr, NumSameLocals, LocalTypesPtr)) {
        throw getError(ErrorCode::TooManyLocals);
      }
    }

    TypeEntry *FuncType = Mod.getFunctionType(I);
    ZEN_ASSERT(FuncType);
    uint32_t NumParamsAndLocals;
    if (addOverflow(static_cast<uint32_t>(FuncType->NumParams), NumLocals,
                    NumParamsAndLocals)) {
      throw getError(ErrorCode::TooManyLocals);
    }
    size_t TotalLocalSize = NumParamsAndLocals * sizeof(uint32_t);
    if (TotalLocalSize > 0) {
      Entry->LocalOffsets = Mod.initLocalOffsets(TotalLocalSize);

      const WASMType *ParamTypes = FuncType->getParamTypes();
      uint32_t LocalOffset = 0;

      // Set the offsets of parameters
      for (uint32_t J = 0; J < FuncType->NumParams; ++J) {
        Entry->LocalOffsets[J] = LocalOffset;
        uint32_t ParamSize = getWASMTypeCellNum(ParamTypes[J]);
        if (addOverflow(LocalOffset, ParamSize, LocalOffset)) {
          throw getError(ErrorCode::TooManyParams);
        }
      }

      // Set the offsets of local variables
      for (uint32_t J = 0; J < NumLocals; ++J) {
        Entry->LocalOffsets[FuncType->NumParams + J] = LocalOffset;
        uint32_t LocalSize = getWASMTypeCellNum(LocalTypes[J]);
        if (addOverflow(LocalOffset, LocalSize, LocalOffset)) {
          throw getError(ErrorCode::TooManyLocals);
        }
      }

#if defined(ZEN_ENABLE_DWASM) && defined(ZEN_ENABLE_JIT)
      Entry->JITStackCost = (LocalOffset << 2) + 64;
#endif
    } else {
#if defined(ZEN_ENABLE_DWASM) && defined(ZEN_ENABLE_JIT)
      Entry->JITStackCost = 64;
#endif
    }

    // ActualCodeSize < CodeSize < PresetMaxFunctionSize < UINT32_MAX
    uint32_t ActualCodeSize = CodePtrStart + CodeSize - Ptr;

    Entry->NumLocals = static_cast<uint16_t>(NumLocals);
    Entry->NumLocalCells = static_cast<uint16_t>(NumLocalCells);
    Entry->LocalTypes = LocalTypes;
    Entry->CodePtr = reinterpret_cast<const uint8_t *>(Ptr);
    Entry->CodeSize = ActualCodeSize;
    Entry->CodeOffset = CodeOffset;
    Entry->Stats = Module::SF_none;
    Entry->Summary = {};

    const Byte *CodePtrEnd;
    if (addOverflow(Ptr, ActualCodeSize, CodePtrEnd) || CodePtrEnd > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }

    FunctionLoader FuncLoader(Mod, Ptr, CodePtrEnd, I, *FuncType, *Entry,
                              LoaderScratch);
    InterpreterByteBudget -= FuncLoader.load(InterpreterByteBudget);

    Ptr = CodePtrEnd;
    if (addOverflow(CodeOffset, ActualCodeSize, CodeOffset) ||
        CodeOffset > PresetMaxTotalFunctionSize) {
      throw getError(ErrorCode::CodeSectionTooLarge);
    }

    ++Entry;
  }
}

void ModuleLoader::loadDataSection() {
  uint32_t NumDataSegments = readU32();
  if (NumDataSegments > PresetMaxNumDataSegments) {
    throw getError(ErrorCode::TooManyDataSegments);
  }

  // If exist data count section, check the consistency
  if (Mod.hasDataCount() && NumDataSegments != Mod.getDataCount()) {
    throw getError(ErrorCode::DataSegAndDataCountInconsistent);
  }

  const bool BulkMemory = Mod.getFeatures().BulkMemory;
  uint32_t TotalDataSize = 0;
  DataEntry *Entry = Mod.initDataTable(NumDataSegments);
  for (uint32_t I = 0; I < NumDataSegments; ++I) {
    uint32_t Flag = readU32();
    if (Flag != 0 && !BulkMemory) {
      throw getError(ErrorCode::UnknownMemory);
    }

    if (Mod.isMemory64() && Flag != 1) {
      throw getErrorWithExtraMessage(ErrorCode::UnsupportedOpcode,
                                     "memory64 active data segment");
    }
    uint32_t MemIdx = 0;
    uint8_t ExprKind = 0;
    InitExpr Expr{};
    bool IsPassive = false;

    if (Flag == 0) {
      if (!Mod.isValidMem(0)) {
        throw getError(ErrorCode::UnknownMemory);
      }
      std::tie(ExprKind, Expr) = readConstExpr(WASMType::I32);
    } else if (Flag == 1) {
      IsPassive = true;
    } else if (Flag == 2) {
      MemIdx = readU32();
      if (!Mod.isValidMem(MemIdx)) {
        throw getError(ErrorCode::UnknownMemory);
      }
      std::tie(ExprKind, Expr) = readConstExpr(WASMType::I32);
    } else {
      throw getErrorWithExtraMessage(ErrorCode::UnknownMemory,
                                     "unsupported data segment flag");
    }

    uint32_t DataSegmentSize = readU32();
    if (DataSegmentSize > PresetMaxDataSegmentSize ||
        addOverflow(TotalDataSize, DataSegmentSize, TotalDataSize)) {
      throw getError(ErrorCode::DataSegmentTooLarge);
    }

    uint32_t DataPtrOffset = Ptr - Start;
    if (addOverflow(Ptr, DataSegmentSize, Ptr) || Ptr > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }

    Entry->MemIdx = MemIdx;
    Entry->Size = DataSegmentSize;
    Entry->Offset = DataPtrOffset;
    Entry->InitExprKind = ExprKind;
    Entry->IsPassive = IsPassive;
    Entry->InitExprVal = Expr;

    ++Entry;
  }

  if (TotalDataSize > PresetMaxTotalDataSize) {
    throw getError(ErrorCode::DataSectionTooLarge);
  }
}

void ModuleLoader::loadNameSection() {
  NameSectionType NoneSubSec = static_cast<NameSectionType>(-1u);
  NameSectionType LastSubSecType = NoneSubSec;

  while (Ptr < End) {
    NameSectionType SubSecType = static_cast<NameSectionType>(readByte());
    uint32_t SubSecSize = readU32();

    // Check subsection type
    if (LastSubSecType != NoneSubSec) {
      if (SubSecType < LastSubSecType) {
        throw getError(ErrorCode::OutOfOrderNameSubSection);
      }
      if (SubSecType == LastSubSecType) {
        throw getError(ErrorCode::DuplicateSubSection);
      }
      if (SubSecType > NameSectionType::NAMESEC_LAST) {
        throw getError(ErrorCode::InvalidNameSubSection);
      }
    }
    LastSubSecType = SubSecType;

    // Check subsection size
    const Byte *SubSecEnd;
    if (SubSecSize > PresetMaxSectionSize ||
        addOverflow(Ptr, SubSecSize, SubSecEnd)) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    if (SubSecEnd > End) {
      throw getError(ErrorCode::UnexpectedEnd);
    }

    // Swap `SubSecEnd` and `End` and restore after loading current subsection,
    // and the `End` has exchanged with `SecEnd` before this
    std::swap(SubSecEnd, End);
    switch (SubSecType) {
    case NameSectionType::NAMESEC_FUNCTION: {
      uint32_t NumFuncNames = readU32();
      if (NumFuncNames > Mod.getNumTotalFunctions()) {
        throw getError(ErrorCode::OutOfRangeFuncIdx);
      }

      uint32_t LastFuncIdx = -1u;
      for (uint32_t I = 0; I < NumFuncNames; ++I) {
        uint32_t FuncIdx = readU32();
        if (!Mod.isValidFunc(FuncIdx)) {
          throw getError(ErrorCode::UnknownFunction);
        }

        if (LastFuncIdx != -1u) {
          if (FuncIdx < LastFuncIdx) {
            throw getError(ErrorCode::OutOfOrderFuncIdx);
          }
          if (FuncIdx == LastFuncIdx) {
            throw getError(ErrorCode::DuplicateFuncName);
          }
        }
        LastFuncIdx = FuncIdx;

        SymbolWrapper FuncName(*Mod.getRuntime(), readName());
        uint32_t NumImportFuncs = Mod.getNumImportFunctions();
        if (FuncIdx >= NumImportFuncs) {
          FuncEntry &Func = Mod.InternalFunctionTable[FuncIdx - NumImportFuncs];
          Func.Name = FuncName.release();
        }
      }
      break;
    }
    case NameSectionType::NAMESEC_MODULE:
    case NameSectionType::NAMESEC_LOCAL:
    case NameSectionType::NAMESEC_LABEL:
    case NameSectionType::NAMESEC_TYPE:
    case NameSectionType::NAMESEC_TABLE:
    case NameSectionType::NAMESEC_MEMORY:
    case NameSectionType::NAMESEC_GLOBAL:
    case NameSectionType::NAMESEC_ELEMSEG:
    case NameSectionType::NAMESEC_DATASEG:
    case NameSectionType::NAMESEC_TAG:
    default:
      // Skip unsupported or unknown name subsection
      Ptr = End;
      break;
    }
    std::swap(SubSecEnd, End);

    if (Ptr != SubSecEnd) {
      throw getError(ErrorCode::SectionSizeMismath);
    }
  }

  HasNameSection = true;
}

// UINT32_MAX distinguishes an absent maximum from an explicit engine limit.
static bool matchLimits(uint32_t Minimum, uint32_t Maximum, uint32_t Size,
                        std::optional<uint32_t> HostMax, uint32_t Ceiling) {
  return Size >= Minimum && Size <= HostMax.value_or(Ceiling) &&
         HostMax.value_or(Ceiling) <= Ceiling &&
         HostMax.value_or(UINT32_MAX) <= Maximum;
}

template <typename T>
static const T *lookupImport(Runtime &RT, const ImportEntryBase &Entry) {
  const auto *Value = RT.resolveHostImport(Entry.ModuleName, Entry.FieldName);
  if (!Value) {
    if (auto *Host = RT.resolveHostModule(Entry.ModuleName)) {
      for (const auto *Func : Host->getHostFuntionList()) {
        if (!Func->_isReserved && Func->_name == Entry.FieldName) {
          throw getError(ErrorCode::IncompatibleImportType);
        }
      }
    }
    throw getError(ErrorCode::UnknownImport);
  }
  const auto *Result = std::get_if<T>(Value);
  if (!Result) {
    throw getError(ErrorCode::IncompatibleImportType);
  }
  return Result;
}

void ModuleLoader::linkHostImports() {
  Runtime &RT = *Mod.getRuntime();
  for (uint32_t I = 0; I < Mod.NumImportTables; ++I) {
    auto &Entry = Mod.ImportTableTable[I];
    const auto *Host = lookupImport<HostTable>(RT, Entry);
    if (Host->ElementType != Entry.ElementType ||
        !matchLimits(Entry.InitSize, Entry.MaxSize, Host->Size, Host->Maximum,
                     PresetMaxTableSize) ||
        Host->Elements.size() > Host->Size) {
      throw getError(ErrorCode::IncompatibleImportType);
    }
    for (uint32_t Index : Host->Elements) {
      if (Entry.ElementType == WASMType::FUNCREF && Index != UINT32_MAX &&
          !Mod.isValidFunc(Index)) {
        throw getError(ErrorCode::IncompatibleImportType);
      }
    }
    Entry.Host = Host;
    Entry.InitSize = Host->Size;
    Entry.MaxSize = Host->Maximum.value_or(PresetMaxTableSize);
  }

  for (uint32_t I = 0; I < Mod.NumImportMemories; ++I) {
    auto &Entry = Mod.ImportMemoryTable[I];
    const auto *Host = Imports
                           ? &Imports->memory(Entry.ModuleName, Entry.FieldName)
                           : lookupImport<HostMemory>(RT, Entry);
    if (!matchLimits(Entry.InitPages, Entry.MaxPages, Host->Pages,
                     Host->Maximum, PresetMaxMemoryPages) ||
        Host->Data.size() > uint64_t(Host->Pages) * DefaultBytesNumPerPage) {
      throw getError(ErrorCode::IncompatibleImportType);
    }
    Entry.Host = Host;
    Entry.InitPages = Host->Pages;
    Entry.MaxPages = Host->Maximum.value_or(PresetMaxMemoryPages);
  }

  std::unordered_map<const HostGlobal *, uint32_t> Offsets;
  for (uint32_t I = 0; I < Mod.NumImportGlobals; ++I) {
    auto &Entry = Mod.ImportGlobalTable[I];
    const auto *Host = lookupImport<HostGlobal>(RT, Entry);
    if (Host->Value.Type != Entry.Type || Host->Mutable != Entry.Mutable ||
        (Entry.Type == WASMType::FUNCREF &&
         static_cast<uint32_t>(Host->Value.Value.I32) >
             Mod.getNumTotalFunctions())) {
      throw getError(ErrorCode::IncompatibleImportType);
    }
    Entry.Host = Host;
    // Repeated imports of a mutable global must alias within the instance.
    if (Entry.Mutable) {
      Entry.Offset = Offsets.emplace(Host, Entry.Offset).first->second;
    }
  }
}

} // namespace zen::action
