// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/instantiator.h"
#include "common/defines.h"
#include "common/enums.h"
#include "common/type.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "utils/math.h"
#include "utils/wasm.h"
#include <algorithm>
#include <array>

namespace zen::action {

using namespace common;
using namespace runtime;

static InitExpr evalConstExpr(const Module &Mod, const GlobalInstance *Globals,
                              const uint8_t *GlobalVarData, uint8_t ExprKind,
                              const InitExpr &Expr) {
  if (ExprKind == GET_GLOBAL) {
    const uint32_t GlobalIdx = Expr.GlobalIdx;
    ZEN_ASSERT(GlobalIdx < Mod.getNumImportGlobals());
    const GlobalInstance &FromGlobalInst = Globals[GlobalIdx];
    const uint32_t Size = getWASMTypeSize(FromGlobalInst.Type);
    InitExpr Result{};
    ZEN_ASSERT(Size <= sizeof(Result));
    std::memcpy(&Result, GlobalVarData + FromGlobalInst.Offset, Size);
    return Result;
  }
  if (ExprKind != InitExprKindExtendedConst) {
    return Expr;
  }

  const uint8_t *Ptr = Mod.getWASMBytecode() + Expr.Extended.Offset;
  const uint8_t *End = Ptr + Expr.Extended.Len;
  std::array<InitExpr, MaxExtendedConstStack> Stack{};
  size_t StackLen = 0;

  while (Ptr < End) {
    const uint8_t Opcode = *Ptr++;
    if (Opcode == END) {
      break;
    }
    InitExpr Val{};
    switch (Opcode) {
    case I32_CONST:
      Ptr = utils::readSafeLEBNumber(Ptr, End, Val.I32);
      ZEN_ASSERT(StackLen < Stack.size());
      Stack[StackLen++] = Val;
      break;
    case I64_CONST:
      Ptr = utils::readSafeLEBNumber(Ptr, End, Val.I64);
      ZEN_ASSERT(StackLen < Stack.size());
      Stack[StackLen++] = Val;
      break;
    case F32_CONST:
      Ptr = utils::readFixedNumber(Ptr, End, Val.F32);
      ZEN_ASSERT(StackLen < Stack.size());
      Stack[StackLen++] = Val;
      break;
    case F64_CONST:
      Ptr = utils::readFixedNumber(Ptr, End, Val.F64);
      ZEN_ASSERT(StackLen < Stack.size());
      Stack[StackLen++] = Val;
      break;
    case GET_GLOBAL: {
      uint32_t GlobalIdx = 0;
      Ptr = utils::readSafeLEBNumber(Ptr, End, GlobalIdx);
      ZEN_ASSERT(GlobalIdx < Mod.getNumImportGlobals());
      const GlobalInstance &FromGlobalInst = Globals[GlobalIdx];
      const uint32_t Size = getWASMTypeSize(FromGlobalInst.Type);
      ZEN_ASSERT(Size <= sizeof(Val));
      std::memcpy(&Val, GlobalVarData + FromGlobalInst.Offset, Size);
      ZEN_ASSERT(StackLen < Stack.size());
      Stack[StackLen++] = Val;
      break;
    }
    case I32_ADD:
    case I32_SUB:
    case I32_MUL: {
      ZEN_ASSERT(StackLen >= 2);
      const uint32_t B = static_cast<uint32_t>(Stack[--StackLen].I32);
      const uint32_t A = static_cast<uint32_t>(Stack[--StackLen].I32);
      const uint32_t R = Opcode == I32_ADD   ? (A + B)
                         : Opcode == I32_SUB ? (A - B)
                                             : (A * B);
      Val.I32 = static_cast<int32_t>(R);
      Stack[StackLen++] = Val;
      break;
    }
    case I64_ADD:
    case I64_SUB:
    case I64_MUL: {
      ZEN_ASSERT(StackLen >= 2);
      const uint64_t B = static_cast<uint64_t>(Stack[--StackLen].I64);
      const uint64_t A = static_cast<uint64_t>(Stack[--StackLen].I64);
      const uint64_t R = Opcode == I64_ADD   ? (A + B)
                         : Opcode == I64_SUB ? (A - B)
                                             : (A * B);
      Val.I64 = static_cast<int64_t>(R);
      Stack[StackLen++] = Val;
      break;
    }
    default:
      ZEN_UNREACHABLE();
    }
  }

  ZEN_ASSERT(StackLen == 1);
  return Stack[0];
}

void Instantiator::instantiateGlobals(Instance &Inst) {
  const Module &Mod = *Inst.Mod;
  Inst.NumTotalGlobals = Mod.getNumTotalGlobals();

  size_t GlobalVarSize = Inst.getModule()->Layout.GlobalVarSize;
  if (GlobalVarSize > 0) {
    std::memset(Inst.GlobalVarData, 0, GlobalVarSize);
  }

  uint32_t Idx = 0;

  for (uint32_t I = 0; I < Mod.NumImportGlobals; ++I) {
    const auto &Global = Mod.ImportGlobalTable[I];
    uint32_t Offset = Global.Offset;
    std::memcpy(Inst.GlobalVarData + Offset, &Global.Host->Value.Value,
                getWASMTypeSize(Global.Type));
    GlobalInstance &GlobalInst = Inst.Globals[Idx];
    GlobalInst.Offset = Offset;
    GlobalInst.Mutable = Global.Mutable;
    GlobalInst.Type = Global.Type;
#ifdef ZEN_ENABLE_WASM_SIMD
    GlobalInst.Address = Inst.GlobalVarData + Offset;
    if (Global.Host->Linked) {
      const auto &Bindings = Inst.Iso->LinkedGlobals;
      auto It = Bindings.find(Global.Host);
      if (It == Bindings.end()) {
        throw getErrorWithPhase(ErrorCode::UnknownImport,
                                ErrorPhase::Instantiation);
      }
      GlobalInst.Address = It->second;
    }
#endif
    ++Idx;
  }

  for (uint32_t I = 0; I < Mod.NumInternalGlobals; ++I) {
    const auto &Global = Mod.InternalGlobalTable[I];
    uint32_t Offset = Global.Offset;
    uint32_t Size = getWASMTypeSize(Global.Type);

    GlobalInstance &GlobalInst = Inst.Globals[Idx];
    GlobalInst.Offset = Offset;
    GlobalInst.Mutable = Global.Mutable;
    GlobalInst.Type = Global.Type;
#ifdef ZEN_ENABLE_WASM_SIMD
    GlobalInst.Address = Inst.GlobalVarData + Offset;
#endif

    uint8_t *GlobalPtr = Inst.GlobalVarData + Offset;
    const InitExpr Value =
        evalConstExpr(Mod, Inst.Globals, Inst.GlobalVarData,
                      Global.InitExprKind, Global.InitExprVal);
    ZEN_ASSERT(Size <= sizeof(Value));
    std::memcpy(GlobalPtr, &Value, Size);
    ++Idx;
  }
}

void Instantiator::instantiateFunctions(Instance &Inst) {
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  auto &HostFuncPtrs = Inst.HostFuncPtrs;
#define INSERT_HOST_FUNC_PTR(FuncIdx, Ptr)                                     \
  HostFuncPtrs.emplace_back(FuncIdx, Ptr);
#define SORT_HOST_FUNC_PTRS                                                    \
  if (!HostFuncPtrs.empty()) {                                                 \
    uintptr_t HostFuncBoundEnd =                                               \
        HostFuncPtrs.back().second + MAX_NATIVE_FUNC_SIZE;                     \
    HostFuncPtrs.emplace_back(-1, HostFuncBoundEnd);                           \
  }                                                                            \
  std::sort(HostFuncPtrs.begin(), HostFuncPtrs.end(),                          \
            [](const auto &A, const auto &B) { return A.second < B.second; });
#else
#define INSERT_HOST_FUNC_PTR(...)
#define SORT_HOST_FUNC_PTRS
#endif

  const Module &Mod = *Inst.Mod;
  Inst.NumTotalFunctions = Mod.getNumTotalFunctions();

  uint32_t NumImportFunctions = Mod.getNumImportFunctions();
  if (NumImportFunctions > 0) {
    std::memset(Inst.Functions, 0,
                sizeof(FunctionInstance) * NumImportFunctions);
  }
  for (uint32_t I = 0; I < Inst.NumTotalFunctions; ++I) {
    FunctionInstance &FuncInst = Inst.Functions[I];

    bool IsImport = I < NumImportFunctions;
    // Ensure only used when I >= NumImportFunctions
    uint32_t InternalFuncIdx = I - NumImportFunctions;
    uint32_t TypeIdx = IsImport
                           ? Mod.getImportFunction(I).TypeIdx
                           : Mod.getInternalFunction(InternalFuncIdx).TypeIdx;

    TypeEntry &Type = Mod.TypeTable[TypeIdx];
    FuncInst.NumParams = Type.NumParams;
    FuncInst.NumParamCells = Type.NumParamCells;
    FuncInst.NumReturnCells = Type.NumReturnCells;
    FuncInst.ParamTypes = Type.ParamTypes;
    FuncInst.FuncType = &Type;

    if (IsImport) {
      FuncInst.Kind = FunctionKind::Native;
      FuncInst.CodePtr =
          reinterpret_cast<const uint8_t *>(Mod.ImportFunctionTable[I].FuncPtr);
      INSERT_HOST_FUNC_PTR(I, uintptr_t(FuncInst.CodePtr))
    } else {
      FuncInst.Kind = FunctionKind::ByteCode;
      const CodeEntry &Code = Mod.CodeTable[InternalFuncIdx];
      FuncInst.NumLocals = Code.NumLocals;
      FuncInst.NumLocalCells = Code.NumLocalCells;
      FuncInst.LocalTypes = Code.LocalTypes;
      FuncInst.LocalOffsets = Code.LocalOffsets;
      FuncInst.MaxStackSize = Code.MaxStackSize;
      FuncInst.MaxBlockDepth = Code.MaxBlockDepth;
      const uint8_t *PreparedCode =
          Mod.InterpreterBodies.empty()
              ? nullptr
              : Mod.InterpreterBodies[InternalFuncIdx];
      FuncInst.CodePtr = PreparedCode ? PreparedCode : Code.CodePtr;
#ifdef ZEN_ENABLE_JIT
      FuncInst.JITCodePtr = Code.JITCodePtr;
#endif
      FuncInst.CodeSize = Code.CodeSize;
    }

#ifdef ZEN_ENABLE_JIT
    Inst.FuncTypeIdxs[I] = TypeIdx;
    Inst.JITFuncPtrs[I] = reinterpret_cast<uintptr_t>(
        IsImport ? FuncInst.CodePtr : FuncInst.JITCodePtr);
#endif
  }

  SORT_HOST_FUNC_PTRS
}

void Instantiator::instantiateTables(Instance &Inst) {
  const Module &Mod = *Inst.Mod;
  Inst.NumTotalTables = Mod.getNumTotalTables();

  uint32_t *TableElemStart = reinterpret_cast<uint32_t *>(
      (uintptr_t)Inst.Tables + Inst.Mod->Layout.TableInstancesSize);

  for (uint32_t I = 0; I < Inst.NumTotalTables; ++I) {
    TableInstance &TableInst = Inst.Tables[I];
    if (I < Mod.NumImportTables) {
      const auto &Table = Mod.ImportTableTable[I];
      TableInst.CurSize = Table.InitSize;
      TableInst.MaxSize = Table.MaxSize;
    } else {
      const auto &Table = Mod.InternalTableTable[I - Mod.NumImportTables];
      TableInst.CurSize = Table.InitSize;
      TableInst.MaxSize = Table.MaxSize;
    }

    TableInst.MaxSize =
        std::min(TableInst.MaxSize,
                 Inst.Iso->getRuntime()->getConfig().MaxWasmTableElements);
    std::memset(TableElemStart, -1, TableInst.CurSize * sizeof(uint32_t));
    if (I < Mod.NumImportTables) {
      const auto &Elements = Mod.ImportTableTable[I].Host->Elements;
      std::copy(Elements.begin(), Elements.end(), TableElemStart);
    }
    TableInst.Elements = TableElemStart;
    TableElemStart += TableInst.CurSize;
  }

  for (uint32_t I = 0; I < Mod.NumElementSegments; ++I) {
    const auto &Element = Mod.ElementTable[I];
    if (Element.IsPassive) {
      Inst.ElemSegDropped[I] = Element.IsDeclarative ? 1 : 0;
      continue;
    }
    TableInstance &TableInst = Inst.Tables[Element.TableIdx];
    const uint32_t Offset = static_cast<uint32_t>(
        evalConstExpr(Mod, Inst.Globals, Inst.GlobalVarData,
                      Element.InitExprKind, Element.InitExprVal)
            .I32);

    const uint32_t NumFuncIdxs = Element.NumFuncIdxs;
    uint32_t ElemBoundary = 0;
    if (Offset > TableInst.CurSize ||
        utils::addOverflow(Offset, NumFuncIdxs, ElemBoundary) ||
        ElemBoundary > TableInst.CurSize) {
#ifdef ZEN_ENABLE_DWASM
      throw getError(ErrorCode::DWasmModuleFormatInvalid);
#else
      throw getError(ErrorCode::ElementsSegmentDoesNotFit);
#endif
    }

    if (NumFuncIdxs > 0) {
      std::memcpy(TableInst.Elements + Offset, Element.FuncIdxs,
                  NumFuncIdxs * sizeof(uint32_t));
    }
    // Active element segments are implicitly dropped upon instantiation.
    Inst.ElemSegDropped[I] = 1;
  }
}

static void checkAndUpdateMemPages(uint32_t VmMaxMemPages, uint32_t CurMemPages,
                                   uint32_t *MaxMemPages) {
  if (VmMaxMemPages > 0) {
    if (CurMemPages > VmMaxMemPages) {
#ifdef ZEN_ENABLE_DWASM
      // getError maps MemorySizeTooLarge to DWasmModuleTooLargeInitMemoryPages
      // (isDWasm() == true), which trips ZEN_ASSERT(!Err.isDWasm()) in
      // getErrorWithPhase (src/common/errors.cpp:180).
      throw getError(ErrorCode::MemorySizeTooLarge);
#else
      throw getErrorWithPhase(ErrorCode::MemorySizeTooLarge,
                              ErrorPhase::Instantiation);
#endif
    }
    *MaxMemPages = std::min(*MaxMemPages, VmMaxMemPages);
  }
}

void Instantiator::initMemoryByDataSegments(Instance &Inst) {
  const Module *Mod = Inst.Mod;
  for (uint32_t I = 0; I < Mod->NumDataSegments; ++I) {
    const auto &DataSeg = Mod->DataTable[I];
    // Passive segments start available; active segments are implicitly dropped
    // after instantiation (even when pre-filled from the shared mmap image).
    Inst.DataSegDropped[I] = DataSeg.IsPassive ? 0 : 1;
    if (DataSeg.IsPassive || Inst.DataSegsInited) {
      continue;
    }
    uint32_t MemIdx = DataSeg.MemIdx;
    // should checked if MemIndex is valid in loader
    MemoryInstance &MemInst = Inst.getMemoryInst(MemIdx);

    const uint32_t Offset = static_cast<uint32_t>(
        evalConstExpr(*Mod, Inst.Globals, Inst.GlobalVarData,
                      DataSeg.InitExprKind, DataSeg.InitExprVal)
            .I32);

    uint32_t DataBoundary;
    if (Offset > MemInst.MemSize ||
        utils::addOverflow(Offset, DataSeg.Size, DataBoundary) ||
        DataBoundary > MemInst.MemSize) {
      throw getError(ErrorCode::DataSegmentDoesNotFit);
    }

    if (MemInst.MemBase && DataSeg.Size > 0) {
      std::memcpy(MemInst.MemBase + Offset,
                  Mod->getWASMBytecode() + DataSeg.Offset, DataSeg.Size);
    }
  }
  Inst.DataSegsInited = true;
}

void Instantiator::instantiateMemories(Instance &Inst) {
  const Module &Mod = *Inst.Mod;
  const uint32_t NumMemories = Mod.getNumTotalMemories();
  if (NumMemories > Mod.memoryLimit()) {
#ifdef ZEN_ENABLE_DWASM
    // getError maps TooManyMemories to DWasmModuleElementTooLarge
    // (isDWasm() == true), which trips ZEN_ASSERT(!Err.isDWasm()) in
    // getErrorWithPhase (src/common/errors.cpp:180).
    throw getError(ErrorCode::TooManyMemories);
#else
    throw getErrorWithPhase(ErrorCode::TooManyMemories,
                            ErrorPhase::Instantiation);
#endif
  }

  // Destruction after a failed allocation must only visit initialized slots.
  uint32_t VmMaxMemPages = Inst.getRuntime()->getVmMaxMemoryPages();

  for (uint32_t I = 0; I < NumMemories; ++I) {
    MemoryInstance &MemInst = Inst.Memories[I];
    MemInst = {};
    ++Inst.NumTotalMemories;

    if (I < Mod.NumImportMemories) {
      const auto &ImportMem = Mod.ImportMemoryTable[I];
      if (ImportMem.StorageIndex != I) {
        continue;
      }
      uint32_t CurMemPages = ImportMem.InitPages;
      uint32_t MaxMemPages = ImportMem.MaxPages;
      checkAndUpdateMemPages(VmMaxMemPages, CurMemPages, &MaxMemPages);
      MemInst.CurPages = CurMemPages;
      MemInst.MaxPages = MaxMemPages;

      MemInst.MemBase = nullptr;
      MemInst.MemEnd = nullptr;
      MemInst.MemSize = 0;
      MemInst.Kind = WasmMemoryDataType::WM_MEMORY_DATA_TYPE_NO_DATA;
    } else {
      uint32_t InternalMemIdx = I - Mod.NumImportMemories;
      const auto &Mem = Mod.InternalMemoryTable[InternalMemIdx];
      uint32_t CurMemPages = Mem.InitSize;

      uint32_t MaxMemPages = Mem.MaxSize;
      checkAndUpdateMemPages(VmMaxMemPages, CurMemPages, &MaxMemPages);
      MemInst.CurPages = CurMemPages;
      MemInst.MaxPages = MaxMemPages;

      if (!MemInst.CurPages) {
        MemInst.MemSize = 0;
        MemInst.MemBase = nullptr;
        MemInst.MemEnd = nullptr;
        MemInst.Kind = WasmMemoryDataType::WM_MEMORY_DATA_TYPE_NO_DATA;
      }
    }

    MemInst.MaxPages =
        std::min(MemInst.MaxPages,
                 Inst.Iso->getRuntime()->getConfig().MaxWasmMemoryPages);
    uint64_t TotalMemSize =
        MemInst.CurPages * uint64_t(common::DefaultBytesNumPerPage);
    // WebAssembly Linear Memory spec allows declaring up to 65536 pages
    // (4 GiB), while DTVM stores byte size in 32-bit fields (MemorySizeIdx is
    // I32Type and x64 Singlepass SoftMemCheck caches r12d). Match
    // Instance::growLinearMemory (instance.cpp:227) and fail instantiation
    // cleanly with MmapFailed rather than aborting or wrapping at 4 GiB.
    if (TotalMemSize >= UINT32_MAX) {
      throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Instantiation);
    }

    auto *MemAllocator = Inst.getWasmMemoryAllocator();
    bool DataSegsInited = false;

    WasmMemoryData NewMemDataStruct =
        MemAllocator->allocInitWasmMemory(TotalMemSize, DataSegsInited);
    if (!NewMemDataStruct.MemoryData &&
        (TotalMemSize > 0 || !Mod.checkUseSoftLinearMemoryCheck())) {
      throw getErrorWithPhase(ErrorCode::MmapFailed, ErrorPhase::Instantiation);
    }
    Inst.DataSegsInited = DataSegsInited;

    MemInst.MemSize = TotalMemSize;
    MemInst.MemBase = reinterpret_cast<uint8_t *>(NewMemDataStruct.MemoryData);
    if (I < Mod.NumImportMemories) {
      const auto &Data = Mod.ImportMemoryTable[I].Host->Data;
      if (!Data.empty()) {
        std::memcpy(MemInst.MemBase, Data.data(), Data.size());
      }
    }
    MemInst.Kind = NewMemDataStruct.Type;
    MemInst.MemEnd = MemInst.MemBase ? MemInst.MemBase + TotalMemSize : nullptr;
  }

  initMemoryByDataSegments(Inst);
}

#ifdef ZEN_ENABLE_BUILTIN_WASI
// will move the following to other place soon.
void Instantiator::instantiateWasi(Instance &Inst) {
  Runtime *RT = Inst.getRuntime();

  HostModule *HostMod =
      RT->resolveHostModule(WASM_SYMBOL_wasi_snapshot_preview1);
  ZEN_ASSERT(HostMod);

  const BuiltinModuleDesc *HostModDesc = HostMod->getModuleDesc();
  ZEN_ASSERT(HostModDesc);

  uint32_t Argc = 0, NumEnvs = 0, NumDirs = 0, ArgvBufSize = 0, EnvBufSize = 0;
  auto *ArgvList = RT->getWASIArgs(Argc);
  auto *ArgvBuf = RT->getWASIArgsBuf(ArgvBufSize);
  auto *EnvList = RT->getWASIEnvs(NumEnvs);
  auto *EnvBuf = RT->getWASIEnvsBuf(EnvBufSize);
  auto *DirList = RT->getWASIDirs(NumDirs);

  void *WASICtx = HostModDesc->_init_ctx_func(
      HostMod->getVNMIEnv(), DirList, NumDirs, EnvList, NumEnvs, EnvBuf,
      EnvBufSize, const_cast<char **>(ArgvList), Argc, ArgvBuf, ArgvBufSize);

  // temporally store wasi ctx into instance, will move to wni later.
  Inst.WASICtx = (host::WASIContext *)WASICtx;
}
#endif

void Instantiator::instantiate(Instance &Inst) {
  const Module &Mod = *Inst.Mod;

  instantiateGlobals(Inst);

  instantiateFunctions(Inst);

  instantiateTables(Inst);

  instantiateMemories(Inst);

#ifdef ZEN_ENABLE_BUILTIN_WASI
  if (!Inst.getRuntime()->getConfig().DisableWASI) {
    instantiateWasi(Inst);
  }
#endif

  uint32_t StartFuncIdx = Mod.getStartFuncIdx();
  if (StartFuncIdx != -1u) {
    Runtime *RT = Inst.getRuntime();
    std::vector<common::TypedValue> Results;
    if (!RT->callWasmFunction(Inst, StartFuncIdx, {}, Results)) {
      throw common::Error(Inst.getError());
    }
  }
}

} // namespace zen::action
