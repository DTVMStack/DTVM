// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/instance.h"

#include "action/instantiator.h"
#include "common/enums.h"
#include "common/errors.h"
#include "common/traphandler.h"
#include "entrypoint/entrypoint.h"
#include "runtime/config.h"
#include "runtime/isolation.h"
#include <algorithm>
#include <cstring>

namespace zen::runtime {

using namespace common;

#ifdef ZEN_ENABLE_WASM_SIMD
bool Instance::registerVectorGlobals(const std::string &ModuleName) {
  auto &RT = *getRuntime();
  const auto Alias = probeSymbol(ModuleName.data(), ModuleName.size());
  std::vector<const ExportEntry *> Exports;
  for (uint32_t I = 0; I < Mod->NumExports; ++I) {
    const auto &Export = Mod->ExportTable[I];
    if (Export.Kind != EXPORT_GLOBAL ||
        getGlobalType(Export.ItemIdx) != WASMType::V128) {
      continue;
    }
    // Check the whole registration before publishing any field.
    if (Alias != WASM_SYMBOL_NULL &&
        (RT.resolveHostModule(Alias) ||
         RT.resolveHostImport(Alias, Export.Name))) {
      return false;
    }
    Exports.push_back(&Export);
  }

  std::unordered_map<uint32_t, uint8_t *> Cells;
  for (const auto *Entry : Exports) {
    const auto &Export = *Entry;
    auto &Global = Globals[Export.ItemIdx];
    HostGlobal Host{{UntypedValue{}, WASMType::V128}, Global.Mutable, true};
    std::memcpy(&Host.Value.Value.Vec, getGlobalAddr(Export.ItemIdx),
                sizeof(V128));
    size_t Length = 0;
    const char *Name =
        RT.getSymbolPool()->dumpSymbolString(Export.Name, &Length);
    if (!RT.registerHostImport(ModuleName, std::string(Name, Length), Host)) {
      return false;
    }
    const auto *Import = RT.resolveHostImport(
        probeSymbol(ModuleName.data(), ModuleName.size()), Export.Name);
    if (Global.Address == GlobalVarData + Global.Offset) {
      // The loader assigns the same offset to repeated mutable imports.
      auto &Cell = Cells[Global.Offset];
      if (!Cell) {
        Cell = reinterpret_cast<uint8_t *>(
            &Iso->VectorCells.emplace_back(Host.Value.Value.Vec));
      }
      Global.Address = Cell;
    }
    Iso->LinkedGlobals.emplace(&std::get<HostGlobal>(*Import), Global.Address);
  }
  for (uint32_t I = 0; I < Mod->NumImportGlobals; ++I) {
    auto It = Cells.find(Globals[I].Offset);
    if (It != Cells.end()) {
      Globals[I].Address = It->second;
    }
  }
  return true;
}
#endif

WasmMemoryData MemoryInstance::getWasmMemoryData() {
  return WasmMemoryData{
      .Type = Kind,
      .MemoryData = MemBase,
      .MemorySize = MemSize,
  };
}

// If you want to modify this function, please make sure that you have
// understood the alignment requirements
void Module::InstanceLayout::compute() {
  const uint32_t NumFunctions = Mod.getNumTotalFunctions();
  const uint32_t NumGlobals = Mod.getNumTotalGlobals();
  const uint32_t NumTables = Mod.getNumTotalTables();
  const uint32_t NumMemories = Mod.getNumTotalMemories();

  InstanceSize = ZEN_ALIGN(sizeof(Instance), Alignment);
  FuncInstancesSize =
      ZEN_ALIGN(sizeof(FunctionInstance) * NumFunctions, Alignment);
  GlobalInstancesSize =
      ZEN_ALIGN(sizeof(GlobalInstance) * NumGlobals, Alignment);
  ResultSlotsOffset = ZEN_ALIGN(Mod.GlobalVarSize, Alignment);
  uint16_t MaxResults = 0;
  for (uint32_t I = 0; I < Mod.NumTypes; ++I) {
    MaxResults = std::max(MaxResults, Mod.TypeTable[I].NumReturns);
  }
#if defined(ZEN_ENABLE_WASM_SIMD) && defined(ZEN_ENABLE_MULTIPASS_JIT)
  // Compiled SIMD helpers borrow three slots between guest calls.
  if (Mod.getFeatures().SIMD)
    MaxResults = std::max<uint16_t>(MaxResults, 3);
#endif
  GlobalVarSize = resultOffset(MaxResults > 1 ? MaxResults : 0);
  TableInstancesSize = ZEN_ALIGN(sizeof(TableInstance) * NumTables, Alignment);
  TableElemsSize = 0;
  for (size_t I = 0; I < Mod.NumImportTables; ++I) {
    TableElemsSize += Mod.ImportTableTable[I].InitSize * sizeof(uint32_t);
  }
  for (size_t I = 0; I < Mod.NumInternalTables; ++I) {
    TableElemsSize += Mod.InternalTableTable[I].InitSize * sizeof(uint32_t);
  }
  TableElemsSize = ZEN_ALIGN(TableElemsSize, Alignment);
  // at least malloc one memory instance after Instance object
  // because callNative.S will visit Instance::MemoryInstance::_memory_base
  MemoryInstancesSize = ZEN_ALIGN(
      sizeof(MemoryInstance) * (NumMemories > 0 ? NumMemories : 1), Alignment);

  TotalSize = InstanceSize + FuncInstancesSize + GlobalInstancesSize +
              GlobalVarSize + TableInstancesSize + TableElemsSize +
              MemoryInstancesSize;

  GlobalVarBaseOffset = InstanceSize + FuncInstancesSize + GlobalInstancesSize;
  TableElemBaseOffset =
      GlobalVarBaseOffset + GlobalVarSize + TableInstancesSize;
  TableElemSizeOffset =
      GlobalVarBaseOffset + GlobalVarSize + offsetof(TableInstance, CurSize);

  size_t MemoryInstanceOffset = TableElemBaseOffset + TableElemsSize;
  MemoryBaseOffset = MemoryInstanceOffset + offsetof(MemoryInstance, MemBase);
  MemorySizeOffset = MemoryInstanceOffset + offsetof(MemoryInstance, MemSize);
  MemoryPagesOffset = MemoryInstanceOffset + offsetof(MemoryInstance, CurPages);

#ifdef ZEN_ENABLE_JIT
  FuncPtrsSize = ZEN_ALIGN(NumFunctions * sizeof(uintptr_t), Alignment);
  FuncTypeIndexesSize = ZEN_ALIGN(NumFunctions * sizeof(uint32_t), Alignment);
  TotalSize += FuncPtrsSize + FuncTypeIndexesSize;

  FuncPtrsBaseOffset =
      TableElemBaseOffset + TableElemsSize + MemoryInstancesSize;
  FuncTypeIndexesBaseOffset = FuncPtrsBaseOffset + FuncPtrsSize;

  StackBoundaryOffset = offsetof(Instance, JITStackBoundary);
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  TracesSize = ZEN_ALIGN(MAX_TRACE_LENGTH * sizeof(uint32_t), Alignment);
  TotalSize += TracesSize;
#endif // ZEN_ENABLE_DUMP_CALL_STACK
#endif // ZEN_ENABLE_JIT

  DataSegDroppedSize = ZEN_ALIGN(Mod.NumDataSegments, Alignment);
  ElemSegDroppedSize = ZEN_ALIGN(Mod.NumElementSegments, Alignment);
  TotalSize += DataSegDroppedSize + ElemSegDroppedSize;

  ExceptionOffset = offsetof(Instance, Err.ErrCode);
  GasOffset = offsetof(Instance, Gas);

#ifdef ZEN_ENABLE_DWASM
  StackCostOffset = offsetof(Instance, StackCost);
  InHostAPIOffset = offsetof(Instance, InHostAPI);
#endif
}

InstanceUniquePtr Instance::newInstance(Isolation &Iso, const Module &Mod,
                                        uint64_t GasLimit) {
  static_assert(offsetof(Instance, GlobalVarData) == 0x40,
                "callNative.S assumes Instance::GlobalVarData at 0x40");
  static_assert(offsetof(Instance, Memories) == 0x50,
                "callNative.S assumes Instance::Memories at 0x50");
#ifdef ZEN_ENABLE_JIT
  static_assert(offsetof(Instance, JITStackSize) == 0x68,
                "callNative.S assumes Instance::JITStackSize at 0x68");
  static_assert(offsetof(Instance, JITStackBoundary) == 0x70,
                "callNative.S assumes Instance::JITStackBoundary at 0x70");
#endif
#ifdef ZEN_ENABLE_CPU_EXCEPTION
  [[maybe_unused]] static bool _ =
      common::traphandler::initPlatformTrapHandler();
#endif // ZEN_ENABLE_CPU_EXCEPTION

  // Table elements are inline in the instance allocation. Check minima
  // before allocating that layout, including for imported resources.
  const auto &Config = Iso.getRuntime()->getConfig();
  for (uint32_t I = 0; I < Mod.getNumTotalTables(); ++I) {
    const auto Size =
        I < Mod.NumImportTables
            ? Mod.ImportTableTable[I].InitSize
            : Mod.InternalTableTable[I - Mod.NumImportTables].InitSize;
    if (Size > Config.MaxWasmTableElements) {
      throw common::getError(ErrorCode::WasmTableLimitExceeded);
    }
  }
  for (uint32_t I = 0; I < Mod.getNumTotalMemories(); ++I) {
    const auto Pages =
        I < Mod.NumImportMemories
            ? Mod.ImportMemoryTable[I].InitPages
            : Mod.InternalMemoryTable[I - Mod.NumImportMemories].InitSize;
    if (Pages > Config.MaxWasmMemoryPages) {
      throw common::getError(ErrorCode::WasmMemoryLimitExceeded);
    }
  }

  const auto &Layout = Mod.Layout;
  Runtime *RT = Mod.getRuntime();
  void *Buf = RT->allocate(Layout.TotalSize, Layout.Alignment);
  ZEN_ASSERT(Buf);

  InstanceUniquePtr Inst(new (Buf) Instance(Mod, *RT));

  Inst->Iso = &Iso;

  Inst->Functions = reinterpret_cast<FunctionInstance *>((uintptr_t)Buf +
                                                         Layout.InstanceSize);
  Inst->Globals = reinterpret_cast<GlobalInstance *>(
      (uintptr_t)Inst->Functions + Layout.FuncInstancesSize);
  Inst->GlobalVarData = reinterpret_cast<uint8_t *>((uintptr_t)Inst->Globals +
                                                    Layout.GlobalInstancesSize);
  Inst->Tables = reinterpret_cast<TableInstance *>(
      (uintptr_t)Inst->GlobalVarData + Layout.GlobalVarSize);
  Inst->Memories = reinterpret_cast<MemoryInstance *>(
      (uintptr_t)Inst->Tables + Layout.TableInstancesSize +
      Layout.TableElemsSize);

  uintptr_t TailPtr =
      reinterpret_cast<uintptr_t>(Inst->Memories) + Layout.MemoryInstancesSize;
#ifdef ZEN_ENABLE_JIT
  Inst->JITFuncPtrs = reinterpret_cast<uintptr_t *>(TailPtr);
  TailPtr += Layout.FuncPtrsSize;
  Inst->FuncTypeIdxs = reinterpret_cast<uint32_t *>(TailPtr);
  TailPtr += Layout.FuncTypeIndexesSize;
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  Inst->Traces = reinterpret_cast<int32_t *>(TailPtr);
  TailPtr += Layout.TracesSize;
#endif // ZEN_ENABLE_DUMP_CALL_STACK
#endif // ZEN_ENABLE_JIT

  Inst->DataSegDropped = Layout.DataSegDroppedSize
                             ? reinterpret_cast<uint8_t *>(TailPtr)
                             : nullptr;
  TailPtr += Layout.DataSegDroppedSize;
  Inst->ElemSegDropped = Layout.ElemSegDroppedSize
                             ? reinterpret_cast<uint8_t *>(TailPtr)
                             : nullptr;

  Inst->setGas(GasLimit);
  Inst->RemainingFuel = RT->getConfig().WasmFuel;
  Inst->Interrupt = RT->getConfig().WasmInterrupt;

  action::Instantiator Instantiator;
  Instantiator.instantiate(*Inst);

  return Inst;
}

Instance::~Instance() {
  for (uint32_t I = 0; I < NumTotalMemories; ++I) {
    if (Memories[I].MemBase) {
      getWasmMemoryAllocator()->freeWasmMemory(Memories[I].getWasmMemoryData());
      Memories[I].MemBase = nullptr;
      Memories[I].MemEnd = nullptr;
      Memories[I].MemSize = 0;
    }
  }

#ifdef ZEN_ENABLE_BUILTIN_WASI
  // will move the following to other place soon.
  if (WASICtx) {
    Runtime *RT = getRuntime();
    HostModule *HostMod =
        RT->resolveHostModule(common::WASM_SYMBOL_wasi_snapshot_preview1);
    if (!HostMod) {
      return;
    }

    const BuiltinModuleDesc *ModDesc = HostMod->getModuleDesc();
    if (!ModDesc) {
      return;
    }

    ModDesc->_destroy_ctx_func(HostMod->getVNMIEnv(), WASICtx);

    WASICtx = nullptr;
  }
#endif
}

// ==================== Memory Accessing Methods ====================

WasmMemoryAllocator *Instance::getWasmMemoryAllocator() {
  return const_cast<Module *>(Mod)->getMemoryAllocator();
}

void Instance::protectMemoryAgain() {
  for (uint32_t I = 0; I < NumTotalMemories; ++I)
    WasmMemoryAllocator::refreshMemoryProtection(
        Memories[I].getWasmMemoryData());
}

bool Instance::growLinearMemory(uint32_t MemIdx, uint32_t GrowPagesDelta) {
  if (MemIdx >= NumTotalMemories) {
    return false;
  }

  if (!GrowPagesDelta) {
    return true;
  }

  MemoryInstance *Mem = &Memories[MemIdx];
  uint32_t NewMemPages = Mem->CurPages + GrowPagesDelta;
  if (NewMemPages < Mem->CurPages /* integer overflow */
      || NewMemPages > Mem->MaxPages) {
    return false;
  }

  uint64_t NewMemSize = uint64_t(NewMemPages) * common::DefaultBytesNumPerPage;
  if (NewMemSize >= UINT32_MAX) {
    return false;
  }

  auto *MemAllocator = getWasmMemoryAllocator();

  WasmMemoryData NewMemData =
      MemAllocator->enlargeWasmMemory(Mem->getWasmMemoryData(), NewMemSize);
  void *Buf = NewMemData.MemoryData;
  if (!Buf) {
    return false;
  }

  Mem->MemBase = reinterpret_cast<uint8_t *>(Buf);
  Mem->MemEnd = Mem->MemBase + NewMemSize;
  Mem->CurPages = NewMemPages;
  Mem->MemSize = NewMemSize;
  Mem->Kind = NewMemData.Type;

  return true;
}

void *Instance::getNativeMemoryAddr(uint32_t Offset) {
  if (Offset >= Memories[0].MemSize) {
    return nullptr;
  }
  return Memories[0].MemBase + Offset;
}

uint32_t Instance::getMemoryOffset(void *Addr) {
  if (Addr < Memories[0].MemBase ||
      Addr >= Memories[0].MemBase + Memories[0].MemSize) {
    return (uint32_t)-1;
  }
  return (uint8_t *)Addr - Memories[0].MemBase;
}

bool Instance::validatedAppAddr(uint32_t Offset, uint32_t Size) {
  bool Valid = Offset < Memories[0].MemSize && Size <= Memories[0].MemSize &&
               Offset <= Memories[0].MemSize - Size;
  if (!Valid) {
    setExecutionError(common::getError(ErrorCode::OutOfBoundsMemory), 1);
  }
  return Valid;
}

bool Instance::validatedNativeAddr(uint8_t *NativeAddr, uint32_t Size) {
  bool Valid = Memories[0].MemBase <= NativeAddr &&
               Size <= (uintptr_t)Memories[0].MemEnd &&
               NativeAddr <= Memories[0].MemEnd - Size;
  if (!Valid) {
    setExecutionError(common::getError(ErrorCode::OutOfBoundsMemory), 1);
  }
  return Valid;
}

// ==================== Bulk Memory / Table Methods ====================

ErrorCode Instance::memoryInit(uint32_t DataIdx, uint32_t Dst, uint32_t Src,
                               uint32_t Len) {
  ZEN_ASSERT(DataIdx < Mod->getNumDataSegments());
  ZEN_ASSERT(NumTotalMemories > 0);
  const DataEntry &Seg = *Mod->getDataEntry(DataIdx);
  const uint64_t SrcSize = DataSegDropped[DataIdx] ? 0ULL : uint64_t(Seg.Size);
  MemoryInstance &Mem = Memories[0];
  if (uint64_t(Src) + uint64_t(Len) > SrcSize ||
      uint64_t(Dst) + uint64_t(Len) > Mem.MemSize) {
    return ErrorCode::OutOfBoundsMemory;
  }
  if (Len > 0) {
    std::memcpy(Mem.MemBase + Dst, Mod->getWASMBytecode() + Seg.Offset + Src,
                Len);
  }
  return ErrorCode::NoError;
}

void Instance::dataDrop(uint32_t DataIdx) {
  ZEN_ASSERT(DataIdx < Mod->getNumDataSegments());
  DataSegDropped[DataIdx] = 1;
}

ErrorCode Instance::memoryCopy(uint32_t Dst, uint32_t Src, uint32_t Len) {
  ZEN_ASSERT(NumTotalMemories > 0);
  MemoryInstance &Mem = Memories[0];
  if (uint64_t(Src) + uint64_t(Len) > Mem.MemSize ||
      uint64_t(Dst) + uint64_t(Len) > Mem.MemSize) {
    return ErrorCode::OutOfBoundsMemory;
  }
  if (Len > 0) {
    std::memmove(Mem.MemBase + Dst, Mem.MemBase + Src, Len);
  }
  return ErrorCode::NoError;
}

ErrorCode Instance::memoryFill(uint32_t Dst, uint32_t Val, uint32_t Len) {
  ZEN_ASSERT(NumTotalMemories > 0);
  MemoryInstance &Mem = Memories[0];
  if (uint64_t(Dst) + uint64_t(Len) > Mem.MemSize) {
    return ErrorCode::OutOfBoundsMemory;
  }
  if (Len > 0) {
    std::memset(Mem.MemBase + Dst, static_cast<uint8_t>(Val), Len);
  }
  return ErrorCode::NoError;
}

ErrorCode Instance::tableInit(uint32_t TableIdx, uint32_t ElemIdx, uint32_t Dst,
                              uint32_t Src, uint32_t Len) {
  ZEN_ASSERT(TableIdx < NumTotalTables);
  ZEN_ASSERT(ElemIdx < Mod->getNumElementSegments());
  const ElemEntry &Seg = *Mod->getElemEntry(ElemIdx);
  const uint64_t SrcSize =
      ElemSegDropped[ElemIdx] ? 0ULL : uint64_t(Seg.NumFuncIdxs);
  TableInstance &Table = Tables[TableIdx];
  if (uint64_t(Src) + uint64_t(Len) > SrcSize ||
      uint64_t(Dst) + uint64_t(Len) > uint64_t(Table.CurSize)) {
    return ErrorCode::UndefinedElement;
  }
  if (Len > 0) {
    std::memcpy(Table.Elements + Dst, Seg.FuncIdxs + Src,
                size_t(Len) * sizeof(uint32_t));
  }
  return ErrorCode::NoError;
}

void Instance::elemDrop(uint32_t ElemIdx) {
  ZEN_ASSERT(ElemIdx < Mod->getNumElementSegments());
  ElemSegDropped[ElemIdx] = 1;
}

ErrorCode Instance::tableCopy(uint32_t DstTableIdx, uint32_t SrcTableIdx,
                              uint32_t Dst, uint32_t Src, uint32_t Len) {
  ZEN_ASSERT(DstTableIdx < NumTotalTables);
  ZEN_ASSERT(SrcTableIdx < NumTotalTables);
  TableInstance &DstTable = Tables[DstTableIdx];
  TableInstance &SrcTable = Tables[SrcTableIdx];
  if (uint64_t(Src) + uint64_t(Len) > uint64_t(SrcTable.CurSize) ||
      uint64_t(Dst) + uint64_t(Len) > uint64_t(DstTable.CurSize)) {
    return ErrorCode::UndefinedElement;
  }
  if (Len > 0) {
    std::memmove(DstTable.Elements + Dst, SrcTable.Elements + Src,
                 size_t(Len) * sizeof(uint32_t));
  }
  return ErrorCode::NoError;
}

// ==================== Error/Exception Methods ====================

void Instance::setExecutionError(const Error &NewErr, uint32_t IgnoredDepth,
                                 common::traphandler::TrapState TS) {
  ZEN_ASSERT(NewErr.getPhase() == common::ErrorPhase::Execution);

  setError(NewErr);

  const ErrorCode Code = NewErr.getCode();
  bool OutOfGas = Code == ErrorCode::GasLimitExceeded;
#ifdef ZEN_ENABLE_DWASM
  OutOfGas |= Code == ErrorCode::DWasmOutOfGas;
#endif
  if (OutOfGas) {
    setGas(0); // gas left
  }

#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  auto Mode = getRuntime()->getConfig().Mode;
  using common::RunMode;
#ifdef ZEN_USE_LLVM_IR
  // LLVM Wasm bodies record their own frames during explicit error returns.
  if (Mode == RunMode::MultipassMode) {
    return;
  }
#endif
  if (Mode == RunMode::SinglepassMode || Mode == RunMode::MultipassMode) {
    if (NumTraces == 0 &&
        !(NewErr.isEmpty() || NewErr.getCode() == ErrorCode::InstanceExit)) {
      // // jit trace need only set once
      createCallStackOnJIT(IgnoredDepth + 1, TS);
    }
  }
#endif // ZEN_ENABLE_DUMP_CALL_STACK
}

void Instance::exit(int32_t ExitCode) {
  this->InstanceExitCode = ExitCode;
  setExceptionByHostapi(common::getError(ErrorCode::InstanceExit));
}

#ifdef ZEN_ENABLE_JIT

void Instance::checkExecutionControlsOnJIT(Instance *Inst) {
  auto Err = Inst->checkExecutionControls();
  if (Err != ErrorCode::NoError) {
    // Generated code checks the error on return. setExecutionError would
    // also zero the independent gas balance on fuel exhaustion.
    Inst->setError(common::getError(Err));
  }
}

int32_t Instance::growInstanceMemoryOnJIT(Instance *Inst,
                                          uint32_t GrowPagesDelta) {
  uint32_t PrevNumPages = Inst->getDefaultMemoryInst().CurPages;
  ZEN_ASSERT(PrevNumPages < (1U << 31));
  if (Inst->growLinearMemory(0, GrowPagesDelta)) {
    return static_cast<int32_t>(PrevNumPages);
  }
  return -1;
}

void Instance::memoryInitOnJIT(Instance *Inst, uint32_t DataIdx, uint32_t Dst,
                               uint32_t Src, uint32_t Len) {
  ErrorCode Err = Inst->memoryInit(DataIdx, Dst, Src, Len);
  if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
    triggerInstanceExceptionOnJIT(Inst, Err);
  }
}

void Instance::dataDropOnJIT(Instance *Inst, uint32_t DataIdx) {
  Inst->dataDrop(DataIdx);
}

void Instance::memoryCopyOnJIT(Instance *Inst, uint32_t Dst, uint32_t Src,
                               uint32_t Len) {
  ErrorCode Err = Inst->memoryCopy(Dst, Src, Len);
  if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
    triggerInstanceExceptionOnJIT(Inst, Err);
  }
}

void Instance::memoryFillOnJIT(Instance *Inst, uint32_t Dst, uint32_t Val,
                               uint32_t Len) {
  ErrorCode Err = Inst->memoryFill(Dst, Val, Len);
  if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
    triggerInstanceExceptionOnJIT(Inst, Err);
  }
}

void Instance::tableInitOnJIT(Instance *Inst, uint32_t TableIdx,
                              uint32_t ElemIdx, uint32_t Dst, uint32_t Src,
                              uint32_t Len) {
  ErrorCode Err = Inst->tableInit(TableIdx, ElemIdx, Dst, Src, Len);
  if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
    triggerInstanceExceptionOnJIT(Inst, Err);
  }
}

void Instance::elemDropOnJIT(Instance *Inst, uint32_t ElemIdx) {
  Inst->elemDrop(ElemIdx);
}

void Instance::tableCopyOnJIT(Instance *Inst, uint32_t DstTableIdx,
                              uint32_t SrcTableIdx, uint32_t Dst, uint32_t Src,
                              uint32_t Len) {
  ErrorCode Err = Inst->tableCopy(DstTableIdx, SrcTableIdx, Dst, Src, Len);
  if (ZEN_UNLIKELY(Err != ErrorCode::NoError)) {
    triggerInstanceExceptionOnJIT(Inst, Err);
  }
}

void Instance::setInstanceExceptionOnJIT(Instance *Inst,
                                         common::ErrorCode ErrCode) {
  Inst->setExecutionError(common::getError(ErrCode), 1,
                          common::traphandler::TrapState{});
}

void Instance::throwInstanceExceptionOnJIT(Instance *Inst) {
#ifdef ZEN_ENABLE_CPU_EXCEPTION
  SAVE_HOSTAPI_FRAME_POINTER_TO_TLS

  utils::throwCpuIllegalInstructionTrap();
#endif // ZEN_ENABLE_CPU_EXCEPTION
}

void Instance::triggerInstanceExceptionOnJIT(Instance *Inst,
                                             common::ErrorCode ErrCode) {
  // Not use setInstanceExceptionOnJIT instead of the following code, because we
  // need correct `ignored_depth`
  Inst->setExecutionError(common::getError(ErrCode), 1,
                          common::traphandler::TrapState{});

  throwInstanceExceptionOnJIT(Inst);
}

void Instance::memSetI16OnJIT(uint8_t *Dst, uint32_t Val, uint64_t Count) {
  const uint16_t V = static_cast<uint16_t>(Val);
  const uint8_t Lo = static_cast<uint8_t>(V);
  if (V == static_cast<uint16_t>((static_cast<uint16_t>(Lo) << 8) | Lo)) {
    std::memset(Dst, Lo, static_cast<size_t>(Count) * sizeof(uint16_t));
    return;
  }
  for (uint64_t I = 0; I < Count; ++I) {
    std::memcpy(Dst + I * sizeof(uint16_t), &V, sizeof(uint16_t));
  }
}

void Instance::memSetI32OnJIT(uint8_t *Dst, uint32_t Val, uint64_t Count) {
  const uint8_t Lo = static_cast<uint8_t>(Val);
  if (Val == static_cast<uint32_t>(Lo) * 0x01010101u) {
    std::memset(Dst, Lo, static_cast<size_t>(Count) * sizeof(uint32_t));
    return;
  }
  for (uint64_t I = 0; I < Count; ++I) {
    std::memcpy(Dst + I * sizeof(uint32_t), &Val, sizeof(uint32_t));
  }
}

void Instance::memSetI64OnJIT(uint8_t *Dst, uint64_t Val, uint64_t Count) {
  const uint8_t Lo = static_cast<uint8_t>(Val);
  if (Val == static_cast<uint64_t>(Lo) * 0x0101010101010101ULL) {
    std::memset(Dst, Lo, static_cast<size_t>(Count) * sizeof(uint64_t));
    return;
  }
  for (uint64_t I = 0; I < Count; ++I) {
    std::memcpy(Dst + I * sizeof(uint64_t), &Val, sizeof(uint64_t));
  }
}

uint64_t Instance::memScanByteOnJIT(const uint8_t *Base, uint64_t MaxLen,
                                    uint32_t TargetByte) {
  const void *Found = std::memchr(Base, static_cast<int>(TargetByte & 0xffu),
                                  static_cast<size_t>(MaxLen));
  if (!Found) {
    return MaxLen;
  }
  return static_cast<uint64_t>(static_cast<const uint8_t *>(Found) - Base);
}

#ifdef ZEN_ENABLE_DUMP_CALL_STACK
void Instance::createCallStackOnJIT(uint32_t IgnoredDepth,
                                    common::traphandler::TrapState TS) {
  void *FrameAddr = __builtin_frame_address(0);
  std::vector<void *> TraceAddrs;

  void *JITCode = Mod->JITCode;
  void *JITCodeEnd = static_cast<uint8_t *>(JITCode) + Mod->JITCodeSize;

  if (TS.Traces) {
    TraceAddrs = *TS.Traces;
  } else {
    TraceAddrs = utils::createBacktraceUntil(
        FrameAddr, nullptr, nullptr, IgnoredDepth,
        reinterpret_cast<void *>(callNative),
        reinterpret_cast<void *>(callNative_end), JITCode, JITCodeEnd);
  }

  for (size_t I = 0; I < TraceAddrs.size(); ++I) {
    void *RetAddr = TraceAddrs[I];
    // traces maybe from trap handler, so need check again
    if (RetAddr >= reinterpret_cast<void *>(callNative) &&
        RetAddr < reinterpret_cast<void *>(callNative_end)) {
      break;
    }
    int32_t FuncIdx = getFuncIndexByAddrOnJIT(RetAddr);
    Traces[NumTraces++] = FuncIdx;
  }
}

int32_t Instance::getFuncIndexByAddrOnJIT(void *Addr) {
  using common::RunMode;
  // find from internal functions
  RunMode Mode = getRuntime()->getConfig().Mode;
  void *JITCode = Mod->JITCode;
  void *JITCodeEnd = static_cast<uint8_t *>(JITCode) + Mod->JITCodeSize;
  if (Mode == RunMode::SinglepassMode) {
    if (Addr >= JITCode && Addr < JITCodeEnd) {
      uintptr_t *BoundStart = JITFuncPtrs + Mod->NumImportFunctions;
      uintptr_t *BoundEnd = JITFuncPtrs + NumTotalFunctions;
      auto It = std::upper_bound(
          BoundStart, BoundEnd, Addr, [](void *addr, uintptr_t FuncPtr) {
            return addr < reinterpret_cast<void *>(FuncPtr);
          });

      return It - JITFuncPtrs - 1;
    }
  } else if (Mode == RunMode::MultipassMode) {
    const auto &SortedJITFuncPtrs = Mod->getSortedJITFuncPtrs();
    if (Addr >= JITCode && Addr < JITCodeEnd) {
      auto It = std::upper_bound(
          SortedJITFuncPtrs.begin(), SortedJITFuncPtrs.end(), Addr,
          [](void *Addr, const auto &Item) { return Addr > Item.first; });
      if (It != SortedJITFuncPtrs.end()) {
        return static_cast<int32_t>(It->second);
      }
      // the last func_index in _jited_funcs_sort_by_code
      if (!SortedJITFuncPtrs.empty()) {
        return static_cast<int32_t>(
            SortedJITFuncPtrs[SortedJITFuncPtrs.size() - 1].second);
      }
    }
  } else {
    ZEN_ABORT();
  }

  // find from imported functions
  auto It =
      std::upper_bound(HostFuncPtrs.begin(), HostFuncPtrs.end(), Addr,
                       [](void *Addr, const auto &Item) {
                         return Addr < reinterpret_cast<void *>(Item.second);
                       });

  if (It != HostFuncPtrs.begin() && It != HostFuncPtrs.end()) {
    return std::prev(It)->first;
  }

  return -1;
}

void Instance::dumpCallStackOnJIT() {
  using common::WASM_SYMBOL_NULL;
  printf("\n");
  for (uint32_t I = 0; I < NumTraces; ++I) {
    int32_t FuncIdx = Traces[I];
    if (FuncIdx == -1) {
      printf("#%02u  <unknown>\n", I);
      continue;
    }

    char FuncIdxStr[64];
    snprintf(FuncIdxStr, sizeof(FuncIdxStr), "$f%02u", FuncIdx);

    WASMSymbol ModNameSym = WASM_SYMBOL_NULL;
    WASMSymbol FuncNameSym = WASM_SYMBOL_NULL;

    if (uint32_t(FuncIdx) >= Mod->NumImportFunctions) {
      uint32_t InternalFunIdx = FuncIdx - Mod->NumImportFunctions;
      FuncNameSym = Mod->getInternalFunction(InternalFunIdx).Name;
    } else {
      const auto &ImportFunc = Mod->getImportFunction(FuncIdx);
      FuncNameSym = ImportFunc.FieldName;
      ModNameSym = ImportFunc.ModuleName;
    }

    if (FuncNameSym != WASM_SYMBOL_NULL) {
      const char *FuncName = dumpSymbolString(FuncNameSym);
      if (ModNameSym != WASM_SYMBOL_NULL) {
        const char *ModName = dumpSymbolString(ModNameSym);
        printf("#%02u  %s  %s.%s\n", I, FuncIdxStr, ModName, FuncName);
      } else {
        printf("#%02u  %s  %s\n", I, FuncIdxStr, FuncName);
      }
    } else {
      printf("#%02u  %s\n", I, FuncIdxStr);
    }
  }
  printf("\n");
}

#endif // ZEN_ENABLE_DUMP_CALL_STACK

#endif // ZEN_ENABLE_JIT

} // namespace zen::runtime
