// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/module.h"

#include "action/compiler.h"
#include "action/module_loader.h"
#include "common/enums.h"
#include "common/errors.h"
#include "runtime/code_cache.h"
#include "runtime/codeholder.h"
#include "runtime/symbol_wrapper.h"
#include "utils/statistics.h"
#include "utils/wasm.h"
#include <algorithm>
#include <memory>
#include <string>
#include <unordered_set>
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
#include "singlepass/singlepass.h"
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
#include "compiler/compiler.h"
#endif

extern struct VNMInterface_ *vnmi_functions();

namespace zen::runtime {

using namespace common;
using namespace utils;

HostModule::HostModule(Runtime *RT, BuiltinModuleDesc *ModDesc)
    : BaseModule(RT, ModuleType::NATIVE), MainModDesc(ModDesc) {
  _vnmi_env._runtime = RT;
  _vnmi_env._env._functions = vnmi_functions();
};

HostModuleUniquePtr HostModule::newModule(Runtime &RT,
                                          BuiltinModuleDesc *ModDesc) {
  ZEN_ASSERT(ModDesc);

  void *ObjBuf = RT.allocate(sizeof(HostModule));
  ZEN_ASSERT(ObjBuf);

  auto *RawMod = new (ObjBuf) HostModule(&RT, ModDesc);
  HostModuleUniquePtr Mod(RawMod);

  action::HostModuleLoader Loader(*Mod);
  Loader.load();

  return Mod;
}

static bool compareHostFuncName(const NativeFuncDesc *LHS,
                                const NativeFuncDesc *RHS) {
  return LHS->_name < RHS->_name;
}

void HostModule::addFunctions(const BuiltinModuleDesc *HostModDesc,
                              const NativeFuncDesc *HostFuncDescs,
                              uint32_t NumFunctions) {
  ZEN_ASSERT(HostModDesc);
  ZEN_ASSERT(HostFuncDescs && NumFunctions > 0);
  if (HostModMap.find(HostModDesc) != HostModMap.end()) {
    throw getErrorWithExtraMessage(ErrorCode::DuplicateHostModule,
                                   std::string(": ") + HostModDesc->_name);
  }
  for (uint32_t I = 0; I < NumFunctions; ++I) {
    if (std::binary_search(HostFunctionList.begin(), HostFunctionList.end(),
                           &HostFuncDescs[I], compareHostFuncName)) {
      const char *FuncName =
          getSymbolPool()->dumpSymbolString(HostFuncDescs[I]._name);
      throw getErrorWithExtraMessage(ErrorCode::DuplicateHostFunction,
                                     std::string(": ") + FuncName);
    }
    HostFunctionList.push_back(&HostFuncDescs[I]);
  }
  HostModMap[HostModDesc] = HostFuncDescs;
}

bool HostModule::filterFunctions(
    const std::vector<common::StringView> &WhiteList) noexcept {
  std::unordered_set<WASMSymbol> WhiteListSymSet;
  for (const auto &Name : WhiteList) {
    WASMSymbol Sym = probeSymbol(Name.data(), Name.length());
    if (Sym == WASM_SYMBOL_NULL) {
      ZEN_LOG_ERROR("unknown import, '%s.%s' function not found",
                    MainModDesc->_name, Name.data());
      return false;
    }
    WhiteListSymSet.insert(Sym);
  }
  std::vector<const NativeFuncDesc *> NewHostFuncList;
  for (const NativeFuncDesc *HostFuncDesc : HostFunctionList) {
    if (WhiteListSymSet.find(HostFuncDesc->_name) != WhiteListSymSet.end()) {
      NewHostFuncList.push_back(HostFuncDesc);
    }
  }
  HostFunctionList = std::move(NewHostFuncList);
  return true;
}

SysMemPool *HostModule::getMemAllocator() {
  return getRuntime()->getMemAllocator();
}

ConstStringPool *HostModule::getSymbolPool() {
  return getRuntime()->getSymbolPool();
}

bool TypeEntry::isEqual(TypeEntry *Type1, TypeEntry *Type2) {
  ZEN_ASSERT(Type1 != nullptr && Type2 != nullptr);
  if (Type1->NumParams != Type2->NumParams ||
      Type1->NumReturns != Type2->NumReturns) {
    return false;
  }
  if (std::memcmp(Type1->getParamTypes(), Type2->getParamTypes(),
                  sizeof(WASMType) * Type1->NumParams) ||
      std::memcmp(Type1->getReturnTypes(), Type2->getReturnTypes(),
                  sizeof(WASMType) * Type1->NumReturns)) {
    return false;
  }
  return true;
}

std::pair<WASMType, size_t>
Module::InstanceLayout::getGlobalTypeAndOffset(uint32_t GlobalIdx) const {
  // WebAssembly mutable-globals spec: the global index space orders imported
  // globals before module-defined globals, and both occupy contiguous offsets
  // inside Instance::GlobalVarData.
  if (GlobalIdx < Mod.getNumImportGlobals()) {
    const ImportGlobalEntry *Global = Mod.getImportGlobal(GlobalIdx);
    return {
        Global->Type,
        GlobalVarBaseOffset + Global->Offset,
    };
  }
  uint32_t InternalIdx = GlobalIdx - Mod.getNumImportGlobals();
  const auto &Global = Mod.getInternalGlobal(InternalIdx);
  return {
      Global.Type,
      GlobalVarBaseOffset + Global.Offset,
  };
}

Module::Module(Runtime *RT)
    : BaseModule(RT, ModuleType::WASM), Layout(*this),
      Features(RT->getConfig().Features) {
  const auto &Config = RT->getConfig();
  if (Config.WasmFuel || Config.WasmInterrupt) {
    ControlledMode = Config.Mode;
  }
#if defined(ZEN_ENABLE_CPU_EXCEPTION) && !defined(ZEN_ENABLE_SGX)
  UseWasmMemoryMap = !RT->getConfig().DisableWasmMemoryMap;
#endif
}

Module::~Module() {
  releaseMemoryAllocatorCache();

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  if (LazySPCompiler) {
    LazySPCompiler.reset();
  }
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  if (LazyJITCompiler) {
    // Must release LazyJITCompiler before destroying the module elements
    auto &Stats = getRuntime()->getStatistics();
    auto Timer = Stats.startRecord(StatisticPhase::JITLazyReleaseDelay);
    LazyJITCompiler.reset();
    Stats.stopRecord(Timer);
  }
#endif

  destroyTypeTable();
  destroyImportTables();
  destroyFunctionTable();
  deallocate(InternalFunctionTable);
  deallocate(InternalTableTable);
  deallocate(InternalMemoryTable);
  deallocate(InternalGlobalTable);
  destroyExportTable();
  destroyElemTable();
  deallocate(DataTable);
  destroyCodeTable();
}

void Module::releaseMemoryAllocatorCache() { MemoryAllocator.reset(); }

ModuleUniquePtr Module::parseModule(Runtime &RT, CodeHolderUniquePtr CodeHolder,
                                    const std::string &EntryHint,
                                    action::ComponentImports *Imports) {
  void *ObjBuf = RT.allocate(sizeof(Module));
  ZEN_ASSERT(ObjBuf);

  auto *RawMod = new (ObjBuf) Module(&RT);
  ModuleUniquePtr Mod(RawMod);

#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Mod->EntryHint = EntryHint;
#endif

  action::ModuleLoader Loader(*Mod,
                              static_cast<const Byte *>(CodeHolder->getData()),
                              CodeHolder->getSize(), Imports);

  auto &Stats = RT.getStatistics();
  auto Timer = Stats.startRecord(utils::StatisticPhase::Load);

  Loader.load();

  Stats.stopRecord(Timer);

  Mod->Layout.compute();

  Mod->CodeHolder = std::move(CodeHolder);

  return Mod;
}

ModuleUniquePtr Module::newModule(Runtime &RT, CodeHolderUniquePtr CodeHolder,
                                  const std::string &EntryHint,
                                  action::ComponentImports *Imports) {
  auto Mod = parseModule(RT, std::move(CodeHolder), EntryHint, Imports);
  if (Mod->NumInternalFunctions > 0) {
    action::performJITCompile(*Mod);
  }

  Mod->getMemoryAllocator();

  return Mod;
}

// ==================== JIT Methods ====================
#ifdef ZEN_ENABLE_JIT
bool Module::canPublishToCodeCache() const {
#ifdef ZEN_ENABLE_SGX
  return false;
#else
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  if (LazySPCompiler) {
    return false;
  }
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  if (LazyJITCompiler) {
    return false;
  }
#endif
  if (!JITCodeMemPool || !JITCode || NumInternalFunctions == 0) {
    return false;
  }
  const uint8_t *PoolStart = JITCodeMemPool->getMemStart();
  const uint8_t *PoolEnd = JITCodeMemPool->getMemEnd();
  if (!PoolStart || PoolEnd < PoolStart) {
    return false;
  }
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    const uint8_t *Ptr = CodeTable[I].JITCodePtr;
    if (!Ptr || Ptr < PoolStart || Ptr >= PoolEnd) {
      return false;
    }
  }
  return true;
#endif
}

std::shared_ptr<const CachedJITArtifact>
Module::exportCachedJITArtifact(common::RunMode Mode) const {
#ifdef ZEN_ENABLE_SGX
  (void)Mode;
  return nullptr;
#else
  if (!canPublishToCodeCache()) {
    return nullptr;
  }
  auto Artifact = std::make_shared<CachedJITArtifact>();
  const uint8_t *PoolStart = JITCodeMemPool->getMemStart();
  const uint8_t *PoolPageEnd = JITCodeMemPool->getMemPageEnd();
  Artifact->CodePool = JITCodeMemPool;
  Artifact->JITCodeOffset =
      static_cast<uint64_t>(static_cast<const uint8_t *>(JITCode) - PoolStart);
  Artifact->JITCodeSize = JITCodeSize;
  Artifact->RetainedCodeBytes = static_cast<size_t>(PoolPageEnd - PoolStart);
  Artifact->Mode = Mode;
  Artifact->FuncEntryOffsets.resize(NumInternalFunctions);
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    Artifact->FuncEntryOffsets[I] =
        static_cast<uint64_t>(CodeTable[I].JITCodePtr - PoolStart);
  }
  return Artifact;
#endif
}

void Module::applyCachedJITArtifact(
    std::shared_ptr<const CachedJITArtifact> Artifact) {
  ZEN_ASSERT(Artifact);
  ZEN_ASSERT(Artifact->FuncEntryOffsets.size() == NumInternalFunctions);
  const uint8_t *PoolBase = Artifact->getCodeBase();
  ZEN_ASSERT(PoolBase);

  CachedArtifact = std::move(Artifact);
  JITCode = CachedArtifact->getJITCodePtr();
  JITCodeSize = CachedArtifact->JITCodeSize;
  Type = ModuleType::AOT;
  CodeCacheHit = true;

#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  if (CachedArtifact->Mode == common::RunMode::MultipassMode) {
    SortedJITFuncPtrs.clear();
    SortedJITFuncPtrs.reserve(NumInternalFunctions);
  }
#endif

  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    const uint8_t *FuncPtr = PoolBase + CachedArtifact->FuncEntryOffsets[I];
    CodeTable[I].JITCodePtr = FuncPtr;
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
    if (CachedArtifact->Mode == common::RunMode::MultipassMode) {
      SortedJITFuncPtrs.emplace_back(
          const_cast<void *>(static_cast<const void *>(FuncPtr)),
          NumImportFunctions + I);
    }
#endif
  }

#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  if (CachedArtifact->Mode == common::RunMode::MultipassMode) {
    std::sort(
        SortedJITFuncPtrs.begin(), SortedJITFuncPtrs.end(),
        [](const auto &A, const auto &B) -> bool { return A.first > B.first; });
  }
#endif
}
#endif // ZEN_ENABLE_JIT

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
singlepass::LazySinglepassCompiler *Module::newLazySinglepassCompiler() {
  LazySPCompiler = std::make_unique<singlepass::LazySinglepassCompiler>(this);
  return LazySPCompiler.get();
}
#endif // ZEN_ENABLE_SINGLEPASS_JIT

#ifdef ZEN_ENABLE_MULTIPASS_JIT
COMPILER::LazyJITCompiler *Module::newLazyJITCompiler() {
  LazyJITCompiler = std::make_unique<COMPILER::LazyJITCompiler>(this);
  return LazyJITCompiler.get();
}
#endif

// ==================== Metadata Methods ====================

size_t Module::getBinarySize() const { return CodeHolder->getSize(); }

const uint8_t *Module::getWASMBytecode() const {
  return static_cast<const uint8_t *>(CodeHolder->getData());
}

// ==================== Segment Accessing Methods ====================

uint32_t Module::getFunctionTypeIdx(uint32_t FuncIdx) const {
  if (FuncIdx < NumImportFunctions) {
    return getImportFunction(FuncIdx).TypeIdx;
  }
  uint32_t InternalFuncIdx = FuncIdx - NumImportFunctions;
  ZEN_ASSERT(InternalFuncIdx < NumInternalFunctions);
  return getInternalFunction(InternalFuncIdx).TypeIdx;
}

TypeEntry *Module::getFunctionType(uint32_t FuncIdx) const {
  return getDeclaredType(getFunctionTypeIdx(FuncIdx));
}

CodeEntry *Module::getCodeEntry(uint32_t FuncIdx) const {
  if (FuncIdx < NumImportFunctions) {
    return nullptr;
  }
  uint32_t InternalFuncIdx = FuncIdx - NumImportFunctions;
  ZEN_ASSERT(InternalFuncIdx < NumInternalFunctions);
  return CodeTable + InternalFuncIdx;
}

const ExportEntry *Module::findExport(WASMSymbol Name,
                                      uint32_t Count) const noexcept {
  if (ExportIndex.empty()) {
    for (uint32_t I = 0; I < Count; ++I) {
      if (ExportTable[I].Name == Name) {
        return &ExportTable[I];
      }
    }
    return nullptr;
  }

  for (uint32_t Pos = ExportIndex[Name % NumExports].Head; Pos;
       Pos = ExportIndex[Pos - 1].Next) {
    if (ExportTable[Pos - 1].Name == Name) {
      return &ExportTable[Pos - 1];
    }
  }
  return nullptr;
}

bool Module::indexExport(uint32_t I) {
  WASMSymbol Name = ExportTable[I].Name;
  if (findExport(Name, I)) {
    return false;
  }
  if (!ExportIndex.empty()) {
    auto &Head = ExportIndex[Name % NumExports].Head;
    ExportIndex[I].Next = Head;
    Head = I + 1;
  }
  return true;
}

bool Module::exportsDefaultMemory(const std::string &Name) const noexcept {
  auto Symbol = probeSymbol(Name.c_str(), Name.length());
  if (Symbol == WASM_SYMBOL_NULL) {
    return false;
  }
  const auto *Entry = findExport(Symbol, NumExports);
  return Entry && Entry->Kind == ExportKind::EXPORT_MEMORY &&
         Entry->ItemIdx == 0;
}

bool Module::getExportFunc(WASMSymbol Name, uint32_t &FuncIdx) const noexcept {
  const auto *Entry = findExport(Name, NumExports);
  if (!Entry || Entry->Kind != ExportKind::EXPORT_FUNC) {
    return false;
  }
  FuncIdx = Entry->ItemIdx;
  return true;
}

bool Module::getExportFunc(const std::string &Name,
                           uint32_t &FuncIdx) const noexcept {
  WASMSymbol NameSym = probeSymbol(Name.c_str(), Name.length());
  if (NameSym == WASM_SYMBOL_NULL) {
    return false;
  }
  return getExportFunc(NameSym, FuncIdx);
}

// ==================== Platform Feature Methods ====================

WasmMemoryAllocator *Module::getMemoryAllocator() {
  common::LockGuard<common::Mutex> Lock(AllocatorMutex);
  if (!MemoryAllocator) {
    MemoryAllocator =
        std::make_unique<WasmMemoryAllocator>(this, UseWasmMemoryMap);
  }
  return MemoryAllocator.get();
}

// ==================== Destroy Table Methods ====================

bool Module::supportsExceptions() const {
#ifdef ZEN_ENABLE_DWASM
  return false;
#else
  return Features.Exceptions &&
         getRuntime()->getConfig().Mode == common::RunMode::InterpMode;
#endif
}

void Module::destroyTypeTable() {
  for (uint32_t I = 0; I < NumTypes; ++I) {
    if (TypeTable[I].NumParams > (__WORDSIZE / 8) && TypeTable[I].ParamTypes) {
      deallocate(TypeTable[I].ParamTypes);
    }
    if (TypeTable[I].NumReturns > 2 && TypeTable[I].ExtReturnTypes) {
      deallocate(TypeTable[I].ExtReturnTypes);
    }
  }
  deallocate(TypeTable);
}

void Module::destroyFunctionTable() {
  for (uint32_t I = 0; I < NumInternalFunctions; ++I) {
    freeSymbol(InternalFunctionTable[I].Name);
  }
}

void Module::destroyImportTables() {
  for (uint32_t I = 0; I < NumImportFunctions; ++I) {
    freeSymbol(ImportFunctionTable[I].ModuleName);
    freeSymbol(ImportFunctionTable[I].FieldName);
  }
  deallocate(ImportFunctionTable);

  for (uint32_t I = 0; I < NumImportTables; ++I) {
    freeSymbol(ImportTableTable[I].ModuleName);
    freeSymbol(ImportTableTable[I].FieldName);
  }
  deallocate(ImportTableTable);

  for (uint32_t I = 0; I < NumImportMemories; ++I) {
    freeSymbol(ImportMemoryTable[I].ModuleName);
    freeSymbol(ImportMemoryTable[I].FieldName);
  }
  deallocate(ImportMemoryTable);

  for (uint32_t I = 0; I < NumImportGlobals; ++I) {
    freeSymbol(ImportGlobalTable[I].ModuleName);
    freeSymbol(ImportGlobalTable[I].FieldName);
  }
  deallocate(ImportGlobalTable);
}

void Module::destroyExportTable() {
  for (uint32_t I = 0; I < NumExports; ++I) {
    freeSymbol(ExportTable[I].Name);
  }
  deallocate(ExportTable);
}

void Module::destroyElemTable() {
  for (uint32_t I = 0; I < NumElementSegments; ++I) {
    deallocate(ElementTable[I].FuncIdxs);
  }
  deallocate(ElementTable);
}

uint8_t *Module::copyInterpreterBody(uint32_t InternalFuncIdx) {
  ZEN_ASSERT(InternalFuncIdx < NumCodeSegments);
  if (InterpreterBodies.empty()) {
    InterpreterBodies.resize(NumCodeSegments);
  }
  const CodeEntry &Entry = CodeTable[InternalFuncIdx];
  uint8_t *Body = static_cast<uint8_t *>(allocate(Entry.CodeSize));
  std::memcpy(Body, Entry.CodePtr, Entry.CodeSize);
  InterpreterBodies[InternalFuncIdx] = Body;
  return Body;
}

void Module::destroyCodeTable() {
  for (auto *Body : InterpreterBodies) {
    deallocate(Body);
  }
  for (uint32_t I = 0; I < NumCodeSegments; ++I) {
    if (CodeTable[I].LocalTypes) {
      deallocate(CodeTable[I].LocalTypes);
    }
    if (CodeTable[I].LocalOffsets) {
      deallocate(CodeTable[I].LocalOffsets);
    }
  }
  deallocate(CodeTable);
}

} // namespace zen::runtime
