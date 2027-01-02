// Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/runtime.h"

#ifdef ZEN_ENABLE_CPU_EXCEPTION
#ifdef ZEN_ENABLE_EVM
#include "common/evm_traphandler.h"
#endif // ZEN_ENABLE_EVM
#include <csetjmp>
#include <csignal>
#endif // ZEN_ENABLE_CPU_EXCEPTION

#if defined(ZEN_ENABLE_CPU_EXCEPTION) || defined(ZEN_USE_LLVM_IR)
#include <pthread.h>
#endif

#include "action/interpreter.h"
#include "common/type.h"
#include "entrypoint/entrypoint.h"
#ifdef ZEN_ENABLE_EVM
#include "evm/evm.h"
#include "evm/interpreter.h"
#include "evm/opcode_handlers.h"
#include "runtime/evm_instance.h"
#include "utils/evm.h"
#include <evmc/hex.hpp>
#include <memory>
#endif // ZEN_ENABLE_EVM
#include "runtime/codeholder.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/symbol_wrapper.h"
#include "utils/logging.h"
#include "utils/others.h"
#include "utils/statistics.h"
#ifdef ZEN_ENABLE_VIRTUAL_STACK
#include "utils/virtual_stack.h"
#endif // ZEN_ENABLE_VIRTUAL_STACK
#include <fstream>
#include <string_view>
#include <unistd.h>

namespace zen::runtime {

using namespace common;
using namespace utils;

namespace {

#if defined(ZEN_USE_LLVM_IR) && !defined(ZEN_ENABLE_VIRTUAL_STACK)
// A worker thread can have a smaller stack than PresetReservedStackSize.
// Cache the pthread bounds, not the remaining space at the first invocation.
size_t availableJITStack() {
  static thread_local const uintptr_t Bottom = []() -> uintptr_t {
#ifdef ZEN_BUILD_PLATFORM_DARWIN
    auto Top =
        reinterpret_cast<uintptr_t>(pthread_get_stackaddr_np(pthread_self()));
    return Top - pthread_get_stacksize_np(pthread_self());
#else
    pthread_attr_t Attr;
    if (pthread_getattr_np(pthread_self(), &Attr) != 0)
      return 0;
    void *Base = nullptr;
    size_t Size = 0;
    int Status = pthread_attr_getstack(&Attr, &Base, &Size);
    pthread_attr_destroy(&Attr);
    return Status == 0 ? reinterpret_cast<uintptr_t>(Base) : 0;
#endif
  }();
  auto Frame = reinterpret_cast<uintptr_t>(__builtin_frame_address(0));
  // Leave space for the entry trampoline, a guest prologue and error handling.
  constexpr size_t Reserve = 128 * 1024;
  if (!Bottom || Frame <= Bottom + Reserve)
    return 0;
  return std::min<size_t>(PresetReservedStackSize, Frame - Bottom - Reserve);
}
#endif

class ScopedRuntimeConfig {
public:
  ScopedRuntimeConfig(Runtime *RT, const RuntimeConfig &NewConfig)
      : RT(RT), PreviousConfig(RT->getConfig()) {
    RT->setConfig(NewConfig);
  }

  ~ScopedRuntimeConfig() { RT->setConfig(PreviousConfig); }

  ScopedRuntimeConfig(const ScopedRuntimeConfig &) = delete;
  ScopedRuntimeConfig &operator=(const ScopedRuntimeConfig &) = delete;
  ScopedRuntimeConfig(ScopedRuntimeConfig &&) = delete;
  ScopedRuntimeConfig &operator=(ScopedRuntimeConfig &&) = delete;

private:
  Runtime *RT;
  RuntimeConfig PreviousConfig;
};

bool shouldFallbackEVMCompilationToInterpreter(const Runtime &RT,
                                               const Error &Err) {
  return RT.getConfig().Mode != RunMode::InterpMode &&
         Err.getPhase() == ErrorPhase::Compilation;
}

} // namespace

void Runtime::cleanRuntime() {

  Isolations.clear();

  HostModulePool.clear();

  ModulePool.clear();

#ifdef ZEN_ENABLE_EVM
  EVMModulePool.clear();
#endif // ZEN_ENABLE_EVM

  for (const auto &Entry : HostImports) {
    freeSymbol(Entry.first.first);
    freeSymbol(Entry.first.second);
  }
  HostImports.clear();
  SymbolPool.destroyPool();

#ifdef ZEN_ENABLE_BUILTIN_WASI
  if (_argv_buf)
    deallocate(_argv_buf);
  if (_argv_list)
    deallocate(_argv_list);
  if (_env_buf)
    deallocate(_env_buf);
  if (_env_list)
    deallocate(_env_list);
  if (_dirs_buf)
    deallocate(_dirs_buf);
  if (_dirs_list)
    deallocate(_dirs_list);
#endif
}

bool Runtime::registerHostImport(const std::string &ModuleName,
                                 const std::string &FieldName,
                                 HostImport Value) {
  SymbolWrapper Module(*this, newSymbol(ModuleName.data(), ModuleName.size()));
  SymbolWrapper Field(*this, newSymbol(FieldName.data(), FieldName.size()));
  if (Module.get() == WASM_SYMBOL_NULL || Field.get() == WASM_SYMBOL_NULL) {
    return false;
  }
  if (auto *Host = resolveHostModule(Module)) {
    for (const auto *Func : Host->getHostFuntionList()) {
      if (Func->_name == Field.get()) {
        return false;
      }
    }
  }
  if (!HostImports
           .emplace(std::make_pair(Module.get(), Field.get()), std::move(Value))
           .second) {
    return false;
  }
  Module.release();
  Field.release();
  return true;
}

const HostImport *Runtime::resolveHostImport(WASMSymbol ModuleName,
                                             WASMSymbol FieldName) const {
  auto It = HostImports.find({ModuleName, FieldName});
  return It == HostImports.end() ? nullptr : &It->second;
}

HostModule *Runtime::loadHostModule(BuiltinModuleDesc &ModDesc) noexcept {
  const char *ModName = ModDesc._name;
  if (!ModName || !std::strlen(ModName)) {
    ZEN_LOG_ERROR("empty host module name");
    return nullptr;
  }

  WASMSymbol Name = newSymbol(ModName, std::strlen(ModName));
  if (auto It = HostModulePool.find(Name); It != HostModulePool.end()) {
    return It->second.get();
  }

  if (HostModule *RawMod = resolveHostModule(Name); RawMod) {
    return RawMod;
  }

  HostModuleUniquePtr Mod;
  try {
    Mod = HostModule::newModule(*this, &ModDesc);
  } catch (const Error &Err) {
    const auto &ErrMsg = Err.getFormattedMessage();
    ZEN_LOG_ERROR(ErrMsg.c_str());
    return nullptr;
  }

  HostModule *RawMod = Mod.get();
  RawMod->setName(Name);
  for (const auto *Func : RawMod->getHostFuntionList()) {
    if (resolveHostImport(Name, Func->_name)) {
      return nullptr;
    }
  }

  auto EmplaceRet =
      HostModulePool.emplace(Name, std::forward<HostModuleUniquePtr>(Mod));
  if (EmplaceRet.second) {
    return EmplaceRet.first->second.get();
  }

  return nullptr;
}

bool Runtime::mergeHostModule(HostModule *HostMod,
                              BuiltinModuleDesc &OtherHostModDesc) noexcept {
  uint32_t NumHostFunctions = 0;
  const NativeFuncDesc *HostFuncDescs;

  // Judge if the host module is registered by C API
  if (OtherHostModDesc.Functions) {
    HostFuncDescs = OtherHostModDesc.Functions;
    NumHostFunctions = OtherHostModDesc.NumFunctions;
  } else {
    HostFuncDescs =
        OtherHostModDesc._load_func(HostMod->getVNMIEnv(), NumHostFunctions);
  }

  if (!HostFuncDescs) {
    ZEN_LOG_ERROR("failed to load host function array");
    return false;
  }

  try {
    for (uint32_t I = 0; I < NumHostFunctions; ++I) {
      if (resolveHostImport(HostMod->getName(), HostFuncDescs[I]._name)) {
        throw getError(ErrorCode::DuplicateHostFunction);
      }
    }
    HostMod->addFunctions(&OtherHostModDesc, HostFuncDescs, NumHostFunctions);
  } catch (const Error &Err) {
    if (OtherHostModDesc._unload_func) {
      OtherHostModDesc._unload_func(
          HostMod->getVNMIEnv(), const_cast<NativeFuncDesc *>(HostFuncDescs));
    }
    const auto &ErrMsg = Err.getFormattedMessage();
    ZEN_LOG_ERROR(ErrMsg.c_str());
    return false;
  }

  return true;
}

bool Runtime::unloadHostModule(HostModule *HostMod) noexcept {
  ZEN_ASSERT(HostMod);
  const char *ModName = HostMod->getModuleDesc()->_name;
  WASMSymbol Name = probeSymbol(ModName, std::strlen(ModName));
  return HostModulePool.erase(Name) != 0;
}

HostModule *Runtime::resolveHostModule(WASMSymbol Name) const {
  if (Name == WASM_SYMBOL_wasi_unstable) {
    Name = WASM_SYMBOL_wasi_snapshot_preview1;
  }
  auto It = HostModulePool.find(Name);
  if (It != HostModulePool.end()) {
    return It->second.get();
  }

  return nullptr;
}

MayBe<Module *> Runtime::loadModule(const std::string &Filename,
                                    const std::string &EntryHint) noexcept {
  if (Filename.empty()) {
    return getError(ErrorCode::InvalidFilePath);
  }

  WASMSymbol Name = newSymbol(Filename.c_str(), Filename.size());
  if (auto It = ModulePool.find(Name); It != ModulePool.end()) {
    return It->second.get();
  }

  try {
    auto Code = CodeHolder::newFileCodeHolder(*this, Filename);
    return loadModule(Name, std::move(Code), EntryHint);
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    freeSymbol(Name);
    return Err;
  }
}

MayBe<Module *> Runtime::loadModule(const std::string &ModName,
                                    const void *Data, size_t Size,
                                    const std::string &EntryHint) noexcept {
  if (ModName.empty() || !Data || !Size) {
    return getError(ErrorCode::InvalidRawData);
  }

  WASMSymbol Name = newSymbol(ModName.c_str(), ModName.size());
  if (auto It = ModulePool.find(Name); It != ModulePool.end()) {
    return It->second.get();
  }

  try {
    auto Code = CodeHolder::newRawDataCodeHolder(*this, Data, Size);
    return loadModule(Name, std::move(Code), EntryHint);
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    freeSymbol(Name);
    return Err;
  }
}

// Before executing this function, it is necessary to ensure that name is unique
Module *Runtime::loadModule(WASMSymbol Name, CodeHolderUniquePtr CodeHolder,
                            const std::string &EntryHint) {
  ZEN_ASSERT(Name);
  ZEN_ASSERT(CodeHolder);

  ModuleUniquePtr Mod =
      Module::newModule(*this, std::move(CodeHolder), EntryHint);
  // All errors in Module::newModule are thrown as exceptions, so the return
  // value must be valid when the following line is executed
  ZEN_ASSERT(Mod);
  auto *ModulePtr = Mod.get();
  ModulePtr->setName(Name);

  // Ignore the return value, because the name is unique(checked in above)
  auto EmplaceRet =
      ModulePool.emplace(Name, std::forward<ModuleUniquePtr>(Mod));
  if (EmplaceRet.second) {
    return EmplaceRet.first->second.get();
  }

  return ModulePtr;
}

#ifdef ZEN_ENABLE_EVM
MayBe<EVMModule *>
Runtime::loadEVMModule(const std::string &Filename, evmc_revision Rev,
                       EVMMemorySpecializationProfile MemoryProfile) noexcept {
  if (Filename.empty()) {
    return getError(ErrorCode::InvalidFilePath);
  }

  WASMSymbol Name = newSymbol(Filename.c_str(), Filename.size());
  if (auto It = EVMModulePool.find(Name); It != EVMModulePool.end()) {
    return It->second.get();
  }

  try {
    // Read hex content from file
    std::ifstream File(Filename);
    if (!File.is_open()) {
      return getError(ErrorCode::FileAccessFailed);
    }

    std::string HexContent((std::istreambuf_iterator<char>(File)),
                           std::istreambuf_iterator<char>());
    File.close();
    // trim HexContent
    utils::trimString(HexContent);

    // Decode hex string to bytes
    auto DecodedBytes = utils::fromHex(std::string_view(HexContent));
    if (!DecodedBytes.has_value()) {
      return getError(ErrorCode::InvalidRawData);
    }

    // Create CodeHolder with decoded bytes
    auto Code = CodeHolder::newRawDataCodeHolder(*this, DecodedBytes->data(),
                                                 DecodedBytes->size());
    return loadEVMModule(Name, std::move(Code), Rev, MemoryProfile);
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    freeSymbol(Name);
    return Err;
  } catch (const std::exception &StdErr) {
    Stats.clearAllTimers();
    freeSymbol(Name);
    return getError(ErrorCode::FileAccessFailed);
  }
}

MayBe<EVMModule *>
Runtime::loadEVMModule(const std::string &ModName, const void *Data,
                       size_t Size, evmc_revision Rev,
                       EVMMemorySpecializationProfile MemoryProfile) noexcept {
  if (ModName.empty() || (Size != 0 && Data == nullptr)) {
    return getError(ErrorCode::InvalidRawData);
  }

  EVMSymbol Name = newSymbol(ModName.c_str(), ModName.size());
  if (auto It = EVMModulePool.find(Name); It != EVMModulePool.end()) {
    freeSymbol(Name);
    return It->second.get();
  }

  try {
    auto Code = CodeHolder::newRawDataCodeHolder(*this, Data, Size);
    return loadEVMModule(Name, std::move(Code), Rev, MemoryProfile);
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    freeSymbol(Name);
    return Err;
  }
}

// Before executing this function, it is necessary to ensure that name is unique
EVMModule *
Runtime::loadEVMModule(EVMSymbol Name, CodeHolderUniquePtr CodeHolder,
                       evmc_revision Rev,
                       EVMMemorySpecializationProfile MemoryProfile) {
  ZEN_ASSERT(Name);
  ZEN_ASSERT(CodeHolder);

  CodeHolderUniquePtr RetryCode;
  if (getConfig().Mode != RunMode::InterpMode) {
    RetryCode = CodeHolder::newRawDataCodeHolder(*this, CodeHolder->getData(),
                                                 CodeHolder->getSize());
  }
  EVMModuleUniquePtr Mod;
  try {
    Mod = EVMModule::newEVMModule(*this, std::move(CodeHolder), Rev,
                                  MemoryProfile);
  } catch (const Error &Err) {
    if (!shouldFallbackEVMCompilationToInterpreter(*this, Err)) {
      throw;
    }
    RuntimeConfig RetryConfig = getConfig();
    RetryConfig.Mode = RunMode::InterpMode;
    ScopedRuntimeConfig Retry(this, RetryConfig);
    Mod = EVMModule::newEVMModule(*this, std::move(RetryCode), Rev,
                                  MemoryProfile);
  }
  // All errors in Module::newModule are thrown as exceptions, so the return
  // value must be valid when the following line is executed
  ZEN_ASSERT(Mod);
  auto *ModulePtr = Mod.get();
  ModulePtr->setName(Name);

  // Ignore the return value, because the name is unique(checked in above)
  auto EmplaceRet =
      EVMModulePool.emplace(Name, std::forward<EVMModuleUniquePtr>(Mod));
  if (EmplaceRet.second) {
    return EmplaceRet.first->second.get();
  }

  return ModulePtr;
}

bool Runtime::unloadEVMModule(const EVMModule *Mod) noexcept {
  EVMSymbol Name = Mod->getName();
  return EVMModulePool.erase(Name) != 0;
}
#endif // ZEN_ENABLE_EVM

bool Runtime::unloadModule(const Module *Mod) noexcept {
  WASMSymbol Name = Mod->getName();
  return ModulePool.erase(Name) != 0;
}

Isolation *Runtime::createManagedIsolation() noexcept {
  IsolationUniquePtr Iso = createUnmanagedIsolation();
  if (!Iso) {
    return nullptr;
  }

  Isolation *RawIso = Iso.get();
  common::LockGuard<common::Mutex> Lock(Mtx);
  auto EmplaceRet =
      Isolations.emplace(RawIso, std::forward<IsolationUniquePtr>(Iso));
  if (!EmplaceRet.second) {
    return nullptr;
  }

  return EmplaceRet.first->second.get();
}

bool Runtime::deleteManagedIsolation(Isolation *Iso) noexcept {
  ZEN_ASSERT(Iso);
  common::LockGuard<common::Mutex> Lock(Mtx);
  return Isolations.erase(Iso) != 0;
}

IsolationUniquePtr Runtime::createUnmanagedIsolation() noexcept {
  return Isolation::newIsolation(*this);
}

static bool checkWASIStartFuncType(TypeEntry *Type) {
  return Type && Type->NumParams == 0 && Type->NumReturns == 0;
}

static bool checkMainFuncType(TypeEntry *Type) {
  if (!Type || !(Type->NumParams == 0 || Type->NumParams == 2) ||
      Type->NumReturns > 1) {
    return false;
  }
  const WASMType *ParamTypes = Type->getParamTypes();
  if (Type->NumParams == 2 &&
      !(ParamTypes[0] == WASMType::I32 && ParamTypes[1] == WASMType::I32)) {
    return false;
  }
  if (Type->NumReturns && Type->ReturnTypes[0] != WASMType::I32) {
    return false;
  }
  return true;
}

bool Runtime::callWasmMain(Instance &Inst, std::vector<TypedValue> &Results) {
  if (ZEN_UNLIKELY(Inst.Async != nullptr)) {
    return false;
  }
  const Module *Mod = Inst.getModule();
  uint32_t FuncIdx;
  if (Mod->getExportFunc("_start", FuncIdx)) {
    TypeEntry *Type = Mod->getFunctionType(FuncIdx);
    if (!checkWASIStartFuncType(Type)) {
      Inst.setError(getErrorWithExtraMessage(ErrorCode::UnexpectedFuncType,
                                             "of wasi '_start' function"));
      ZEN_LOG_ERROR("invalid wasi _start function type");
      return false;
    }
    return callWasmFunction(Inst, FuncIdx, {}, Results);
  }
  if (Mod->getExportFunc("main", FuncIdx) ||
      Mod->getExportFunc("__main_argc_argv", FuncIdx) ||
      Mod->getExportFunc("_main", FuncIdx)) {
    TypeEntry *Type = Mod->getFunctionType(FuncIdx);
    if (!checkMainFuncType(Type)) {
      Inst.setError(getErrorWithExtraMessage(ErrorCode::UnexpectedFuncType,
                                             "of 'main' function"));
      ZEN_LOG_ERROR("invalid main function type");
      return false;
    }
    if (Type->NumParams == 2) {
      std::vector<TypedValue> MainFnArgs{
          TypedValue(0, WASMType::I32),
          TypedValue(0, WASMType::I32),
      };
      return callWasmFunction(Inst, FuncIdx, MainFnArgs, Results);
    }
    return callWasmFunction(Inst, FuncIdx, {}, Results);
  }
  Inst.setError(getErrorWithExtraMessage(ErrorCode::CannotFindFunction,
                                         "wasi '_start' or 'main'"));
  ZEN_LOG_ERROR("wasi '_start' or 'main' function not found");
  return false;
}

bool Runtime::callWasmFunction(Instance &Inst, const std::string &FuncName,
                               const std::vector<std::string> &Args,
                               std::vector<TypedValue> &Results) {
  if (ZEN_UNLIKELY(Inst.Async != nullptr)) {
    return false;
  }
  const Module *Mod = Inst.getModule();

  uint32_t FuncIdx;

  if (!Mod->getExportFunc(FuncName, FuncIdx)) {
    Inst.setError(getErrorWithExtraMessage(ErrorCode::CannotFindFunction,
                                           '"' + FuncName + '"'));
    ZEN_LOG_ERROR("cannot find function '%s'", FuncName.c_str());
    return false;
  }

  FunctionInstance &Func = *Inst.getFunctionInst(FuncIdx);
  uint16_t NumParams = Func.NumParams;
  if (Args.size() != NumParams) {
    Inst.setError(common::getError(ErrorCode::UnexpectedNumArgs));
    ZEN_LOG_ERROR("unexpected number of function arguments");
    return false;
  }
  std::vector<TypedValue> NumericArgs(NumParams);
  for (uint32_t I = 0; I < NumParams; ++I) {
    WASMType Type = Func.getLocalType(I);
    NumericArgs[I].Type = Type;
    UntypedValue &Val = NumericArgs[I].Value;
    try {
      switch (Type) {
#ifdef ZEN_ENABLE_WASM_SIMD
      case WASMType::V128:
        Inst.setError(common::getError(ErrorCode::InvalidArgument));
        return false;
#endif
      case WASMType::I32: {
        int64_t I32 = static_cast<int64_t>(std::stoul(Args[I], nullptr, 0));
        if (I32 > UINT_MAX) {
          throw std::out_of_range("out of range");
        }
        Val.I32 = I32;
        break;
      }
      case WASMType::I64: {
        Val.I64 = static_cast<int64_t>(std::stoull(Args[I], nullptr, 0));
        break;
      }
      case WASMType::F32: {
        Val.F32 = std::stof(Args[I]);
        break;
      }
      case WASMType::F64: {
        Val.F64 = std::stod(Args[I]);
        break;
      }
      default:
        ZEN_ASSERT_TODO();
      }
    } catch (const std::invalid_argument &Exception) {
      Inst.setError(common::getError(ErrorCode::InvalidArgument));
      ZEN_LOG_ERROR("function arguments conversion failed");
      return false;
    } catch (const std::out_of_range &Exception) {
      Inst.setError(common::getError(ErrorCode::ArgOutOfRange));
      ZEN_LOG_ERROR("function arguments out of range");
      return false;
    }
  }

  return callWasmFunction(Inst, FuncIdx, NumericArgs, Results);
}

#ifdef ZEN_ENABLE_VIRTUAL_STACK
static void callWasmFuncFromVirtualStack(VirtualStackInfo *StackInfo) {
  // check stack once
  static uint8_t CheckDwasmStackResult = checkDwasmStackEnough();
  ZEN_ASSERT(CheckDwasmStackResult == 7);
  Instance *Inst = StackInfo->SavedInst;
  uint32_t FuncIdx = StackInfo->SavedFuncIdx;
  const std::vector<TypedValue> *Args = StackInfo->SavedArgs;
  std::vector<TypedValue> *Results = StackInfo->SavedResults;
  Inst->getRuntime()->callWasmFunctionOnPhysStack(*Inst, FuncIdx, *Args,
                                                  *Results);
}
#endif

void Runtime::callWasmFunctionOnPhysStack(
    Instance &Inst, uint32_t FuncIdx, const std::vector<TypedValue> &Args,
    std::vector<common::TypedValue> &Results) noexcept {
  if (ZEN_UNLIKELY(Inst.Async != nullptr)) {
    return;
  }
  ++Inst.SyncDepth;
  if (getConfig().Mode == RunMode::InterpMode) {
    callWasmFunctionInInterpMode(Inst, FuncIdx, Args, Results);
  } else {
#ifdef ZEN_ENABLE_JIT
    callWasmFunctionInJITMode(Inst, FuncIdx, Args, Results);
#else
    ZEN_UNREACHABLE();
#endif
  }
  --Inst.SyncDepth;
}

bool Runtime::callWasmFunction(Instance &Inst, uint32_t FuncIdx,
                               const std::vector<TypedValue> &Args,
                               std::vector<TypedValue> &Results) {
#ifdef ZEN_ENABLE_DWASM
  // dwasm disabled hostapi to call wasm function
  // hostapi prolog in dwasm will mark the WasmInstance's in hostapi flag
  // and the hostapi epilog in dwasm will unmark the flag.
  // So Runtime::callWasmFunction just check the flag
  if (Inst.inHostAPI()) {
    ZEN_LOG_ERROR("hostapi can't call wasm function in DWASM spec\n");
    Inst.setExecutionError(
        common::getError(ErrorCode::DWasmInvalidHostApiCallWasm), 1);
    return false;
  }
#endif

  if (ZEN_UNLIKELY(Inst.Async != nullptr)) {
    return false;
  }

  // setConfig can bypass validation after instantiation. Never enter
  // unmetered native code with a controlled instance.
  if (Inst.hasExecutionControls() &&
      Config.Mode != Inst.getModule()->getControlledMode()) {
    Inst.setError(common::getError(ErrorCode::InvalidArgument));
    return false;
  }

  // Check if the function arguments match the expected types
  FunctionInstance *Func = Inst.getFunctionInst(FuncIdx);
  if (!Func) {
    Inst.setError(getErrorWithExtraMessage(ErrorCode::CannotFindFunction,
                                           std::to_string(FuncIdx)));
    ZEN_LOG_ERROR("cannot find function %u", FuncIdx);
    return false;
  }
  if (Args.size() != Func->NumParams) {
    Inst.setError(common::getError(ErrorCode::UnexpectedNumArgs));
    ZEN_LOG_ERROR("unexpected number of arguments for function %u", FuncIdx);
    return false;
  }
  for (uint32_t I = 0; I < Func->NumParams; ++I) {
    if (Args[I].Type != Func->getLocalType(I)) {
      Inst.setError(common::getError(ErrorCode::UnexpectedArgType));
      ZEN_LOG_ERROR("unexpected argument type for function %u", FuncIdx);
      return false;
    }
  }

  // Prepare slots to receive the return values.
  ZEN_ASSERT(Results.empty());
  uint32_t NumReturns = Func->FuncType->NumReturns;
  Results.resize(NumReturns);
  for (uint32_t I = 0; I < NumReturns; ++I) {
    Results[I].Type = Func->FuncType->getReturnTypes()[I];
  }

  auto Timer = Stats.startRecord(utils::StatisticPhase::Execution);

#ifdef ZEN_ENABLE_VIRTUAL_STACK
  VirtualStackInfo StackInfo(&Inst, FuncIdx, &Args, &Results);
  StackInfo.runInVirtualStack(&callWasmFuncFromVirtualStack);
#else
  callWasmFunctionOnPhysStack(Inst, FuncIdx, Args, Results);
#endif // !ZEN_ENABLE_VIRTUAL_STACK

  Stats.stopRecord(Timer);

  const Error &Err = Inst.getError();
  ErrorCode ErrCode = Err.getCode();
  if (ErrCode != ErrorCode::NoError) {
    if (ErrCode == ErrorCode::InstanceExit) {
      Inst.clearError();
    } else {
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
      if (Config.Mode == RunMode::SinglepassMode ||
          Config.Mode == RunMode::MultipassMode) {
        Inst.dumpCallStackOnJIT();
      }
#endif
      return false;
    }
  }

  return true;
}

void Runtime::callWasmFunctionInInterpMode(Instance &Inst, uint32_t FuncIdx,
                                           const std::vector<TypedValue> &Args,
                                           std::vector<TypedValue> &Results) {
  using namespace action;
  FunctionInstance *Target = Inst.getFunctionInst(FuncIdx);
  if (Target->Kind == FunctionKind::Native && Results.size() > 1) {
    entrypoint::callNativeGeneral(&Inst,
                                  GenericFunctionPointer(Target->CodePtr), Args,
                                  Results, getMemAllocator(), true);
    return;
  }
  RuntimeObjectUniquePtr<InterpStack> Stack =
      InterpStack::newInterpStack(*this, PresetReservedStackSize);
  InterpreterExecContext Context(&Inst, Stack.get());
  runInterpreter(Context, Target, Args, Results);
}

void Runtime::runInterpreter(action::InterpreterExecContext &Context,
                             FunctionInstance *Func,
                             const std::vector<TypedValue> &Args,
                             std::vector<TypedValue> &Results) {
  auto &Inst = *Context.getInstance();
  auto *Stack = Context.getInterpStack();
  uint8_t *Bottom = Stack->Bottom;
  startCPUTracing();
  try {
    if (!Context.getCurFrame()) {
      for (const auto &Arg : Args) {
        auto Size = getWASMTypeSize(Arg.Type);
        if (Stack->Top + Size > Stack->TopBoundary) {
          throw common::getError(ErrorCode::CallStackExhausted);
        }
        std::memcpy(Stack->Top, &Arg.Value, Size);
        Stack->Top += Size;
      }
      if (!Context.allocFrame(Func, reinterpret_cast<uint32_t *>(Bottom))) {
        throw common::getError(ErrorCode::CallStackExhausted);
      }
    }
    action::BaseInterpreter(Context).interpret();
  } catch (const Error &Err) {
#ifdef ZEN_ENABLE_DWASM
    Inst.StackCost = 0;
    Inst.setInHostAPI(false);
#endif
    Inst.setError(Err);
  }
  endCPUTracing();
  if (Context.Pending || Inst.hasError()) {
    return;
  }
  for (TypedValue &Result : Results) {
    const auto Size = getWASMTypeSize(Result.Type);
    std::memcpy(&Result.Value, Bottom, Size);
    Bottom += Size;
  }
}

struct AsyncInvocation {
  RuntimeObjectUniquePtr<action::InterpStack> Stack;
  action::InterpreterExecContext Context;
  FunctionInstance *Entry;
  std::vector<TypedValue> Results;

  AsyncInvocation(Instance &Inst, FunctionInstance *Func,
                  FunctionInstance *Import)
      : Stack(action::InterpStack::newInterpStack(*Inst.getRuntime(),
                                                  PresetReservedStackSize)),
        Context(&Inst, Stack.get()), Entry(Func),
        Results(Func->FuncType->NumReturns) {
    Context.AsyncImport = Import;
    for (size_t I = 0; I < Results.size(); ++I) {
      Results[I].Type = Func->FuncType->getReturnTypes()[I];
    }
  }
};

AsyncCallResult Runtime::startAsyncCall(Instance &Inst, uint32_t FuncIdx,
                                        const std::vector<TypedValue> &Args,
                                        uint32_t ImportIdx) {
  const Module *Mod = Inst.getModule();
  if (Inst.getRuntime() != this || Inst.Async || Inst.SyncDepth ||
      Inst.hasError() || Config.Mode != RunMode::InterpMode ||
      Config.EnableGdbTracingHook ||
      (Inst.hasExecutionControls() &&
       Config.Mode != Mod->getControlledMode()) ||
      !Mod->isValidFunc(FuncIdx) || ImportIdx >= Mod->getNumImportFunctions() ||
      ImportIdx == Mod->getGasFuncIdx()) {
    return {};
  }
  auto *Entry = Inst.getFunctionInst(FuncIdx);
  auto *Import = Inst.getFunctionInst(ImportIdx);
  if (Entry->Kind != FunctionKind::ByteCode || !Import->CodePtr ||
      Import->Kind != FunctionKind::Native || Args.size() != Entry->NumParams ||
      Import->FuncType->NumReturns > 1) {
    return {};
  }
  for (size_t I = 0; I < Args.size(); ++I) {
    if (Args[I].Type != Entry->getLocalType(I)) {
      return {};
    }
  }
  auto Scalar = [](WASMType T) {
    return T == WASMType::I32 || T == WASMType::I64 || T == WASMType::F32 ||
           T == WASMType::F64;
  };
  for (uint32_t I = 0; I < Import->NumParams; ++I) {
    if (!Scalar(Import->getParamTypes()[I])) {
      return {};
    }
  }
  if (Import->FuncType->NumReturns &&
      !Scalar(Import->FuncType->getReturnTypes()[0])) {
    return {};
  }
  Inst.Async = std::make_shared<AsyncInvocation>(Inst, Entry, Import);
  return runAsyncCall(Inst, Args);
}

AsyncCallResult Runtime::runAsyncCall(Instance &Inst,
                                      const std::vector<TypedValue> &Args) {
  using Status = AsyncCallResult::Status;
  auto &Call = *Inst.Async;
  auto Timer = Stats.startRecord(utils::StatisticPhase::Execution);
  runInterpreter(Call.Context, Call.Entry, Args, Call.Results);
  Stats.stopRecord(Timer);
  if (Call.Context.Pending) {
    return {Status::Pending, Call.Context.Pending, {}};
  }
  auto Finished = std::move(Inst.Async);
  if (Inst.hasError()) {
    return {Status::Trapped, {}, {}};
  }
  return {Status::Completed, {}, std::move(Finished->Results)};
}

AsyncCallResult
Runtime::resumeAsyncCall(Instance &Inst, const HostCallToken &Request,
                         const std::vector<TypedValue> &Values) {
  if (Inst.getRuntime() != this || !Inst.Async || !Request ||
      Request != Inst.Async->Context.Pending ||
      Config.Mode != RunMode::InterpMode || Config.EnableGdbTracingHook ||
      Values.size() != (Request->ReturnType == WASMType::VOID ? 0u : 1u) ||
      (!Values.empty() && Values[0].Type != Request->ReturnType)) {
    return {};
  }
  auto &Context = Inst.Async->Context;
  if (!Values.empty()) {
    auto *Frame = Context.getCurFrame();
    auto Size = getWASMTypeSize(Request->ReturnType);
    std::memcpy(Frame->ValueStackPtr, &Values[0].Value, Size);
    Frame->ValueStackPtr += Size / sizeof(uint32_t);
  }
  Context.Pending.reset();
  return runAsyncCall(Inst, {});
}

AsyncCallResult Runtime::trapAsyncCall(Instance &Inst,
                                       const HostCallToken &Request,
                                       const std::string &Message) {
  if (Inst.getRuntime() != this || !Inst.Async || !Request ||
      Request != Inst.Async->Context.Pending) {
    return {};
  }
  Inst.Async.reset();
#ifdef ZEN_ENABLE_DWASM
  Inst.StackCost = 0;
#endif
  Inst.setError(getErrorWithExtraMessage(ErrorCode::CustomHostError, Message));
  return {AsyncCallResult::Status::Trapped, {}, {}};
}

#ifdef ZEN_ENABLE_EVM
void Runtime::callEVMInInterpMode(EVMInstance &Inst, evmc_message &Msg,
                                  evmc::Result &Result) {
  // Reuse a thread-local InterpreterExecContext for top-level calls to avoid
  // re-allocating the ~33 KB EVMFrame (1024 × uint256 stack) on every call.
  // For nested calls (CALL/CREATE re-entering this function via Host->call()),
  // we must create a fresh context to avoid corrupting the outer call's state.
  static thread_local std::unique_ptr<evm::InterpreterExecContext> TLCtx;
  static thread_local bool TLCtxInUse = false;

  if (!TLCtxInUse) {
    // Top-level call: reuse the cached context
    if (!TLCtx) {
      TLCtx = std::make_unique<evm::InterpreterExecContext>(&Inst);
    } else {
      TLCtx->resetForNewCall(&Inst);
    }

    struct TLCtxGuard {
      bool &Flag;
      explicit TLCtxGuard(bool &F) : Flag(F) { Flag = true; }
      ~TLCtxGuard() { Flag = false; }
    } Guard(TLCtxInUse);

    evm::BaseInterpreter Interpreter(*TLCtx);
    TLCtx->allocTopFrame(&Msg);
    Interpreter.interpret();
    Result = std::move(const_cast<evmc::Result &>(TLCtx->getExeResult()));
  } else {
    // Nested call: use a stack-local context to avoid corrupting the outer one
    evm::InterpreterExecContext Ctx(&Inst);
    evm::BaseInterpreter Interpreter(Ctx);
    Ctx.allocTopFrame(&Msg);
    Interpreter.interpret();
    Result = std::move(const_cast<evmc::Result &>(Ctx.getExeResult()));
  }
}

#ifdef ZEN_ENABLE_VIRTUAL_STACK
static void callEVMFuncFromVirtualStack(VirtualStackInfo *StackInfo) {
  auto *Inst = static_cast<EVMInstance *>(StackInfo->SavedPtr1);
  auto *Msg = static_cast<evmc_message *>(StackInfo->SavedPtr2);
  auto *Result = static_cast<evmc::Result *>(StackInfo->SavedPtr3);
  Inst->getRuntime()->callEVMMainOnPhysStack(*Inst, *Msg, *Result);
}
#endif // ZEN_ENABLE_VIRTUAL_STACK

void Runtime::callEVMMainOnPhysStack(EVMInstance &Inst, evmc_message &Msg,
                                     evmc::Result &Result) {
  Inst.clearMessageCache();
  evmc_message MsgWithCode = Msg;
  MsgWithCode.code = reinterpret_cast<uint8_t *>(Inst.getModule()->Code);
  MsgWithCode.code_size = Inst.getModule()->CodeSize;
  Inst.setExeResult(evmc::Result{EVMC_SUCCESS, 0, 0});
  Inst.pushMessage(&MsgWithCode);

  bool UseJIT = false;
#ifdef ZEN_ENABLE_JIT
  const auto *Module = Inst.getModule();
  UseJIT = (getConfig().Mode != RunMode::InterpMode) &&
           !Module->ShouldFallbackToInterp && Module->getJITCode() != nullptr;
#endif

  if (UseJIT) {
#ifdef ZEN_ENABLE_JIT
    callEVMInJITMode(Inst, MsgWithCode, Result);
#endif
  } else {
    callEVMInInterpMode(Inst, MsgWithCode, Result);
  }
  Result.gas_left = Inst.getGas();
}

void Runtime::callEVMMain(EVMInstance &Inst, evmc_message &Msg,
                          evmc::Result &Result) {
#ifdef ZEN_ENABLE_LINUX_PERF
  auto Timer = Stats.startRecord(utils::StatisticPhase::Execution);
#endif

#ifdef ZEN_ENABLE_VIRTUAL_STACK
  // Interpreter mode does not need a virtual stack: CALL/CREATE re-enter
  // execution via the host with an incremented evmc_message.depth rather
  // than pushing additional frames onto InterpreterExecContext::FrameStack,
  // so call depth is bounded by the EVM depth limit rather than unbounded
  // native recursion.  Skipping the virtual-stack allocation/mprotect/setjmp
  // round-trip on every call eliminates ~50 % of the per-execution overhead
  // measured on ERC-20 transfers.
  if (getConfig().Mode == RunMode::InterpMode) {
    callEVMMainOnPhysStack(Inst, Msg, Result);
  } else if (Msg.depth == 0) {
    VirtualStackInfo StackInfo;
    StackInfo.SavedPtr1 = &Inst;
    StackInfo.SavedPtr2 = &Msg;
    StackInfo.SavedPtr3 = &Result;
    Inst.pushVirtualStack(&StackInfo);
    StackInfo.runInVirtualStack(&callEVMFuncFromVirtualStack);
    Inst.popVirtualStack();
  } else {
    callEVMMainOnPhysStack(Inst, Msg, Result);
  }
#else
  callEVMMainOnPhysStack(Inst, Msg, Result);
#endif // ZEN_ENABLE_VIRTUAL_STACK

#ifdef ZEN_ENABLE_LINUX_PERF
  Stats.stopRecord(Timer);
#endif
}
#endif // ZEN_ENABLE_EVM

#ifdef ZEN_ENABLE_JIT
void Runtime::callWasmFunctionInJITMode(Instance &Inst, uint32_t FuncIdx,
                                        const std::vector<TypedValue> &Args,
                                        std::vector<TypedValue> &Results) {
  FunctionInstance *Func = Inst.getFunctionInst(FuncIdx);
#if defined(ZEN_USE_LLVM_IR) && !defined(ZEN_ENABLE_VIRTUAL_STACK)
  if (Config.Mode == RunMode::MultipassMode) {
    size_t Budget = availableJITStack();
    if (!Budget) {
      Inst.setExecutionError(common::getError(ErrorCode::CallStackExhausted));
      return;
    }
    Inst.setJITStackSize(Budget);
  } else
#endif
  {
    Inst.setJITStackSize(PresetReservedStackSize);
  }
  bool IsImport = FuncIdx < Inst.getModule()->getNumImportFunctions();
  // A direct import entry has no generated caller to charge its call.
  if (IsImport && Inst.hasExecutionControls()) {
    auto Err = Inst.checkExecutionControls();
    if (Err != ErrorCode::NoError) {
      Inst.setError(common::getError(Err));
      return;
    }
  }
  auto FuncPtr =
      GenericFunctionPointer(IsImport ? Func->CodePtr : Func->JITCodePtr);

#ifdef ZEN_ENABLE_DWASM
  Inst.setInHostAPI(IsImport);
#endif

#ifdef ZEN_ENABLE_CPU_EXCEPTION
  sigjmp_buf JmpBuf;
  common::traphandler::CallThreadState TLS(&Inst, &JmpBuf,
                                           __builtin_frame_address(0), nullptr);

  // siglongjmp from signal handlers skips C++ unwinding on intermediate frames.
  // Keep this wrapper minimal and avoid introducing non-trivial RAII objects
  // between sigsetjmp() and callNativeGeneral().
  // longjmp with asan(in gcc-9) not works well, it affects the asan stack
  // malloc. so use wrapper func to recover the stack
  auto CallWasmFnWrapper = [&]() {
    int JmpSignum = ::sigsetjmp(JmpBuf, 1);
    if (JmpSignum == 0) {
      TLS.restartHandler();

#endif // ZEN_ENABLE_CPU_EXCEPTION

      entrypoint::callNativeGeneral(&Inst, FuncPtr, Args, Results,
                                    this->getMemAllocator());

#ifdef ZEN_ENABLE_CPU_EXCEPTION
    } else { // When cpu-exception
      TLS.releasePendingNativeArgv();
      // NoError means not need capture trap state
      ErrorCode CapturedTapErrCode = ErrorCode::NoError;
      switch (JmpSignum) {
      case SIGFPE: {
        // divide by zero signal
        CapturedTapErrCode = ErrorCode::IntegerDivByZero;
        break;
      }
      case SIGSEGV:
      case SIGBUS: {
        // out of bounds signal
        CapturedTapErrCode = ErrorCode::OutOfBoundsMemory;
#ifdef ZEN_ENABLE_VIRTUAL_STACK
        {
          auto *FaultingAddress =
              static_cast<uint8_t *>(TLS.getTrapState().FaultingAddress);
          auto *VirtualStack = Inst.currentVirtualStack();
          if (FaultingAddress != nullptr && VirtualStack) {
            if (FaultingAddress >= VirtualStack->AllInfo &&
                FaultingAddress < VirtualStack->StackMemoryTop) {
              CapturedTapErrCode = ErrorCode::CallStackExhausted;
            }
          }
        }
#elif defined(ZEN_ENABLE_STACK_CHECK_CPU)
        {
          auto *FaultingAddress =
              static_cast<uint8_t *>(TLS.getTrapState().FaultingAddress);
#ifdef ZEN_BUILD_PLATFORM_DARWIN
          void *StackAddr = pthread_get_stackaddr_np(pthread_self());
          size_t StackSize = pthread_get_stacksize_np(pthread_self());
#else
          pthread_attr_t Attrs;
          pthread_getattr_np(pthread_self(), &Attrs);
          void *StackAddr;
          size_t StackSize;
          pthread_attr_getstack(&Attrs, &StackAddr, &StackSize);
#endif
          size_t GuardSize = common::StackGuardSize;
          if ((uintptr_t)FaultingAddress >= (uintptr_t)StackAddr - GuardSize &&
              (uintptr_t)FaultingAddress < ((uintptr_t)StackAddr + StackSize)) {
            CapturedTapErrCode = ErrorCode::CallStackExhausted;
          }
#ifndef ZEN_BUILD_PLATFORM_DARWIN
          pthread_attr_destroy(&Attrs);
#endif // ZEN_BUILD_PLATFORM_DARWIN
        }
#endif // ZEN_ENABLE_VIRTUAL_STACK / ZEN_ENABLE_STACK_CHECK_CPU
        break;
      }
      default: {
        // SIGILL not process here. the traces set by Instance::setException
        break;
      }
      }
      if (Config.Mode == RunMode::SinglepassMode &&
          CapturedTapErrCode != ErrorCode::NoError) {
        Inst.setGas(TLS.getGasRegisterValue());
      }
      if (CapturedTapErrCode != ErrorCode::NoError) {
        const auto &TrapState = TLS.getTrapState();
        Inst.setExecutionError(common::getError(CapturedTapErrCode),
                               TrapState.NumIgnoredFrames, TrapState);
      }
    }
  };
  CallWasmFnWrapper();
#endif // ZEN_ENABLE_CPU_EXCEPTION
#ifdef ZEN_ENABLE_DWASM
  Inst.setInHostAPI(false);
  Inst.StackCost = 0;
#endif
}

#ifdef ZEN_ENABLE_EVM
void Runtime::callEVMInJITMode(EVMInstance &Inst, evmc_message &Msg,
                               evmc::Result &Result) {
  EVMModule *Module = const_cast<EVMModule *>(Inst.getModule());
  auto FuncPtr = GenericFunctionPointer(Module->getJITCode());
  auto MapErrToStatus = [](ErrorCode Err) {
    switch (Err) {
    case ErrorCode::EVMStackOverflow:
    case ErrorCode::CallStackExhausted:
      return EVMC_STACK_OVERFLOW;
    case ErrorCode::EVMStackUnderflow:
      return EVMC_STACK_UNDERFLOW;
    case ErrorCode::EVMBadJumpDestination:
      return EVMC_BAD_JUMP_DESTINATION;
    case ErrorCode::GasLimitExceeded:
      return EVMC_OUT_OF_GAS;
    case ErrorCode::OutOfBoundsMemory:
      return EVMC_INVALID_MEMORY_ACCESS;
    case ErrorCode::EVMInvalidInstruction:
      return EVMC_INVALID_INSTRUCTION;
    case ErrorCode::EVMStaticModeViolation:
      return EVMC_STATIC_MODE_VIOLATION;
    default:
      return EVMC_FAILURE;
    }
  };

#ifdef ZEN_ENABLE_CPU_EXCEPTION
  sigjmp_buf JmpBuf;
  common::evm_traphandler::EVMCallThreadState TLS(&Inst, &JmpBuf,
                                                  __builtin_frame_address(0));

  // siglongjmp from signal handlers skips C++ unwinding on intermediate frames.
  // Keep this wrapper minimal and avoid introducing non-trivial RAII objects
  // between sigsetjmp() and callNativeGeneral().
  // longjmp with asan(in gcc-9) not works well, it affects the asan stack
  // malloc. so use wrapper func to recover the stack
  auto CallEVMFnWrapper = [&]() {
    int JmpSignum = ::sigsetjmp(JmpBuf, 1);
    if (JmpSignum == 0) {
      TLS.restartHandler();
#endif // ZEN_ENABLE_CPU_EXCEPTION

      entrypoint::callNativeGeneral(&Inst, FuncPtr, this->getMemAllocator());
      Result = std::move(const_cast<evmc::Result &>(Inst.getExeResult()));
      ErrorCode InstErr = Inst.getError().getCode();
      if (InstErr == ErrorCode::InstanceExit) {
        // Normal EVM termination paths (RETURN/REVERT/INVALID) use
        // EVMInstance::exit to stop JIT execution. Preserve the status set by
        Inst.clearError();
      } else if (InstErr != ErrorCode::NoError) {
        Result.status_code = MapErrToStatus(InstErr);
      }
      if (Result.status_code == EVMC_SUCCESS ||
          Result.status_code == EVMC_REVERT) {
        Result.gas_left = static_cast<int64_t>(Inst.getGas());
        Result.gas_refund = static_cast<int64_t>(Inst.getGasRefund());
      }

#ifdef ZEN_ENABLE_CPU_EXCEPTION
    } else { // When cpu-exception
      // NoError means not need capture trap state
      ErrorCode CapturedTapErrCode = ErrorCode::NoError;
      evmc_status_code StatusCode = EVMC_SUCCESS;
      switch (JmpSignum) {
      case SIGSEGV:
      case SIGBUS: {
        // EVM memory is never bounds-checked by a fault, so any fault other
        // than native stack exhaustion is an engine defect, not an EVM halt.
        StatusCode = EVMC_INTERNAL_ERROR;
#ifdef ZEN_ENABLE_VIRTUAL_STACK
        {
          auto *FaultingAddress =
              static_cast<uint8_t *>(TLS.getTrapState().FaultingAddress);
          auto *VirtualStack = Inst.currentVirtualStack();
          if (FaultingAddress != nullptr && VirtualStack) {
            if (FaultingAddress >= VirtualStack->AllInfo &&
                FaultingAddress < VirtualStack->StackMemoryTop) {
              CapturedTapErrCode = ErrorCode::CallStackExhausted;
              StatusCode = EVMC_STACK_OVERFLOW;
            }
          }
        }
#elif defined(ZEN_ENABLE_STACK_CHECK_CPU)
        {
          auto *FaultingAddress =
              static_cast<uint8_t *>(TLS.getTrapState().FaultingAddress);
#ifdef ZEN_BUILD_PLATFORM_DARWIN
          void *StackAddr = pthread_get_stackaddr_np(pthread_self());
          size_t StackSize = pthread_get_stacksize_np(pthread_self());
#else
          pthread_attr_t Attrs;
          pthread_getattr_np(pthread_self(), &Attrs);
          void *StackAddr;
          size_t StackSize;
          pthread_attr_getstack(&Attrs, &StackAddr, &StackSize);
#endif
          size_t GuardSize = common::StackGuardSize;
          if ((uintptr_t)FaultingAddress >= (uintptr_t)StackAddr - GuardSize &&
              (uintptr_t)FaultingAddress < ((uintptr_t)StackAddr + StackSize)) {
            CapturedTapErrCode = ErrorCode::CallStackExhausted;
            StatusCode = EVMC_STACK_OVERFLOW;
          }
#ifndef ZEN_BUILD_PLATFORM_DARWIN
          pthread_attr_destroy(&Attrs);
#endif
        }
#endif // ZEN_ENABLE_VIRTUAL_STACK / ZEN_ENABLE_STACK_CHECK_CPU
        break;
      }
      default: {
        // SIGILL not process here. the traces set by EVMInstance::setException
        StatusCode = EVMC_INTERNAL_ERROR;
        break;
      }
      }
      ErrorCode InstErr = Inst.getError().getCode();
      if (InstErr == ErrorCode::GasLimitExceeded) {
        Inst.setGas(0);
        StatusCode = EVMC_OUT_OF_GAS;
      } else if (Config.Mode == RunMode::SinglepassMode) {
        // restore gas left from register when trap in singlepass JIT mode
        Inst.setGas(TLS.getGasRegisterValue());
      }
      if (CapturedTapErrCode != ErrorCode::NoError) {
        const auto &TrapState = TLS.getTrapState();
        Inst.setExecutionError(common::getError(CapturedTapErrCode),
                               TrapState.NumIgnoredFrames, TrapState);
      } else if (InstErr != ErrorCode::NoError) {
        StatusCode = MapErrToStatus(InstErr);
      }

      // Set error status code
      Result.status_code = StatusCode;
    }
  };
  CallEVMFnWrapper();
#endif // ZEN_ENABLE_CPU_EXCEPTION
}
#endif // ZEN_ENABLE_EVM
#endif // ZEN_ENABLE_JIT

void Runtime::startCPUTracing() {
  if (!Config.EnableGdbTracingHook) {
    return;
  }
  // tools/gdb_trace will add breakpoint in this line, when this file changed,
  // update gdb_trace.py
  constexpr char BeginCpuTracingHook[] = "__begin_cpu_tracing__\n";
  // use syscall write not printf, so in qemu log, we can direct capture the
  // correct position when executing wasm function
  if ((sizeof(BeginCpuTracingHook) - 1) !=
      os_write(1, BeginCpuTracingHook, sizeof(BeginCpuTracingHook) - 1)) {
    ZEN_ABORT();
  }
}

void Runtime::endCPUTracing() {
  if (!Config.EnableGdbTracingHook) {
    return;
  }
  constexpr char EndCpuTracingHook[] = "__end_cpu_tracing__\n";
  // use syscall write not printf, so in qemu log, we can direct capture the
  // correct position when executing wasm function
  if ((sizeof(EndCpuTracingHook) - 1) !=
      os_write(1, EndCpuTracingHook, sizeof(EndCpuTracingHook) - 1)) {
    ZEN_ABORT();
  }
  // end the wasm function execution directly, so the tracing log will not too
  // many
  ::_exit(0);
}

} // namespace zen::runtime
