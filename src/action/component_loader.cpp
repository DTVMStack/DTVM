// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "action/component_imports.h"
#include "action/component_reader.h"
#include "action/module_loader.h"
#include "runtime/codeholder.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "utils/unicode.h"
#include <algorithm>
#include <cstring>
#include <set>
#include <string_view>

namespace zen::action {
using namespace component;
using common::ErrorCode;
using common::getError;
using common::WASMType;

namespace {
constexpr size_t MaxBufferBytes = 16 * 1024 * 1024;

void validateBuffer(const uint8_t *Data, size_t Size, bool IsString) {
  if (Size > MaxBufferBytes) {
    throw getError(ErrorCode::MemorySizeTooLarge);
  }
  if (IsString && !utils::validateUTF8String(Data, Size)) {
    throw getError(ErrorCode::InvalidUTF8Encoding);
  }
}

uint8_t *checkedRange(runtime::Instance &Core, uint32_t Offset, uint32_t Size) {
  const auto &Memory = Core.getDefaultMemoryInst();
  if (uint64_t(Offset) + Size > Memory.MemSize) {
    throw getError(ErrorCode::OutOfBoundsMemory);
  }
  return Size ? Memory.MemBase + Offset : nullptr;
}

uint32_t readLE32(const uint8_t *Data) {
  return uint32_t(Data[0]) | (uint32_t(Data[1]) << 8) |
         (uint32_t(Data[2]) << 16) | (uint32_t(Data[3]) << 24);
}

ComponentValue liftBuffer(runtime::Instance &Core, uint32_t Ptr,
                          bool IsString) {
  if (Ptr % 4) {
    throw getError(ErrorCode::OutOfBoundsMemory);
  }
  const auto *Pair = checkedRange(Core, Ptr, 8);
  uint32_t Size = readLE32(Pair + 4);
  const auto *Data = checkedRange(Core, readLE32(Pair), Size);
  validateBuffer(Data, Size, IsString);
  if (IsString) {
    return Size ? std::string(reinterpret_cast<const char *>(Data), Size)
                : std::string{};
  }
  return Size ? std::vector<uint8_t>(Data, Data + Size)
              : std::vector<uint8_t>{};
}

} // namespace

class ComponentLoader {
  using ValueType = ComponentInstance::ValueType;
  using ValueDesc = ComponentInstance::ValueDesc;
  using Signature = ComponentInstance::Signature;
  using CoreFunc = ComponentInstance::CoreFunc;
  using ResourceType = ComponentInstance::ResourceType;

  ComponentInstance &Instance;
  bool HasCoreInstance = false;
  std::vector<CoreFunc> CoreFuncs;
  std::vector<ComponentInstance::Lift> Funcs;
  using Functions = ComponentInstance::Functions;
  std::vector<std::shared_ptr<const Functions>> Instances;
  std::set<std::string_view> ExportNames;
  uint32_t MemoryAliases = 0;
  uint32_t RemainingDefs = 65536;

  Interfaces Host;
  std::map<uint32_t, const Binding *> Imported;
  std::vector<const Binding *> Lowered;
  std::map<uint32_t, uint32_t> LocalTypes;
  uint32_t TypeCount = 0;
  std::set<uint32_t> CommandResults;
  std::optional<uint32_t> RunExport;
  uint32_t CoreInstances = 0;
  uint32_t MemoryInstance = UINT32_MAX;
  uint32_t AllocatorInstance = UINT32_MAX;
  uint32_t ReallocIndex = UINT32_MAX, ReallocAlias = UINT32_MAX;
  uint32_t GuestInstance = UINT32_MAX;
  bool MemoryDefined = false, MemoryAliased = false;
  std::string_view GuestCode;

  using Exports = std::map<std::string_view, const Binding *>;
  std::map<uint32_t, Exports> Bundles;

  struct Resolver final : ComponentImports {
    runtime::Runtime &RT;
    std::map<std::string_view, const Exports *> Args;
    bool NeedsMemory = false, HasMemory = false;
    explicit Resolver(runtime::Runtime &RT) : RT(RT) {}

    std::string_view name(WASMSymbol Symbol) {
      std::string_view Name = RT.dumpSymbolString(Symbol);
      if (RT.getSymbolPool()->probeSymbol(Name.data(), Name.size()) != Symbol) {
        throw getError(ErrorCode::UnknownImport);
      }
      return Name;
    }

    const void *function(WASMSymbol Module, WASMSymbol Field,
                         const runtime::TypeEntry &Type) override {
      auto It = Args.find(name(Module));
      if (It == Args.end() || !It->second) {
        throw getError(ErrorCode::UnknownImport);
      }
      auto F = It->second->find(name(Field));
      if (F == It->second->end()) {
        throw getError(ErrorCode::UnknownImport);
      }
      auto &B = *F->second;
      if (!B.Matches(Type)) {
        throw getError(ErrorCode::TypeMismatch);
      }
      NeedsMemory |= B.Options != host::p2::CanonicalOptions::None;
      return B.Target;
    }
    const runtime::HostMemory &memory(WASMSymbol Module,
                                      WASMSymbol Field) override {
      auto It = Args.find(name(Module));
      if (It == Args.end() || It->second || name(Field) != "memory" ||
          HasMemory) {
        unsupported("memory import");
      }
      HasMemory = true;
      static const runtime::HostMemory Page{1, 1, {}};
      return Page;
    }
  };

  // A memory-only producer has no code, data, or other consumers. Materialize
  // its one fixed page directly in the guest instead of sharing an allocator.
  static bool memoryProvider(Reader R) {
    if (R.take(8) != std::string_view("\0asm\1\0\0\0", 8)) {
      return false;
    }
    unsigned Stage = 0;
    while (!R.empty()) {
      auto Id = R.byte();
      Reader Section(R.take(R.u32()));
      if (!Id) {
        Section.name();
        continue;
      }
      if (Stage == 0 && Id == 5) {
        if (Section.u32() != 1 || Section.byte() != 1 || Section.u32() != 1 ||
            Section.u32() != 1) {
          return false;
        }
      } else if (Stage == 1 && Id == 7) {
        if (Section.u32() != 1 || Section.name() != "memory" ||
            Section.byte() != 2 || Section.u32() != 0) {
          return false;
        }
      } else {
        return false;
      }
      if (!Section.empty()) {
        return false;
      }
      ++Stage;
    }
    return Stage == 2;
  }

  void instantiate(runtime::Runtime &RT, Reader &R) {
    auto Form = R.byte();
    if (HasCoreInstance) {
      unsupported("multiple guest instances");
    }
    if (Instance.Wasi && Form == 1) {
      auto Count = R.u32();
      if (Count > 256) {
        unsupported("core export count");
      }
      auto &Bundle = Bundles[CoreInstances++];
      for (uint32_t I = 0; I < Count; ++I) {
        auto Name = R.name();
        R.expect(0);
        auto Index = R.u32();
        if (Index >= Lowered.size() || !Lowered[Index] ||
            !Bundle.emplace(Name, Lowered[Index]).second) {
          unsupported("core function export");
        }
      }
      return;
    }
    if (Form != 0) {
      unsupported("core instantiation");
    }
    auto Module = R.u32();
    auto Count = R.u32();
    if (MemoryDefined && Module == 0) {
      if (Count || MemoryInstance != UINT32_MAX) {
        unsupported("memory instance");
      }
      MemoryInstance = CoreInstances++;
      return;
    }
    if (Module !=
            uint32_t(MemoryDefined) + uint32_t(Instance.Allocator != nullptr) ||
        Count > 256) {
      unsupported("guest module");
    }
    if (Instance.Wasi) {
      if (GuestCode.empty()) {
        unsupported("missing guest module");
      }
      Resolver Imports(RT);
      for (uint32_t I = 0; I < Count; ++I) {
        auto Name = R.name();
        R.expect(0x12);
        auto Index = R.u32();
        if (Index >= CoreInstances ||
            (Index != MemoryInstance && !Bundles.count(Index))) {
          unsupported("core argument");
        }
        auto *Bundle = Index == MemoryInstance ? nullptr : &Bundles.at(Index);
        if (!Imports.Args.emplace(Name, Bundle).second) {
          unsupported("duplicate argument");
        }
      }
      auto Code = runtime::CodeHolder::newRawDataCodeHolder(
          RT, GuestCode.data(), GuestCode.size());
      auto Mod = runtime::Module::newModule(RT, std::move(Code), "", &Imports);
      // Optional standalone, memoryless guest allocator. Only invoked by
      // canonical lowering, never exposed as an arbitrary host callback.
      if (!Count && MemoryDefined && !Instance.Allocator &&
          !Mod->hasImports() && !Mod->getNumTotalMemories() &&
          Mod->getStartFuncIdx() == UINT32_MAX &&
          Mod->getExportFunc("cabi_realloc", ReallocIndex)) {
        auto *Type = Mod->getFunctionType(ReallocIndex);
        if (Type->NumParams != 4 || Type->NumReturns != 1 ||
            Type->getReturnTypes()[0] != WASMType::I32) {
          throw getError(ErrorCode::TypeMismatch);
        }
        for (unsigned I = 0; I < 4; ++I) {
          if (Type->getParamTypes()[I] != WASMType::I32) {
            throw getError(ErrorCode::TypeMismatch);
          }
        }
        Instance.Allocator = std::move(Mod);
        AllocatorInstance = CoreInstances++;
        GuestCode = {};
        return;
      }
      Instance.Module = std::move(Mod);
      if ((Imports.NeedsMemory && !Imports.HasMemory) ||
          Instance.Module->getStartFuncIdx() != UINT32_MAX) {
        unsupported("missing canonical memory or start");
      }
    } else if (Count || !Instance.Module) {
      unsupported("core instantiation");
    }
    GuestInstance = CoreInstances++;
    HasCoreInstance = true;
  }

  void alias(Reader &R) {
    auto Kind = R.byte();
    if (Instance.Wasi && (Kind == 1 || Kind == 3)) {
      R.expect(0);
      if (Kind == 3) {
        Host.aliasType(R, TypeCount++);
      } else {
        Imported.emplace(Funcs.size(), &Host.aliasFunction(R));
        Funcs.push_back({});
      }
      return;
    }
    if (Kind != 0) {
      unsupported("alias");
    }
    auto CoreKind = R.byte();
    R.expect(1);
    auto Source = R.u32();
    if (CoreKind == 2 && Source < CoreInstances && Source == MemoryInstance &&
        R.name() == "memory" && !MemoryAliased) {
      MemoryAliased = true;
      return;
    }
    if (!HasCoreInstance && CoreKind == 0 && Source < CoreInstances &&
        Source == AllocatorInstance && R.name() == "cabi_realloc" &&
        ReallocAlias == UINT32_MAX) {
      ReallocAlias = Lowered.size();
      Lowered.push_back(nullptr);
      return;
    }
    if (!Instance.Wasi && HasCoreInstance && CoreKind == 2 &&
        Source == GuestInstance) {
      if (!Instance.Module->exportsDefaultMemory(std::string(R.name()))) {
        throw getError(ErrorCode::UnknownMemory);
      }
      ++MemoryAliases;
      return;
    }
    if (!HasCoreInstance || CoreKind != 0 || Source != GuestInstance) {
      unsupported("core alias");
    }
    uint32_t Index;
    if (!Instance.Module->getExportFunc(std::string(R.name()), Index) ||
        Index < Instance.Module->getNumImportFunctions()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    CoreFuncs.push_back({CoreFunc::Kind::Guest, Index});
  }

  void lower(Reader &R) {
    if (HasCoreInstance) {
      unsupported("late lowering");
    }
    auto Op = R.byte();
    if (Op == 3) {
      Lowered.push_back(&Host.drop(R.u32()));
      return;
    }
    if (Op != 1) {
      unsupported("canonical operation");
    }
    R.expect(0);
    auto It = Imported.find(R.u32());
    if (It == Imported.end()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    auto Count = R.u32();
    auto Options = It->second->Options;
    bool NeedsMemory = Options != host::p2::CanonicalOptions::None;
    bool NeedsRealloc = Options == host::p2::CanonicalOptions::Realloc;
    if (Count != uint32_t(NeedsMemory) + uint32_t(NeedsRealloc) ||
        (NeedsMemory && (!MemoryAliased || R.byte() != 3 || R.u32() != 0)) ||
        (NeedsRealloc && (ReallocAlias == UINT32_MAX || R.byte() != 4 ||
                          R.u32() != ReallocAlias))) {
      unsupported("lower options");
    }
    Lowered.push_back(It->second);
  }

  ValueDesc valueType(Reader &R) {
    // Nonnegative s33 type indices use the same encoding as u32 with
    // an extra sign bit. Primitive types are negative single-byte codes.
    uint8_t Code = R.byte();
    if ((Code & 0xc0) != 0x40) {
      uint32_t Index = R.readIndex(Code, true);
      if (!LocalTypes.count(Index)) {
        throw getError(ErrorCode::UnknownTypeIdx);
      }
      auto *Type =
          std::get_if<ValueDesc>(&Instance.Types[LocalTypes.at(Index)]);
      if (!Type) {
        throw getError(ErrorCode::InvalidType);
      }
      return *Type;
    }
    auto Type = static_cast<ValueType>(Code);
    switch (Type) {
    case ValueType::Bool:
    case ValueType::S32:
    case ValueType::U32:
    case ValueType::S64:
    case ValueType::U64:
    case ValueType::String:
      return {Type};
    default:
      unsupported("value type");
    }
  }

  ValueDesc aggregateType(Reader &R, ValueType Kind) {
    ValueDesc Type{Kind, R.u32()};
    if (!Type.Count) {
      throw getError(ErrorCode::InvalidType);
    }
    if (Type.Count > Type.Payloads.size()) {
      unsupported("aggregate member count");
    }
    std::set<std::string_view> Names;
    for (uint32_t I = 0; I < Type.Count; ++I) {
      if (!Names.insert(R.label()).second) {
        throw getError(ErrorCode::InvalidType);
      }
      if (Kind == ValueType::Variant) {
        uint8_t Present = R.byte();
        if (Present > 1) {
          throw getError(ErrorCode::InvalidType);
        }
        Type.Payloads[I] = Present != 0;
      }
      if ((Kind == ValueType::Record || Type.Payloads[I]) &&
          valueType(R).Kind != ValueType::U32) {
        unsupported("aggregate member type");
      }
      if (Kind == ValueType::Variant && R.byte() != 0) {
        unsupported("variant case refinement");
      }
    }
    return Type;
  }

  ResourceType resourceType(Reader &R) {
    uint32_t Index = R.u32();
    if (Index >= Instance.Types.size()) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }
    auto *Type = std::get_if<ResourceType>(&Instance.Types[Index]);
    if (!Type) {
      throw getError(ErrorCode::InvalidType);
    }
    return *Type;
  }

  ComponentInstance::TypeDef typeDef(Reader &R) {
    uint8_t FormCode = R.byte();
    if (Instance.Wasi &&
        (FormCode == 0x3f || FormCode == 0x69 || FormCode == 0x68)) {
      unsupported("local resources in WASI components");
    }
    if (FormCode == 0x3f) {
      if (R.byte() != 0x7f || R.byte() != 0) {
        unsupported("resource representation or destructor");
      }
      return ResourceType{static_cast<uint32_t>(Instance.Types.size())};
    }
    if (FormCode == 0x69 || FormCode == 0x68) {
      auto Resource = resourceType(R);
      ValueDesc Handle{static_cast<ValueType>(FormCode)};
      Handle.ResourceIndex = Resource.Index;
      Handle.Exported = Resource.Exported;
      return Handle;
    }
    if (FormCode == 0x72 || FormCode == 0x71) {
      return aggregateType(R, static_cast<ValueType>(FormCode));
    }
    if (FormCode == 0x70) { // list
      if (R.byte() != 0x7d) {
        unsupported("list element type");
      }
      return ValueDesc{ValueType::ByteList};
    }
    if (FormCode != 0x40) {
      unsupported("type definition");
    }
    Signature Sig;
    std::set<std::string_view> Names;
    uint32_t Count = R.u32();
    if (Count > 16) {
      unsupported("indirect parameters");
    }
    for (uint32_t I = 0; I < Count; ++I) {
      auto Name = R.label();
      if (!Names.insert(Name).second) {
        throw getError(ErrorCode::InvalidType);
      }
      Sig.ParamNames.emplace_back(Name);
      Sig.Params.push_back(valueType(R));
    }
    uint8_t Form = R.byte();
    if (Form == 0) {
      if (!Count && R.peek() < 64 && CommandResults.count(R.peek())) {
        R.byte();
        Sig.Result = {ValueType::CommandResult};
      } else {
        Sig.Result = valueType(R);
      }
      if (Sig.Result.Kind == ValueType::Borrow) {
        throw getError(ErrorCode::InvalidType);
      }
    } else if (Form != 1 || R.byte() != 0) {
      throw getError(ErrorCode::InvalidType);
    }
    return Sig;
  }

  static WASMType flatten(ValueType Type) {
    return Type == ValueType::S64 || Type == ValueType::U64 ? WASMType::I64
                                                            : WASMType::I32;
  }

  uint32_t reallocFunction(Reader &R) {
    uint32_t Index = R.u32();
    if (Index >= CoreFuncs.size()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    auto Func = CoreFuncs[Index];
    if (Func.Op != CoreFunc::Kind::Guest) {
      throw getError(ErrorCode::TypeMismatch);
    }
    auto *Type = Instance.Module->getFunctionType(Func.Index);
    if (Type->NumParams != 4 || Type->NumReturns != 1 ||
        Type->getReturnTypes()[0] != WASMType::I32) {
      throw getError(ErrorCode::TypeMismatch);
    }
    for (unsigned I = 0; I < 4; ++I) {
      if (Type->getParamTypes()[I] != WASMType::I32) {
        throw getError(ErrorCode::TypeMismatch);
      }
    }
    return Func.Index;
  }

  void canonical(Reader &R) {
    if (Instance.Wasi && R.peek() != 0) {
      return lower(R);
    }
    uint8_t Op = R.byte();
    if (Op == 2 || Op == 3) {
      auto Resource = resourceType(R);
      CoreFuncs.push_back({Op == 2 ? CoreFunc::Kind::New : CoreFunc::Kind::Drop,
                           Resource.Index});
      return;
    }
    if (Op != 0 || R.byte() != 0) {
      unsupported("canonical operation");
    }
    uint32_t Index = R.u32();
    if (Index < Lowered.size() || Index - Lowered.size() >= CoreFuncs.size()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    Index -= Lowered.size();
    bool HasMemory = false;
    bool ExplicitUTF8 = false;
    std::optional<uint32_t> Realloc;
    auto Options = R.u32();
    if (Instance.Wasi && Options) {
      unsupported("WASI lift options");
    }
    for (uint32_t N = Options; N; --N) {
      uint8_t Option = R.byte();
      if (Option == 0 && !ExplicitUTF8) {
        ExplicitUTF8 = true;
      } else if (Option == 3 && !HasMemory) {
        if (R.u32() >= MemoryAliases) {
          throw getError(ErrorCode::UnknownMemory);
        }
        HasMemory = true;
      } else if (Option == 4 && !Realloc) {
        Realloc = reallocFunction(R);
      } else {
        unsupported("duplicate or unsupported canonical option");
      }
    }
    uint32_t TypeIdx = R.u32();
    if (!LocalTypes.count(TypeIdx)) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }
    TypeIdx = LocalTypes.at(TypeIdx);
    auto *Sig = std::get_if<Signature>(&Instance.Types[TypeIdx]);
    if (!Sig) {
      throw getError(ErrorCode::InvalidType);
    }
    auto Func = CoreFuncs[Index];
    if (Func.Op != CoreFunc::Kind::Guest) {
      bool New = Func.Op == CoreFunc::Kind::New;
      if (HasMemory || ExplicitUTF8 || Realloc || Sig->Params.size() != 1 ||
          Sig->Params[0].Kind != (New ? ValueType::U32 : ValueType::Own) ||
          Sig->Result.Kind != (New ? ValueType::Own : ValueType::Void) ||
          (New ? Sig->Result : Sig->Params[0]).ResourceIndex != Func.Index) {
        unsupported("resource lift signature or options");
      }
      Funcs.push_back({Func, TypeIdx, std::nullopt});
      return;
    }
    if (Sig->Result.Kind == ValueType::Own ||
        std::any_of(
            Sig->Params.begin(), Sig->Params.end(),
            [](const ValueDesc &T) { return T.Kind == ValueType::Own; })) {
      unsupported("guest owned handles");
    }
    bool NeedsRealloc = false;
    std::vector<WASMType> Params;
    for (const auto &Type : Sig->Params) {
      Params.insert(Params.end(), Type.slots(), flatten(Type.Kind));
      NeedsRealloc |= ComponentInstance::isBuffer(Type.Kind);
    }
    bool NeedsMemory = NeedsRealloc || Sig->Result.slots() > 1;
    if (NeedsMemory != HasMemory || (NeedsRealloc && !Realloc) ||
        (!HasMemory && (Realloc || ExplicitUTF8))) {
      unsupported("canonical memory or realloc options");
    }
    if (Params.size() > 16) {
      unsupported("indirect parameters");
    }
    auto *Core = Instance.Module->getFunctionType(Func.Index);
    if (Params.size() != Core->NumParams ||
        Core->NumReturns != (Sig->Result.Kind != ValueType::Void) ||
        (Core->NumReturns &&
         flatten(Sig->Result.Kind) != Core->getReturnTypes()[0])) {
      throw getError(ErrorCode::TypeMismatch);
    }
    for (size_t I = 0; I < Params.size(); ++I) {
      if (Params[I] != Core->getParamTypes()[I]) {
        throw getError(ErrorCode::TypeMismatch);
      }
    }
    Funcs.push_back({Func, TypeIdx, Realloc});
  }

  uint32_t definitionCount(Reader &R) {
    uint32_t Count = R.u32();
    if (Count > RemainingDefs) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    RemainingDefs -= Count;
    return Count;
  }

  static std::string_view exportName(Reader &R) {
    if (R.byte() != 0) {
      unsupported("export name attributes");
    }
    return R.label();
  }

  void inlineInstance(Reader &R) {
    if (R.byte() != 1) {
      unsupported("component instantiation");
    }
    auto Members = std::make_shared<Functions>();
    uint32_t Count = definitionCount(R);
    for (uint32_t I = 0; I < Count; ++I) {
      auto Name = exportName(R);
      if (R.byte() != 1) {
        unsupported("interface member kind");
      }
      uint32_t Index = R.u32();
      if (Index >= Funcs.size()) {
        throw getError(ErrorCode::UnknownFunction);
      }
      const auto &Sig =
          std::get<Signature>(Instance.Types[Funcs[Index].TypeIdx]);
      if (Sig.Result.aggregate() || Sig.Result.handle() ||
          std::any_of(
              Sig.Params.begin(), Sig.Params.end(),
              [](const ValueDesc &T) { return T.aggregate() || T.handle(); })) {
        unsupported("interface aggregate or handle");
      }
      if (!Members->emplace(Name, Funcs[Index]).second) {
        throw getError(ErrorCode::DuplicateExportName);
      }
    }
    Instances.push_back(std::move(Members));
  }

  void definition(runtime::Runtime &RT, uint8_t Id, Reader &R) {
    switch (Id) {
    case 2:
      instantiate(RT, R);
      break;
    case 5: { // (instance (export "run" (func ...)))
      if (!Instance.Wasi) {
        inlineInstance(R);
        break;
      }
      if (RunExport || R.byte() != 1 || R.u32() != 1 || R.byte() != 0 ||
          R.name() != "run" || R.byte() != 1) {
        unsupported("command instance");
      }
      auto Index = R.u32();
      if (Index >= Funcs.size() || Imported.count(Index) ||
          std::get<Signature>(Instance.Types[Funcs[Index].TypeIdx])
                  .Result.Kind != ValueType::CommandResult) {
        throw getError(ErrorCode::TypeMismatch);
      }
      RunExport = Funcs[Index].Func.Index;
      break;
    }
    case 6:
      alias(R);
      break;
    case 7:
      if (Instance.Wasi && R.peek() == 0x42) {
        Host.define(R, TypeCount++);
      } else if (Instance.Wasi && R.peek() == 0x6a) {
        R.byte();
        R.expect(0);
        R.expect(0);
        CommandResults.insert(TypeCount++);
      } else {
        auto Type = typeDef(R);
        LocalTypes.emplace(TypeCount++, Instance.Types.size());
        Instance.Types.push_back(std::move(Type));
      }
      break;
    case 8:
      canonical(R);
      break;
    case 10:
      if (RunExport) {
        unsupported("late instance import");
      }
      Host.importInstance(R, *Instance.Wasi);
      break;
    case 11: {
      if (R.byte() != 0) {
        unsupported("export name attributes");
      }
      auto Name = R.name();
      if (RunExport && Name == "wasi:cli/run@0.2.0") {
        if (Instance.Command || R.byte() != 5 || R.u32() != Host.size() ||
            R.byte() != 0) {
          unsupported("command export");
        }
        Instance.Command = RunExport;
        break;
      }
      Reader::label(Name);
      uint8_t Kind = R.byte();
      if (Kind != 1 && Kind != 3 && Kind != 5) {
        unsupported("export kind");
      }
      uint32_t Index = R.u32();
      if (Kind == 1 &&
          (Index >= Funcs.size() || Imported.count(Index) ||
           std::get<Signature>(Instance.Types[Funcs[Index].TypeIdx])
                   .Result.Kind == ValueType::CommandResult)) {
        throw getError(ErrorCode::UnknownFunction);
      }
      if (R.byte() != 0) {
        unsupported("export type ascription");
      }
      if (!ExportNames.insert(Name).second) {
        throw getError(ErrorCode::DuplicateExportName);
      }
      // Exports also introduce a new entry into their own index space.
      if (Kind == 5) {
        if (Index >= Instances.size()) {
          throw getError(ErrorCode::InvalidType);
        }
        Instance.Interfaces.emplace(Name, Instances[Index]);
        Instances.push_back(Instances[Index]);
        break;
      }
      if (Kind == 3) {
        if (!LocalTypes.count(Index)) {
          throw getError(ErrorCode::UnknownTypeIdx);
        }
        Index = LocalTypes.at(Index);
        if (auto *Resource =
                std::get_if<ResourceType>(&Instance.Types[Index])) {
          if (Resource->Exported) {
            unsupported("resource re-export");
          }
          LocalTypes.emplace(TypeCount++, Instance.Types.size());
          Instance.Types.push_back(ResourceType{Resource->Index, true});
          break;
        }
        auto *Type = std::get_if<ValueDesc>(&Instance.Types[Index]);
        if (!Type || !Type->aggregate()) {
          unsupported("non-aggregate type export");
        }
        auto Named = *Type;
        Named.Exported = true;
        LocalTypes.emplace(TypeCount++, Instance.Types.size());
        Instance.Types.push_back(Named);
        break;
      }
      const auto &Sig =
          std::get<Signature>(Instance.Types[Funcs[Index].TypeIdx]);
      auto CheckNamed = [](const ValueDesc &Type) {
        if ((Type.aggregate() || Type.handle()) && !Type.Exported) {
          throw getError(ErrorCode::InvalidType);
        }
      };
      for (const auto &Type : Sig.Params) {
        CheckNamed(Type);
      }
      CheckNamed(Sig.Result);
      Instance.Exports.emplace(Name, Funcs[Index]);
      Funcs.push_back(Funcs[Index]);
      break;
    }
    default:
      throw getError(ErrorCode::InvalidSectionId);
    }
  }

public:
  explicit ComponentLoader(ComponentInstance &Instance) : Instance(Instance) {}

  void load(runtime::Runtime &RT, Reader Input, uint64_t GasLimit,
            const ComponentInstance::WitWorld &Required) {
    if (Input.take(4) != std::string_view("\0asm", 4)) {
      throw getError(ErrorCode::MagicNotDetected);
    }
    if (Input.take(4) != std::string_view("\x0d\0\x01\0", 4)) {
      throw getError(ErrorCode::UnknownBinaryVersion);
    }
    while (!Input.empty()) {
      uint8_t Id = Input.byte();
      auto Payload = Input.take(Input.u32());
      Reader R(Payload);
      if (Id == 0) {
        R.name();
        continue;
      }
      if (Id == 1) {
        if (Instance.Module || !GuestCode.empty()) {
          unsupported("multiple core modules");
        }
        if (Payload.size() < 8) {
          throw getError(ErrorCode::UnexpectedEnd);
        }
        if (Instance.Wasi) {
          if (!MemoryDefined && memoryProvider(R)) {
            MemoryDefined = true;
          } else {
            GuestCode = Payload;
          }
          continue;
        }
        auto Code = runtime::CodeHolder::newRawDataCodeHolder(
            RT, Payload.data(), Payload.size());
        Instance.Module = runtime::Module::newModule(RT, std::move(Code));
        if (Instance.Module->hasImports() ||
            Instance.Module->getStartFuncIdx() != UINT32_MAX) {
          unsupported("core imports or start");
        }
        continue;
      }
      if (Id != 2 && Id != 6 && Id != 7 && Id != 8 && Id != 11 && Id != 5 &&
          !(Id == 10 && Instance.Wasi)) {
        unsupported("section");
      }
      uint32_t Count = definitionCount(R);
      for (uint32_t I = 0; I < Count; ++I) {
        definition(RT, Id, R);
      }
      if (!R.empty()) {
        throw getError(ErrorCode::SectionSizeMismath);
      }
    }
    Instance.checkFunctions(Instance.Exports, Required.Functions);
    for (const auto &[Name, Members] : Required.Interfaces) {
      Instance.checkFunctions(Instance.interfaceFunctions(Name), Members);
    }
    if (!GuestCode.empty() && !HasCoreInstance) {
      unsupported("unused guest module");
    }
    if (HasCoreInstance) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
      if (!RT.getConfig().DisableWASI) {
        unsupported("instantiation with core WASI enabled");
      }
#endif
      Instance.Isolation = RT.createUnmanagedIsolation();
      if (Instance.Allocator) {
        auto Alloc =
            Instance.Isolation->createInstance(*Instance.Allocator, GasLimit);
        if (!Alloc) {
          throw Alloc.getError();
        }
        host::p2::setAllocator(*Instance.Wasi, **Alloc, ReallocIndex);
      }
      auto Core =
          Instance.Isolation->createInstance(*Instance.Module, GasLimit);
      if (!Core) {
        throw Core.getError();
      }
      Instance.Core = *Core;
      if (Instance.Wasi) {
        Instance.Core->setCustomData(Instance.Wasi.get());
      }
    }
  }
};

std::unique_ptr<ComponentInstance>
ComponentInstance::load(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
                        uint64_t GasLimit, const host::p2::Config *Wasi) {
  return loadWorld(RT, Data, Size, {}, GasLimit, Wasi);
}

std::unique_ptr<ComponentInstance>
ComponentInstance::loadWorld(runtime::Runtime &RT, const uint8_t *Data,
                             size_t Size, const WitWorld &Required,
                             uint64_t GasLimit, const host::p2::Config *Wasi) {
  if (Size > common::PresetMaxModuleSize) {
    throw getError(ErrorCode::ModuleSizeTooLarge);
  }
  if (!Data) {
    throw getError(ErrorCode::InvalidRawData);
  }
  try {
    auto Instance = std::unique_ptr<ComponentInstance>(new ComponentInstance);
    if (Wasi) {
#ifdef ZEN_ENABLE_DWASM
      unsupported("WASI components in dWasm");
#else
#ifdef ZEN_ENABLE_BUILTIN_WASI
      if (Wasi->SecureRandom && RT.isWASIDeterministic()) {
        throw getError(ErrorCode::InvalidArgument);
      }
#endif
      Instance->Wasi = host::p2::create(*Wasi);
#endif
    }
    Reader Input(std::string_view(reinterpret_cast<const char *>(Data), Size));
    ComponentLoader(*Instance).load(RT, Input, GasLimit, Required);
    return Instance;
  } catch (const common::Error &) {
    RT.getStatistics().clearAllTimers();
    throw;
  }
}

ComponentValue ComponentInstance::liftAggregate(const ValueDesc &Type,
                                                uint32_t Raw) const {
  // A single flat slot is returned directly. Otherwise Raw is a wasm32
  // pointer to the complete representation, including any unused payload.
  const uint8_t *Data = nullptr;
  if (Type.slots() > 1) {
    if (Raw % 4) {
      throw getError(ErrorCode::OutOfBoundsMemory);
    }
    Data = checkedRange(*Core, Raw, Type.slots() * 4);
  }
  if (Type.Kind == ValueType::Record) {
    ComponentRecord Record;
    for (uint32_t I = 0; I < Type.Count; ++I) {
      Record.Fields.push_back(Data ? readLE32(Data + I * 4) : Raw);
    }
    return Record;
  }

  // At most 16 cases: memory uses a byte tag and three padding bytes.
  uint32_t Tag = Data ? Data[0] : Raw;
  if (Tag >= Type.Count) {
    throw getError(ErrorCode::InvalidType);
  }
  ComponentVariant Case{Tag, std::nullopt};
  if (Data && Type.Payloads[Tag]) {
    Case.Payload = readLE32(Data + 4);
  }
  return Case;
}

uint32_t ComponentInstance::runCommand() {
  if (!Command) {
    throw getError(ErrorCode::CannotFindFunction);
  }
  if (Core->hasError()) {
    throw Core->getError();
  }
  std::vector<common::TypedValue> Results;
  if (!Module->getRuntime()->callWasmFunction(*Core, *Command, {}, Results)) {
    if (auto Status = wasiOutput()->ExitStatus) {
      return *Status;
    }
    throw Core->getError();
  }
  auto Tag = uint32_t(Results.front().Value.I32);
  if (Tag > 1) {
    Core->setError(getError(ErrorCode::ComponentTrap));
    throw Core->getError();
  }
  return Tag;
}

ComponentValue
ComponentInstance::call(const std::string &Name,
                        const std::vector<ComponentValue> &Args) {
  return invoke(Exports, Name, Args);
}

const ComponentInstance::Functions &
ComponentInstance::interfaceFunctions(const std::string &Name) const {
  auto It = Interfaces.find(Name);
  if (It == Interfaces.end()) {
    throw getError(ErrorCode::CannotFindFunction);
  }
  return *It->second;
}

void ComponentInstance::checkFunctions(const Functions &Actual,
                                       const WitInterface &Required) const {
  for (const auto &[Name, Expected] : Required) {
    auto It = Actual.find(Name);
    if (It == Actual.end()) {
      throw getError(ErrorCode::CannotFindFunction);
    }
    const auto &Sig = std::get<Signature>(Types[It->second.TypeIdx]);
    if (Sig.Result.aggregate() || Sig.Result.handle() ||
        Sig.Result.Kind != Expected.Result ||
        Sig.Params.size() != Expected.Params.size()) {
      throw getError(ErrorCode::TypeMismatch);
    }
    for (size_t I = 0; I < Sig.Params.size(); ++I) {
      const auto &[Label, Kind] = Expected.Params[I];
      if (Sig.Params[I].aggregate() || Sig.Params[I].handle() ||
          Sig.Params[I].Kind != Kind || Sig.ParamNames[I] != Label) {
        throw getError(ErrorCode::TypeMismatch);
      }
    }
  }
}

ComponentValue
ComponentInstance::callInterface(const std::string &Interface,
                                 const std::string &Name,
                                 const std::vector<ComponentValue> &Args) {
  return invoke(interfaceFunctions(Interface), Name, Args);
}

ComponentValue
ComponentInstance::invoke(const Functions &Scope, const std::string &Name,
                          const std::vector<ComponentValue> &Args) {
  if (BorrowActive) {
    throw common::getErrorWithExtraMessage(ErrorCode::InstanceExit,
                                           "unfinished component borrow");
  }
  if (Wasi && Core && Core->hasError()) {
    throw Core->getError();
  }
  auto It = Scope.find(Name);
  if (It == Scope.end()) {
    throw getError(ErrorCode::CannotFindFunction);
  }
  const auto &Sig = std::get<Signature>(Types[It->second.TypeIdx]);
  if (Args.size() != Sig.Params.size()) {
    throw getError(ErrorCode::UnexpectedNumArgs);
  }

  const auto &Func = It->second.Func;
  if (Func.Op == CoreFunc::Kind::New) {
    auto *Rep = std::get_if<uint32_t>(&Args[0]);
    if (!Rep) {
      throw getError(ErrorCode::UnexpectedArgType);
    }
    return ComponentResource({Identity, Func.Index, *Rep});
  }

  std::vector<common::TypedValue> Flat;
  struct PendingBuffer {
    size_t Slot;
    const uint8_t *Data;
    int32_t Size;
  };
  std::vector<PendingBuffer> Buffers;
  bool HasBorrow = false;
  Flat.reserve(16);
  auto PushU32 = [&](uint32_t V) {
    int32_t Bits;
    std::memcpy(&Bits, &V, sizeof(Bits));
    Flat.emplace_back(Bits, WASMType::I32);
  };
  for (size_t I = 0; I < Args.size(); ++I) {
    const auto &Arg = Args[I];
    const auto &Desc = Sig.Params[I];
    ValueType Type = Desc.Kind;
    if (Desc.handle()) {
      auto *Handle = std::get_if<ComponentResource>(&Arg);
      if (!Handle || !Handle->Owner || !Handle->Owner->Live ||
          Handle->Owner->Instance != Identity ||
          Handle->Owner->Type != Desc.ResourceIndex) {
        throw getError(ErrorCode::UnexpectedArgType);
      }
      // Only direct resource.drop accepts own, as its sole argument.
      if (Func.Op == CoreFunc::Kind::Drop) {
        Handle->Owner->Live = false;
        return ComponentValue{};
      }
      // The defining instance receives a borrow as its representation.
      HasBorrow = true;
      PushU32(Handle->Owner->Rep);
    } else if (Type == ValueType::Record) {
      auto *Record = std::get_if<ComponentRecord>(&Arg);
      if (!Record || Record->Fields.size() != Desc.Count) {
        throw getError(ErrorCode::UnexpectedArgType);
      }
      for (auto Field : Record->Fields) {
        PushU32(Field);
      }
    } else if (Type == ValueType::Variant) {
      auto *Case = std::get_if<ComponentVariant>(&Arg);
      if (!Case || Case->Tag >= Desc.Count ||
          Case->Payload.has_value() != Desc.Payloads[Case->Tag]) {
        throw getError(ErrorCode::UnexpectedArgType);
      }
      PushU32(Case->Tag);
      if (Desc.Payloads.any()) {
        PushU32(Case->Payload.value_or(0));
      }
    } else if (isBuffer(Type)) {
      const uint8_t *Data;
      size_t Size;
      if (auto *Text = std::get_if<std::string>(&Arg);
          Text && Type == ValueType::String) {
        Data = reinterpret_cast<const uint8_t *>(Text->data());
        Size = Text->size();
      } else if (auto *Bytes = std::get_if<std::vector<uint8_t>>(&Arg);
                 Bytes && Type == ValueType::ByteList) {
        Data = Bytes->data();
        Size = Bytes->size();
      } else {
        throw getError(ErrorCode::UnexpectedArgType);
      }
      validateBuffer(Data, Size, Type == ValueType::String);
      Buffers.push_back({Flat.size(), Data, static_cast<int32_t>(Size)});
      Flat.emplace_back(0, WASMType::I32);
      Flat.emplace_back(static_cast<int32_t>(Size), WASMType::I32);
    } else if (auto *V = std::get_if<bool>(&Arg);
               V && Type == ValueType::Bool) {
      Flat.emplace_back(int32_t(*V), WASMType::I32);
    } else if (auto *V = std::get_if<int32_t>(&Arg);
               V && Type == ValueType::S32) {
      Flat.emplace_back(*V, WASMType::I32);
    } else if (auto *V = std::get_if<uint32_t>(&Arg);
               V && Type == ValueType::U32) {
      PushU32(*V);
    } else if (auto *V = std::get_if<int64_t>(&Arg);
               V && Type == ValueType::S64) {
      Flat.emplace_back(*V, WASMType::I64);
    } else if (auto *V = std::get_if<uint64_t>(&Arg);
               V && Type == ValueType::U64) {
      int64_t Bits;
      std::memcpy(&Bits, V, sizeof(Bits));
      Flat.emplace_back(Bits, WASMType::I64);
    } else {
      throw getError(ErrorCode::UnexpectedArgType);
    }
  }

  // A borrow ends only on normal return. After a trap or failed lift the
  // instance must not be entered again, even to consume the owner.
  BorrowActive = HasBorrow;

  // Validate all host arguments before allowing guest allocator side effects.
  for (const auto &Buffer : Buffers) {
    std::vector<common::TypedValue> Address;
    if (!Module->getRuntime()->callWasmFunction(*Core, *It->second.Realloc,
                                                {{0, WASMType::I32},
                                                 {0, WASMType::I32},
                                                 {1, WASMType::I32},
                                                 {Buffer.Size, WASMType::I32}},
                                                Address)) {
      throw Core->getError();
    }
    // Guest realloc can grow memory, so never retain its base across calls.
    auto *Dest = checkedRange(*Core, Address.front().Value.I32, Buffer.Size);
    if (Buffer.Size) {
      std::memcpy(Dest, Buffer.Data, Buffer.Size);
    }
    Flat[Buffer.Slot] = Address.front();
  }

  std::vector<common::TypedValue> Results;
  if (!Module->getRuntime()->callWasmFunction(*Core, Func.Index, Flat,
                                              Results)) {
    throw Core->getError();
  }
  auto Result = liftResult(Sig.Result, Results);
  BorrowActive = false;
  return Result;
}

ComponentValue ComponentInstance::liftResult(
    const ValueDesc &Type,
    const std::vector<common::TypedValue> &Results) const {
  if (Type.Kind == ValueType::Void) {
    return ComponentValue{};
  }
  const auto &Value = Results.front().Value;
  switch (Type.Kind) {
  case ValueType::Record:
  case ValueType::Variant:
    return liftAggregate(Type, Value.I32);
  case ValueType::String:
  case ValueType::ByteList:
    return liftBuffer(*Core, Value.I32, Type.Kind == ValueType::String);
  case ValueType::Bool:
    return ComponentValue(Value.I32 != 0);
  case ValueType::S32:
    return ComponentValue(Value.I32);
  case ValueType::U32:
    return ComponentValue(uint32_t(Value.I32));
  case ValueType::S64:
    return ComponentValue(Value.I64);
  case ValueType::U64:
    return ComponentValue(uint64_t(Value.I64));
  default:
    throw getError(ErrorCode::InvalidType);
  }
}

} // namespace zen::action
