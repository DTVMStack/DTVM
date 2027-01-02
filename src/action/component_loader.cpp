// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "action/component_imports.h"
#include "action/component_linker.h"
#include "action/component_reader.h"
#include "action/component_shim.h"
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

  const ComponentLinker *Linker;
  std::set<std::string_view> ImportNames;
  using InterfaceType = std::map<std::string_view, uint32_t>;
  std::map<uint32_t, InterfaceType> InterfaceTypes;
  using Exports = std::map<std::string_view, const Binding *>;
  std::map<uint32_t, Exports> BoundInstances;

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

  std::string_view ShimCode;
  ImportShim Shim;
  std::optional<Resolver> Pending;
  bool TableAliased = false;
  uint32_t FirstLate = UINT32_MAX;
  uint32_t FixupBundle = UINT32_MAX;

  static void checkRealloc(const runtime::TypeEntry *Type) {
    if (Type->NumParams != 4 || Type->NumReturns != 1 ||
        Type->getReturnTypes()[0] != WASMType::I32) {
      throw getError(ErrorCode::TypeMismatch);
    }
    for (unsigned I = 0; I < 4; ++I) {
      if (Type->getParamTypes()[I] != WASMType::I32) {
        throw getError(ErrorCode::TypeMismatch);
      }
    }
  }

  void fixup(runtime::Runtime &RT, uint8_t Form, Reader &R) {
    if (!Pending || !TableAliased || !MemoryAliased) {
      unsupported("multiple guest instances");
    }
    if (Form == 1 && FixupBundle == UINT32_MAX) {
      if (R.u32() != Shim.size() + 1 || R.name() != "$imports") {
        unsupported("fixup table");
      }
      R.expect(1);
      R.expect(0);
      for (uint32_t I = 0; I < Shim.size(); ++I) {
        if (R.name() != std::to_string(I)) {
          unsupported("fixup slot");
        }
        R.expect(0);
        auto Index = R.u32();
        if (Index < FirstLate || Index >= Lowered.size() || !Lowered[Index]) {
          unsupported("fixup lowering");
        }
        Shim.bind(I, *Lowered[Index]);
      }
      FixupBundle = CoreInstances++;
      return;
    }
    if (Form != 0 || FixupBundle == UINT32_MAX || R.u32() != 2 ||
        R.u32() != 1 || !R.name().empty() || R.byte() != 0x12 ||
        R.u32() != FixupBundle) {
      unsupported("fixup instance");
    }
    auto Code = runtime::CodeHolder::newRawDataCodeHolder(RT, GuestCode.data(),
                                                          GuestCode.size());
    Instance.Module =
        runtime::Module::newModule(RT, std::move(Code), "", &*Pending);
    auto &Mod = *Instance.Module;
    if (Mod.getStartFuncIdx() != UINT32_MAX ||
        !Mod.exportsDefaultMemory("memory")) {
      unsupported("shim guest memory or start");
    }
    if (ReallocAlias != UINT32_MAX) {
      if (!Mod.getExportFunc("cabi_realloc", ReallocIndex) ||
          ReallocIndex < Mod.getNumImportFunctions()) {
        throw getError(ErrorCode::UnknownFunction);
      }
      checkRealloc(Mod.getFunctionType(ReallocIndex));
    }
    Pending.reset();
    ++CoreInstances;
  }

  void instantiate(runtime::Runtime &RT, Reader &R) {
    auto Form = R.byte();
    if (HasCoreInstance) {
      return fixup(RT, Form, R);
    }
    if (!ShimCode.empty() && !CoreInstances && Form != 0) {
      unsupported("expected shim instance");
    }
    if ((Instance.Wasi || Linker) && Form == 1) {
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
    if (!ShimCode.empty() && !CoreInstances && Module == 1 && !Count &&
        Shim.size()) {
      ++CoreInstances;
      return;
    }
    if (!ShimCode.empty() && (!CoreInstances || !Shim.size())) {
      unsupported("shim instance");
    }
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
    if (Instance.Wasi || Linker) {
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
      if (Shim.size()) {
        // The guest precedes its memory-dependent lowerings. Keep the
        // arguments, not an executable instance with unresolved targets.
        Pending.emplace(std::move(Imports));
        FirstLate = Lowered.size();
        GuestInstance = CoreInstances++;
        HasCoreInstance = true;
        return;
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
        checkRealloc(Mod->getFunctionType(ReallocIndex));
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

  void bindFunction(const Binding &B) {
    Imported.emplace(Funcs.size(), &B);
    Funcs.push_back({});
  }

  void alias(Reader &R) {
    auto Kind = R.byte();
    if ((Linker || !ForwardedInstances.empty()) && Kind == 1) {
      R.expect(0);
      auto Index = R.u32();
      auto Name = R.label();
      if (Index >= Instances.size() ||
          (!Linker && !ForwardedInstances.count(Instances[Index].get()))) {
        throw getError(ErrorCode::UnknownImport);
      }
      if (auto &Local = Instances[Index]) {
        auto It = Local->find(std::string(Name));
        if (It == Local->end()) {
          throw getError(ErrorCode::UnknownFunction);
        }
        Funcs.push_back(It->second);
      } else {
        const auto &Members = BoundInstances.at(Index);
        auto It = Members.find(Name);
        if (It == Members.end()) {
          throw getError(ErrorCode::UnknownImport);
        }
        bindFunction(*It->second);
      }
      return;
    }
    if (Instance.Wasi && (Kind == 1 || Kind == 3)) {
      R.expect(0);
      if (Kind == 3) {
        Host.aliasType(R, TypeCount++);
      } else {
        bindFunction(Host.aliasFunction(R));
      }
      return;
    }
    if (Kind != 0) {
      unsupported("alias");
    }
    auto CoreKind = R.byte();
    R.expect(1);
    auto Source = R.u32();
    if (Shim.size() && CoreInstances && Source == 0 && !HasCoreInstance &&
        CoreKind == 0) {
      Lowered.push_back(Shim.alias(R.name()));
      return;
    }
    if (Pending) {
      auto Name = R.name();
      if (CoreKind == 1 && Source == 0 && Name == "$imports" && !TableAliased) {
        TableAliased = true;
      } else if (CoreKind == 2 && Source == GuestInstance && Name == "memory" &&
                 !MemoryAliased) {
        MemoryAliased = true;
      } else if (CoreKind == 0 && Source == GuestInstance &&
                 Name == "cabi_realloc" && ReallocAlias == UINT32_MAX) {
        ReallocAlias = Lowered.size();
        Lowered.push_back(nullptr);
      } else {
        unsupported("shim alias");
      }
      return;
    }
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
    if (HasCoreInstance &&
        (!Pending || FixupBundle != UINT32_MAX || R.peek() != 1)) {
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
    bool UTF8 = Pending && NeedsRealloc && Count == 3;
    if (Count !=
            uint32_t(UTF8) + uint32_t(NeedsMemory) + uint32_t(NeedsRealloc) ||
        (NeedsMemory && (!MemoryAliased || R.byte() != 3 || R.u32() != 0)) ||
        (NeedsRealloc && (ReallocAlias == UINT32_MAX || R.byte() != 4 ||
                          R.u32() != ReallocAlias)) ||
        (UTF8 && R.byte() != 0)) {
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
    if ((Instance.Wasi || Linker) &&
        (FormCode == 0x3f || FormCode == 0x69 || FormCode == 0x68)) {
      unsupported("local resources with imports");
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
    return functionType(R, false);
  }

  Signature functionType(Reader &R, bool Interface) {
    auto Value = [&] {
      if (Interface && (R.peek() & 0xc0) != 0x40) {
        unsupported("interface type reference");
      }
      return valueType(R);
    };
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
      Sig.Params.push_back(Value());
    }
    uint8_t Form = R.byte();
    if (Form == 0) {
      if (!Count && R.peek() < 64 && CommandResults.count(R.peek())) {
        R.byte();
        Sig.Result = {ValueType::CommandResult};
      } else {
        Sig.Result = Value();
      }
      if (Sig.Result.Kind == ValueType::Borrow) {
        throw getError(ErrorCode::InvalidType);
      }
    } else if (Form != 1 || R.byte() != 0) {
      throw getError(ErrorCode::InvalidType);
    }
    return Sig;
  }

  uint32_t signatureIndex(uint32_t Index) const {
    auto It = LocalTypes.find(Index);
    if (It == LocalTypes.end() ||
        !std::holds_alternative<Signature>(Instance.Types[It->second])) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }
    return It->second;
  }

  void interfaceType(Reader &R) {
    R.expect(0x42);
    auto &Members = InterfaceTypes[TypeCount++];
    std::vector<uint32_t> Types;
    for (auto N = definitionCount(R); N; --N) {
      switch (R.byte()) {
      case 1:
        R.expect(0x40);
        Types.push_back(Instance.Types.size());
        Instance.Types.push_back(functionType(R, true));
        break;
      case 2: // alias outer 1 <type>
        R.expect(3);
        R.expect(2);
        R.expect(1);
        Types.push_back(signatureIndex(R.u32()));
        break;
      case 4: {
        auto Name = exportName(R);
        R.expect(1);
        auto Index = R.u32();
        if (Index >= Types.size() ||
            !Members.emplace(Name, Types[Index]).second) {
          throw getError(ErrorCode::InvalidType);
        }
        break;
      }
      default:
        unsupported("interface declaration");
      }
    }
  }

  const Binding &resolve(const std::string &Scope, std::string_view Name,
                         uint32_t Index) const {
    auto S = Linker->Scopes.find(Scope);
    if (S == Linker->Scopes.end()) {
      throw getError(ErrorCode::UnknownImport);
    }
    auto F = S->second.find(std::string(Name));
    if (F == S->second.end()) {
      throw getError(ErrorCode::UnknownImport);
    }
    ComponentInstance::checkSignature(
        std::get<Signature>(Instance.Types[Index]), F->second.Signature);
    return F->second.Native;
  }

  void linkImport(Reader &R) {
    R.expect(0);
    auto Name = R.name();
    if (!ImportNames.insert(Name).second) {
      throw getError(ErrorCode::InvalidType);
    }
    auto Kind = R.byte();
    auto Index = R.u32();
    if (Kind == 1) {
      Reader::label(Name);
      bindFunction(resolve("", Name, signatureIndex(Index)));
      return;
    }
    Reader::interfaceName(Name);
    auto It = InterfaceTypes.find(Index);
    if (Kind != 5 || It == InterfaceTypes.end() || It->second.empty()) {
      unsupported("component import type");
    }
    const auto &Members = It->second;
    if (Members.size() > RemainingDefs) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    RemainingDefs -= Members.size();
    auto &Bound = BoundInstances[Instances.size()];
    std::string Scope(Name);
    for (auto &[Field, Type] : Members) {
      Bound.emplace(Field, &resolve(Scope, Field, Type));
    }
    Instances.push_back(nullptr);
  }

  static WASMType flatten(ValueType Type) {
    return Type == ValueType::S64 || Type == ValueType::U64 ? WASMType::I64
                                                            : WASMType::I32;
  }

  uint32_t reallocFunction(Reader &R) {
    uint32_t Index = R.u32();
    if (Index < Lowered.size() || Index - Lowered.size() >= CoreFuncs.size()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    auto Func = CoreFuncs[Index - Lowered.size()];
    if (Func.Op != CoreFunc::Kind::Guest) {
      throw getError(ErrorCode::TypeMismatch);
    }
    checkRealloc(Instance.Module->getFunctionType(Func.Index));
    return Func.Index;
  }

  void canonical(Reader &R) {
    if ((Instance.Wasi && R.peek() != 0) || (Linker && R.peek() == 1)) {
      return lower(R);
    }
    uint8_t Op = R.byte();
    if (!Linker && (Op == 2 || Op == 3)) {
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
      if (Index >= Funcs.size() || Imported.count(Index)) {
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

  // A forwarding component has no executable code or state. Its functions
  // refer to named instantiation arguments, not the parent's index spaces.
  struct Forwarder {
    std::map<uint32_t, ComponentInstance::WitFunction> Types;
    std::map<std::string_view, uint32_t> Imports;
    std::map<std::string_view, std::string_view> Exports;
  };
  std::vector<Forwarder> Components;
  std::set<const Functions *> ForwardedInstances;

  void forwarder(Reader Input) {
    if (Components.size() >= 256 ||
        Input.take(8) != std::string_view("\0asm\x0d\0\x01\0", 8)) {
      unsupported("nested component");
    }
    auto &F = Components.emplace_back();
    ComponentInstance Local;
    ComponentLoader Decoder(Local, nullptr);
    std::vector<std::string_view> Names;
    while (!Input.empty()) {
      auto Id = Input.byte();
      Reader R(Input.take(Input.u32()));
      if (Id == 0) {
        R.name();
        continue;
      }
      if (Id != 7 && Id != 10 && Id != 11) {
        unsupported("non-forwarding component");
      }
      for (auto N = definitionCount(R); N; --N) {
        if (Id == 7) {
          auto Index = Decoder.TypeCount++;
          if (Instance.Wasi && R.peek() == 0x6a) {
            R.byte();
            R.expect(0);
            R.expect(0);
            Decoder.CommandResults.insert(Index);
            continue;
          }
          R.expect(0x40);
          auto Sig = Decoder.functionType(R, true);
          auto &Type = F.Types[Index];
          Type.Result = Sig.Result.Kind;
          for (size_t I = 0; I < Sig.Params.size(); ++I) {
            Type.Params.emplace_back(std::move(Sig.ParamNames[I]),
                                     Sig.Params[I].Kind);
          }
          continue;
        }
        auto Name = exportName(R);
        R.expect(1);
        auto Index = R.u32();
        if (Id == 10) {
          if (!F.Types.count(Index) || !F.Imports.emplace(Name, Index).second) {
            throw getError(ErrorCode::InvalidType);
          }
          Names.push_back(Name);
          continue;
        }
        if (Index >= Names.size() ||
            !F.Exports.emplace(Name, Names[Index]).second) {
          throw getError(ErrorCode::InvalidType);
        }
        if (R.peek()) {
          R.expect(1);
          R.expect(1);
          auto It = F.Types.find(R.u32());
          auto &Actual = F.Types.at(F.Imports.at(Names[Index]));
          if (It == F.Types.end() || It->second.Result != Actual.Result ||
              It->second.Params != Actual.Params) {
            throw getError(ErrorCode::TypeMismatch);
          }
        } else {
          R.byte();
        }
        Names.push_back(Names[Index]);
      }
      if (!R.empty()) {
        throw getError(ErrorCode::SectionSizeMismath);
      }
    }
    if (F.Exports.empty()) {
      unsupported("empty forwarding component");
    }
  }

  void instantiateComponent(Reader &R) {
    R.expect(0);
    auto Index = R.u32();
    if (Index >= Components.size()) {
      throw getError(ErrorCode::UnknownImport);
    }
    const auto &F = Components[Index];
    auto Count = definitionCount(R);
    if (Count != F.Imports.size() || F.Exports.size() > RemainingDefs) {
      unsupported("component arguments or export count");
    }
    RemainingDefs -= F.Exports.size();
    std::map<std::string_view, uint32_t> Args;
    for (uint32_t I = 0; I < Count; ++I) {
      auto Name = R.label();
      R.expect(1);
      auto Arg = R.u32();
      auto It = F.Imports.find(Name);
      if (Arg >= Funcs.size() || Imported.count(Arg) || It == F.Imports.end() ||
          !Args.emplace(Name, Arg).second) {
        throw getError(ErrorCode::UnknownImport);
      }
      ComponentInstance::checkSignature(
          std::get<Signature>(Instance.Types[Funcs[Arg].TypeIdx]),
          F.Types.at(It->second));
    }
    auto Members = std::make_shared<Functions>();
    for (auto &[Name, Source] : F.Exports) {
      Members->emplace(Name, Funcs[Args.at(Source)]);
    }
    if (Instance.Wasi) {
      if (RunExport || Members->size() != 1 || !Members->count("run") ||
          std::get<Signature>(Instance.Types[Members->at("run").TypeIdx])
                  .Result.Kind != ValueType::CommandResult) {
        unsupported("command forwarding");
      }
      RunExport = Members->at("run").Func.Index;
    } else {
      if (!Linker) {
        ForwardedInstances.insert(Members.get());
      }
      Instances.push_back(std::move(Members));
    }
  }

  void definition(runtime::Runtime &RT, uint8_t Id, Reader &R) {
    switch (Id) {
    case 2:
      instantiate(RT, R);
      break;
    case 5: { // (instance (export "run" (func ...)))
      if (!Components.empty() && R.peek() == 0) {
        instantiateComponent(R);
        break;
      }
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
      if (Linker && R.peek() == 0x42) {
        interfaceType(R);
      } else if (Instance.Wasi && R.peek() == 0x42) {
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
      if (Linker) {
        linkImport(R);
      } else {
        Host.importInstance(R);
      }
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
      uint8_t Kind = R.byte();
      if (Linker && Kind == 5) {
        Reader::interfaceName(Name);
      } else {
        Reader::label(Name);
      }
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
        if (Index >= Instances.size() || !Instances[Index]) {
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
  ComponentLoader(ComponentInstance &Instance, const ComponentLinker *Linker)
      : Instance(Instance), Linker(Linker) {}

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
#ifndef ZEN_ENABLE_DWASM
      if (Id == 4) {
        forwarder(R);
        continue;
      }
#endif
      if (Id == 1) {
        if (Payload.size() < 8) {
          throw getError(ErrorCode::UnexpectedEnd);
        }
        if (Instance.Wasi && !GuestCode.empty() && !MemoryDefined &&
            !CoreInstances && !Instance.Module && !Shim.size()) {
          if (ShimCode.empty()) {
            ShimCode = Payload;
          } else {
            Shim.parse(Reader(ShimCode), R);
          }
          continue;
        }
        if (Instance.Module || !GuestCode.empty()) {
          unsupported("multiple core modules");
        }
        if (Instance.Wasi || Linker) {
          if (Instance.Wasi && !MemoryDefined && memoryProvider(R)) {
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
          !(Id == 10 && (Instance.Wasi || Linker))) {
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
    if (Pending || (!GuestCode.empty() && !HasCoreInstance)) {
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
        if (Shim.size() && ReallocAlias != UINT32_MAX) {
          host::p2::setAllocator(*Instance.Wasi, *Instance.Core, ReallocIndex);
        }
      } else if (Linker && !Linker->Providers.empty()) {
        Instance.Providers = Linker->Providers;
        Instance.Core->setCustomData(&Instance);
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
  return loadImpl(RT, Data, Size, Required, GasLimit, Wasi, nullptr);
}

std::unique_ptr<ComponentInstance> ComponentLinker::instantiate(
    runtime::Runtime &RT, const uint8_t *Data, size_t Size,
    const ComponentInstance::WitWorld &Required, uint64_t GasLimit) const {
  for (const auto &P : Providers) {
    if (P.Instance->Module->getRuntime() != &RT) {
      throw getError(ErrorCode::InvalidArgument);
    }
  }
  return ComponentInstance::loadImpl(RT, Data, Size, Required, GasLimit,
                                     nullptr, this);
}

std::unique_ptr<ComponentInstance>
ComponentInstance::loadImpl(runtime::Runtime &RT, const uint8_t *Data,
                            size_t Size, const WitWorld &Required,
                            uint64_t GasLimit, const host::p2::Config *Wasi,
                            const ComponentLinker *Linker) {
#ifdef ZEN_ENABLE_DWASM
  if (Linker) {
    unsupported("component linking in dWasm");
  }
#endif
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
      Instance->Wasi = host::p2::create(*Wasi);
#endif
    }
    Reader Input(std::string_view(reinterpret_cast<const char *>(Data), Size));
    ComponentLoader(*Instance, Linker).load(RT, Input, GasLimit, Required);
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
    checkSignature(std::get<Signature>(Types[It->second.TypeIdx]), Expected);
  }
}

void ComponentInstance::checkSignature(const Signature &Sig,
                                       const WitFunction &Expected) {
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
