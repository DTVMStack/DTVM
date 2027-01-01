// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "runtime/codeholder.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "utils/unicode.h"
#include <cstring>
#include <set>
#include <string_view>

namespace zen::action {
namespace {
using common::ErrorCode;
using common::getError;
using common::WASMType;

[[noreturn]] void unsupported(const char *Feature) {
  throw common::getErrorWithExtraMessage(ErrorCode::UnsupportedComponentFeature,
                                         Feature);
}

class Reader {
  std::string_view Bytes;

public:
  explicit Reader(std::string_view Data) : Bytes(Data) {}

  bool empty() const { return Bytes.empty(); }

  std::string_view take(size_t N) {
    if (N > Bytes.size()) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    auto Result = Bytes.substr(0, N);
    Bytes.remove_prefix(N);
    return Result;
  }

  uint8_t byte() { return static_cast<uint8_t>(take(1).front()); }

  uint32_t u32() {
    uint32_t Value = 0;
    for (unsigned Shift = 0; Shift < 35; Shift += 7) {
      uint8_t B = byte();
      if (Shift == 28 && (B & 0x70)) {
        throw getError(ErrorCode::LEBIntTooLarge);
      }
      Value |= uint32_t(B & 0x7f) << Shift;
      if (!(B & 0x80)) {
        return Value;
      }
    }
    throw getError(ErrorCode::LEBIntTooLong);
  }

  std::string_view name() {
    auto Name = take(u32());
    if (Name.size() > common::PresetMaxNameLength) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    if (!utils::validateUTF8String(
            reinterpret_cast<const uint8_t *>(Name.data()), Name.size())) {
      throw getError(ErrorCode::InvalidUTF8Encoding);
    }
    return Name;
  }

  // Accept only the lowercase kebab-case subset of component labels.
  std::string_view label() {
    auto Name = name();
    bool NeedLetter = true;
    for (char C : Name) {
      if (C >= 'a' && C <= 'z') {
        NeedLetter = false;
      } else if (!NeedLetter && C == '-') {
        NeedLetter = true;
      } else if (NeedLetter || C < '0' || C > '9') {
        unsupported("label");
      }
    }
    if (NeedLetter) {
      unsupported("label");
    }
    return Name;
  }
};
} // namespace

class ComponentLoader {
  using Scalar = ComponentInstance::Scalar;
  using Signature = ComponentInstance::Signature;
  using Lift = ComponentInstance::Lift;

  ComponentInstance &Instance;
  bool HasCoreInstance = false;
  std::vector<uint32_t> CoreFuncs;
  std::vector<Lift> Funcs;
  uint32_t RemainingDefs = 65536;

  static Scalar scalar(Reader &R) {
    auto Type = static_cast<Scalar>(R.byte());
    switch (Type) {
    case Scalar::Bool:
    case Scalar::S32:
    case Scalar::U32:
    case Scalar::S64:
    case Scalar::U64:
      return Type;
    default:
      unsupported("value type");
    }
  }

  static Signature signature(Reader &R) {
    if (R.byte() != 0x40) {
      unsupported("type definition");
    }
    Signature Sig;
    std::set<std::string_view> Names;
    uint32_t Count = R.u32();
    if (Count > 16) {
      unsupported("indirect parameters");
    }
    for (uint32_t I = 0; I < Count; ++I) {
      if (!Names.insert(R.label()).second) {
        throw getError(ErrorCode::InvalidType);
      }
      Sig.Params.push_back(scalar(R));
    }
    uint8_t Form = R.byte();
    if (Form == 0) {
      Sig.Result = scalar(R);
    } else if (Form != 1 || R.byte() != 0) {
      throw getError(ErrorCode::InvalidType);
    }
    return Sig;
  }

  static WASMType flatten(Scalar Type) {
    return Type == Scalar::S64 || Type == Scalar::U64 ? WASMType::I64
                                                      : WASMType::I32;
  }

  void lift(Reader &R) {
    if (R.byte() != 0 || R.byte() != 0) {
      unsupported("canonical operation");
    }
    uint32_t Index = R.u32();
    if (Index >= CoreFuncs.size()) {
      throw getError(ErrorCode::UnknownFunction);
    }
    if (R.u32() != 0) {
      unsupported("canonical options");
    }
    uint32_t TypeIdx = R.u32();
    if (TypeIdx >= Instance.Types.size()) {
      throw getError(ErrorCode::UnknownTypeIdx);
    }
    const auto &Sig = Instance.Types[TypeIdx];
    auto *Core = Instance.Module->getFunctionType(CoreFuncs[Index]);
    if (Sig.Params.size() != Core->NumParams ||
        Core->NumReturns != (Sig.Result != Scalar::Void) ||
        (Core->NumReturns &&
         flatten(Sig.Result) != Core->getReturnTypes()[0])) {
      throw getError(ErrorCode::TypeMismatch);
    }
    for (size_t I = 0; I < Sig.Params.size(); ++I) {
      if (flatten(Sig.Params[I]) != Core->getParamTypes()[I]) {
        throw getError(ErrorCode::TypeMismatch);
      }
    }
    Funcs.push_back({CoreFuncs[Index], TypeIdx});
  }

  void definition(uint8_t Id, Reader &R) {
    switch (Id) {
    case 2: // core instance
      if (HasCoreInstance || !Instance.Module || R.byte() != 0 ||
          R.u32() != 0 || R.u32() != 0) {
        unsupported("core instantiation");
      }
      HasCoreInstance = true;
      break;
    case 6: { // alias core export
      if (!HasCoreInstance || R.byte() != 0 || R.byte() != 0 || R.byte() != 1 ||
          R.u32() != 0) {
        unsupported("alias");
      }
      uint32_t Index;
      if (!Instance.Module->getExportFunc(std::string(R.name()), Index)) {
        throw getError(ErrorCode::UnknownFunction);
      }
      CoreFuncs.push_back(Index);
      break;
    }
    case 7:
      Instance.Types.push_back(signature(R));
      break;
    case 8:
      lift(R);
      break;
    case 11: {
      if (R.byte() != 0) {
        unsupported("export name attributes");
      }
      auto Name = R.label();
      if (R.byte() != 1) {
        unsupported("export kind");
      }
      uint32_t Index = R.u32();
      if (Index >= Funcs.size()) {
        throw getError(ErrorCode::UnknownFunction);
      }
      if (R.byte() != 0) {
        unsupported("export type ascription");
      }
      if (!Instance.Exports.emplace(Name, Funcs[Index]).second) {
        throw getError(ErrorCode::DuplicateExportName);
      }
      // Exports also introduce a new entry into their own index space.
      Funcs.push_back(Funcs[Index]);
      break;
    }
    default:
      throw getError(ErrorCode::InvalidSectionId);
    }
  }

public:
  explicit ComponentLoader(ComponentInstance &Instance) : Instance(Instance) {}

  void load(runtime::Runtime &RT, Reader Input, uint64_t GasLimit) {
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
        if (Instance.Module) {
          unsupported("multiple core modules");
        }
        if (Payload.size() < 8) {
          throw getError(ErrorCode::UnexpectedEnd);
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
      if (Id != 2 && Id != 6 && Id != 7 && Id != 8 && Id != 11) {
        unsupported("section");
      }
      uint32_t Count = R.u32();
      if (Count > RemainingDefs) {
        throw getError(ErrorCode::SectionSizeTooLarge);
      }
      RemainingDefs -= Count;
      for (uint32_t I = 0; I < Count; ++I) {
        definition(Id, R);
      }
      if (!R.empty()) {
        throw getError(ErrorCode::SectionSizeMismath);
      }
    }
    if (HasCoreInstance) {
#ifdef ZEN_ENABLE_BUILTIN_WASI
      if (!RT.getConfig().DisableWASI) {
        unsupported("instantiation with core WASI enabled");
      }
#endif
      Instance.Isolation = RT.createUnmanagedIsolation();
      auto Core =
          Instance.Isolation->createInstance(*Instance.Module, GasLimit);
      if (!Core) {
        throw Core.getError();
      }
      Instance.Core = *Core;
    }
  }
};

std::unique_ptr<ComponentInstance> ComponentInstance::load(runtime::Runtime &RT,
                                                           const uint8_t *Data,
                                                           size_t Size,
                                                           uint64_t GasLimit) {
  if (Size > common::PresetMaxModuleSize) {
    throw getError(ErrorCode::ModuleSizeTooLarge);
  }
  if (!Data) {
    throw getError(ErrorCode::InvalidRawData);
  }
  try {
    auto Instance = std::unique_ptr<ComponentInstance>(new ComponentInstance);
    Reader Input(std::string_view(reinterpret_cast<const char *>(Data), Size));
    ComponentLoader(*Instance).load(RT, Input, GasLimit);
    return Instance;
  } catch (const common::Error &) {
    RT.getStatistics().clearAllTimers();
    throw;
  }
}

ComponentValue
ComponentInstance::call(const std::string &Name,
                        const std::vector<ComponentValue> &Args) {
  auto It = Exports.find(Name);
  if (It == Exports.end()) {
    throw getError(ErrorCode::CannotFindFunction);
  }
  const auto &Sig = Types[It->second.TypeIdx];
  if (Args.size() != Sig.Params.size()) {
    throw getError(ErrorCode::UnexpectedNumArgs);
  }

  std::vector<common::TypedValue> Flat;
  Flat.reserve(Args.size());
  for (size_t I = 0; I < Args.size(); ++I) {
    const auto &Arg = Args[I];
    Scalar Type = Sig.Params[I];
    if (auto *V = std::get_if<bool>(&Arg); V && Type == Scalar::Bool) {
      Flat.emplace_back(int32_t(*V), WASMType::I32);
    } else if (auto *V = std::get_if<int32_t>(&Arg); V && Type == Scalar::S32) {
      Flat.emplace_back(*V, WASMType::I32);
    } else if (auto *V = std::get_if<uint32_t>(&Arg);
               V && Type == Scalar::U32) {
      int32_t Bits;
      std::memcpy(&Bits, V, sizeof(Bits));
      Flat.emplace_back(Bits, WASMType::I32);
    } else if (auto *V = std::get_if<int64_t>(&Arg); V && Type == Scalar::S64) {
      Flat.emplace_back(*V, WASMType::I64);
    } else if (auto *V = std::get_if<uint64_t>(&Arg);
               V && Type == Scalar::U64) {
      int64_t Bits;
      std::memcpy(&Bits, V, sizeof(Bits));
      Flat.emplace_back(Bits, WASMType::I64);
    } else {
      throw getError(ErrorCode::UnexpectedArgType);
    }
  }

  std::vector<common::TypedValue> Results;
  if (!Module->getRuntime()->callWasmFunction(*Core, It->second.FuncIdx, Flat,
                                              Results)) {
    throw Core->getError();
  }
  if (Sig.Result == Scalar::Void) {
    return ComponentValue{};
  }
  const auto &Value = Results.front().Value;
  switch (Sig.Result) {
  case Scalar::Bool:
    return ComponentValue(Value.I32 != 0);
  case Scalar::S32:
    return ComponentValue(Value.I32);
  case Scalar::U32:
    return ComponentValue(uint32_t(Value.I32));
  case Scalar::S64:
    return ComponentValue(Value.I64);
  case Scalar::U64:
    return ComponentValue(uint64_t(Value.I64));
  default:
    throw getError(ErrorCode::InvalidType);
  }
}

} // namespace zen::action
