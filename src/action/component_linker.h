// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_LINKER_H
#define ZEN_ACTION_COMPONENT_LINKER_H

#include "action/component_loader.h"
#include "runtime/instance.h"
#include <algorithm>
#include <array>
#include <type_traits>

namespace zen::action {

// Explicit capabilities. No ambient or process-global function registry.
class ComponentLinker final {
  using Kind = ComponentInstance::ValueType;
  using WitFunction = ComponentInstance::WitFunction;
  template <typename T> static constexpr Kind kind() {
    static_assert(std::is_same_v<T, void> || std::is_same_v<T, int32_t> ||
                      std::is_same_v<T, uint32_t> ||
                      std::is_same_v<T, int64_t> || std::is_same_v<T, uint64_t>,
                  "unsupported component scalar");
    if constexpr (std::is_void_v<T>) {
      return Kind::Void;
    } else if constexpr (sizeof(T) == 8) {
      return std::is_signed_v<T> ? Kind::S64 : Kind::U64;
    } else {
      return std::is_signed_v<T> ? Kind::S32 : Kind::U32;
    }
  }

  template <typename T> static constexpr common::WASMType coreType() {
    return sizeof(T) == 8 ? common::WASMType::I64 : common::WASMType::I32;
  }

  static constexpr size_t MaxProviders = 16;
  using Provider = ComponentInstance::Provider;
  std::vector<Provider> Providers;

  template <typename R, typename... Args> struct ABI {
    static bool matches(const runtime::TypeEntry &Type) {
      constexpr std::array<common::WASMType, sizeof...(Args)> Params{
          coreType<Args>()...};
      if (Type.NumParams != Params.size() ||
          !std::equal(Params.begin(), Params.end(), Type.getParamTypes())) {
        return false;
      }
      if constexpr (std::is_void_v<R>) {
        return Type.NumReturns == 0;
      } else {
        return Type.NumReturns == 1 &&
               Type.getReturnTypes()[0] == coreType<R>();
      }
    }
    static WitFunction signature(const std::vector<std::string> &Labels) {
      static_assert(sizeof...(Args) <= 16);
      if (Labels.size() != sizeof...(Args)) {
        throw common::getError(common::ErrorCode::UnexpectedNumArgs);
      }
      WitFunction Sig;
      Sig.Result = kind<R>();
      (Sig.Params.emplace_back(Labels[Sig.Params.size()], kind<Args>()), ...);
      return Sig;
    }

    // A native entry receives the caller but not the import index. Encode
    // the slot in its entry point and keep the targets local to each caller.
    template <size_t Slot>
    static R forward(runtime::Instance *Caller, Args... Values) noexcept {
      auto Code = common::ErrorCode::ComponentTrap;
      try {
        auto &Targets =
            static_cast<ComponentInstance *>(Caller->getCustomData())
                ->Providers;
        const auto &P = Targets.at(Slot);
        auto Result =
            P.Interface.empty()
                ? P.Instance->call(P.Name, {Values...})
                : P.Instance->callInterface(P.Interface, P.Name, {Values...});
        if constexpr (!std::is_void_v<R>) {
          return std::get<R>(Result);
        } else {
          return;
        }
      } catch (const common::Error &E) {
        if (E.getCode() == common::ErrorCode::GasLimitExceeded) {
          Code = E.getCode();
        }
      } catch (...) {
        // Never unwind through a native or JIT frame.
      }
      Caller->setExceptionByHostapi(common::getError(Code));
      return R();
    }
    template <size_t... Slots>
    static const void *target(size_t Slot, std::index_sequence<Slots...>) {
      constexpr std::array Entries{&forward<Slots>...};
      return reinterpret_cast<const void *>(Entries[Slot]);
    }
  };

  template <auto Fn> struct Entry;
  template <typename R, typename... Args, R (*Fn)(Args...) noexcept>
  struct Entry<Fn> : ABI<R, Args...> {
    static R call(runtime::Instance *, Args... Values) noexcept {
      return Fn(Values...);
    }
  };

  friend class ComponentLoader;
  struct Definition {
    WitFunction Signature;
    host::p2::Binding Native;
  };
  using Scope = std::map<std::string, Definition>;
  std::map<std::string, Scope> Scopes;
  void add(const std::string &Interface, const std::string &Name,
           Definition Def) {
    if (!Scopes[Interface].emplace(Name, std::move(Def)).second) {
      throw common::getError(common::ErrorCode::DuplicateExportName);
    }
  }

public:
  // Empty interface denotes a freestanding function.
  template <auto Fn>
  void define(const std::string &Interface, const std::string &Name,
              const std::vector<std::string> &Labels) {
    using E = Entry<Fn>;
    static_assert(Fn != nullptr);
    Definition Def{E::signature(Labels),
                   {nullptr, host::p2::CanonicalOptions::None,
                    reinterpret_cast<const void *>(&E::call), E::matches}};
    add(Interface, Name, std::move(Def));
  }

  // Bind a lifted export of an import-free component. Its instance state,
  // memory and execution budgets remain independent of the consumer.
  template <typename R, typename... Args>
  void defineExport(const std::string &Interface, const std::string &Name,
                    std::shared_ptr<ComponentInstance> Source,
                    const std::string &Export,
                    const std::string &ScopeName = {}) {
    using E = ABI<R, Args...>;
    if (!Source || !Source->Core || Source->Module->hasImports() ||
        Source->Wasi || !Source->Providers.empty() ||
        Providers.size() >= MaxProviders) {
      throw common::getError(common::ErrorCode::InvalidArgument);
    }
    const auto &Functions = ScopeName.empty()
                                ? Source->Exports
                                : Source->interfaceFunctions(ScopeName);
    auto It = Functions.find(Export);
    if (It == Functions.end()) {
      throw common::getError(common::ErrorCode::CannotFindFunction);
    }
    const auto &Sig = std::get<ComponentInstance::Signature>(
        Source->Types[It->second.TypeIdx]);
    auto Expected = E::signature(Sig.ParamNames);
    ComponentInstance::checkSignature(Sig, Expected);
    auto Target =
        E::target(Providers.size(), std::make_index_sequence<MaxProviders>{});
    Providers.push_back({std::move(Source), ScopeName, Export});
    try {
      add(Interface, Name,
          {std::move(Expected),
           {nullptr, host::p2::CanonicalOptions::None, Target, E::matches}});
    } catch (...) {
      Providers.pop_back();
      throw;
    }
  }

  std::unique_ptr<ComponentInstance>
  instantiate(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
              const ComponentInstance::WitWorld &Required = {},
              uint64_t GasLimit = 0) const;
};

} // namespace zen::action
#endif // ZEN_ACTION_COMPONENT_LINKER_H
