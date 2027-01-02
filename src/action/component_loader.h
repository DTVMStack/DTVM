// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_LOADER_H
#define ZEN_ACTION_COMPONENT_LOADER_H

#include "common/errors.h"
#include "common/type.h"
#include "host/wasi_p2/host.h"
#include "runtime/destroyer.h"
#include <bitset>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

namespace zen::runtime {
class Runtime;
}

namespace zen::action {

struct ComponentRecord {
  std::vector<uint32_t> Fields;

  bool operator==(const ComponentRecord &Other) const {
    return Fields == Other.Fields;
  }
  bool operator!=(const ComponentRecord &Other) const {
    return !(*this == Other);
  }
};

struct ComponentVariant {
  uint32_t Tag = 0;
  std::optional<uint32_t> Payload;

  bool operator==(const ComponentVariant &Other) const {
    return Tag == Other.Tag && Payload == Other.Payload;
  }
  bool operator!=(const ComponentVariant &Other) const {
    return !(*this == Other);
  }
};

// Copies alias one owner. Consuming the owner invalidates every copy.
class ComponentResource final {
public:
  bool operator==(const ComponentResource &Other) const {
    return Owner == Other.Owner;
  }
  bool operator!=(const ComponentResource &Other) const {
    return !(*this == Other);
  }

private:
  friend class ComponentInstance;
  struct Identity {};
  struct State {
    std::shared_ptr<const Identity> Instance;
    uint32_t Type;
    uint32_t Rep;
    bool Live = true;
  };
  explicit ComponentResource(State Value)
      : Owner(std::make_shared<State>(std::move(Value))) {}
  std::shared_ptr<State> Owner;
};

using ComponentValue =
    std::variant<std::monostate, bool, int32_t, uint32_t, int64_t, uint64_t,
                 std::string, std::vector<uint8_t>, ComponentRecord,
                 ComponentVariant, ComponentResource>;

// Synchronous lifts and optional WASI 0.2.0 imports. RT must outlive this
// object. Loading and calling throw common::Error on validation or execution
// failure.
class ComponentInstance final {
public:
  enum class ValueType : uint8_t {
    Void = 0,
    CommandResult,
    Bool = 0x7f,
    S32 = 0x7a,
    U32 = 0x79,
    S64 = 0x78,
    U64 = 0x77,
    String = 0x73,
    ByteList = 0x70,
    Record = 0x72,
    Variant = 0x71,
    Own = 0x69,
    Borrow = 0x68
  };

  struct WitFunction {
    std::vector<std::pair<std::string, ValueType>> Params;
    ValueType Result = ValueType::Void;
  };
  using WitInterface = std::map<std::string, WitFunction>;
  struct WitWorld {
    WitInterface Functions;
    std::map<std::string, WitInterface> Interfaces;
  };

  // Check required scalar and buffer exports before instantiation.
  static std::unique_ptr<ComponentInstance>
  loadWorld(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
            const WitWorld &Required, uint64_t GasLimit = 0,
            const host::p2::Config *Wasi = nullptr);

  static std::unique_ptr<ComponentInstance>
  load(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
       uint64_t GasLimit = 0, const host::p2::Config *Wasi = nullptr);

  const host::p2::Output *wasiOutput() const {
    return Wasi ? &host::p2::output(*Wasi) : nullptr;
  }

  // Invoke wasi:cli/run@0.2.0#run. Return 0 for ok or 1 for err.
  uint32_t runCommand();

  // A successful call with no result returns std::monostate.
  ComponentValue call(const std::string &Name,
                      const std::vector<ComponentValue> &Args);
  ComponentValue callInterface(const std::string &Interface,
                               const std::string &Name,
                               const std::vector<ComponentValue> &Args);

private:
  ComponentInstance() = default;
  ComponentInstance(const ComponentInstance &) = delete;
  ComponentInstance &operator=(const ComponentInstance &) = delete;
  friend class ComponentLoader;
  friend class ComponentLinker;

  static std::unique_ptr<ComponentInstance>
  loadImpl(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
           const WitWorld &Required, uint64_t GasLimit,
           const host::p2::Config *Wasi, const class ComponentLinker *Linker);

  static bool isBuffer(ValueType Type) {
    return Type == ValueType::String || Type == ValueType::ByteList;
  }

  struct ResourceType {
    uint32_t Index;
    bool Exported = false;
  };
  struct ValueDesc {
    ValueType Kind;
    uint32_t Count = 0;
    std::bitset<16> Payloads{};
    bool Exported = false;
    uint32_t ResourceIndex = 0;

    bool handle() const {
      return Kind == ValueType::Own || Kind == ValueType::Borrow;
    }
    bool aggregate() const {
      return Kind == ValueType::Record || Kind == ValueType::Variant;
    }
    uint32_t slots() const {
      if (Kind == ValueType::Void) {
        return 0;
      }
      if (Kind == ValueType::Record) {
        return Count;
      }
      return isBuffer(Kind) || Payloads.any() ? 2 : 1;
    }
  };
  struct Signature {
    std::vector<std::string> ParamNames;
    std::vector<ValueDesc> Params;
    ValueDesc Result{ValueType::Void};
  };
  ComponentValue
  liftResult(const ValueDesc &Type,
             const std::vector<common::TypedValue> &Results) const;
  ComponentValue liftAggregate(const ValueDesc &Type, uint32_t Raw) const;
  struct CoreFunc {
    enum class Kind { Guest, New, Drop };
    Kind Op;
    uint32_t Index; // Guest function or nominal resource index.
  };
  struct Lift {
    CoreFunc Func;
    uint32_t TypeIdx;
    std::optional<uint32_t> Realloc;
  };

  // A surviving handle must not match another instance at a reused address.
  std::shared_ptr<const ComponentResource::Identity> Identity =
      std::make_shared<ComponentResource::Identity>();
  bool BorrowActive = false;
  struct Provider {
    std::shared_ptr<ComponentInstance> Instance;
    std::string Interface, Name;
  };
  std::vector<Provider> Providers;
  std::shared_ptr<host::p2::Context> Wasi;
  runtime::ModuleUniquePtr Module, Allocator;
  runtime::IsolationUniquePtr Isolation;
  std::optional<uint32_t> Command;
  runtime::Instance *Core = nullptr;
  using TypeDef = std::variant<Signature, ValueDesc, ResourceType>;
  std::vector<TypeDef> Types;
  using Functions = std::map<std::string, Lift>;
  const Functions &interfaceFunctions(const std::string &Name) const;
  void checkFunctions(const Functions &Actual,
                      const WitInterface &Required) const;
  static void checkSignature(const Signature &Sig, const WitFunction &Expected);
  ComponentValue invoke(const Functions &Scope, const std::string &Name,
                        const std::vector<ComponentValue> &Args);

  Functions Exports;
  std::map<std::string, std::shared_ptr<const Functions>> Interfaces;
};

} // namespace zen::action

#endif // ZEN_ACTION_COMPONENT_LOADER_H
