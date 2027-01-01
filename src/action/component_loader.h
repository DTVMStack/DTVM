// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_LOADER_H
#define ZEN_ACTION_COMPONENT_LOADER_H

#include "common/errors.h"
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

using ComponentValue =
    std::variant<std::monostate, bool, int32_t, uint32_t, int64_t, uint64_t,
                 std::string, std::vector<uint8_t>, ComponentRecord,
                 ComponentVariant>;

// Closed components with synchronous lifts only. RT must outlive this object.
// Loading and calling throw common::Error on validation or execution failure.
class ComponentInstance final {
public:
  enum class ValueType : uint8_t {
    Void = 0,
    Bool = 0x7f,
    S32 = 0x7a,
    U32 = 0x79,
    S64 = 0x78,
    U64 = 0x77,
    String = 0x73,
    ByteList = 0x70,
    Record = 0x72,
    Variant = 0x71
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

  // Require a subset of exports before instantiation. No aggregate contracts.
  static std::unique_ptr<ComponentInstance>
  loadWorld(runtime::Runtime &RT, const uint8_t *Data, size_t Size,
            const WitWorld &Required, uint64_t GasLimit = 0);

  static std::unique_ptr<ComponentInstance> load(runtime::Runtime &RT,
                                                 const uint8_t *Data,
                                                 size_t Size,
                                                 uint64_t GasLimit = 0);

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

  static bool isBuffer(ValueType Type) {
    return Type == ValueType::String || Type == ValueType::ByteList;
  }

  struct ValueDesc {
    ValueType Kind;
    uint32_t Count = 0;
    std::bitset<16> Payloads{};
    bool Exported = false;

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
  ComponentValue liftAggregate(const ValueDesc &Type, uint32_t Raw) const;
  struct Lift {
    uint32_t FuncIdx;
    uint32_t TypeIdx;
    std::optional<uint32_t> Realloc;
  };

  runtime::ModuleUniquePtr Module;
  runtime::IsolationUniquePtr Isolation;
  runtime::Instance *Core = nullptr;
  using TypeDef = std::variant<Signature, ValueDesc>;
  std::vector<TypeDef> Types;
  using Functions = std::map<std::string, Lift>;
  const Functions &interfaceFunctions(const std::string &Name) const;
  void checkFunctions(const Functions &Actual,
                      const WitInterface &Required) const;
  ComponentValue invoke(const Functions &Scope, const std::string &Name,
                        const std::vector<ComponentValue> &Args);

  Functions Exports;
  std::map<std::string, std::shared_ptr<const Functions>> Interfaces;
};

} // namespace zen::action

#endif // ZEN_ACTION_COMPONENT_LOADER_H
