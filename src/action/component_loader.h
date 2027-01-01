// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_LOADER_H
#define ZEN_ACTION_COMPONENT_LOADER_H

#include "common/errors.h"
#include "runtime/destroyer.h"
#include <map>
#include <variant>
#include <vector>

namespace zen::runtime {
class Runtime;
}

namespace zen::action {

using ComponentValue =
    std::variant<std::monostate, bool, int32_t, uint32_t, int64_t, uint64_t>;

// Closed components with direct scalar lifts only. RT must outlive this object.
// Loading and calling throw common::Error on validation or execution failure.
class ComponentInstance final {
public:
  static std::unique_ptr<ComponentInstance> load(runtime::Runtime &RT,
                                                 const uint8_t *Data,
                                                 size_t Size,
                                                 uint64_t GasLimit = 0);

  // A successful call with no result returns std::monostate.
  ComponentValue call(const std::string &Name,
                      const std::vector<ComponentValue> &Args);

private:
  ComponentInstance() = default;
  ComponentInstance(const ComponentInstance &) = delete;
  ComponentInstance &operator=(const ComponentInstance &) = delete;
  friend class ComponentLoader;

  enum class Scalar : uint8_t {
    Void = 0,
    Bool = 0x7f,
    S32 = 0x7a,
    U32 = 0x79,
    S64 = 0x78,
    U64 = 0x77
  };
  struct Signature {
    std::vector<Scalar> Params;
    Scalar Result = Scalar::Void;
  };
  struct Lift {
    uint32_t FuncIdx;
    uint32_t TypeIdx;
  };

  runtime::ModuleUniquePtr Module;
  runtime::IsolationUniquePtr Isolation;
  runtime::Instance *Core = nullptr;
  std::vector<Signature> Types;
  std::map<std::string, Lift> Exports;
};

} // namespace zen::action

#endif // ZEN_ACTION_COMPONENT_LOADER_H
