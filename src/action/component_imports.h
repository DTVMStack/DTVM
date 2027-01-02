// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_IMPORTS_H
#define ZEN_ACTION_COMPONENT_IMPORTS_H

#include "action/component_reader.h"
#include "host/wasi_p2/host.h"
#include <set>
#include <vector>

namespace zen::action::component {
using host::p2::Binding;
struct InterfaceType {
  enum Category { Value, Resource, Function } Kind;
  std::string Shape;
};

class Interfaces {
  struct Interface {
    std::map<std::string_view, InterfaceType> Types;
    std::map<std::string_view, std::string> Functions;
    std::set<std::string_view> Resources;
  };
  std::map<uint32_t, Interface> Definitions;
  std::map<uint32_t, InterfaceType> Aliases;
  std::vector<std::pair<std::string_view, const Interface *>> Imports;
  std::set<std::string>
      Names; // Owns the canonical names referenced by Imports.

public:
  size_t size() const { return Imports.size(); }
  void define(Reader &R, uint32_t Index);
  void importInstance(Reader &R);
  void aliasType(Reader &R, uint32_t Index);
  const Binding &aliasFunction(Reader &R);
  const Binding &drop(uint32_t Index);
};
} // namespace zen::action::component
#endif
