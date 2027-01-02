// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_SHIM_H
#define ZEN_ACTION_COMPONENT_SHIM_H

#include "action/component_imports.h"
#include "runtime/module.h"
#include <algorithm>

namespace zen::action::component {

// A private, fixed funcref table is observable only through the forwarders.
// Validate both modules before replacing their calls with direct bindings.
class ImportShim {
  static constexpr uint32_t MaxSlots = 63; // single-byte signed i32.const
  using Signature = std::vector<common::WASMType>;
  std::vector<Signature> Signatures;
  // Sized once before aliasing: guest import bundles retain slot addresses.
  std::vector<Binding> Slots;

  static void check(bool Valid) {
    if (!Valid) {
      unsupported("component import shim");
    }
  }

  static Reader section(Reader &R, uint8_t Id) {
    while (!R.empty()) {
      auto Kind = R.byte();
      Reader S(R.take(R.u32()));
      if (!Kind) {
        S.name();
        continue;
      }
      check(Kind == Id);
      return S;
    }
    check(!Id);
    return Reader({});
  }

  static std::vector<Signature> types(Reader &R) {
    check(R.take(8) == std::string_view("\0asm\1\0\0\0", 8));
    auto S = section(R, 1);
    auto Count = S.u32();
    check(Count && Count <= MaxSlots);
    std::vector<Signature> Params;
    for (uint32_t I = 0; I < Count; ++I) {
      S.expect(0x60);
      auto N = S.u32();
      check(N <= 4);
      auto &Sig = Params.emplace_back();
      for (uint32_t J = 0; J < N; ++J) {
        auto Code = S.byte();
        check(Code == 0x7f || Code == 0x7e);
        Sig.push_back(Code == 0x7f ? common::WASMType::I32
                                   : common::WASMType::I64);
      }
      S.expect(0);
    }
    check(S.empty());
    return Params;
  }

  void table(Reader &S) const {
    S.expect(0x70);
    S.expect(1);
    check(S.u32() == size() && S.u32() == size() && S.empty());
  }

public:
  uint32_t size() const { return Slots.size(); }

  void parse(Reader Shim, Reader Fixup) {
    auto Params = types(Shim);
    auto Functions = section(Shim, 3);
    auto Count = Functions.u32();
    check(Count && Count <= MaxSlots);
    Slots.resize(Count);
    std::vector<uint32_t> Indices;
    for (uint32_t I = 0; I < Count; ++I) {
      auto Index = Functions.u32();
      check(Index < Params.size());
      Indices.push_back(Index);
      Signatures.push_back(Params[Index]);
    }
    check(Functions.empty());
    auto Table = section(Shim, 4);
    Table.expect(1);
    table(Table);
    auto Exports = section(Shim, 7);
    check(Exports.u32() == Count + 1);
    auto Code = section(Shim, 10);
    check(Code.u32() == Count);
    for (uint32_t I = 0; I < Count; ++I) {
      check(Exports.name() == std::to_string(I));
      Exports.expect(0);
      check(Exports.u32() == I);
      Reader Body(Code.take(Code.u32()));
      Body.expect(0);
      for (uint32_t J = 0; J < Signatures[I].size(); ++J) {
        Body.expect(0x20); // local.get
        Body.expect(J);
      }
      Body.expect(0x41);
      Body.expect(I);
      Body.expect(0x11); // call_indirect
      check(Body.u32() == Indices[I]);
      Body.expect(0);
      Body.expect(0x0b);
      check(Body.empty());
    }
    check(Exports.name() == "$imports");
    Exports.expect(1);
    Exports.expect(0);
    check(Exports.empty() && Code.empty());
    section(Shim, 0);

    Params = types(Fixup);
    auto Imports = section(Fixup, 2);
    check(Imports.u32() == Count + 1);
    for (uint32_t I = 0; I < Count; ++I) {
      check(Imports.name().empty() && Imports.name() == std::to_string(I));
      Imports.expect(0);
      auto Index = Imports.u32();
      check(Index < Params.size() && Params[Index] == Signatures[I]);
    }
    check(Imports.name().empty() && Imports.name() == "$imports");
    Imports.expect(1);
    table(Imports);
    auto Elements = section(Fixup, 9);
    Elements.expect(1);
    Elements.expect(0);
    Elements.expect(0x41);
    Elements.expect(0);
    Elements.expect(0x0b);
    check(Elements.u32() == Count);
    for (uint32_t I = 0; I < Count; ++I) {
      check(Elements.u32() == I);
    }
    check(Elements.empty());
    section(Fixup, 0);
  }

  const Binding *alias(std::string_view Name) const {
    for (uint32_t I = 0; I < size(); ++I) {
      if (Name == std::to_string(I)) {
        return &Slots[I];
      }
    }
    unsupported("shim export");
  }

  void bind(uint32_t I, const Binding &Target) {
    runtime::TypeEntry Type{};
    const auto &Sig = Signatures[I];
    Type.NumParams = Sig.size();
    std::copy(Sig.begin(), Sig.end(), Type.ParamTypesVec);
    if (!Target.Matches(Type)) {
      throw getError(ErrorCode::TypeMismatch);
    }
    Slots[I] = Target;
  }
};

} // namespace zen::action::component
#endif
