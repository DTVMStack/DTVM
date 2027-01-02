// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_linker.h"
#include "action/component_loader.h"
#include "runtime/runtime.h"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace {
using zen::action::ComponentInstance;
using zen::action::ComponentLinker;
using zen::action::ComponentRecord;
using zen::action::ComponentValue;
using zen::action::ComponentVariant;
using zen::common::Error;
using zen::common::ErrorCode;
using zen::common::RunMode;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;
using Bytes = std::vector<uint8_t>;

const Bytes Header = {0, 'a', 's', 'm', 13, 0, 1, 0};
const Bytes CoreHeader = {0, 'a', 's', 'm', 1, 0, 0, 0};

void section(Bytes &Out, uint8_t Id, const Bytes &Payload) {
  ASSERT_LT(Payload.size(), 128u);
  Out.push_back(Id);
  Out.push_back(static_cast<uint8_t>(Payload.size()));
  Out.insert(Out.end(), Payload.begin(), Payload.end());
}

// wasm-tools 1.239.0 parse + validate:
// (component
//   (core module (func (export "inc") (param i32) (result i32)
//     local.get 0 i32.const 1 i32.add))
//   (core instance (instantiate 0))
//   (alias core export 0 "inc" (core func))
//   (type (func (param "x" u32) (result u32)))
//   (func (type 0) (canon lift (core func 0)))
//   (export "increment" (func 0)))
Bytes increment(uint8_t Param = 0x79, uint8_t Result = 0x79) {
  Bytes Core = CoreHeader;
  section(Core, 1, {1, 0x60, 1, 0x7f, 1, 0x7f});
  section(Core, 3, {1, 0});
  section(Core, 7, {1, 3, 'i', 'n', 'c', 0, 0});
  section(Core, 10, {1, 7, 0, 0x20, 0, 0x41, 1, 0x6a, 0x0b});
  Bytes Out = Header;
  section(Out, 1, Core);
  section(Out, 2, {1, 0, 0, 0});
  section(Out, 6, {1, 0, 0, 1, 0, 3, 'i', 'n', 'c'});
  section(Out, 7, {1, 0x40, 1, 1, 'x', Param, 0, Result});
  section(Out, 8, {1, 0, 0, 0, 0, 0});
  section(Out, 11,
          {1, 0, 9, 'i', 'n', 'c', 'r', 'e', 'm', 'e', 'n', 't', 1, 0, 0});
  return Out;
}

std::unique_ptr<Runtime> runtimeFor(RunMode Mode) {
  RuntimeConfig Config;
  Config.Mode = Mode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  return Runtime::newRuntime(Config);
}

TEST(ComponentLoader, CallsScalarLiftAcrossEngines) {
  for (auto Mode : {
           RunMode::InterpMode,
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
           RunMode::SinglepassMode,
#endif
       }) {
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    auto Data = increment();
    auto Instance = ComponentInstance::load(*RT, Data.data(), Data.size());
    Bytes{}.swap(Data);
    EXPECT_EQ(Instance->call("increment", {uint32_t(41)}),
              ComponentValue(uint32_t(42)));
    EXPECT_EQ(Instance->call("increment", {UINT32_MAX}),
              ComponentValue(uint32_t(0)));
    EXPECT_THROW(Instance->call("inc", {}), Error);
    EXPECT_THROW(Instance->call("increment", {}), Error);
    EXPECT_THROW(Instance->call("increment", {int32_t(1)}), Error);
  }
}

class ComponentTest : public testing::Test {
protected:
  std::unique_ptr<Runtime> RT = runtimeFor(RunMode::InterpMode);
  std::unique_ptr<ComponentInstance> load(const Bytes &Data) {
    return ComponentInstance::load(*RT, Data.data(), Data.size());
  }
  void reject(const Bytes &Data, ErrorCode Code,
              const ComponentInstance::WitWorld &World = {}) {
    try {
      ComponentInstance::loadWorld(*RT, Data.data(), Data.size(), World);
      FAIL() << "accepted invalid component";
    } catch (const Error &Err) {
      EXPECT_EQ(Err.getCode(), Code) << Err.getFormattedMessage();
    }
  }
};

// The default list fixture matches wasm-tools 1.239.0 parse + validate.
// r returns a scratch address; f stores its two arguments in a result
// descriptor at address zero and returns the descriptor's address.
Bytes echo(uint8_t Type = 0, Bytes Options = {2, 3, 0, 4, 0},
           Bytes Alloc = {0x41, 16}, Bytes Result = {0x41, 0}) {
  Bytes Core = CoreHeader;
  section(Core, 1,
          {2, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1,
           0x7f});
  section(Core, 3, {2, 0, 1});
  section(Core, 5, {1, 0, 1});
  section(Core, 7, {3, 1, 'm', 2, 0, 1, 'r', 0, 0, 1, 'f', 0, 1});
  Bytes Code = {2};
  auto Body = [&](const Bytes &Instructions) {
    Code.push_back(static_cast<uint8_t>(Instructions.size() + 2));
    Code.push_back(0);
    Code.insert(Code.end(), Instructions.begin(), Instructions.end());
    Code.push_back(0x0b);
  };
  Body(Alloc);
  Bytes Stores = {0x41, 0, 0x20, 0, 0x36, 2, 0, 0x41, 4, 0x20, 1, 0x36, 2, 0};
  Stores.insert(Stores.end(), Result.begin(), Result.end());
  Body(Stores);
  section(Core, 10, Code);

  Bytes Out = Header;
  section(Out, 1, Core);
  section(Out, 2, {1, 0, 0, 0});
  section(Out, 6,
          {3, 0, 2, 1, 0, 1, 'm', 0, 0, 1, 0, 1, 'r', 0, 0, 1, 0, 1, 'f'});
  section(Out, 7, {2, 0x70, 0x7d, 0x40, 1, 1, 'x', Type, 0, Type});
  Bytes Lift = {1, 0, 0, 1};
  Lift.insert(Lift.end(), Options.begin(), Options.end());
  Lift.push_back(1);
  section(Out, 8, Lift);
  section(Out, 11, {1, 0, 4, 'e', 'c', 'h', 'o', 1, 0, 0});
  return Out;
}

const RunMode Engines[] = {
    RunMode::InterpMode,
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
    RunMode::SinglepassMode,
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    RunMode::MultipassMode,
#endif
};

// Append to increment() (wasm-tools 1.239.0 parse, validate, component wit):
//   (instance (export "next" (func 1)))
//   (export "math" (instance 0))
//   (export "other" (instance 1))
void exportInterfaces(Bytes &Data) {
  section(Data, 5, {1, 1, 1, 0, 4, 'n', 'e', 'x', 't', 1, 1});
  section(Data, 11, {1, 0, 4, 'm', 'a', 't', 'h', 5, 0, 0});
  section(Data, 11, {1, 0, 5, 'o', 't', 'h', 'e', 'r', 5, 1, 0});
}

using Kind = ComponentInstance::ValueType;
const ComponentInstance::WitFunction Next{{{"x", Kind::U32}}, Kind::U32};

// wasm-tools 1.239.0 parse + validate:
// (component
//   (core module (func (export "f") (param i32) (result i32) local.get 0))
//   (core instance (instantiate 0))
//   (alias core export 0 "f" (core func))
//   (type (resource (rep i32)))
//   (export "thing" (type 0))
//   (type (own 1)) (type (borrow 1))
//   (type (func (param "x" u32) (result 2)))
//   (type (func (param "x" 3) (result u32)))
//   (type (func (param "x" 2)))
//   (core func (canon resource.new 0))
//   (core func (canon resource.drop 0))
//   (func (type 4) (canon lift (core func 1)))
//   (func (type 5) (canon lift (core func 0)))
//   (func (type 6) (canon lift (core func 2)))
//   (export "make" (func 0))
//   (export "read" (func 1))
//   (export "close" (func 2)))
Bytes resources(uint8_t R = 1, bool Trap = false) {
  Bytes Core = CoreHeader;
  section(Core, 1, {1, 0x60, 1, 0x7f, 1, 0x7f});
  section(Core, 3, {1, 0});
  section(Core, 7, {1, 1, 'f', 0, 0});
  if (Trap) {
    section(Core, 10, {1, 3, 0, 0, 0x0b}); // unreachable
  } else {
    section(Core, 10, {1, 4, 0, 0x20, 0, 0x0b});
  }
  Bytes Data = Header;
  section(Data, 1, Core);
  section(Data, 2, {1, 0, 0, 0});
  section(Data, 6, {1, 0, 0, 1, 0, 1, 'f'});
  section(Data, 7, {1, 0x3f, 0x7f, 0});
  section(Data, 11, {1, 0, 5, 't', 'h', 'i', 'n', 'g', 3, 0, 0});
  section(Data, 7, {5, 0x69, R,   0x68, R, 0x40, 1,    1, 'x', 0x79, 0, 2, 0x40,
                    1, 1,    'x', 3,    0, 0x79, 0x40, 1, 1,   'x',  2, 1, 0});
  section(Data, 8,
          {5, 2, 0, 3, 0, 0, 0, 1, 0, 4, 0, 0, 0, 0, 5, 0, 0, 2, 0, 6});
  section(Data, 11,
          {3,   0, 4, 'm', 'a', 'k', 'e', 1,   0,   0,   0,   4, 'r', 'e', 'a',
           'd', 1, 1, 0,   0,   5,   'c', 'l', 'o', 's', 'e', 1, 2,   0});
  return Data;
}

TEST(ComponentLoader, BorrowsAndConsumesResourcesAcrossEngines) {
  for (auto Mode : Engines) {
    auto RT = runtimeFor(Mode);
    auto Data = resources();
    auto Inst = ComponentInstance::load(*RT, Data.data(), Data.size());
    Bytes{}.swap(Data);
    auto Owner = Inst->call("make", {UINT32_MAX});
    auto Copy = Owner;
    auto Other = Inst->call("make", {UINT32_MAX});
    EXPECT_NE(Owner, Other);
    EXPECT_EQ(Inst->call("read", {Copy}), ComponentValue(UINT32_MAX));
    EXPECT_EQ(Inst->call("read", {Owner}), ComponentValue(UINT32_MAX));
    EXPECT_THROW(Inst->call("close", {Owner, Other}), Error);
    EXPECT_EQ(Inst->call("close", {Copy}), ComponentValue{});
    EXPECT_THROW(Inst->call("read", {Owner}), Error);
    EXPECT_THROW(Inst->call("close", {Copy}), Error);
    EXPECT_EQ(Inst->call("read", {Other}), ComponentValue(UINT32_MAX));
    EXPECT_EQ(Inst->call("close", {Other}), ComponentValue{});
  }
}

TEST_F(ComponentTest, TrappingBorrowPreventsReentry) {
  auto Inst = load(resources(1, true));
  auto Owner = Inst->call("make", {uint32_t(42)});
  EXPECT_THROW(Inst->call("read", {Owner}), Error);
  EXPECT_THROW(Inst->call("make", {uint32_t(0)}), Error);
  EXPECT_THROW(Inst->call("close", {Owner}), Error);
}

TEST_F(ComponentTest, RejectsForeignAndForgedOwners) {
  auto Data = resources();
  // A second local i32 resource and its own constructor.
  section(Data, 7, {1, 0x3f, 0x7f, 0});
  section(Data, 11, {1, 0, 1, 'b', 3, 7, 0});
  section(Data, 7, {2, 0x69, 8, 0x40, 1, 1, 'x', 0x79, 0, 9});
  section(Data, 8, {2, 2, 7, 0, 0, 3, 0, 10});
  section(Data, 11, {1, 0, 5, 'o', 't', 'h', 'e', 'r', 1, 6, 0});
  auto Inst = load(Data);
  auto Wrong = Inst->call("other", {uint32_t(0)});
  EXPECT_THROW(Inst->call("read", {Wrong}), Error);
  EXPECT_THROW(Inst->call("close", {Wrong}), Error);
  EXPECT_THROW(Inst->call("read", {uint32_t(0)}), Error);
  EXPECT_THROW(Inst->call("close", {uint32_t(0)}), Error);
  EXPECT_THROW(Inst->call("make", {int32_t(0)}), Error);
  auto Owner = Inst->call("make", {uint32_t(0)});
  auto Other = load(Data);
  EXPECT_THROW(Other->call("close", {Owner}), Error);
  EXPECT_EQ(Inst->call("read", {Owner}), ComponentValue(uint32_t(0)));
  Inst.reset();
  EXPECT_THROW(load(Data)->call("read", {Owner}), Error);
}

TEST_F(ComponentTest, ChecksResourceDefinitionsAndLifts) {
  reject(resources(0), ErrorCode::InvalidType); // private type index
  reject(resources(2), ErrorCode::UnknownTypeIdx);
  auto Bad = [&](uint8_t Id, const Bytes &Payload, ErrorCode Code) {
    auto Data = resources();
    section(Data, Id, Payload);
    reject(Data, Code);
  };
  const auto Unsupported = ErrorCode::UnsupportedComponentFeature;
  Bad(7, {1, 0x3f, 0x7e, 0}, Unsupported);            // i64 rep
  Bad(7, {1, 0x3f, 0x7f, 1, 0}, Unsupported);         // destructor
  Bad(7, {1, 0x69, 2}, ErrorCode::InvalidType);       // own of own
  Bad(7, {1, 0x40, 0, 0, 3}, ErrorCode::InvalidType); // borrow result
  Bad(8, {1, 2, 4}, ErrorCode::InvalidType);          // new on function type
  Bad(8, {1, 3, 7}, ErrorCode::UnknownTypeIdx);
  Bad(8, {1, 4, 0}, Unsupported);             // resource.rep
  Bad(8, {1, 0, 0, 0, 0, 4}, Unsupported);    // guest returning own
  Bad(8, {1, 0, 0, 0, 0, 6}, Unsupported);    // guest taking own
  Bad(8, {1, 0, 0, 1, 0, 5}, Unsupported);    // new as borrow -> u32
  Bad(8, {1, 0, 0, 2, 0, 4}, Unsupported);    // drop as constructor
  Bad(8, {1, 0, 0, 1, 1, 0, 4}, Unsupported); // new with option
  Bad(8, {1, 0, 0, 0, 1, 4, 1, 5}, ErrorCode::TypeMismatch); // new as realloc
  Bad(5, {1, 1, 1, 0, 1, 'f', 1, 1}, Unsupported);
  auto Data = resources();
  section(Data, 7, {1, 0x3f, 0x7f, 0});
  section(Data, 8, {2, 2, 7, 0, 0, 3, 0, 4}); // new for wrong resource
  reject(Data, Unsupported);
  ComponentInstance::WitWorld World;
  World.Functions["read"] = {{{"x", Kind::Borrow}}, Kind::U32};
  reject(resources(), ErrorCode::TypeMismatch, World);
}

TEST(ComponentLoader, BindsWorldAcrossEngines) {
  for (auto Mode : Engines) {
    SCOPED_TRACE(static_cast<int>(Mode));
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    auto Data = increment();
    exportInterfaces(Data);
    // Same member name, distinct signed signature and function index.
    section(Data, 7, {1, 0x40, 1, 1, 'x', 0x7a, 0, 0x7a});
    section(Data, 8, {1, 0, 0, 0, 0, 1});
    section(Data, 5, {1, 1, 1, 0, 4, 'n', 'e', 'x', 't', 1, 2});
    section(Data, 11, {1, 0, 1, 's', 5, 3, 0});
    ComponentInstance::WitWorld World;
    World.Functions["increment"] = Next;
    World.Interfaces["math"]["next"] = Next;
    World.Interfaces["s"]["next"] = {{{"x", Kind::S32}}, Kind::S32};
    auto Instance =
        ComponentInstance::loadWorld(*RT, Data.data(), Data.size(), World);
    Bytes{}.swap(Data);
    EXPECT_EQ(Instance->call("increment", {uint32_t(41)}),
              ComponentValue(uint32_t(42)));
    EXPECT_EQ(Instance->callInterface("math", "next", {UINT32_MAX}),
              ComponentValue(uint32_t(0)));
    EXPECT_EQ(Instance->callInterface("other", "next", {uint32_t(1)}),
              ComponentValue(uint32_t(2)));
    EXPECT_EQ(Instance->callInterface("s", "next", {INT32_MAX}),
              ComponentValue(INT32_MIN));
    EXPECT_THROW(Instance->call("next", {uint32_t(1)}), Error);
    EXPECT_THROW(Instance->callInterface("math", "increment", {uint32_t(1)}),
                 Error);
    EXPECT_THROW(Instance->callInterface("missing", "next", {uint32_t(1)}),
                 Error);
    EXPECT_THROW(Instance->callInterface("math", "next", {int32_t(1)}), Error);

    Data = echo();
    exportInterfaces(Data);
    World = {};
    World.Interfaces["math"]["next"] = {{{"x", Kind::ByteList}},
                                        Kind::ByteList};
    auto Lists =
        ComponentInstance::loadWorld(*RT, Data.data(), Data.size(), World);
    Bytes Binary{0xff, 0, 0x80};
    EXPECT_EQ(Lists->callInterface("math", "next", {Binary}),
              ComponentValue(Binary));
    World.Interfaces["math"]["next"] = {{{"x", Kind::String}}, Kind::String};
    EXPECT_THROW(
        ComponentInstance::loadWorld(*RT, Data.data(), Data.size(), World),
        Error);
  }
}

TEST_F(ComponentTest, RejectsWorldMismatches) {
  auto Data = increment();
  exportInterfaces(Data);
  ComponentInstance::WitWorld World;
  World.Interfaces["missing"] = {};
  reject(Data, ErrorCode::CannotFindFunction, World);
  World = {};
  World.Functions["next"] = Next;
  reject(Data, ErrorCode::CannotFindFunction, World);
  World = {};
  World.Interfaces["math"]["increment"] = Next;
  reject(Data, ErrorCode::CannotFindFunction, World);
  World = {};
  auto &Func = World.Interfaces["math"]["next"];
  Func = Next;
  Func.Result = Kind::S32;
  reject(Data, ErrorCode::TypeMismatch, World);
  Func = Next;
  Func.Params.front().first = "y";
  reject(Data, ErrorCode::TypeMismatch, World);
  Func = Next;
  Func.Params.front().second = Kind::Bool;
  reject(Data, ErrorCode::TypeMismatch, World);
  Func.Params.clear();
  reject(Data, ErrorCode::TypeMismatch, World);
  Func = Next;
  EXPECT_NO_THROW(
      ComponentInstance::loadWorld(*RT, Data.data(), Data.size(), World));
}

TEST(ComponentLoader, CopiesStringsAndByteListsAcrossEngines) {
  for (auto Mode : Engines) {
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    auto Data = echo();
    auto Lists = ComponentInstance::load(*RT, Data.data(), Data.size());
    Bytes Binary{0xff, 0, 0x80};
    auto Copy = Lists->call("echo", {Binary});
    EXPECT_EQ(Lists->call("echo", {Bytes{1}}), ComponentValue(Bytes{1}));
    EXPECT_EQ(Copy, ComponentValue(Binary));
    EXPECT_EQ(Lists->call("echo", {Bytes{}}), ComponentValue(Bytes{}));
    EXPECT_THROW(Lists->call("echo", {std::string{}}), Error);

    Data = echo(0x73, {3, 0, 3, 0, 4, 0});
    auto Strings = ComponentInstance::load(*RT, Data.data(), Data.size());
    std::string Text("a\0\xe2\x82\xac", 5);
    EXPECT_EQ(Strings->call("echo", {Text}), ComponentValue(Text));
    EXPECT_EQ(Strings->call("echo", {std::string{}}),
              ComponentValue(std::string{}));
    EXPECT_THROW(Strings->call("echo", {std::string("\xc0\x80")}), Error);
    EXPECT_THROW(Strings->call("echo", {Binary}), Error);
  }
}

const Bytes Pair = {1, 0x72, 2, 1, 'a', 0x79, 1, 'b', 0x79};
const Bytes Choice = {1, 0x71, 2, 1, 'a', 0, 0, 1, 'b', 1, 0x79, 0};

// Reuse echo's two i32 stores for indirect results and increment's i32
// addition for direct results. Exporting each type adds a fresh type index.
Bytes aggregate(const Bytes &Param, const Bytes &Result, bool Direct = false,
                Bytes Address = {0x41, 0}) {
  Bytes Data =
      Direct ? increment() : echo(0, {2, 3, 0, 4, 0}, {0x41, 16}, Address);
  uint8_t Base = Direct ? 1 : 2;
  section(Data, 7, Param);
  section(Data, 11, {1, 0, 1, 'p', 3, Base, 0});
  section(Data, 7, Result);
  section(Data, 11, {1, 0, 1, 'r', 3, uint8_t(Base + 2), 0});
  section(Data, 7,
          {1, 0x40, 1, 1, 'x', uint8_t(Base + 1), 0, uint8_t(Base + 3)});
  if (Direct) {
    section(Data, 8, {1, 0, 0, 0, 0, 5});
  } else {
    section(Data, 8, {1, 0, 0, 1, 1, 3, 0, 6});
  }
  section(Data, 11, {1, 0, 1, 'f', 1, 2, 0});
  return Data;
}

TEST_F(ComponentTest, ValidatesInterfaceDefinitions) {
  auto Data = increment();
  section(Data, 5, {1, 1, 2, 0, 1, 'x', 1, 0, 0, 1, 'x', 1, 1});
  reject(Data, ErrorCode::DuplicateExportName);
  Data = increment();
  section(Data, 5, {1, 1, 1, 0, 1, 'x', 1, 2});
  reject(Data, ErrorCode::UnknownFunction);
  Data = increment();
  section(Data, 11, {1, 0, 1, 'x', 5, 0, 0});
  reject(Data, ErrorCode::InvalidType);
  Data = increment();
  exportInterfaces(Data);
  section(Data, 11, {1, 0, 4, 'm', 'a', 't', 'h', 1, 0, 0});
  reject(Data, ErrorCode::DuplicateExportName);
  Data = increment();
  section(Data, 5, {1, 1, 1, 0, 1, 'x', 1});
  reject(Data, ErrorCode::UnexpectedEnd);
  Data = Header;
  section(Data, 5, {1, 1, 0x80, 0x80, 4});
  reject(Data, ErrorCode::SectionSizeTooLarge);
  for (const auto &Payload :
       {Bytes{1, 0, 0, 0}, Bytes{1, 1, 1, 0, 1, 'x', 5, 0},
        Bytes{1, 1, 1, 0, 1, '-', 1, 0}}) {
    Data = increment();
    section(Data, 5, Payload);
    reject(Data, ErrorCode::UnsupportedComponentFeature);
  }
  Data = aggregate(Pair, Choice);
  section(Data, 5, {1, 1, 1, 0, 1, 'x', 1, 2});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
}

TEST(ComponentLoader, AggregateBoundariesAcrossEngines) {
  const Bytes Single{1, 0x72, 1, 1, 'a', 0x79};
  const Bytes EmptyCases{1, 0x71, 2, 1, 'a', 0, 0, 1, 'b', 0, 0};
  for (auto Mode : Engines) {
    SCOPED_TRACE(static_cast<int>(Mode));
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    auto Load = [&](const Bytes &Data) {
      return ComponentInstance::load(*RT, Data.data(), Data.size());
    };
    auto Record = Load(aggregate(Single, Single, true));
    EXPECT_EQ(Record->call("f", {ComponentRecord{{UINT32_MAX}}}),
              ComponentValue(ComponentRecord{{0}}));
    auto Direct = Load(aggregate(EmptyCases, EmptyCases, true));
    EXPECT_EQ(Direct->call("f", {ComponentVariant{0, std::nullopt}}),
              ComponentValue(ComponentVariant{1, std::nullopt}));
    EXPECT_THROW(Direct->call("f", {ComponentVariant{1, std::nullopt}}), Error);

    auto Pack = Load(aggregate(Choice, Pair));
    EXPECT_EQ(Pack->call("f", {ComponentVariant{1, UINT32_MAX}}),
              ComponentValue(ComponentRecord{{1, UINT32_MAX}}));
    EXPECT_EQ(Pack->call("f", {ComponentVariant{0, std::nullopt}}),
              ComponentValue(ComponentRecord{{0, 0}}));
    EXPECT_THROW(Pack->call("f", {ComponentVariant{0, 0}}), Error);
    EXPECT_THROW(Pack->call("f", {ComponentVariant{1, std::nullopt}}), Error);
    EXPECT_THROW(Pack->call("f", {ComponentVariant{UINT32_MAX, 1}}), Error);
    EXPECT_THROW(Pack->call("f", {ComponentRecord{{0, 0}}}), Error);

    auto Unpack = Load(aggregate(Pair, Choice));
    // Only the low byte is the tag; ignore padding and inactive payloads.
    EXPECT_EQ(Unpack->call("f", {ComponentRecord{{0xffffff01u, UINT32_MAX}}}),
              ComponentValue(ComponentVariant{1, UINT32_MAX}));
    EXPECT_EQ(Unpack->call("f", {ComponentRecord{{0, 42}}}),
              ComponentValue(ComponentVariant{0, std::nullopt}));
    try {
      Unpack->call("f", {ComponentRecord{{2, 0}}});
      FAIL() << "accepted out-of-range guest tag";
    } catch (const Error &Err) {
      EXPECT_EQ(Err.getCode(), ErrorCode::InvalidType);
    }
    EXPECT_THROW(Unpack->call("f", {ComponentRecord{{1}}}), Error);
    EXPECT_THROW(Unpack->call("f", {ComponentRecord{{1, 2, 3}}}), Error);
    // A result ending exactly at the page boundary is valid.
    auto End = Load(aggregate(Pair, Choice, false, {0x41, 0xf8, 0xff, 3}));
    EXPECT_EQ(End->call("f", {ComponentRecord{{1, 42}}}),
              ComponentValue(ComponentVariant{0, std::nullopt}));
    for (auto Address :
         {Bytes{0x41, 1}, Bytes{0x41, 0x7c}, Bytes{0x41, 0xfc, 0xff, 3}}) {
      auto Bad = Load(aggregate(Pair, Choice, false, Address));
      try {
        Bad->call("f", {ComponentRecord{{0, 0}}});
        FAIL() << "accepted invalid result address";
      } catch (const Error &Err) {
        EXPECT_EQ(Err.getCode(), ErrorCode::OutOfBoundsMemory);
      }
    }
  }
}

TEST_F(ComponentTest, ValidatesAggregateTypesAndExports) {
  auto RejectType = [&](const Bytes &Type, ErrorCode Code) {
    Bytes Data = Header;
    section(Data, 7, Type);
    reject(Data, Code);
  };
  RejectType({1, 0x71, 0}, ErrorCode::InvalidType);
  RejectType({1, 0x72, 17}, ErrorCode::UnsupportedComponentFeature);
  RejectType({1, 0x72, 2, 1, 'x', 0x79, 1, 'x', 0x79}, ErrorCode::InvalidType);
  RejectType({1, 0x71, 2, 1, 'x', 0, 0, 1, 'x', 0, 0}, ErrorCode::InvalidType);
  RejectType({1, 0x71, 1, 1, 'x', 2}, ErrorCode::InvalidType);
  RejectType({1, 0x71, 1, 1, 'x', 0, 1},
             ErrorCode::UnsupportedComponentFeature);
  RejectType({1, 0x71, 1, 1, 'x', 1, 0x79}, ErrorCode::UnexpectedEnd);
  RejectType({1, 0x72, 1, 1, 'x', 0}, ErrorCode::UnknownTypeIdx);
  RejectType({2, 0x70, 0x7d, 0x72, 1, 1, 'x', 0},
             ErrorCode::UnsupportedComponentFeature);
  RejectType({1, 0x71, 1, 1, 'x', 1, 0x73, 0},
             ErrorCode::UnsupportedComponentFeature);
  reject(aggregate(Pair, Choice, true), ErrorCode::UnsupportedComponentFeature);
  reject(aggregate({1, 0x72, 1, 1, 'x', 0x79}, Choice),
         ErrorCode::TypeMismatch);

  auto Data = echo();
  section(Data, 7, Pair);
  section(Data, 7, {1, 0x40, 1, 1, 'x', 2, 0, 2});
  section(Data, 8, {1, 0, 0, 1, 1, 3, 0, 3});
  section(Data, 11, {1, 0, 1, 'f', 1, 2, 0});
  reject(Data, ErrorCode::InvalidType);
  Data = aggregate(Pair, Choice);
  section(Data, 11, {1, 0, 1, 'f', 3, 2, 0});
  reject(Data, ErrorCode::DuplicateExportName);
  Data = aggregate(Pair, Choice);
  Bytes Sig{1, 0x40, 9};
  for (uint8_t C = 'a'; C <= 'i'; ++C) {
    Sig.insert(Sig.end(), {1, C, 3});
  }
  Sig.insert(Sig.end(), {1, 0});
  section(Data, 7, Sig);
  section(Data, 8, {1, 0, 0, 1, 0, 7});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
}

TEST_F(ComponentTest, ChecksAggregatesBeforeGuestAllocation) {
  // Reuse the trapping allocator as a four-slot lift: (list<u8>, pair) -> u32.
  auto Data = echo(0, {2, 3, 0, 4, 0}, {0});
  section(Data, 7, Pair);
  section(Data, 11, {1, 0, 1, 'p', 3, 2, 0});
  section(Data, 7, {1, 0x40, 2, 1, 'x', 0, 1, 'y', 3, 0, 0x79});
  section(Data, 8, {1, 0, 0, 0, 2, 3, 0, 4, 0, 4});
  section(Data, 11, {1, 0, 1, 'f', 1, 2, 0});
  auto Inst = load(Data);
  try {
    Inst->call("f", {Bytes{1}, ComponentRecord{{42}}});
    FAIL() << "accepted incomplete record";
  } catch (const Error &Err) {
    EXPECT_EQ(Err.getCode(), ErrorCode::UnexpectedArgType);
  }
}

TEST_F(ComponentTest, LiftsBufferWithoutReallocForScalarInputs) {
  auto Data = echo();
  // Reuse f as a descriptor constructor: (offset, length) -> list<u8>.
  section(Data, 7, {1, 0x40, 2, 1, 'p', 0x79, 1, 'n', 0x79, 0, 0});
  section(Data, 8, {1, 0, 0, 1, 1, 3, 0, 2});
  section(Data, 11, {1, 0, 4, 'r', 'e', 'a', 'd', 1, 2, 0});
  auto Inst = load(Data);
  EXPECT_EQ(Inst->call("read", {uint32_t(65535), uint32_t(1)}),
            ComponentValue(Bytes{0}));
  EXPECT_EQ(Inst->call("read", {uint32_t(65536), uint32_t(0)}),
            ComponentValue(Bytes{}));
  EXPECT_THROW(Inst->call("read", {uint32_t(65537), uint32_t(0)}), Error);
  EXPECT_THROW(Inst->call("read", {UINT32_MAX, uint32_t(2)}), Error);
}

TEST_F(ComponentTest, ChecksCanonicalOptionsAndTypes) {
  reject(echo(0, {0}), ErrorCode::UnsupportedComponentFeature);
  reject(echo(0, {1, 3, 0}), ErrorCode::UnsupportedComponentFeature);
  reject(echo(0, {2, 3, 1, 4, 0}), ErrorCode::UnknownMemory);
  reject(echo(0, {2, 3, 0, 4, 2}), ErrorCode::UnknownFunction);
  reject(echo(0, {2, 3, 0, 4, 1}), ErrorCode::TypeMismatch);
  reject(echo(0, {3, 3, 0, 3, 0, 4, 0}),
         ErrorCode::UnsupportedComponentFeature);
  reject(echo(0x73, {3, 1, 3, 0, 4, 0}),
         ErrorCode::UnsupportedComponentFeature);
  reject(echo(1), ErrorCode::UnknownTypeIdx);
  auto Data = echo();
  section(Data, 6, {1, 0, 2, 1, 0, 1, 'r'});
  reject(Data, ErrorCode::UnknownMemory);
  Data = echo();
  section(Data, 7, {1, 0x70, 0x79});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
  Data = echo();
  section(Data, 8, {1, 0, 0, 1, 0, 0});
  reject(Data, ErrorCode::InvalidType);
  Data = echo();
  Bytes Type = {1, 0x40, 9};
  for (uint8_t C = 'a'; C <= 'i'; ++C) {
    Type.insert(Type.end(), {1, C, 0x73});
  }
  Type.insert(Type.end(), {1, 0});
  section(Data, 7, Type);
  section(Data, 8, {1, 0, 0, 1, 2, 3, 0, 4, 0, 2});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
}

TEST_F(ComponentTest, ChecksGuestBuffersAfterCalls) {
  const Bytes Options{2, 3, 0, 4, 0};
  // Grow by one page and allocate at the start of the new page.
  auto Growing =
      load(echo(0, Options, {0x41, 1, 0x40, 0, 0x1a, 0x41, 0x80, 0x80, 4}));
  EXPECT_EQ(Growing->call("echo", {Bytes{42}}), ComponentValue(Bytes{42}));
  try {
    Growing->call("echo", {Bytes(16 * 1024 * 1024 + 1)});
    FAIL() << "accepted oversized argument";
  } catch (const Error &Err) {
    EXPECT_EQ(Err.getCode(), ErrorCode::MemorySizeTooLarge);
  }
  auto BadAlloc = load(echo(0, Options, {0x41, 0x7f}));
  EXPECT_THROW(BadAlloc->call("echo", {Bytes{42}}), Error);
  auto Trapping = load(echo(0, Options, {0}));
  EXPECT_THROW(Trapping->call("echo", {Bytes{42}}), Error);
  for (const Bytes &Result : {
           Bytes{0x41, 1},    // unaligned descriptor
           Bytes{0x41, 0x7c}, // descriptor at -4
           Bytes{0x41, 4, 0x41, 0x7f, 0x36, 2, 0, 0x41, 0},  // length -1
           Bytes{0x41, 16, 0x41, 0x7f, 0x3a, 0, 0, 0x41, 0}, // invalid UTF-8
       }) {
    auto BadResult = load(echo(0x73, Options, {0x41, 16}, Result));
    EXPECT_THROW(BadResult->call("echo", {std::string("x")}), Error);
  }
}

TEST_F(ComponentTest, PreservesComponentTypesWithSameCoreSignature) {
  auto Signed = load(increment(0x7a, 0x7a));
  auto Boolean = load(increment(0x7f, 0x7f));
  EXPECT_EQ(Boolean->call("increment", {true}), ComponentValue(true));
  EXPECT_EQ(Signed->call("increment", {int32_t(-2)}),
            ComponentValue(int32_t(-1)));
  EXPECT_THROW(Boolean->call("increment", {uint32_t(1)}), Error);
}

TEST_F(ComponentTest, RepeatedSectionsAndDistinctIndexSpaces) {
  Bytes Core = CoreHeader;
  section(Core, 1, {2, 0x60, 1, 0x7e, 1, 0x7e, 0x60, 0, 0});
  section(Core, 3, {3, 0, 1, 1});
  section(Core, 7, {3,   2, 'i', 'd', 0,   0,   4,   'n', 'o', 'o',
                    'p', 0, 1,   4,   't', 'r', 'a', 'p', 0,   2});
  section(Core, 10, {3, 4, 0, 0x20, 0, 0xb, 2, 0, 0xb, 3, 0, 0, 0xb});
  Bytes Data = Header;
  section(Data, 1, Core);
  section(Data, 2, {1, 0, 0, 0});
  section(Data, 7,
          {2, 0x40, 1, 1, 'x', 0x77, 0, 0x77, 0x40, 1, 1, 'x', 0x78, 0, 0x78});
  section(Data, 6, {1, 0, 0, 1, 0, 2, 'i', 'd'});
  section(Data, 8, {2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1});
  section(Data, 11, {2, 0, 1, 'u', 1, 0, 0, 0, 1, 's', 1, 1, 0});
  section(Data, 7, {1, 0x40, 0, 1, 0});
  section(Data, 6,
          {2, 0, 0, 1, 0, 4, 'n', 'o', 'o', 'p', 0, 0, 1, 0, 4, 't', 'r', 'a',
           'p'});
  section(Data, 8, {2, 0, 0, 1, 0, 2, 0, 0, 2, 0, 2});
  section(Data, 11, {2, 0, 1, 'n', 1, 4, 0, 0, 1, 't', 1, 5, 0});
  auto Inst = load(Data);
  EXPECT_EQ(Inst->call("u", {UINT64_MAX}), ComponentValue(UINT64_MAX));
  EXPECT_EQ(Inst->call("s", {INT64_MIN}), ComponentValue(INT64_MIN));
  EXPECT_EQ(Inst->call("n", {}), ComponentValue{});
  EXPECT_THROW(Inst->call("t", {}), Error);
}

TEST_F(ComponentTest, ChecksFramingAndCustomNames) {
  EXPECT_NO_THROW(load(Header));
  reject(Bytes(8), ErrorCode::MagicNotDetected);
  reject(Bytes(Header.begin(), Header.end() - 1), ErrorCode::UnexpectedEnd);
  reject(CoreHeader, ErrorCode::UnknownBinaryVersion);
  Bytes Data = Header;
  section(Data, 0, {1, 'x', 0xff});
  EXPECT_NO_THROW(load(Data));
  section(Data, 0, {1, 0xff});
  reject(Data, ErrorCode::InvalidUTF8Encoding);
  Data = Header;
  Data.insert(Data.end(), {7, 0x80, 0x80, 0x80, 0x80, 0x10});
  reject(Data, ErrorCode::LEBIntTooLarge);
  Data.back() = 0x80;
  reject(Data, ErrorCode::LEBIntTooLong);
  Data = Header;
  section(Data, 7, {0x81, 0x80, 4});
  reject(Data, ErrorCode::SectionSizeTooLarge);
  Data = Header;
  section(Data, 7, {0, 0});
  reject(Data, ErrorCode::SectionSizeMismath);
  Data = Header;
  section(Data, 7, {1, 0x40});
  section(Data, 7, {0});
  reject(Data, ErrorCode::UnexpectedEnd);
  Data = increment();
  Data.pop_back();
  reject(Data, ErrorCode::UnexpectedEnd);
}

TEST_F(ComponentTest, RejectsMultiResultCoreFunctionForScalarLift) {
  // The first result matches the lift, but the second cannot be discarded.
  Bytes Core = CoreHeader;
  section(Core, 1, {1, 0x60, 0, 2, 0x7f, 0x7f});
  section(Core, 3, {1, 0});
  section(Core, 7, {1, 1, 'f', 0, 0});
  section(Core, 10, {1, 6, 0, 0x41, 1, 0x41, 2, 0x0b});
  Bytes Data = Header;
  section(Data, 1, Core);
  section(Data, 2, {1, 0, 0, 0});
  section(Data, 6, {1, 0, 0, 1, 0, 1, 'f'});
  section(Data, 7, {1, 0x40, 0, 0, 0x79});
  section(Data, 8, {1, 0, 0, 0, 0, 0});
  reject(Data, ErrorCode::TypeMismatch);
}

TEST_F(ComponentTest, RejectsBadReferencesSignaturesAndUnsupportedForms) {
  reject(increment(0x77), ErrorCode::TypeMismatch);
  reject(increment(0x79, 0x78), ErrorCode::TypeMismatch);
  reject(increment(0x73), ErrorCode::UnsupportedComponentFeature);
  auto Data = increment();
  section(Data, 8, {1, 0, 0, 1, 0, 0});
  reject(Data, ErrorCode::UnknownFunction);
  Data = increment();
  section(Data, 8, {1, 0, 0, 0, 0, 1});
  reject(Data, ErrorCode::UnknownTypeIdx);
  Data = increment();
  section(Data, 11,
          {1, 0, 9, 'i', 'n', 'c', 'r', 'e', 'm', 'e', 'n', 't', 1, 0, 0});
  reject(Data, ErrorCode::DuplicateExportName);
  for (const Bytes &Payload :
       {Bytes{1, 0, 0, 0, 1, 0, 0}, Bytes{1, 1, 0, 0, 0}}) {
    Data = increment();
    section(Data, 8, Payload);
    EXPECT_THROW(load(Data), Error);
  }
  Data = Header;
  section(Data, 4, Header);
  EXPECT_THROW(load(Data), Error);
}

TEST_F(ComponentTest, ChecksLabelsAndDefinitionOrder) {
  Bytes Data = Header;
  section(Data, 7, {1, 0x40, 2, 1, 'x', 0x79, 1, 'x', 0x79, 1, 0});
  reject(Data, ErrorCode::InvalidType);
  Data = Header;
  section(Data, 11, {1, 0, 1, 'x', 1, 0, 0});
  reject(Data, ErrorCode::UnknownFunction);
  Data = increment();
  section(Data, 11, {1, 0, 2, 'x', '-', 1, 0, 0});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
  Data = increment();
  section(Data, 6, {1, 0, 0, 1, 0, 1, 'x'});
  reject(Data, ErrorCode::UnknownFunction);
}

TEST_F(ComponentTest, ValidatesEmbeddedCoreAndRejectsImports) {
  Bytes Data = Header;
  section(Data, 1, Header);
  EXPECT_THROW(load(Data), Error);
  Bytes Core = CoreHeader;
  section(Core, 1, {1, 0x60, 0, 0});
  Bytes Imported = Core;
  section(Imported, 2, {1, 1, 'a', 1, 'b', 0, 0});
  Data = Header;
  section(Data, 1, Imported);
  reject(Data, ErrorCode::UnknownImport);
  section(Core, 3, {1, 0});
  section(Core, 8, {0});
  section(Core, 10, {1, 3, 0, 0, 0xb});
  Data = Header;
  section(Data, 1, Core);
  reject(Data, ErrorCode::UnsupportedComponentFeature);
  EXPECT_NO_THROW(load(increment()));
}

using zen::host::p2::Config;
using zen::host::p2::Endpoint;

Bytes fixture(const char *Name = "wasi-p2.wasm") {
  auto Path =
      std::filesystem::path(__FILE__).parent_path() / "components" / Name;
  std::ifstream File(Path, std::ios::binary);
  return {std::istreambuf_iterator<char>(File), {}};
}

constexpr auto Math = "example:tools/math@0.2.12";
uint32_t step(uint32_t X) noexcept { return X + 1; }
uint32_t twice(uint32_t X) noexcept { return X * 2; }
int32_t signedStep(int32_t X) noexcept { return X; }

TEST(ComponentLinking, CallsScopedImportsThroughCoreArguments) {
  for (auto Mode : {
           RunMode::InterpMode,
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
           RunMode::SinglepassMode,
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
           RunMode::MultipassMode,
#endif
       }) {
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    std::unique_ptr<ComponentInstance> Instance;
    {
      auto Data = fixture("link.wasm");
      ASSERT_FALSE(Data.empty());
      ComponentLinker Linker;
      Linker.define<step>("", "step", {"x"});
      Linker.define<twice>(Math, "step", {"x"});
      using K = ComponentInstance::ValueType;
      ComponentInstance::WitWorld World;
      World.Interfaces["api"]["run"] = {{{"x", K::U32}}, K::U32};
      Instance = Linker.instantiate(*RT, Data.data(), Data.size(), World);
    }
    EXPECT_EQ(Instance->call("run", {uint32_t(20)}),
              ComponentValue(uint32_t(42)));
    EXPECT_EQ(Instance->callInterface("api", "run", {UINT32_MAX}),
              ComponentValue(uint32_t(0)));
  }
}

TEST(ComponentLinking, BindsComponentExportsAndPropagatesTraps) {
  for (auto Mode : {
           RunMode::InterpMode,
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
           RunMode::SinglepassMode,
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
           RunMode::MultipassMode,
#endif
       }) {
    auto RT = runtimeFor(Mode);
    ASSERT_TRUE(RT);
    auto Consumer = fixture("link.wasm");
    auto Link = [&](bool Trap) {
      auto Data = increment();
      if (Trap) {
        auto Add = std::find(Data.begin(), Data.end(), 0x6a);
        *Add = 0; // unreachable
      }
      exportInterfaces(Data);
      std::shared_ptr<ComponentInstance> Source =
          ComponentInstance::load(*RT, Data.data(), Data.size());
      ComponentLinker Linker;
      EXPECT_THROW((Linker.defineExport<int32_t, uint32_t>("", "step", Source,
                                                           "increment")),
                   Error);
      Linker.defineExport<uint32_t, uint32_t>("", "step", Source, "increment");
      Linker.defineExport<uint32_t, uint32_t>(Math, "step", Source, "next",
                                              "math");
      return Linker.instantiate(*RT, Consumer.data(), Consumer.size());
    };
    auto Instance = Link(false);
    EXPECT_EQ(Instance->call("run", {uint32_t(40)}),
              ComponentValue(uint32_t(42)));
    auto Trapping = Link(true);
    try {
      Trapping->call("run", {uint32_t(40)});
      FAIL() << "lost provider trap";
    } catch (const Error &E) {
      EXPECT_EQ(E.getCode(), ErrorCode::ComponentTrap);
    }
  }
}

TEST_F(ComponentTest, RejectsMissingAndIncompatibleBindings) {
  auto Data = fixture("link.wasm");
  ASSERT_FALSE(Data.empty());
  EXPECT_THROW(load(Data), Error);
  ComponentLinker Linker;
  auto Link = [&] { return Linker.instantiate(*RT, Data.data(), Data.size()); };
  EXPECT_THROW(Linker.define<step>("", "step", {}), Error);
  Linker.define<step>("", "step", {"x"});
  EXPECT_THROW(Linker.define<twice>("", "step", {"x"}), Error);
  EXPECT_THROW(Link(), Error);
  auto Partial = Linker;
  Linker.define<twice>("example:tools/math@0.2.0", "step", {"x"});
  EXPECT_THROW(Link(), Error);
  Linker = Partial;
  Linker.define<signedStep>(Math, "step", {"x"});
  EXPECT_THROW(Link(), Error);
  Linker = Partial;
  Linker.define<twice>(Math, "step", {"y"});
  EXPECT_THROW(Link(), Error);
  Linker = Partial;
  Linker.define<twice>(Math, "step", {"x"});
  for (const auto &[Pattern, Last] : std::vector<std::pair<Bytes, uint8_t>>{
           {{0x60, 1, 0x7f, 1, 0x7f}, 0x7e},          // incorrect core result
           {{1, 0, 0, 4, 's', 't', 'e', 'p'}, 'x'},   // missing member
           {{1, 'b', 0x12, 1}, 2},                    // forward argument
           {{1, 'b', 1, 'f'}, 'x'},                   // absent core export
           {{1, 1, 1, 'f', 0, 1}, 2},                 // nonexistent lower
           {{'i', 'n', 'p', 'u', 't', 1, 2}, 0},      // not a lifted argument
           {{0, 3, 'r', 'u', 'n', 1, 0, 1, 1, 0}, 1}, // missing ascription type
           {{0, 1, 5, 'i', 'n', 'p', 'u', 't'}, 'x'}, // wrong argument name
           {{'@', '0', '.', '2', '.', '1'}, '0'},     // leading zero in version
       }) {
    auto It =
        std::search(Data.begin(), Data.end(), Pattern.begin(), Pattern.end());
    ASSERT_NE(It, Data.end());
    It[Pattern.size() - 1] = Last;
    EXPECT_THROW(Link(), Error);
    It[Pattern.size() - 1] = Pattern.back();
  }
  EXPECT_NO_THROW(Link());
}

TEST(ComponentLinking, ForwardsClosedLiftWithWasmOneProfile) {
  RuntimeConfig Config;
  Config.Mode = RunMode::InterpMode;
  Config.Features = zen::common::WasmFeatures::wasm1_0();
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = Runtime::newRuntime(Config);
  ASSERT_TRUE(RT);
  auto Data = fixture("forward.wasm");
  ASSERT_FALSE(Data.empty());
  auto Plain = ComponentInstance::load(*RT, Data.data(), Data.size());
  auto Explicit = ComponentLinker{}.instantiate(*RT, Data.data(), Data.size());
  EXPECT_EQ(Plain->call("run", {}), ComponentValue(uint32_t(42)));
  EXPECT_EQ(Explicit->call("run", {}), ComponentValue(uint32_t(42)));
}

TEST_F(ComponentTest, RejectsCodeAndMissingArgumentsInClosedForwarders) {
  auto Data = increment();
  section(Data, 4, increment());
  reject(Data, ErrorCode::UnsupportedComponentFeature);

  Bytes Inner = Header;
  section(Inner, 7, {1, 0x40, 1, 1, 'x', 0x79, 0, 0x79});
  section(Inner, 10, {1, 0, 1, 'f', 1, 0});
  section(Inner, 11, {1, 0, 1, 'g', 1, 0, 0});
  Data = increment();
  section(Data, 4, Inner);
  section(Data, 5, {1, 0, 0, 0});
  reject(Data, ErrorCode::UnsupportedComponentFeature);
}

TEST_F(ComponentTest, ChecksWasiDurationAliasShapeAndOwner) {
  auto Clock = [](uint8_t Type, const std::string &Interface) {
    Bytes Data = Header;
    section(Data, 7,
            {1, 0x42, 2, 1, Type, 4, 0, 8, 'd', 'u', 'r', 'a', 't', 'i', 'o',
             'n', 3, 0, 0});
    Bytes Import = {1, 0, static_cast<uint8_t>(Interface.size())};
    Import.insert(Import.end(), Interface.begin(), Interface.end());
    Import.insert(Import.end(), {5, 0});
    section(Data, 10, Import);
    section(Data, 6, {1, 3, 0, 0, 8, 'd', 'u', 'r', 'a', 't', 'i', 'o', 'n'});
    return Data;
  };
  auto Load = [&](const Bytes &Data) {
    Config Options;
    return ComponentInstance::load(*RT, Data.data(), Data.size(), 0, &Options);
  };
  constexpr auto Name = "wasi:clocks/monotonic-clock@0.2.0";
  EXPECT_NO_THROW(Load(Clock(0x77, Name)));
  EXPECT_THROW(Load(Clock(0x79, Name)), Error);
  EXPECT_THROW(Load(Clock(0x77, "wasi:io/streams@0.2.0")), Error);
}

TEST_F(ComponentTest, ForwardsCommandWithDistinctEquivalentResultTypes) {
  auto Data = fixture("command.wasm");
  ASSERT_FALSE(Data.empty());
  Config Options;
  auto Load = [&] {
    return ComponentInstance::load(*RT, Data.data(), Data.size(), 0, &Options);
  };
  EXPECT_EQ(Load()->runCommand(), 0u);
  // Change the ascribed result of the nested export to u32.
  const Bytes Result = {0x40, 0, 0, 2};
  auto It = std::search(Data.begin(), Data.end(), Result.begin(), Result.end());
  ASSERT_NE(It, Data.end());
  It[3] = 0x79;
  EXPECT_THROW(Load(), Error);
}

class WasiComponent : public testing::TestWithParam<RunMode> {
protected:
  std::unique_ptr<Runtime> RT;
  Bytes Data = fixture();
  Config Options;
  const Endpoint Peer{{192, 0, 2, 1}, 443};

  void SetUp() override {
    RT = runtimeFor(GetParam());
    ASSERT_TRUE(RT);
    ASSERT_FALSE(Data.empty());
  }
  std::unique_ptr<ComponentInstance> load() {
    return ComponentInstance::load(*RT, Data.data(), Data.size(), 0, &Options);
  }
};

TEST_P(WasiComponent, VirtualTimersAndTerminals) {
  Data = fixture("wasi-p2-timers.wasm");
  ASSERT_FALSE(Data.empty());
  for (uint32_t Mask = 0; Mask < 8; ++Mask) {
    SCOPED_TRACE(Mask);
    Options.StdinIsTerminal = Mask & 1;
    Options.StdoutIsTerminal = Mask & 2;
    Options.StderrIsTerminal = Mask & 4;
    auto Instance = load();
    EXPECT_EQ(Instance->call("terminals", {}), ComponentValue(Mask));
    EXPECT_EQ(Instance->call("timers", {}), ComponentValue(uint32_t(1)));
  }
  for (const char *Name : {"wrong-kind", "stale", "bounds"}) {
    SCOPED_TRACE(Name);
    auto Instance = load();
    EXPECT_THROW(Instance->call(Name, {}), Error);
  }
}

TEST_P(WasiComponent, CliListsReadPollAndSplice) {
  // The component's fixed page must win over this incompatible ambient binding.
  ASSERT_TRUE(RT->registerHostImport("mem", "memory",
                                     zen::runtime::HostMemory{2, 2, {}}));
  Options.Stdin = "abc";
  Options.Arguments = {"a", "b"};
  Options.Environment = {{"key", "var"}};
  Options.InitialCwd = "/dir";
  auto First = load();
  Options = {};
  auto Second = load();
  Bytes{}.swap(Data);
  EXPECT_EQ(First->runCommand(), 0u);
  EXPECT_EQ(Second->runCommand(), 1u);
  EXPECT_EQ(First->call("cli", {}), ComponentValue(uint32_t(2)));
  EXPECT_EQ(First->call("read", {}), ComponentValue(uint32_t('a')));
  EXPECT_EQ(First->call("write", {uint32_t(256)}), ComponentValue(uint32_t(0)));
  EXPECT_EQ(First->call("echo", {}), ComponentValue(uint32_t(2)));
  EXPECT_EQ(First->call("echo", {}), ComponentValue(uint32_t(0)));
  EXPECT_EQ(First->wasiOutput()->Stdout, "avar/dirhellobc");
  EXPECT_EQ(Second->call("cli", {}), ComponentValue(uint32_t(0)));
  EXPECT_EQ(Second->call("read", {}), ComponentValue(uint32_t(0)));
  EXPECT_TRUE(Second->wasiOutput()->Stdout.empty());
}

TEST_P(WasiComponent, LinksFixedImportTable) {
  Data = fixture("shim.wasm");
  ASSERT_FALSE(Data.empty());
  EXPECT_EQ(load()->runCommand(), 0u);
  EXPECT_THROW(ComponentInstance::load(*RT, Data.data(), Data.size()), Error);
}

TEST_F(ComponentTest, ShimGuestAllocationSurvivesMemoryGrowth) {
  auto Data = fixture("shim-io.wasm");
  ASSERT_FALSE(Data.empty());
  Config Options;
  Options.Arguments = {"A", ""};
  Options.Stdin = "B";
  auto Load = [&] {
    return ComponentInstance::load(*RT, Data.data(), Data.size(), 0, &Options);
  };
  EXPECT_EQ(Load()->runCommand(), 0u);
  auto Settings = RT->getConfig();
  Settings.DisableWasmMemoryMap = true;
  RT = Runtime::newRuntime(Settings);
  ASSERT_TRUE(RT);
  EXPECT_EQ(Load()->runCommand(), 0u);

  // Replace i32.const 1; memory.grow with call get-stdin or a bad pointer.
  const Bytes Grow{0x41, 1, 0x40, 0, 0x41, 16, 0x74};
  auto It = std::search(Data.begin(), Data.end(), Grow.begin(), Grow.end());
  ASSERT_NE(It, Data.end());
  for (Bytes Patch : {Bytes{0x10, 0, 1, 1}, Bytes{0x41, 0x7f, 1, 1}}) {
    std::copy(Patch.begin(), Patch.end(), It);
    auto Guest = Load();
    EXPECT_THROW(Guest->runCommand(), Error);
  }
}

TEST_F(ComponentTest, ChecksShimWidthAtEveryBoundary) {
  const auto Original = fixture("shim-io.wasm");
  const Bytes Sig{0x60, 3, 0x7f, 0x7e, 0x7f, 0};
  // Guest, shim, fixup. Changing all three must still fail the WASI check.
  for (unsigned Mask : {1u, 2u, 4u, 7u}) {
    auto Data = Original;
    auto It = Data.begin();
    for (unsigned Bit : {1u, 2u, 4u}) {
      It = std::search(It, Data.end(), Sig.begin(), Sig.end());
      ASSERT_NE(It, Data.end());
      if (Bit & Mask) {
        It[3] = 0x7f;
      }
      It += Sig.size();
    }
    Config Options;
    EXPECT_THROW(
        ComponentInstance::load(*RT, Data.data(), Data.size(), 0, &Options),
        Error);
  }
}

TEST_P(WasiComponent, RejectsInvalidImportTable) {
  const auto Original = fixture("shim.wasm");
  auto Reject = [&](const Bytes &Pattern, size_t Offset, uint8_t Replacement) {
    Data = Original;
    auto It =
        std::search(Data.begin(), Data.end(), Pattern.begin(), Pattern.end());
    ASSERT_NE(It, Data.end());
    It[Offset] = Replacement;
    EXPECT_THROW(load(), Error);
  };
  // Forwarders must preserve arguments and call the corresponding slot.
  Reject({0x20, 0, 0x41, 0, 0x11, 0, 0}, 0, 0x41);
  Reject({0x20, 0, 0x41, 0, 0x11, 0, 0}, 3, 1);
  // Wrong element offset, wrong allocator alias, cyclic binding, wrong bundle.
  Reject({9, 7, 1, 0, 0x41, 0, 0x0b, 1, 0}, 5, 1);
  Reject({3, 3, 0, 4, 1, 0}, 4, 0);
  Reject({1, '0', 0, 2, 0, 2}, 3, 0);
  Reject({0, 2, 1, 0, 0x12, 3}, 5, 1);
}

TEST_P(WasiComponent, NetworkCapabilitiesAreIndependent) {
  auto Denied = load();
  EXPECT_EQ(Denied->call("tcp", {}), ComponentValue(uint32_t(1)));
  EXPECT_EQ(Denied->call("https", {}), ComponentValue(uint32_t(15)));
  Options.DNS["server.test"] = Peer.first;
  auto DNSOnly = load();
  EXPECT_EQ(DNSOnly->call("tcp", {}), ComponentValue(uint32_t(11)));
  EXPECT_TRUE(DNSOnly->wasiOutput()->TCP.empty());
  Options.TCP[Peer] = "response";
  auto Connected = load();
  EXPECT_EQ(Connected->call("tcp", {}), ComponentValue(uint32_t(0)));
  EXPECT_EQ(Connected->wasiOutput()->TCP.at(Peer), "hello");
  EXPECT_EQ(Connected->wasiOutput()->Stdout, "response");
  EXPECT_EQ(Connected->call("https", {}), ComponentValue(uint32_t(15)));
  Options = {};
  Options.HTTPS[{"server.test", "/"}] = 204;
  auto Web = load();
  EXPECT_EQ(Web->call("https", {}), ComponentValue(uint32_t(204)));
  EXPECT_EQ(Web->call("tcp", {}), ComponentValue(uint32_t(1)));
}

TEST_P(WasiComponent, BoundsHandlesAndGuestExit) {
  Options.OutputLimit = 5;
  auto Limited = load();
  EXPECT_EQ(Limited->call("write", {uint32_t(256)}),
            ComponentValue(uint32_t(0)));
  EXPECT_EQ(Limited->call("write", {uint32_t(256)}),
            ComponentValue(uint32_t(1)));
  EXPECT_EQ(Limited->wasiOutput()->Stdout, "hello");
  auto Invalid = load();
  EXPECT_THROW(Invalid->call("write", {uint32_t(65532)}), Error);
  EXPECT_TRUE(Invalid->wasiOutput()->Stdout.empty());
  for (const char *Name : {"bad-drop", "bad-type", "stale", "exit"}) {
    SCOPED_TRACE(Name);
    auto Instance = load();
    EXPECT_THROW(Instance->call(Name, {}), Error);
    EXPECT_EQ(Instance->wasiOutput()->ExitStatus.has_value(),
              std::string_view(Name) == "exit");
    if (Instance->wasiOutput()->ExitStatus) {
      EXPECT_EQ(*Instance->wasiOutput()->ExitStatus, 1u);
    }
    EXPECT_THROW(Instance->call("cli", {}), Error);
  }
}

TEST_P(WasiComponent, RejectsClosedProfileResources) {
  Data = resources();
  EXPECT_THROW(load(), Error);
}

TEST_P(WasiComponent, RejectsUnboundAndIllTypedImports) {
  EXPECT_THROW(ComponentInstance::load(*RT, Data.data(), Data.size()), Error);
  for (const auto &[Before, After] :
       std::vector<std::pair<std::string, std::string>>{
           {"wasi:cli/stdin@0.2.0", "wasi:cli/stdin@0.3.0"},
           {"wasi:io/poll@0.2.0", "wasi:io/fake@0.2.0"},
           {"last-operation-failed", "last-operation-failEd"},
           {"HTTP-request-denied", "HTTP-request-foobar"},
           {"cabi_realloc", "bad_reallocx"},
           {"host\x03put", "host\x03out"},
           {"host\x03put", "host\x03xyz"}}) {
    SCOPED_TRACE(Before);
    auto Original = Data;
    ASSERT_EQ(Before.size(), After.size());
    auto It =
        std::search(Data.begin(), Data.end(), Before.begin(), Before.end());
    ASSERT_NE(It, Data.end());
    std::copy(After.begin(), After.end(), It);
    EXPECT_THROW(load(), Error);
    Data = std::move(Original);
  }
  Options.Arguments = {std::string(1, char(0xff))};
  EXPECT_THROW(load(), Error);
}

INSTANTIATE_TEST_SUITE_P(Engines, WasiComponent,
                         testing::Values(RunMode::InterpMode
#ifdef ZEN_ENABLE_MULTIPASS_JIT
                                         ,
                                         RunMode::MultipassMode
#endif
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
                                         ,
                                         RunMode::SinglepassMode
#endif
                                         ));
} // namespace
