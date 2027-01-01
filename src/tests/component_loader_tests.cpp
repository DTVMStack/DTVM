// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "runtime/runtime.h"
#include <gtest/gtest.h>

namespace {
using zen::action::ComponentInstance;
using zen::action::ComponentValue;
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
  void reject(const Bytes &Data, ErrorCode Code) {
    try {
      load(Data);
      FAIL() << "accepted invalid component";
    } catch (const Error &Err) {
      EXPECT_EQ(Err.getCode(), Code) << Err.getFormattedMessage();
    }
  }
};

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
} // namespace
