// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "zetaengine-c.h"
#include "zetaengine.h"

#include <gtest/gtest.h>
#include <vector>

namespace zen::test {

using namespace zen;
using namespace common;

static ZenRuntimeConfig RuntimeConfig = {
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
    .Mode = ZenModeSinglepass,
#else
    .Mode = ZenModeInterp,
#endif
    .DisableWasmMemoryMap = false,
    .DisableWASI = true,
    .EnableStatistics = false,
    .EnableGdbTracingHook = false,
};

static void envPrintStr(ZenInstanceRef Instance, uint32_t Offset) {
  char *Str = reinterpret_cast<char *>(ZenGetHostMemAddr(Instance, Offset));
  printf("print_str: %s", Str);
}

TEST(C_API, Normal) {
  ZenEnableLogging();
  ZenRuntimeRef Runtime = ZenCreateRuntime(&RuntimeConfig);
  EXPECT_NE(Runtime, nullptr);

  ZenType ArgTypesI32[] = {ZenTypeI32};
  ZenHostFuncDesc HostFuncDescs[] = {
      {
          .Name = "print_str",
          .NumArgs = 1,
          .ArgTypes = ArgTypesI32,
          .NumReturns = 0,
          .RetTypes = NULL,
          .Ptr = (void *)envPrintStr,
      },
  };
  ZenHostModuleDescRef HostModuleDesc =
      ZenCreateHostModuleDesc(Runtime, "env", HostFuncDescs, 1);
  EXPECT_NE(HostModuleDesc, nullptr);

  ZenHostModuleRef HostModule = ZenLoadHostModule(Runtime, HostModuleDesc);
  EXPECT_NE(HostModule, nullptr);

  // From <project_root>/example/c_api/t2.wat
  static uint8_t WASMBuffer[] = {
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x09, 0x02, 0x60,
      0x01, 0x7f, 0x00, 0x60, 0x00, 0x01, 0x7f, 0x02, 0x11, 0x01, 0x03, 0x65,
      0x6e, 0x76, 0x09, 0x70, 0x72, 0x69, 0x6e, 0x74, 0x5f, 0x73, 0x74, 0x72,
      0x00, 0x00, 0x03, 0x02, 0x01, 0x01, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07,
      0x09, 0x01, 0x05, 0x65, 0x6e, 0x74, 0x72, 0x79, 0x00, 0x01, 0x0a, 0x0b,
      0x01, 0x09, 0x00, 0x41, 0x14, 0x10, 0x00, 0x41, 0xe4, 0x00, 0x0b, 0x0b,
      0x15, 0x01, 0x00, 0x41, 0x14, 0x0b, 0x0f, 0x48, 0x65, 0x6c, 0x6c, 0x6f,
      0x2c, 0x20, 0x57, 0x6f, 0x72, 0x6c, 0x64, 0x21, 0x0a, 0x00,
  };
  char ErrBuf[128] = {0};
  const uint32_t ErrBufSize = sizeof(ErrBuf);
  ZenModuleRef Module = ZenLoadModuleFromBuffer(
      Runtime, "test", WASMBuffer, sizeof(WASMBuffer), ErrBuf, ErrBufSize);
  EXPECT_NE(Module, nullptr);

  ZenIsolationRef Isolation = ZenCreateIsolation(Runtime);
  EXPECT_NE(Isolation, nullptr);

  ZenInstanceRef Instance =
      ZenCreateInstance(Isolation, Module, ErrBuf, ErrBufSize);
  EXPECT_NE(Instance, nullptr);
  EXPECT_FALSE(ZenGetInstanceError(Instance, ErrBuf, ErrBufSize));

  ZenValue Results[1];
  uint32_t NumOutResults;
  bool Ret = ZenCallWasmFuncByName(Runtime, Instance, "entry", nullptr, 0,
                                   Results, &NumOutResults);

  EXPECT_TRUE(Ret);
  EXPECT_EQ(NumOutResults, 1);
  EXPECT_EQ(Results[0].Type, ZenTypeI32);
  EXPECT_EQ(Results[0].Value.I32, 100);
  EXPECT_FALSE(ZenGetInstanceError(Instance, ErrBuf, ErrBufSize));

  EXPECT_TRUE(ZenDeleteInstance(Isolation, Instance));

  EXPECT_TRUE(ZenDeleteIsolation(Runtime, Isolation));

  EXPECT_TRUE(ZenDeleteModule(Runtime, Module));

  EXPECT_TRUE(ZenDeleteHostModule(Runtime, HostModule));

  ZenDeleteHostModuleDesc(Runtime, HostModuleDesc);
  ZenDeleteRuntime(Runtime);
}

TEST(C_API, LoadError) {
  ZenEnableLogging();
  ZenRuntimeRef Runtime = ZenCreateRuntime(&RuntimeConfig);
  EXPECT_NE(Runtime, nullptr);

  static uint8_t WASMBufferTmp[] = {
      0x28, 0x6d, 0x6f, 0x64, 0x75, 0x6c, 0x65, 0x0a, 0x20,
  };
  char ErrBuf[128] = {0};
  const uint32_t ErrBufSize = sizeof(ErrBuf);
  ZenModuleRef Module =
      ZenLoadModuleFromBuffer(Runtime, "test", WASMBufferTmp,
                              sizeof(WASMBufferTmp), ErrBuf, ErrBufSize);
  EXPECT_EQ(Module, nullptr);
#ifdef ZEN_ENABLE_DWASM
  EXPECT_STREQ(ErrBuf, "error_code: 10097\nerror_msg: WasmModuleFormatInvalid");
#else
  EXPECT_STREQ(ErrBuf, "load error: magic header not detected");
#endif

  ZenDeleteRuntime(Runtime);
}

TEST(C_API, Trap) {
  ZenEnableLogging();
  ZenRuntimeRef Runtime = ZenCreateRuntime(&RuntimeConfig);
  EXPECT_NE(Runtime, nullptr);

  // From <project_root>/example/c_api/t2.wat
  static uint8_t WASMBuffer[] = {
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x04, 0x01, 0x60,
      0x00, 0x00, 0x03, 0x03, 0x02, 0x00, 0x00, 0x05, 0x03, 0x01, 0x00, 0x01,
      0x07, 0x09, 0x01, 0x05, 0x65, 0x6e, 0x74, 0x72, 0x79, 0x00, 0x00, 0x0a,
      0x0b, 0x02, 0x04, 0x00, 0x10, 0x01, 0x0b, 0x04, 0x00, 0x10, 0x01, 0x0b,
  };
  char ErrBuf[128] = {0};
  const uint32_t ErrBufSize = sizeof(ErrBuf);
  ZenModuleRef Module = ZenLoadModuleFromBuffer(
      Runtime, "test", WASMBuffer, sizeof(WASMBuffer), ErrBuf, ErrBufSize);
  EXPECT_NE(Module, nullptr);

  ZenIsolationRef Isolation = ZenCreateIsolation(Runtime);
  EXPECT_NE(Isolation, nullptr);

  ZenInstanceRef Instance =
      ZenCreateInstance(Isolation, Module, ErrBuf, ErrBufSize);
  EXPECT_NE(Instance, nullptr);
  EXPECT_FALSE(ZenGetInstanceError(Instance, ErrBuf, ErrBufSize));

  ZenValue Results[1];
  uint32_t NumOutResults;
  bool Ret = ZenCallWasmFuncByName(Runtime, Instance, "entry", nullptr, 0,
                                   Results, &NumOutResults);

  EXPECT_FALSE(Ret);
  EXPECT_EQ(NumOutResults, 0);
  EXPECT_TRUE(ZenGetInstanceError(Instance, ErrBuf, ErrBufSize));
#ifdef ZEN_ENABLE_DWASM
  EXPECT_STREQ(ErrBuf, "error_code: 90001\nerror_msg: WasmCallStackExceed");
#else
  EXPECT_STREQ(ErrBuf, "execution error: call stack exhausted");
#endif

  EXPECT_TRUE(ZenDeleteInstance(Isolation, Instance));

  EXPECT_TRUE(ZenDeleteIsolation(Runtime, Isolation));

  EXPECT_TRUE(ZenDeleteModule(Runtime, Module));

  ZenDeleteRuntime(Runtime);
}

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
TEST(C_API, CallsAcrossSinglepassCodeGroups) {
  using Bytes = std::vector<uint8_t>;
  auto AppendU32 = [](Bytes &Out, uint32_t Val) {
    while (Val >= 0x80) {
      Out.push_back(static_cast<uint8_t>(Val) | 0x80);
      Val >>= 7;
    }
    Out.push_back(static_cast<uint8_t>(Val));
  };

  Bytes Wasm{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  auto AppendSection = [&](uint8_t Id, const Bytes &Section) {
    Wasm.push_back(Id);
    AppendU32(Wasm, Section.size());
    Wasm.insert(Wasm.end(), Section.begin(), Section.end());
  };

  // Every function has type () -> i32. Entry 1 calls 5, 65, 128 and 0
  // in that order, crossing groups and exercising nonzero local offsets.
  constexpr uint32_t NumFunctions = 129;
  AppendSection(1, {1, 0x60, 0, 1, 0x7f});
  Bytes Functions;
  AppendU32(Functions, NumFunctions);
  Functions.resize(Functions.size() + NumFunctions, 0);
  AppendSection(3, Functions);
  AppendSection(7, {1, 5, 'e', 'n', 't', 'r', 'y', 0, 1});

  Bytes Code;
  AppendU32(Code, NumFunctions);
  for (uint32_t I = 0; I < NumFunctions; ++I) {
    Bytes Body{0};
    if (I == 0) {
      Body.insert(Body.end(), {0x41, 1});
    } else {
      uint32_t Target = 0;
      switch (I) {
      case 1:
        Target = 5;
        break;
      case 5:
        Target = 65;
        break;
      case 65:
        Target = 128;
        break;
      }
      Body.push_back(0x10); // call
      AppendU32(Body, Target);
      Body.insert(Body.end(), {0x41, 3, 0x6a}); // i32.const 3; i32.add
    }
    Body.push_back(0x0b);
    AppendU32(Code, Body.size());
    Code.insert(Code.end(), Body.begin(), Body.end());
  }
  AppendSection(10, Code);

  ZenRuntimeRef Runtime = ZenCreateRuntime(&RuntimeConfig);
  ASSERT_NE(Runtime, nullptr);
  char ErrBuf[128] = {};
  ZenModuleRef Module =
      ZenLoadModuleFromBuffer(Runtime, "cross-group-calls", Wasm.data(),
                              Wasm.size(), ErrBuf, sizeof(ErrBuf));
  ASSERT_NE(Module, nullptr) << ErrBuf;
  ZenIsolationRef Isolation = ZenCreateIsolation(Runtime);
  ASSERT_NE(Isolation, nullptr);
  ZenInstanceRef Instance =
      ZenCreateInstance(Isolation, Module, ErrBuf, sizeof(ErrBuf));
  ASSERT_NE(Instance, nullptr) << ErrBuf;
  ZenValue Result{};
  uint32_t Count = 0;
  EXPECT_TRUE(ZenCallWasmFuncByName(Runtime, Instance, "entry", nullptr, 0,
                                    &Result, &Count));
  EXPECT_EQ(Count, 1);
  EXPECT_EQ(Result.Type, ZenTypeI32);
  EXPECT_EQ(Result.Value.I32, 13);

  EXPECT_TRUE(ZenDeleteInstance(Isolation, Instance));
  EXPECT_TRUE(ZenDeleteIsolation(Runtime, Isolation));
  EXPECT_TRUE(ZenDeleteModule(Runtime, Module));
  ZenDeleteRuntime(Runtime);
}
#endif

int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}

} // namespace zen::test
