// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "zetaengine-c.h"
#include "zetaengine.h"

#include <gtest/gtest.h>
#include <string>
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

#ifndef ZEN_ENABLE_DWASM
static void hostTriple(ZenInstanceRef Instance, int32_t Input) {
  ZenValue Results[3] = {};
  Results[0].Type = ZenTypeI32;
  Results[0].Value.I32 = Input;
  Results[1].Type = ZenTypeI64;
  Results[1].Value.I64 = 8589934593LL;
  Results[2].Type = ZenTypeF64;
  Results[2].Value.F64 = 2.25;
  const auto *Callback = reinterpret_cast<const void *>(hostTriple);
  EXPECT_FALSE(ZenSetWasmResults(Instance, Callback, Results, 2));
  Results[2].Type = ZenTypeF32;
  EXPECT_FALSE(ZenSetWasmResults(Instance, Callback, Results, 3));
  Results[2].Type = ZenTypeF64;
  EXPECT_TRUE(ZenSetWasmResults(Instance, Callback, Results, 3));
}

static void checkMultiValue(bool Tail) {
  // Re-export env.triple and invoke it directly and through table slot 0.
  uint8_t Buffer[] = {
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01, 0x60,
      0x01, 0x7f, 0x03, 0x7f, 0x7e, 0x7c, 0x02, 0x0e, 0x01, 0x03, 0x65, 0x6e,
      0x76, 0x06, 0x74, 0x72, 0x69, 0x70, 0x6c, 0x65, 0x00, 0x00, 0x03, 0x03,
      0x02, 0x00, 0x00, 0x04, 0x04, 0x01, 0x70, 0x00, 0x01, 0x07, 0x1c, 0x03,
      0x04, 0x68, 0x6f, 0x73, 0x74, 0x00, 0x00, 0x06, 0x64, 0x69, 0x72, 0x65,
      0x63, 0x74, 0x00, 0x01, 0x08, 0x69, 0x6e, 0x64, 0x69, 0x72, 0x65, 0x63,
      0x74, 0x00, 0x02, 0x09, 0x07, 0x01, 0x00, 0x41, 0x00, 0x0b, 0x01, 0x00,
      0x0a, 0x12, 0x02, 0x06, 0x00, 0x20, 0x00, 0x10, 0x00, 0x0b, 0x09, 0x00,
      0x20, 0x00, 0x41, 0x00, 0x11, 0x00, 0x00, 0x0b};
  if (Tail) {
    // Use return_call and return_call_indirect with the same host signature.
    ASSERT_EQ(Buffer[sizeof(Buffer) - 13], 0x10);
    ASSERT_EQ(Buffer[sizeof(Buffer) - 4], 0x11);
    Buffer[sizeof(Buffer) - 13] = 0x12;
    Buffer[sizeof(Buffer) - 4] = 0x13;
  }
  for (ZenRunMode Mode : {
           ZenModeInterp,
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
           ZenModeSinglepass,
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
           ZenModeMultipass,
#endif
       }) {
    SCOPED_TRACE(Mode);
    auto Config = RuntimeConfig;
    Config.Mode = Mode;
    auto Runtime = ZenCreateRuntime(&Config);
    ASSERT_NE(Runtime, nullptr);
    ZenType Param = ZenTypeI32;
    ZenType Types[] = {ZenTypeI32, ZenTypeI64, ZenTypeF64};
    ZenHostFuncDesc Func = {"triple", 1, &Param, 3, Types, (void *)hostTriple};
    auto Desc = ZenCreateHostModuleDesc(Runtime, "env", &Func, 1);
    auto Host = ZenLoadHostModule(Runtime, Desc);
    ASSERT_NE(Host, nullptr);
    char Error[256] = {};
    // Last result differs; the first two match the inline type slots.
    std::vector<uint8_t> Invalid(Buffer, Buffer + sizeof(Buffer));
    ASSERT_EQ(Invalid[17], 0x7c);
    Invalid[17] = 0x7d;
    EXPECT_EQ(ZenLoadModuleFromBuffer(Runtime, "mismatch", Invalid.data(),
                                      Invalid.size(), Error, sizeof(Error)),
              nullptr);
    EXPECT_NE(std::string(Error).find("incompatible import type"),
              std::string::npos);
    auto Module = ZenLoadModuleFromBuffer(Runtime, "multi", Buffer,
                                          sizeof(Buffer), Error, sizeof(Error));
    ASSERT_NE(Module, nullptr) << Error;
    auto Isolation = ZenCreateIsolation(Runtime);
    auto Instance = ZenCreateInstance(Isolation, Module, Error, sizeof(Error));
    ASSERT_NE(Instance, nullptr) << Error;
    const char *Args[] = {"42"};
    ZenValue Out[3] = {};
    uint32_t Count = 0;
    EXPECT_EQ(ZenGetWasmResultCount(Instance, "host"), 3u);
    EXPECT_FALSE(
        ZenCallWasmFuncByName(Runtime, Instance, "host", Args, 1, Out, &Count));
    EXPECT_EQ(Count, 3u);
    EXPECT_EQ(Out[0].Value.I32, 0);
    for (auto Name : {"host", "direct", "indirect"}) {
      SCOPED_TRACE(Name);
      ASSERT_TRUE(ZenCallWasmFuncByNameWithCapacity(Runtime, Instance, Name,
                                                    Args, 1, Out, 3, &Count));
      ASSERT_EQ(Count, 3u);
      EXPECT_EQ(Out[0].Type, ZenTypeI32);
      EXPECT_EQ(Out[0].Value.I32, 42);
      EXPECT_EQ(Out[1].Type, ZenTypeI64);
      EXPECT_EQ(Out[1].Value.I64, 8589934593LL);
      EXPECT_EQ(Out[2].Type, ZenTypeF64);
      EXPECT_EQ(Out[2].Value.F64, 2.25);
    }
    ZenValue Arg{};
    Arg.Type = ZenTypeI32;
    Arg.Value.I32 = 57;
    ASSERT_TRUE(ZenCallWasmFuncByIdxWithCapacity(Runtime, Instance, 1, &Arg, 1,
                                                 Out, 3, &Count));
    EXPECT_EQ(Count, 3u);
    EXPECT_EQ(Out[0].Value.I32, 57);
    EXPECT_TRUE(ZenDeleteInstance(Isolation, Instance));
    EXPECT_TRUE(ZenDeleteIsolation(Runtime, Isolation));
    EXPECT_TRUE(ZenDeleteModule(Runtime, Module));
    EXPECT_TRUE(ZenDeleteHostModule(Runtime, Host));
    ZenDeleteHostModuleDesc(Runtime, Desc);
    ZenDeleteRuntime(Runtime);
  }
}
TEST(C_API, MultiValue) { checkMultiValue(false); }

TEST(C_API, MultiValueTailCalls) { checkMultiValue(true); }

#endif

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

TEST(C_API, ExportLookupAcrossIndexThreshold) {
  ZenRuntimeRef Runtime = ZenCreateRuntime(&RuntimeConfig);
  ASSERT_NE(Runtime, nullptr);
  for (uint8_t Count : {63, 64, 65}) {
    SCOPED_TRACE(static_cast<unsigned>(Count));
    // Two empty functions with alternating aliases and one memory export.
    const unsigned Size = 1 + 4 * Count;
    std::vector<uint8_t> Wasm{0, 'a', 's', 'm', 1, 0, 0, 0, 1, 4, 1, 0x60, 0,
                              0, 3,   3,   2,   0, 0, 5, 3, 1, 0, 1, 7};
    Wasm.push_back(static_cast<uint8_t>(Size | 0x80));
    Wasm.push_back(static_cast<uint8_t>(Size >> 7));
    Wasm.push_back(Count);
    for (uint8_t I = 0; I < Count - 1; ++I) {
      Wasm.insert(Wasm.end(), {1, static_cast<uint8_t>('!' + I), 0,
                               static_cast<uint8_t>(I % 2)});
    }
    size_t Last = Wasm.size();
    Wasm.insert(Wasm.end(), {1, 'z', 2, 0, 10, 7, 2, 2, 0, 11, 2, 0, 11});
    char Error[256] = {};
    auto Load = [&] {
      return ZenLoadModuleFromBuffer(Runtime, "exports", Wasm.data(),
                                     Wasm.size(), Error, sizeof(Error));
    };
    ZenModuleRef Module = Load();
    ASSERT_NE(Module, nullptr) << Error;
    uint32_t Index = 0;
    for (uint8_t I = 0; I < Count - 1; ++I) {
      char Name[] = {static_cast<char>('!' + I), 0};
      ASSERT_TRUE(ZenGetExportFunc(Module, Name, &Index));
      EXPECT_EQ(Index, I % 2u);
    }
    Index = UINT32_MAX;
    EXPECT_FALSE(ZenGetExportFunc(Module, "z", &Index));
    EXPECT_FALSE(ZenGetExportFunc(Module, "missing", &Index));
    EXPECT_EQ(Index, UINT32_MAX);
    ASSERT_TRUE(ZenDeleteModule(Runtime, Module));

    // Duplicate names across kinds must win over an invalid memory index.
    Wasm[Last + 1] = '!';
    Wasm[Last + 3] = 1;
    EXPECT_EQ(Load(), nullptr);
#ifdef ZEN_ENABLE_DWASM
    EXPECT_STREQ(Error,
                 "error_code: 10097\nerror_msg: WasmModuleFormatInvalid");
#else
    EXPECT_NE(std::string(Error).find("duplicate export name"),
              std::string::npos)
        << Error;
#endif
  }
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
#if defined(ZEN_BUILD_TARGET_X86_64) && !defined(ZEN_ENABLE_DWASM)
      // Put the first patch beyond 16 MiB of native code. Each group is
      // i64.const 10, i64.const 3, i64.rem_u, drop. dWasm limits body size.
      if (I == 1) {
        constexpr uint8_t Group[] = {0x42, 10, 0x42, 3, 0x82, 0x1a};
        Body.reserve(500000 * sizeof(Group) + 16);
        for (unsigned J = 0; J < 500000; ++J) {
          Body.insert(Body.end(), Group, Group + sizeof(Group));
        }
      }
#endif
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
