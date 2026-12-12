// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/runtime.h"
#include "tests/test_utils.h"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <gtest/gtest.h>

namespace {
thread_local void *FailProtectionAt = nullptr;
}

extern "C" int __real_mprotect(void *Addr, size_t Len, int Prot);

extern "C" int __wrap_mprotect(void *Addr, size_t Len, int Prot) {
  if (FailProtectionAt && Addr == FailProtectionAt) {
    errno = ENOMEM;
    return -1;
  }
  return __real_mprotect(Addr, Len, Prot);
}

TEST(DWasmMemory, HostProtectionFailureCannotBecomeAGuestGrowResult) {
  zen::runtime::RuntimeConfig Config;
  Config.Mode = zen::common::RunMode::InterpMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = zen::runtime::Runtime::newRuntime(Config);
  ASSERT_TRUE(RT);
  const auto Path = zen::test::findExecutableDir() +
                    "/wast/dwasm/zero_page_bounds/zero_page_bounds.0.wasm";
  auto Mod = RT->loadModule(Path);
  ASSERT_TRUE(Mod);
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Inst = Iso->createInstance(**Mod);
  ASSERT_TRUE(Inst);
  auto &Mem = (**Inst).getDefaultMemoryInst();
  ASSERT_EQ(Mem.CurPages, 0u);
  ASSERT_NE(Mem.MemBase, nullptr);

  EXPECT_EXIT(
      {
        FailProtectionAt = Mem.MemBase;
        (**Inst).growLinearMemory(0, 1);
        std::_Exit(EXIT_SUCCESS);
      },
      ::testing::KilledBySignal(SIGABRT), "");
  EXPECT_TRUE((**Inst).growLinearMemory(0, 1));
  EXPECT_EQ(Mem.CurPages, 1u);
}
