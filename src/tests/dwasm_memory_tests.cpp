// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/errors.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/runtime.h"
#include "tests/test_utils.h"

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <gtest/gtest.h>
#include <vector>

namespace {
thread_local void *FailProtectionAt = nullptr;

std::vector<uint8_t> buildMemorySectionModule(const std::vector<uint8_t> &Sec) {
  std::vector<uint8_t> Mod = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};
  Mod.push_back(0x05); // memory section
  Mod.push_back(static_cast<uint8_t>(Sec.size()));
  Mod.insert(Mod.end(), Sec.begin(), Sec.end());
  return Mod;
}
} // namespace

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

TEST(DWasmMemory, TooManyMemoriesAndOversizedInitMemoryDoNotAssertCrash) {
  zen::runtime::RuntimeConfig Config;
  Config.Mode = zen::common::RunMode::InterpMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Config.DisableWASI = true;
#endif
  auto RT = zen::runtime::Runtime::newRuntime(Config);
  ASSERT_TRUE(RT);

  // Two internal memories: must return mapped TooManyMemories
  // (DWasmModuleElementTooLarge under ZEN_ENABLE_DWASM=ON) with no assert.
  const auto TwoMemMod =
      buildMemorySectionModule({0x02, 0x00, 0x00, 0x00, 0x00});
  auto TwoMemRet =
      RT->loadModule("two_memories", TwoMemMod.data(), TwoMemMod.size());
  ASSERT_FALSE(TwoMemRet);
  EXPECT_EQ(
      TwoMemRet.getError().getCode(),
      zen::common::getError(zen::common::ErrorCode::TooManyMemories).getCode());

  // 257 initial pages (> default dWasm limit 256): instantiation must reject
  // cleanly with mapped MemorySizeTooLarge (DWasmModuleTooLargeInitMemoryPages)
  // without tripping ZEN_ASSERT(!Err.isDWasm()).
  const auto BigMemMod = buildMemorySectionModule({0x01, 0x00, 0x81, 0x02});
  auto BigMemRet =
      RT->loadModule("big_memory", BigMemMod.data(), BigMemMod.size());
  ASSERT_TRUE(BigMemRet);
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(**BigMemRet);
  ASSERT_FALSE(InstRet);
  EXPECT_EQ(InstRet.getError().getCode(),
            zen::common::getError(zen::common::ErrorCode::MemorySizeTooLarge)
                .getCode());
}
