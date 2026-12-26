// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_SINGLEPASS_SINGLEPASS_H
#define ZEN_SINGLEPASS_SINGLEPASS_H

#include "runtime/instance.h"
#include "runtime/module.h"

#include <atomic>
#include <cstdint>
#include <memory>

namespace zen::singlepass {

struct OSRLoopSite {
  // This site promotes future calls only. It never builds a continuation.
  static constexpr uint32_t PromotionOnly = UINT32_MAX;
  uint32_t FuncIdx = 0;
  uint32_t LoopOrdinal = 0;
#ifdef ZEN_BUILD_TARGET_AARCH64
  std::atomic<uint64_t> Entries{0};
#endif
  alignas(8) std::atomic<int64_t> Countdown{0};
  alignas(8) std::atomic<uint8_t *> OSRCodePtr{nullptr};
  std::atomic<uint8_t> State{0}; // 0: Cold, 1: Queued, 2: Ready, 3: Disabled
};

using OSRRequestFn = uint8_t *(*)(runtime::Instance *, OSRLoopSite *);

class LazySinglepassCompiler {
public:
  explicit LazySinglepassCompiler(runtime::Module *Mod);
  ~LazySinglepassCompiler();

  void precompileStubs();
  uint8_t *compileFunctionOnRequest(uint8_t *NextStubPtr);

private:
  struct Impl;
  std::unique_ptr<Impl> State;
};

class Tier0SinglepassCompiler {
public:
  explicit Tier0SinglepassCompiler(runtime::Module *Mod,
                                   bool EnableLoopOSR = false,
                                   int64_t OSRThreshold = 2048,
                                   OSRRequestFn RequestFn = nullptr);
  ~Tier0SinglepassCompiler();

  static bool isSupported();
  uint8_t *compileFunction(uint32_t FuncIdx);
  size_t getNumOSRSites() const;

private:
  struct Impl;
  std::unique_ptr<Impl> State;
};

class JITCompiler {
  ZEN_STATIC_ASSERT(offsetof(runtime::Instance, GlobalVarData) == 0x40);
  ZEN_STATIC_ASSERT(offsetof(runtime::Instance, Memories) == 0x50);
  ZEN_STATIC_ASSERT(offsetof(runtime::MemoryInstance, MemBase) == 0x10);
  ZEN_STATIC_ASSERT(offsetof(runtime::MemoryInstance, MemSize) == 0x08);
  ZEN_STATIC_ASSERT(offsetof(runtime::Instance, JITStackSize) == 0x68);
  ZEN_STATIC_ASSERT(offsetof(runtime::Instance, JITStackBoundary) == 0x70);

public:
  static void compile(runtime::Module *Mod);
};

} // namespace zen::singlepass

#endif // ZEN_SINGLEPASS_SINGLEPASS_H
