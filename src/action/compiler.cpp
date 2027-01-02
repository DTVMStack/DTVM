// Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/compiler.h"
#include "common/enums.h"
#include "runtime/code_cache.h"

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
#include "singlepass/singlepass.h"
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
#include "compiler/compiler.h"
#ifdef ZEN_ENABLE_EVM
#include "compiler/evm_compiler.h"
#endif // ZEN_ENABLE_EVM
#endif

namespace zen::action {

void performJITCompile(runtime::Module &Mod) {
  const auto &Config = Mod.getRuntime()->getConfig();
  if (Config.Mode == common::RunMode::InterpMode ||
      (Config.Mode == common::RunMode::MultipassMode &&
       Mod.usesReferenceTypes())) {
    return;
  }

#ifdef ZEN_ENABLE_JIT
  auto &Cache = runtime::ModuleCodeCache::global();
  const bool Eligible = runtime::ModuleCodeCache::isEligible(Mod, Config);
  runtime::CodeCacheLookupKey LookupKey;
  if (Eligible) {
    LookupKey = runtime::ModuleCodeCache::buildLookupKey(Mod, Config);
    if (auto Cached = Cache.lookup(LookupKey)) {
      Mod.applyCachedJITArtifact(std::move(Cached));
      return;
    }
  }
#else
  (void)Config;
#endif

  switch (Config.Mode) {
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  case common::RunMode::SinglepassMode: {
    singlepass::JITCompiler::compile(&Mod);
    break;
  }
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  case common::RunMode::MultipassMode: {
    if (Config.EnableMultipassLazy) {
      auto *LCompiler = Mod.newLazyJITCompiler();
      LCompiler->precompile();
    } else {
      COMPILER::EagerJITCompiler ECompiler(&Mod);
      ECompiler.compile();
    }
    break;
  }
#endif
  default:
    return;
  }

#ifdef ZEN_ENABLE_JIT
  if (Eligible && Mod.canPublishToCodeCache()) {
    auto Artifact = Mod.exportCachedJITArtifact(Config.Mode);
    if (Artifact) {
      const auto *OrigPtr = Artifact.get();
      auto Stored = Cache.insert(LookupKey, std::move(Artifact));
      if (Stored && Stored.get() == OrigPtr) {
        Mod.setCachedJITArtifact(std::move(Stored));
      }
    }
  }
#endif
}

#ifdef ZEN_ENABLE_EVM
void performEVMJITCompile(runtime::EVMModule &Mod) {
  switch (Mod.getRuntime()->getConfig().Mode) {
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  case common::RunMode::MultipassMode: {
    COMPILER::EagerEVMJITCompiler ECompiler(&Mod);
    ECompiler.compile();
    break;
  }
#endif
  default:
    ZEN_LOG_ERROR("EVMJIT does not support singlepass mode");
    break;
  }
}
#endif // ZEN_ENABLE_EVM

} // namespace zen::action
