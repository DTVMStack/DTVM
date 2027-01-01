// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_RUNTIME_CODE_CACHE_H
#define ZEN_RUNTIME_CODE_CACHE_H

#include "common/defines.h"
#include "common/enums.h"
#include "common/mem_pool.h"
#include "runtime/config.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <unordered_map>
#include <vector>

namespace zen::runtime {

class Module;

using CodeCacheDigest = std::array<uint8_t, 32>;

struct CodeCacheConfigKey {
  uint32_t FormatVersion = 1;
  uint32_t TargetArch = 0;
  uint32_t BuildFlags = 0;
  uint8_t Mode = 0;
  uint8_t UseSoftLinearMemoryCheck = 0;
  uint8_t DisableMultipassGreedyRA = 0;
  uint8_t DisableMultipassMultithread = 0;
  uint8_t EnableGreedyScalarAVX = 0;
  uint8_t DisableAutoGreedyScalarAVX = 0;
  uint8_t HasCheckedArithmeticImports = 0;
  uint8_t Reserved = 0;
  uint32_t GasFuncIdx = static_cast<uint32_t>(-1);
  uint64_t HostCPUFeatureDigest = 0;
  uint64_t TableElemsSize = 0;

  bool operator==(const CodeCacheConfigKey &Other) const;
  bool operator!=(const CodeCacheConfigKey &Other) const {
    return !(*this == Other);
  }
};

struct CodeCacheLookupKey {
  CodeCacheDigest Digest{};
  CodeCacheConfigKey ConfigKey{};
  const uint8_t *Bytecode = nullptr;
  size_t BytecodeSize = 0;
  std::vector<uintptr_t> ImportFuncPtrs;
};

struct CachedJITArtifact {
  std::shared_ptr<const common::CodeMemPool> CodePool;
  uint64_t JITCodeOffset = 0;
  size_t JITCodeSize = 0;
  // Entry point offset of each internal function relative to CodePool base.
  std::vector<uint64_t> FuncEntryOffsets;
  size_t RetainedCodeBytes = 0;
  common::RunMode Mode = common::RunMode::InterpMode;

  const uint8_t *getCodeBase() const {
#ifndef ZEN_ENABLE_SGX
    return CodePool ? CodePool->getMemStart() : nullptr;
#else
    return nullptr;
#endif
  }

  void *getJITCodePtr() const {
    const uint8_t *Base = getCodeBase();
    return Base ? const_cast<uint8_t *>(Base + JITCodeOffset) : nullptr;
  }
};

struct CodeCacheStats {
  uint64_t Hits = 0;
  uint64_t Misses = 0;
  uint64_t Evictions = 0;
  uint64_t CurrentEntries = 0;
  uint64_t CurrentCodeBytes = 0;
};

class ModuleCodeCache final {
public:
  static constexpr size_t DefaultMaxEntries = 256;
  static constexpr size_t DefaultMaxCodeBytes = 256ULL * 1024 * 1024;

  explicit ModuleCodeCache(size_t MaxEntries = DefaultMaxEntries,
                           size_t MaxCodeBytes = DefaultMaxCodeBytes);
  ModuleCodeCache(const ModuleCodeCache &) = delete;
  ModuleCodeCache &operator=(const ModuleCodeCache &) = delete;

  static ModuleCodeCache &global();

  static bool isEligible(const Module &Mod, const RuntimeConfig &Config);

  static CodeCacheConfigKey buildConfigKey(const Module &Mod,
                                           const RuntimeConfig &Config);

  static CodeCacheLookupKey buildLookupKey(const Module &Mod,
                                           const RuntimeConfig &Config);

  static CodeCacheDigest computeDigest256(const void *Data, size_t Size);

  std::shared_ptr<const CachedJITArtifact>
  lookup(const CodeCacheLookupKey &Key);

  // Inserts Artifact if an identical entry is not already present.
  // Returns the canonical cached artifact on insert or existing match, or
  // nullptr if the artifact could not be cached (e.g., exceeds MaxCodeBytes).
  std::shared_ptr<const CachedJITArtifact>
  insert(const CodeCacheLookupKey &Key,
         std::shared_ptr<const CachedJITArtifact> Artifact);

  void clear();
  void setLimits(size_t MaxEntries, size_t MaxCodeBytes);
  CodeCacheStats getStats() const;

private:
  struct CacheEntry {
    CodeCacheDigest Digest{};
    CodeCacheConfigKey ConfigKey{};
    std::vector<uint8_t> WasmBytes;
    std::vector<uintptr_t> ImportFuncPtrs;
    std::shared_ptr<const CachedJITArtifact> Artifact;
  };

  using EntryList = std::list<CacheEntry>;
  using EntryIter = EntryList::iterator;

  static uint64_t digestBucketKey(const CodeCacheDigest &Digest);
  static bool matchesEntry(const CacheEntry &Entry,
                           const CodeCacheLookupKey &Key);

  EntryIter findLocked(const CodeCacheLookupKey &Key);
  void evictIfNeededLocked(size_t IncomingBytes);
  void eraseEntryLocked(EntryIter It);

  mutable common::Mutex Mtx;
  size_t MaxEntries = DefaultMaxEntries;
  size_t MaxCodeBytes = DefaultMaxCodeBytes;
  size_t CurrentCodeBytes = 0;
  uint64_t Hits = 0;
  uint64_t Misses = 0;
  uint64_t Evictions = 0;
  EntryList Entries;
  std::unordered_multimap<uint64_t, EntryIter> Index;
};

} // namespace zen::runtime

#endif // ZEN_RUNTIME_CODE_CACHE_H
