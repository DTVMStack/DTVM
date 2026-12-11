// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/memory.h"
#include "common/enums.h"
#include "runtime/module.h"
#include "utils/logging.h"
#include "utils/others.h"
#include <cerrno>
#include <cinttypes>
#include <cstdio>

namespace zen::runtime {

using namespace zen::common;

constexpr size_t MmapMemoryFileMaxSize = 32 * 1024 * 1024; // 32MB

#ifndef ZEN_ENABLE_SGX
// Each slot gets its own private mapping of the immutable initial image.
static bool mapInitialMemorySlice(uint8_t *Addr, size_t Size, int Fd) {
  return ::mmap(Addr, Size, PROT_NONE, MAP_PRIVATE | MAP_FIXED, Fd, 0) !=
         MAP_FAILED;
}
#endif

static bool writeMemoryImageSegment(int Fd, size_t Offset, const uint8_t *Data,
                                    size_t Size) {
  if (::lseek(Fd, Offset, SEEK_SET) < 0) {
    return false;
  }
  while (Size > 0) {
    const auto Written = os_write(Fd, Data, Size);
    if (Written < 0 && errno == EINTR) {
      continue;
    }
    if (Written <= 0) {
      return false;
    }
    Data += Written;
    Size -= Written;
  }
  return true;
}

static size_t getImageSegmentOffset(const DataEntry &Seg) {
  return Seg.InitExprKind == Opcode::I32_CONST ? Seg.InitExprVal.I32
                                               : Seg.InitExprVal.I64;
}

#ifndef ZEN_ENABLE_SGX
static bool hasOrderedImageSegments(const Module &Mod) {
  if (Mod.getNumDataSegments() < 32) {
    return false;
  }
  size_t End = 0;
  for (uint32_t I = 0; I < Mod.getNumDataSegments(); ++I) {
    const auto &Seg = *Mod.getDataEntry(I);
    size_t Offset = getImageSegmentOffset(Seg);
    if (Offset < End) {
      return false;
    }
    End = Offset + Seg.Size;
  }
  return true;
}

static bool writeOrderedMemoryImage(int Fd, const Module &Mod) {
  constexpr size_t MaxGap = 64;
  std::array<uint8_t, 16 * 1024> Batch;
  size_t BatchOffset = 0;
  size_t BatchSize = 0;
  for (uint32_t I = 0; I < Mod.getNumDataSegments(); ++I) {
    const auto &Seg = *Mod.getDataEntry(I);
    if (!Seg.Size) {
      continue;
    }
    const size_t Offset = getImageSegmentOffset(Seg);
    const uint8_t *Data = Mod.getWASMBytecode() + Seg.Offset;
    size_t Gap = BatchSize ? Offset - (BatchOffset + BatchSize) : 0;
    if (BatchSize &&
        (Gap > MaxGap || BatchSize + Gap + Seg.Size > Batch.size())) {
      if (!writeMemoryImageSegment(Fd, BatchOffset, Batch.data(), BatchSize)) {
        return false;
      }
      BatchSize = 0;
    }
    if (Seg.Size >= Batch.size()) {
      if (!writeMemoryImageSegment(Fd, Offset, Data, Seg.Size)) {
        return false;
      }
      continue;
    }
    if (BatchSize == 0) {
      BatchOffset = Offset;
      Gap = 0;
    }
    std::memset(Batch.data() + BatchSize, 0, Gap);
    BatchSize += Gap;
    std::memcpy(Batch.data() + BatchSize, Data, Seg.Size);
    BatchSize += Seg.Size;
  }
  return !BatchSize ||
         writeMemoryImageSegment(Fd, BatchOffset, Batch.data(), BatchSize);
}
#endif

static bool verifyCanUseMmapBucketByModuleDataSegments(Module *Mod) {
  if (Mod->getNumInternalMemories() != 1) {
    return false;
  }
  const auto &Mem = Mod->getDefaultMemoryEntry();
  size_t InitMemorySize = size_t{Mem.InitSize} * DefaultBytesNumPerPage;
  if (InitMemorySize == 0) {
    return false;
  }
  if (InitMemorySize > MmapMemoryFileMaxSize) {
    return false;
  }
  if (WasmMemoryAllocatorMmapSize > 0 &&
      InitMemorySize >
          WasmMemoryAllocatorMmapSize / WasmMemoryAllocatorBucketDuplicates) {
    return false;
  }
  if (Mod->getNumTotalMemories() != 1 || Mem.InitSize == 0) {
    return false;
  }
  for (size_t I = 0; I < Mod->getNumDataSegments(); I++) {
    auto *Seg = Mod->getDataEntry(I);
    if (Seg->MemIdx != 0) {
      return false;
    }
    int64_t BaseOffset = 0;
    if (Seg->InitExprKind != Opcode::I32_CONST &&
        Seg->InitExprKind != Opcode::I64_CONST) {
      return false;
    }
    if (Seg->InitExprKind == Opcode::I32_CONST) {
      BaseOffset = (int64_t)Seg->InitExprVal.I32;
    } else if (Seg->InitExprKind == Opcode::I64_CONST) {
      BaseOffset = Seg->InitExprVal.I64;
    } else {
      return false;
    }
    if (BaseOffset < 0 || uint64_t(BaseOffset) > InitMemorySize ||
        Seg->Size > InitMemorySize - uint64_t(BaseOffset)) {
      return false;
    }
  }
  return true;
}

WasmMemoryAllocator::WasmMemoryAllocator(
    Module *Mod, const WasmMemoryAllocatorOptions *Options) {
  CurModule = Mod;
  CurRuntime = Mod->getRuntime();
  DefaultMemoryType = WM_MEMORY_DATA_TYPE_MALLOC;
  if (Options->UseMmap) {
#ifdef ZEN_ENABLE_CPU_EXCEPTION
    UseMmap = true;
#endif // ZEN_ENABLE_CPU_EXCEPTION
    bool UseMmapBucket = UseMmap;
    // if wasm module data segments has init-expr which not use i32/i64,
    // then not use mmap
    UseMmapBucket =
        UseMmapBucket && verifyCanUseMmapBucketByModuleDataSegments(Mod);
    UseMmapBucket = UseMmapBucket && utils::checkSupportRamDisk();
  try_use_mmap_init:
    if (UseMmapBucket) {
      utils::Statistics &Stats = Mod->getRuntime()->getStatistics();
      auto Timer = Stats.startRecord(utils::StatisticPhase::MemoryBucketMap);
#ifdef ZEN_ENABLE_SGX
      char Path[80] = {};
      static common::Mutex PathMutex;
      static uint64_t PathIdBegin = 0;
      {
        common::LockGuard<common::Mutex> Lock(PathMutex);
        if (PathIdBegin == 0) {
          PathIdBegin = static_cast<uint64_t>((intptr_t)Mod);
        } else {
          ++PathIdBegin;
        }
        std::snprintf(Path, sizeof(Path),
                      "/dev/shm/zetaengine_init_memory_%" PRIu64 "_%d.memory",
                      PathIdBegin, Options->MemoryIndex);
      }
      int MmapFileFd = ::open(Path, O_RDWR | O_CREAT | O_EXCL, 0600);
#else
#ifdef ZEN_BUILD_PLATFORM_DARWIN
      char Path[] = "/Volumes/RAMDisk/zetaengine_init_memory_XXXXXX";
#else
      char Path[] = "/dev/shm/zetaengine_init_memory_XXXXXX";
#endif
      int MmapFileFd = ::mkstemp(Path);
#endif
      if (MmapFileFd < 0) {
        ZEN_LOG_WARN("failed to create mmap memory file due to '%s'", Path,
                     std::strerror(errno));
        UseMmapBucket = false;
        Stats.revertRecord(Timer);
        goto try_use_mmap_init;
      }
      // Remove the directory entry while keeping the fd open. On POSIX,
      // remove() on a regular file is equivalent to unlink(): it deletes the
      // name from the filesystem but the file data remains accessible through
      // any open fd or mmap. The kernel reclaims the storage automatically
      // when the last fd/mmap reference is closed — even on abnormal exit
      // (SIGKILL, crash). This prevents /dev/shm file accumulation.
      if (::remove(Path) != 0) {
        ZEN_LOG_WARN("failed to early-unlink mmap file %s due to '%s', "
                     "disabling mmap-bucket for this module",
                     Path, std::strerror(errno));
        ::close(MmapFileFd);
        MmapFileFd = -1;
        UseMmapBucket = false;
        Stats.revertRecord(Timer);
        goto try_use_mmap_init;
      }
      const size_t BucketFileSize =
          MmapMemoryFileMaxSize * WasmMemoryAllocatorBucketDuplicates;
#ifdef ZEN_ENABLE_SGX
      const size_t InitFileSize = BucketFileSize;
      constexpr size_t ImageCopies = WasmMemoryAllocatorBucketDuplicates;
#else
      const size_t InitFileSize =
          size_t{Mod->getDefaultMemoryEntry().InitSize} *
          DefaultBytesNumPerPage;
      constexpr size_t ImageCopies = 1;
#endif
      bool ImageReady = ::ftruncate(MmapFileFd, InitFileSize) == 0;
#ifndef ZEN_ENABLE_SGX
      if (ImageReady && hasOrderedImageSegments(*Mod)) {
        ImageReady = writeOrderedMemoryImage(MmapFileFd, *Mod);
      } else
#endif
      {
        for (size_t I = 0; ImageReady && I < Mod->getNumDataSegments(); ++I) {
          const auto *Seg = Mod->getDataEntry(I);
          const size_t Offset = getImageSegmentOffset(*Seg);
          // Write segments in declaration order to preserve overlaps.
          for (size_t Copy = 0; Copy < ImageCopies; ++Copy) {
            if (!writeMemoryImageSegment(
                    MmapFileFd, Copy * MmapMemoryFileMaxSize + Offset,
                    Mod->getWASMBytecode() + Seg->Offset, Seg->Size)) {
              ImageReady = false;
              break;
            }
          }
        }
      }
      if (!ImageReady) {
        ZEN_LOG_WARN("failed to initialize mmap memory file due to '%s'",
                     std::strerror(errno));
        ::close(MmapFileFd);
        UseMmapBucket = false;
        Stats.revertRecord(Timer);
        goto try_use_mmap_init;
      }

      DefaultMemoryType = WM_MEMORY_DATA_TYPE_BUCKET_MMAP;
      MmapMemoryBucketGrowMaxSize = MmapMemoryFileMaxSize;
      MmapMemoryInitFileSize = InitFileSize;
      MmapMemoryInitFd = MmapFileFd;
      MmapBucketSize = BucketFileSize;
      MemoryAddrToMmapAddr = new std::unordered_map<uint8_t *, uint8_t *>();
      Stats.stopRecord(Timer);
    } else {
      // when cpu-trap enabled, jit will not generate soft-memory check
      // so at least use single mmap mode to mprotect the memory
      DefaultMemoryType = WasmMemoryDataType::WM_MEMORY_DATA_TYPE_SINGLE_MMAP;
      MmapMemoryBucketGrowMaxSize = WasmMemoryAllocatorMmapSize;
    }
  }
}
WasmMemoryAllocator::~WasmMemoryAllocator() {
  if (UseMmap) {
    for (const auto &Bucket : ActiveBuckets) {
      if (0 != ::munmap(Bucket.first, Bucket.second->MmapSize)) {
        ZEN_ABORT();
      }
    }
    if (MmapMemoryInitFd >= 0) {
      ::close(MmapMemoryInitFd);
    }
    delete MemoryAddrToMmapAddr;
  }
}
bool WasmMemoryAllocator::checkWasmMemoryCanUseMmap() {
  bool CanUseMmap = false;
  if (UseMmap) {
    if (DefaultMemoryType == WM_MEMORY_DATA_TYPE_BUCKET_MMAP &&
        MmapMemoryInitFd >= 0) {
      CanUseMmap = true;
    }
  }
  return CanUseMmap;
}
WasmMemoryBucketSlice WasmMemoryAllocator::getOrCreateMmapSpace(
    const uint8_t
        *BucketAllocSand, // sand to alloc bucket. eg. Module*Instance*
    size_t InitLinearMemorySize) {
  if (UseMmap) {
    common::LockGuard<common::Mutex> _(BucketLock);

    if (!BucketInstanceForAllocate) {
      ZEN_ASSERT(sizeof(size_t) > 4);

#ifdef ZEN_ENABLE_SGX
      const size_t MmapSize = WasmMemoryAllocatorMmapSize;
      constexpr int Flags = MAP_FILE | MAP_PRIVATE;
      const int Fd = MmapMemoryInitFd;
#else
      // The guard must extend a full Wasm address range past the last slot.
      const size_t MmapSize = WasmMemoryAllocatorMmapSize + MmapBucketSize -
                              MmapMemoryBucketGrowMaxSize;
      constexpr int Flags = MAP_ANONYMOUS | MAP_PRIVATE;
      constexpr int Fd = -1;
#endif
      auto BucketMemAddr =
          (uint8_t *)::mmap(nullptr, MmapSize, PROT_NONE, Flags, Fd, 0);
      if (!BucketMemAddr || (BucketMemAddr == (uint8_t *)-1)) {
        return {};
      }
#ifndef ZEN_ENABLE_SGX
      if (!mapInitialMemorySlice(BucketMemAddr, MmapMemoryInitFileSize,
                                 MmapMemoryInitFd)) {
        if (::munmap(BucketMemAddr, MmapSize) != 0) {
          ZEN_ABORT();
        }
        return {};
      }
#endif
      const auto [Bucket, Inserted] = ActiveBuckets.emplace(
          BucketMemAddr, std::make_shared<MmapBucketInstance>(
                             BucketMemAddr, MmapBucketSize,
                             MmapMemoryBucketGrowMaxSize, MmapSize));
      ZEN_ASSERT(Inserted);
      MemoryAddrToMmapAddr->emplace(BucketMemAddr, BucketMemAddr);
      auto *NewBucketInstance = Bucket->second.get();
      BucketInstanceForAllocate = NewBucketInstance;

      NewBucketInstance->ItemsUsedSizes[0] = InitLinearMemorySize;
      NewBucketInstance->NextOffset += NewBucketInstance->BucketItemSize;

      return WasmMemoryBucketSlice{
          .Address = BucketMemAddr,
          .BucketBegin = BucketMemAddr,
          .BucketSize = NewBucketInstance->Size,
      };
    }
    // use the last bucket instance to allocate.
    // when the last bucket instance used out, then set
    // BucketInstanceForAllocate to nullptr
    auto Result = WasmMemoryBucketSlice{
        .Address = BucketInstanceForAllocate->MmapAddr +
                   BucketInstanceForAllocate->NextOffset,
        .BucketBegin = BucketInstanceForAllocate->MmapAddr,
        .BucketSize = BucketInstanceForAllocate->Size,
    };
#ifndef ZEN_ENABLE_SGX
    if (!mapInitialMemorySlice(Result.Address, MmapMemoryInitFileSize,
                               MmapMemoryInitFd)) {
      return {};
    }
#endif
    const size_t Slot = BucketInstanceForAllocate->NextOffset /
                        BucketInstanceForAllocate->BucketItemSize;
    BucketInstanceForAllocate->ItemsUsedSizes[Slot] = InitLinearMemorySize;
    BucketInstanceForAllocate->NextOffset +=
        BucketInstanceForAllocate->BucketItemSize;
    if (BucketInstanceForAllocate->NextOffset >=
        BucketInstanceForAllocate->Size) {
      BucketInstanceForAllocate = nullptr;
    }
    MemoryAddrToMmapAddr->insert(
        std::make_pair(Result.Address, Result.BucketBegin));

    return Result;
  } else {
    ZEN_ASSERT(false);
    return WasmMemoryBucketSlice{
        .Address = nullptr,
    };
  }
}

void WasmMemoryAllocator::mprotectReadWriteWasmMemoryData(
    const WasmMemoryData &Data, bool ProtectSiblings, ProtectionMode Mode) {
  const bool IsBucket = Data.Type == WM_MEMORY_DATA_TYPE_BUCKET_MMAP;
  if (!Data.MemoryData ||
      (!IsBucket && Data.Type != WM_MEMORY_DATA_TYPE_SINGLE_MMAP)) {
    return;
  }

  MmapBucketInstance *Bucket = nullptr;
  size_t Slot = 0;
  if (IsBucket && MemoryAddrToMmapAddr) {
    const auto It = MemoryAddrToMmapAddr->find(Data.MemoryData);
    if (It != MemoryAddrToMmapAddr->end()) {
      auto *Base = It->second;
      Bucket = ActiveBuckets.at(Base).get();
      Slot = (Data.MemoryData - Base) / Bucket->BucketItemSize;
    }
  }
  if (Bucket) {
    if (ProtectSiblings) {
      for (size_t I = 0; I < Bucket->ItemsUsedSizes.size(); ++I) {
        if (I == Slot || !Bucket->ItemsUsedSizes[I]) {
          continue;
        }
        auto *Address = Bucket->MmapAddr + I * Bucket->BucketItemSize;
        if (::mprotect(Address, Bucket->ItemsUsedSizes[I], PROT_NONE) != 0) {
          ZEN_ABORT();
        }
        Bucket->WritableSlots.reset(I);
      }
    }
    if (Mode == ProtectionMode::IfNeeded && Bucket->WritableSlots.test(Slot)) {
      return;
    }
  } else {
    ZEN_ASSERT(!IsBucket || !ProtectSiblings);
  }

  if (::mprotect(Data.MemoryData, Data.MemorySize, PROT_READ | PROT_WRITE) !=
      0) {
    ZEN_ABORT();
  }
  if (Bucket) {
    Bucket->WritableSlots.set(Slot);
  }
}

// allocate linear memory space when not use mmap-bucket
WasmMemoryData WasmMemoryAllocator::allocateNonBucketMemory(size_t MemorySize) {
  if (UseMmap) {
    // when wasm memory overflow check by cpu,
    // then all linear memories should allocated by mmap
    size_t MmapSize = WasmMemoryAllocatorMmapSize;
    ZEN_ASSERT(sizeof(size_t) > 4);

    auto *MemoryData =
        (uint8_t *)::mmap(nullptr, MmapSize, PROT_NONE,
                          MAP_ANONYMOUS | MAP_FILE | MAP_PRIVATE, -1, 0);
    if (!MemoryData || (MemoryData == (uint8_t *)-1)) {
      ZEN_ABORT();
    }

    WasmMemoryData Result = {
        .Type = WM_MEMORY_DATA_TYPE_SINGLE_MMAP,
        .MemoryData = MemoryData,
        .MemorySize = MemorySize,
        .NeedMprotect = true,
    };
    mprotectReadWriteWasmMemoryData(Result, false);
    return Result;
  } else {
    auto *MemoryData = (uint8_t *)CurRuntime->allocateZeros(MemorySize);
    ZEN_ASSERT(MemoryData);
    return WasmMemoryData{
        .Type = WM_MEMORY_DATA_TYPE_MALLOC,
        .MemoryData = MemoryData,
        .MemorySize = MemorySize,
        .NeedMprotect = false,
    };
  }
}

// allocate linear memory space when not use mmap-bucket
WasmMemoryData WasmMemoryAllocator::reallocateNonBucketMemoryAndFillZerosToNew(
    const WasmMemoryData &OldMemoryData, size_t NewMemorySize) {
  if (UseMmap) {
    // when wasm memory overflow check by cpu,
    // then all linear memories should allocated by mmap
    size_t MmapSize = WasmMemoryAllocatorMmapSize;
    ZEN_ASSERT(sizeof(size_t) > 4);
    auto *NewMemoryData =
        (uint8_t *)::mmap(nullptr, MmapSize, PROT_NONE,
                          MAP_ANONYMOUS | MAP_FILE | MAP_PRIVATE, -1, 0);
    if (!NewMemoryData || (NewMemoryData == (uint8_t *)-1)) {
      ZEN_ABORT();
    }

    WasmMemoryData Result = {
        .Type = WM_MEMORY_DATA_TYPE_SINGLE_MMAP,
        .MemoryData = NewMemoryData,
        .MemorySize = NewMemorySize,
        .NeedMprotect = true,
    };
    WasmMemoryAllocator::mprotectReadWriteWasmMemoryData(Result, false);

    if (OldMemoryData.MemoryData) {
      ZEN_ASSERT(NewMemorySize >= OldMemoryData.MemorySize);
      std::memcpy(NewMemoryData, OldMemoryData.MemoryData,
                  OldMemoryData.MemorySize);
      internalFreeWasmMemory(OldMemoryData);
    }
    return Result;
  }
  uint8_t *NewMemoryAddr = nullptr;
  if (!OldMemoryData.MemoryData) {
    NewMemoryAddr = (uint8_t *)CurRuntime->allocateZeros(NewMemorySize);
  } else if (!(NewMemoryAddr = (uint8_t *)CurRuntime->reallocate(
                   OldMemoryData.MemoryData, OldMemoryData.MemorySize,
                   NewMemorySize))) {
    NewMemoryAddr = (uint8_t *)CurRuntime->allocateZeros(NewMemorySize);
    ZEN_ASSERT(NewMemoryAddr);
    if (OldMemoryData.MemoryData) {
      std::memcpy(NewMemoryAddr, OldMemoryData.MemoryData,
                  OldMemoryData.MemorySize);
      internalFreeWasmMemory(OldMemoryData);
    }
  }
  ZEN_ASSERT(NewMemoryAddr);
  if (OldMemoryData.MemoryData) {
    std::memset(NewMemoryAddr + OldMemoryData.MemorySize, 0x0,
                NewMemorySize - OldMemoryData.MemorySize);
  }
  return WasmMemoryData{
      .Type = WM_MEMORY_DATA_TYPE_MALLOC,
      .MemoryData = NewMemoryAddr,
      .MemorySize = NewMemorySize,
      .NeedMprotect = false,
  };
}

WasmMemoryData WasmMemoryAllocator::allocInitWasmMemory(
    uint8_t *BucketAllocSand, size_t MemorySize, bool ThisInstanceUseMmap,
    /* out */ bool *FilledInitData,
    /* out */ char *ErrorBuf, uint32_t ErrorBufSize) {
  if (MemorySize == 0) {
    return WasmMemoryData{
        .Type = WasmMemoryDataType::WM_MEMORY_DATA_TYPE_NO_DATA,
        .MemoryData = nullptr,
        .MemorySize = 0,
        .NeedMprotect = false,
    };
  }
  const auto MmapSlice = ThisInstanceUseMmap && checkWasmMemoryCanUseMmap()
                             ? getOrCreateMmapSpace(BucketAllocSand, MemorySize)
                             : WasmMemoryBucketSlice{};
  WasmMemoryData Result;

  if (MmapSlice.Address) {
    if (FilledInitData)
      *FilledInitData = true;
    Result.Type = WM_MEMORY_DATA_TYPE_BUCKET_MMAP;
    Result.MemoryData = MmapSlice.Address;
    Result.MemorySize = MemorySize;
    Result.NeedMprotect = true;
    mprotectReadWriteWasmMemoryData(Result, true, ProtectionMode::IfNeeded);
    return Result;
  }
  Result = allocateNonBucketMemory(MemorySize);
  if (FilledInitData)
    *FilledInitData = false;
  return Result;
}

void WasmMemoryAllocator::internalFreeWasmMemory(const WasmMemoryData &Data) {
  if (Data.Type == WM_MEMORY_DATA_TYPE_SINGLE_MMAP) {
    if (0 != ::munmap(Data.MemoryData, WasmMemoryAllocatorMmapSize)) {
      ZEN_ABORT();
    }
  } else if (Data.Type == WM_MEMORY_DATA_TYPE_MALLOC) {
    CurRuntime->deallocate(Data.MemoryData);
  } else if (Data.Type == WM_MEMORY_DATA_TYPE_BUCKET_MMAP) {
    common::LockGuard<common::Mutex> _(BucketLock);
    auto MmapBucketIt = MemoryAddrToMmapAddr->find(Data.MemoryData);
    ZEN_ASSERT(MmapBucketIt != MemoryAddrToMmapAddr->end());
    auto *MmapBucket = MmapBucketIt->second;
    auto *Bucket = ActiveBuckets.at(MmapBucket).get();
    const size_t Slot = (Data.MemoryData - MmapBucket) / Bucket->BucketItemSize;
    if (::mprotect(Data.MemoryData, Data.MemorySize, PROT_NONE) != 0) {
      ZEN_ABORT();
    }
    Bucket->ItemsUsedSizes[Slot] = 0;
    Bucket->WritableSlots.reset(Slot);
    if (++Bucket->ReleasedSlots == WasmMemoryAllocatorBucketDuplicates) {
      if (0 != ::munmap(MmapBucket, Bucket->MmapSize)) {
        ZEN_ABORT();
      }
      ActiveBuckets.erase(MmapBucket);
    }
    MemoryAddrToMmapAddr->erase(Data.MemoryData);
  } else {
    CurRuntime->deallocate(Data.MemoryData);
  }
}

WasmMemoryData
WasmMemoryAllocator::enlargeWasmMemory(const WasmMemoryData &OldMemoryData,
                                       size_t NewMemorySize) {
  bool NeedFreeOldMmap = false;
  if (UseMmap) {
    const bool IsBucket = OldMemoryData.Type == WM_MEMORY_DATA_TYPE_BUCKET_MMAP;
    const bool IsSingle = OldMemoryData.Type == WM_MEMORY_DATA_TYPE_SINGLE_MMAP;
    // A mapping moved out of its bucket already owns the full reservation.
    if ((IsBucket && NewMemorySize <= MmapMemoryBucketGrowMaxSize) ||
        (IsSingle && NewMemorySize <= WasmMemoryAllocatorMmapSize)) {
      // the mmap item space has enough space to grow
      const auto &NewMemoryData = WasmMemoryData{
          .Type = OldMemoryData.Type,
          .MemoryData = OldMemoryData.MemoryData,
          .MemorySize = NewMemorySize,
          .NeedMprotect = false,
      };
      if (IsBucket) {
        auto *BucketMemAddr = (*MemoryAddrToMmapAddr)[OldMemoryData.MemoryData];
        auto *BucketInstance = ActiveBuckets[BucketMemAddr].get();
        auto IndexInBucket = (OldMemoryData.MemoryData - BucketMemAddr) /
                             BucketInstance->BucketItemSize;
        BucketInstance->ItemsUsedSizes[IndexInBucket] = NewMemorySize;
      }

      mprotectReadWriteWasmMemoryData(NewMemoryData, false);
      return NewMemoryData;
    }

    NeedFreeOldMmap = IsBucket || IsSingle;
  }
  auto *OldMemoryAddr = OldMemoryData.MemoryData;
  auto OldMemorySize = OldMemoryData.MemorySize;
  WasmMemoryData NewMemoryData;
  if (NeedFreeOldMmap) {
    NewMemoryData = allocateNonBucketMemory(NewMemorySize);
    ZEN_ASSERT(NewMemoryData.MemoryData != nullptr);
    if (OldMemoryAddr) {
      std::memcpy(NewMemoryData.MemoryData, OldMemoryData.MemoryData,
                  OldMemorySize);
      internalFreeWasmMemory(OldMemoryData);
    }
  } else {
    NewMemoryData = reallocateNonBucketMemoryAndFillZerosToNew(OldMemoryData,
                                                               NewMemorySize);
  }
  return NewMemoryData;
}
void WasmMemoryAllocator::freeWasmMemory(const WasmMemoryData &WasmMemoryData) {
  internalFreeWasmMemory(WasmMemoryData);
}

} // namespace zen::runtime
