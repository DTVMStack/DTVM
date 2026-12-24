// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/memory.h"
#include "common/enums.h"
#include "runtime/module.h"
#include "utils/logging.h"
#include "utils/others.h"
#include <array>
#include <cerrno>
#include <cstdio>

namespace zen::runtime {

using namespace zen::common;

constexpr size_t MmapMemoryFileMaxSize = 32 * 1024 * 1024; // 32MB

#ifndef ZEN_ENABLE_SGX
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

static bool hasOrderedImageSegments(const Module &Mod) {
  if (Mod.getNumDataSegments() < 32) {
    return false;
  }
  size_t End = 0;
  for (uint32_t I = 0; I < Mod.getNumDataSegments(); ++I) {
    const auto &Seg = *Mod.getDataEntry(I);
    if (Seg.IsPassive) {
      continue;
    }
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
    if (Seg.IsPassive || !Seg.Size) {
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
static bool hasUsableInitialImage(const Module &Mod, size_t InitMemorySize) {
  if (InitMemorySize == 0 || InitMemorySize > MmapMemoryFileMaxSize) {
    return false;
  }
  bool HasData = false;
  for (size_t I = 0; I < Mod.getNumDataSegments(); I++) {
    const auto *Seg = Mod.getDataEntry(I);
    if (Seg->IsPassive) {
      continue;
    }
    if (Seg->MemIdx != 0) {
      return false;
    }
    int64_t BaseOffset = 0;
    // Skip the shared mmap image when any active segment offset requires
    // instantiation-time evaluation (GET_GLOBAL or InitExprKindExtendedConst).
    // Pure constant extended-const sequences fold to I32_CONST/I64_CONST.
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
    HasData |= Seg->Size != 0;
  }
  return HasData;
}

#endif

WasmMemoryAllocator::WasmMemoryAllocator(Module *Mod, bool UseMmap)
    : CurRuntime(Mod->getRuntime()), UseMmap(UseMmap) {
#ifndef ZEN_ENABLE_SGX
  if (!UseMmap || Mod->getNumInternalMemories() != 1 ||
      Mod->getNumTotalMemories() != 1) {
    return;
  }
  const size_t Size =
      size_t{Mod->getDefaultMemoryEntry().InitSize} * DefaultBytesNumPerPage;
  if (!hasUsableInitialImage(*Mod, Size) || !utils::checkSupportRamDisk()) {
    return;
  }
  auto &Stats = CurRuntime->getStatistics();
  auto Timer = Stats.startRecord(utils::StatisticPhase::MemoryBucketMap);
#ifdef ZEN_BUILD_PLATFORM_DARWIN
  char Path[] = "/Volumes/RAMDisk/zetaengine_init_memory_XXXXXX";
  const int Fd = ::mkstemp(Path);
#else
  char Path[] = "/dev/shm/zetaengine_init_memory_XXXXXX";
  const int Fd = ::mkostemp(Path, O_CLOEXEC);
#endif
  if (Fd < 0) {
    ZEN_LOG_WARN("failed to create Wasm memory image: %s",
                 std::strerror(errno));
    Stats.revertRecord(Timer);
    return;
  }
  if (::remove(Path) != 0) {
    ZEN_LOG_WARN("failed to unlink Wasm memory image: %s",
                 std::strerror(errno));
    ::close(Fd);
    Stats.revertRecord(Timer);
    return;
  }

  bool Ready = ::ftruncate(Fd, Size) == 0;
  if (Ready && hasOrderedImageSegments(*Mod)) {
    Ready = writeOrderedMemoryImage(Fd, *Mod);
  } else {
    for (uint32_t I = 0; Ready && I < Mod->getNumDataSegments(); ++I) {
      const auto &Seg = *Mod->getDataEntry(I);
      if (Seg.IsPassive) {
        continue;
      }
      Ready = writeMemoryImageSegment(Fd, getImageSegmentOffset(Seg),
                                      Mod->getWASMBytecode() + Seg.Offset,
                                      Seg.Size);
    }
  }
  if (!Ready) {
    ZEN_LOG_WARN("failed to initialize Wasm memory image: %s",
                 std::strerror(errno));
    ::close(Fd);
    Stats.revertRecord(Timer);
    return;
  }
  ImageSize = Size;
  ImageFd = Fd;
  Stats.stopRecord(Timer);
#endif
}

WasmMemoryAllocator::~WasmMemoryAllocator() {
  if (ImageFd >= 0)
    ::close(ImageFd);
}

static uint8_t *reserveWasmMemory() {
  void *Address = ::mmap(nullptr, WasmMemoryAllocatorMmapSize, PROT_NONE,
                         MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  return Address == reinterpret_cast<void *>(-1)
             ? nullptr
             : static_cast<uint8_t *>(Address);
}

static void releaseWasmMemory(uint8_t *Address) {
  if (::munmap(Address, WasmMemoryAllocatorMmapSize) != 0)
    ZEN_ABORT();
}

WasmMemoryData
WasmMemoryAllocator::allocInitWasmMemory(size_t MemorySize,
                                         bool &FilledInitData) const {
  FilledInitData = false;
  if (!UseMmap) {
    if (MemorySize == 0)
      return {};
    return {WM_MEMORY_DATA_TYPE_MALLOC,
            static_cast<uint8_t *>(CurRuntime->allocateZeros(MemorySize)),
            MemorySize};
  }

  // Hardware bounds checks require a private guard even at zero pages.
  auto *Address = reserveWasmMemory();
  if (!Address)
    return {};
#ifndef ZEN_ENABLE_SGX
  if (ImageFd >= 0 && MemorySize == ImageSize) {
    if (::mmap(Address, MemorySize, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_FIXED, ImageFd, 0) != MAP_FAILED) {
      FilledInitData = true;
      return {WM_MEMORY_DATA_TYPE_SINGLE_MMAP, Address, MemorySize};
    }
    releaseWasmMemory(Address);
    Address = reserveWasmMemory();
    if (!Address)
      return {};
  }
#endif
  if (MemorySize && ::mprotect(Address, MemorySize, PROT_READ | PROT_WRITE)) {
    releaseWasmMemory(Address);
    return {};
  }
  return {WM_MEMORY_DATA_TYPE_SINGLE_MMAP, Address, MemorySize};
}

void WasmMemoryAllocator::refreshMemoryProtection(const WasmMemoryData &Data) {
  if (Data.Type == WM_MEMORY_DATA_TYPE_SINGLE_MMAP && Data.MemorySize &&
      ::mprotect(Data.MemoryData, Data.MemorySize, PROT_READ | PROT_WRITE)) {
    ZEN_ABORT();
  }
}

WasmMemoryData
WasmMemoryAllocator::enlargeWasmMemory(const WasmMemoryData &OldMemoryData,
                                       size_t NewMemorySize) const {
  auto *OldAddress = OldMemoryData.MemoryData;
  const size_t OldSize = OldMemoryData.MemorySize;
  if (OldMemoryData.Type == WM_MEMORY_DATA_TYPE_SINGLE_MMAP) {
    if (NewMemorySize > WasmMemoryAllocatorMmapSize) {
      return {};
    }
    if (::mprotect(OldAddress + OldSize, NewMemorySize - OldSize,
                   PROT_READ | PROT_WRITE)) {
#ifdef ZEN_ENABLE_DWASM
      // The guest limit was already checked. Treat failure here like host OOM.
      ZEN_ABORT();
#endif
      return {};
    }
    return {WM_MEMORY_DATA_TYPE_SINGLE_MMAP, OldAddress, NewMemorySize};
  }
  if (!OldAddress) {
    bool FilledInitData;
    return allocInitWasmMemory(NewMemorySize, FilledInitData);
  }
  auto *Address = static_cast<uint8_t *>(
      CurRuntime->reallocate(OldAddress, OldSize, NewMemorySize));
  if (!Address) {
    Address = static_cast<uint8_t *>(CurRuntime->allocateZeros(NewMemorySize));
    // WebAssembly Linear Memory spec: a failed memory.grow must return -1
    // without mutating existing memory; leave OldAddress intact on OOM.
    if (!Address) {
      return {};
    }
    std::memcpy(Address, OldAddress, OldSize);
    CurRuntime->deallocate(OldAddress);
  } else {
    std::memset(Address + OldSize, 0, NewMemorySize - OldSize);
  }
  return {WM_MEMORY_DATA_TYPE_MALLOC, Address, NewMemorySize};
}

void WasmMemoryAllocator::freeWasmMemory(const WasmMemoryData &Data) const {
  if (Data.Type == WM_MEMORY_DATA_TYPE_SINGLE_MMAP)
    releaseWasmMemory(Data.MemoryData);
  else
    CurRuntime->deallocate(Data.MemoryData);
}

} // namespace zen::runtime
