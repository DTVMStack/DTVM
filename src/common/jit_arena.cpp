// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/mem_pool.h"
#include <algorithm>
#include <unistd.h>

namespace zen::common {
namespace {
// Hardened processes can create only one MAP_JIT mapping. Leases remain
// alive with the code pool, including when retained by the module cache.
class JITArena {
  static constexpr size_t Capacity = 1ULL << 30;
  const size_t Page = getpagesize();
  std::vector<uint8_t> Busy = std::vector<uint8_t>(Capacity / Page);
  uint8_t *Base;
  Mutex Mtx;

public:
  JITArena() {
    Base = static_cast<uint8_t *>(
        ::mmap(nullptr, Capacity, PROT_READ | PROT_WRITE | PROT_EXEC,
               MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0));
    if (Base == MAP_FAILED)
      throw getError(ErrorCode::ObjectFileCreationFailed);
  }
  ~JITArena() { ::munmap(Base, Capacity); }

  uint8_t *acquire(size_t Size) {
    LockGuard<Mutex> Lock(Mtx);
    size_t Count = Size / Page;
    auto It = std::search_n(Busy.begin(), Busy.end(), Count, 0);
    if (It == Busy.end())
      throw getError(ErrorCode::ObjectFileCreationFailed);
    std::fill_n(It, Count, 1);
    return Base + (It - Busy.begin()) * Page;
  }

  void release(uint8_t *Ptr, size_t Size) {
    LockGuard<Mutex> Lock(Mtx);
    std::fill_n(Busy.begin() + (Ptr - Base) / Page, Size / Page, 0);
  }
};
} // namespace

uint8_t *CodeMemPool::reserveImage(size_t Size) {
  static const auto Arena = std::make_shared<JITArena>();
  Size = ZEN_ALIGN(Size, size_t(getpagesize()));
  std::shared_ptr<uint8_t> Image(
      Arena->acquire(Size),
      [Owner = Arena, Size](uint8_t *Ptr) { Owner->release(Ptr, Size); });
  LockGuard<Mutex> Lock(Mtx);
  Images.push_back(Image);
  if (Images.size() == 1) {
    MemStart = Image.get();
    MemEnd = MemPageEnd = MemStart + Size;
  }
  return Image.get();
}
} // namespace zen::common
