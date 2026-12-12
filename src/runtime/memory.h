// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_RUNTIME_MEMORY_H
#define ZEN_RUNTIME_MEMORY_H

#include "common/defines.h"
#include "platform/memory.h"
#include <cstdint>

namespace zen::runtime {

class Module;
class Runtime;

enum WasmMemoryDataType : uint32_t {
  WM_MEMORY_DATA_TYPE_NO_DATA = 0,
  WM_MEMORY_DATA_TYPE_MALLOC = 1,
  WM_MEMORY_DATA_TYPE_SINGLE_MMAP = 2,
};

struct WasmMemoryData {
  WasmMemoryDataType Type;
  uint8_t *MemoryData;
  size_t MemorySize;
};

// The reservation covers the sum of a Wasm32 address and memarg offset,
// including the maximum supported access width.
constexpr size_t WasmMemoryAllocatorMmapSize = size_t{8} * 1024 * 1024 * 1024;

class WasmMemoryAllocator {
public:
  WasmMemoryAllocator(Module *Mod, bool UseMmap);
  WasmMemoryAllocator(const WasmMemoryAllocator &) = delete;
  WasmMemoryAllocator &operator=(const WasmMemoryAllocator &) = delete;
  ~WasmMemoryAllocator();

  WasmMemoryData allocInitWasmMemory(size_t MemorySize,
                                     bool &FilledInitData) const;
  WasmMemoryData enlargeWasmMemory(const WasmMemoryData &Data,
                                   size_t NewMemorySize) const;
  void freeWasmMemory(const WasmMemoryData &Data) const;
  static void refreshMemoryProtection(const WasmMemoryData &Data);

private:
  Runtime *CurRuntime;
  bool UseMmap;
  size_t ImageSize = 0;
  int ImageFd = -1;
};

} // namespace zen::runtime

#endif // ZEN_RUNTIME_MEMORY_H
