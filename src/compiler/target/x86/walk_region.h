// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "llvm/ADT/SmallVector.h"
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace COMPILER {
// Immutable recipe for a validated mutable walk. Only relocation-free
// fragments and physical registers survive disposal of the compiler arena.
struct WalkRegion {
  struct Fragment {
    uint8_t Size;
    char Data[64];

    bool save(const llvm::SmallVectorImpl<char> &Bytes) {
      if (Bytes.size() > sizeof(Data))
        return false;
      Size = Bytes.size();
      std::memcpy(Data, Bytes.data(), Size);
      return true;
    }
    void appendTo(llvm::SmallVectorImpl<char> &Bytes) const {
      Bytes.append(Data, Data + Size);
    }
  };
  unsigned ExitBlock, ScanOffset, ExitOffset;
  unsigned Trips, Cursor, Value, Key, Address, AddressShift, PatchKey,
      LinkIndex;
  unsigned Join, Skip;
  bool PatchBeforeLink;
  Fragment Prefix, Predicate, Update, Latch, Read, Compare, Advance;

  bool generate(llvm::SmallVectorImpl<char> &Bytes) const;
};
static_assert(std::is_trivially_copyable_v<WalkRegion>);
} // namespace COMPILER
