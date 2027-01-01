// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "llvm/ADT/SmallVector.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <new>
#include <type_traits>

namespace COMPILER {
// Only the serialized resolver hands out cells. Generated code may race
// on one hint but never on allocation, and no live cell is recycled.
struct WalkFeedbackSource {
  std::unique_ptr<uint8_t[]> &Storage;
  unsigned &Next;
  unsigned Capacity;

  uint8_t *take() {
    if (Next >= Capacity)
      return nullptr;
    if (!Storage)
      Storage.reset(new (std::nothrow) uint8_t[Capacity]());
    return Storage ? &Storage[Next++] : nullptr;
  }
};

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
  // Zero if the body has any non-local fixup, including a self call.
  uint32_t LocalBytes;
  uint16_t PackedBytes;
  bool PatchBeforeLink;
  bool MeterReplay;
  Fragment Prefix, Predicate, Update, Latch, Read, Compare, Advance;
  // Transient, only used while emitting the cold entry.
  unsigned InnerOffset;
  // Neither the source nor the initial call policy is serialized.
  WalkFeedbackSource *ProbeFeedback = nullptr;
  bool CanDefer = true;

  // Store a fixed header immediately below the gate, followed downwards
  // by length-prefixed fragments. The RX copy contains no unused capacity.
  static constexpr size_t headerSize() { return offsetof(WalkRegion, Prefix); }

  template <typename T> static auto parts(T &R) {
    return std::array{&R.Prefix, &R.Predicate, &R.Update, &R.Latch,
                      &R.Read,   &R.Compare,   &R.Advance};
  }

  size_t packedSize() const {
    size_t N = headerSize();
    for (auto *Part : parts(*this))
      N += 1 + Part->Size;
    return N;
  }

  void store(uint8_t *End) const {
    End -= headerSize();
    std::memcpy(End, this, headerSize());
    for (auto *Part : parts(*this)) {
      *--End = Part->Size;
      End -= Part->Size;
      std::memcpy(End, Part->Data, Part->Size);
    }
  }

  static uint16_t storedSize(const uint8_t *End) {
    uint16_t N;
    std::memcpy(&N, End - headerSize() + offsetof(WalkRegion, PackedBytes),
                sizeof(N));
    return N;
  }

  void load(const uint8_t *End) {
    End -= headerSize();
    std::memcpy(this, End, headerSize());
    for (auto *Part : parts(*this)) {
      Part->Size = *--End;
      End -= Part->Size;
      std::memcpy(Part->Data, End, Part->Size);
    }
  }

  bool generate(llvm::SmallVectorImpl<char> &Bytes, uint8_t *Hint) const;
};
static_assert(std::is_standard_layout_v<WalkRegion> &&
              std::is_trivially_copyable_v<WalkRegion>);
static_assert(sizeof(WalkRegion) <= UINT16_MAX);
} // namespace COMPILER
