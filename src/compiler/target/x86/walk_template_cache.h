// Copyright (C) 2027 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/loop_proof_policy.h"
#include <algorithm>
#include <cstring>
#include <memory>
#include <new>
#include <utility>

namespace COMPILER {

// Serial foreground lock only. Both tiers borrow immutable pages from
// this module. No guest values or instance addresses enter the cache.
class WalkTemplateCache {
public:
  struct Entry {
    uint64_t ExitPrefix : 24;
    uint64_t GateEndPage : 20;
    uint64_t EntryPage : 19;
    uint64_t Reused : 1;
  };
  static_assert(sizeof(Entry) == 8);

  void insert(Entry Slot) {
    if (!Hot.back().GateEndPage) {
      prepend(Hot, Slot, Hot.size() - 1);
      return;
    }
    // Keep the first eight residents out of a scan of one-off exits.
    // Once full, replace trials in a ring, without shifting the history.
    if (Count == Capacity && Next == 0 && Capacity < MaxTrials)
      grow();
    if (Count < Capacity) {
      Trial[Count++].set(Slot);
    } else if (Capacity) {
      if (Next == 0)
        Next = Capacity;
      // Replace pairs in reverse fill order, but keep the two slots
      // within each pair in forward order. This breaks lockstep eviction
      // on both ascending and descending sweeps just over capacity.
      --Next;
      Trial[Next ^ 1].set(Slot);
    }
  }

  template <class Equal> uint32_t find(uint32_t Prefix, Equal Matches) {
    auto Match = [&](const Entry &Slot) {
      return Slot.ExitPrefix == Prefix && Matches(Slot.GateEndPage);
    };
    for (size_t I = 0; I < Hot.size() && Hot[I].GateEndPage; ++I) {
      if (!Match(Hot[I]))
        continue;
      Entry Hit = Hot[I];
      Hit.Reused = 1;
      prepend(Hot, Hit, I);
      return Hit.EntryPage;
    }
    size_t I = 0;
    const auto Tag = Record::tag(Prefix);
    while (I < Count && !Trial[I].matches(Tag, Matches))
      ++I;
    if (I == Count)
      return 0;
    // Second verified use. Exchange with the oldest unprotected
    // resident so migration does not discard a still useful template.
    Entry Hit = Trial[I].unpack(Prefix);
    const auto Victim = LoopProofPolicy::replacement(Hot);
    Trial[I].set(Hot[Victim]);
    prepend(Hot, Hit, Victim);
    return Hit.EntryPage;
  }

private:
  // Keep both page numbers exact. When both fit in 16 bits, reuse the
  // extension byte as a negative filter. A tag match never authorizes
  // reuse: the original gate must still match, including for wide pages.
  struct Record {
    uint8_t Low[4];
    uint8_t Extension;

    static uint8_t tag(uint32_t Prefix) {
      Prefix ^= Prefix >> 14;
      return 0x80 | ((Prefix ^ (Prefix >> 7)) & 0x7f);
    }

    void set(Entry Slot) {
      const uint32_t Pages =
          (Slot.GateEndPage & 0xffff) | (uint32_t(Slot.EntryPage) << 16);
      std::memcpy(Low, &Pages, sizeof(Pages));
      Extension = ((Slot.GateEndPage >> 16) << 3) | (Slot.EntryPage >> 16);
      if (!Extension)
        Extension = tag(Slot.ExitPrefix);
    }

    Entry unpack(uint32_t Prefix) const {
      uint32_t Pages;
      std::memcpy(&Pages, Low, sizeof(Pages));
      const uint32_t High = Extension < 0x80 ? Extension : 0;
      return {Prefix, (Pages & 0xffff) | ((High >> 3) << 16),
              (Pages >> 16) | ((High & 7) << 16), 1};
    }

    template <class Equal> bool matches(uint8_t Tag, Equal &Matches) const {
      return (Extension == Tag || Extension < 0x80) &&
             Matches(unpack(0).GateEndPage);
    }
  };
  static_assert(sizeof(Record) == 5);

  template <size_t N>
  static void prepend(std::array<Entry, N> &Slots, Entry Slot, size_t I) {
    std::move_backward(Slots.begin(), Slots.begin() + I, Slots.begin() + I + 1);
    Slots.front() = Slot;
  }
  std::array<Entry, 8> Hot{};
  // Grow coverage from 32 to 96 to 200. Even during the last resize,
  // both arrays together fit the old 448 + 960 byte peak. If a larger
  // allocation fails, keep the old ring and retry after one rotation.
  static constexpr uint8_t MaxTrials = 960 / sizeof(Record);
  static_assert(MaxTrials % 2 == 0);
  std::unique_ptr<Record[]> Trial;
  uint8_t Count = 0;
  uint8_t Capacity = 0;
  uint8_t Next = 0;

  void grow() {
    const uint8_t Size = Capacity == 0 ? 24 : (Capacity == 24 ? 88 : MaxTrials);
    std::unique_ptr<Record[]> Larger(new (std::nothrow) Record[Size]);
    if (!Larger)
      return;
    if (Count)
      std::copy_n(Trial.get(), Count, Larger.get());
    Trial = std::move(Larger);
    Capacity = Size;
  }
};

} // namespace COMPILER
