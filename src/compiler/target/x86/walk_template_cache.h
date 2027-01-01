// Copyright (C) 2027 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/loop_proof_policy.h"
#include <algorithm>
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
      Trial[Count++] = Slot;
    } else if (Capacity) {
      if (Next == 0)
        Next = Capacity;
      // Replace pairs in reverse fill order, but keep the two slots
      // within each pair in forward order. This breaks lockstep eviction
      // on both ascending and descending sweeps just over capacity.
      --Next;
      Trial[Next ^ 1] = Slot;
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
    while (I < Count && !Match(Trial[I]))
      ++I;
    if (I == Count)
      return 0;
    // Second verified use. Exchange with the oldest unprotected
    // resident so migration does not discard a still useful template.
    Entry Hit = Trial[I];
    Hit.Reused = 1;
    const auto Victim = LoopProofPolicy::replacement(Hot);
    Trial[I] = Hot[Victim];
    prepend(Hot, Hit, Victim);
    return Hit.EntryPage;
  }

private:
  template <size_t N>
  static void prepend(std::array<Entry, N> &Slots, Entry Slot, size_t I) {
    std::move_backward(Slots.begin(), Slots.begin() + I, Slots.begin() + I + 1);
    Slots.front() = Slot;
  }
  std::array<Entry, 8> Hot{};
  // Double total coverage from 32 to 64 to 128. If a larger
  // allocation fails, keep the old ring and retry after one rotation.
  static constexpr uint8_t MaxTrials = 120;
  std::unique_ptr<Entry[]> Trial;
  uint8_t Count = 0;
  uint8_t Capacity = 0;
  uint8_t Next = 0;

  void grow() {
    const uint8_t Size = Capacity ? 2 * Capacity + Hot.size() : 24;
    std::unique_ptr<Entry[]> Larger(new (std::nothrow) Entry[Size]);
    if (!Larger)
      return;
    if (Count)
      std::copy_n(Trial.get(), Count, Larger.get());
    Trial = std::move(Larger);
    Capacity = Size;
  }
};

} // namespace COMPILER
