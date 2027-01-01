// Copyright (C) 2027 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/loop_proof_policy.h"
#include <algorithm>
#include <memory>
#include <new>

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
    // One-off exits cannot evict a resident. Allocate the history only
    // on overflow. Allocation failure merely loses a sharing opportunity.
    if (!Trial)
      Trial.reset(new (std::nothrow) History{});
    if (Trial)
      prepend(*Trial, Slot, Trial->size() - 1);
  }

  template <class Equal> uint32_t find(uint32_t Prefix, Equal Matches) {
    auto Search = [&](auto &Slots) {
      size_t I = 0;
      for (; I < Slots.size() && Slots[I].GateEndPage; ++I)
        if (Slots[I].ExitPrefix == Prefix && Matches(Slots[I].GateEndPage))
          return I;
      return Slots.size();
    };
    auto I = Search(Hot);
    if (I < Hot.size()) {
      Entry Hit = Hot[I];
      Hit.Reused = 1;
      prepend(Hot, Hit, I);
      return Hit.EntryPage;
    }
    if (!Trial || (I = Search(*Trial)) == Trial->size())
      return 0;
    // Second verified use. Exchange with the oldest unprotected
    // resident so migration does not discard a still useful template.
    Entry Hit = (*Trial)[I];
    Hit.Reused = 1;
    const auto Victim = LoopProofPolicy::replacement(Hot);
    prepend(*Trial, Hot[Victim], I);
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
  using History = std::array<Entry, 24>;
  std::unique_ptr<History> Trial;
};

} // namespace COMPILER
