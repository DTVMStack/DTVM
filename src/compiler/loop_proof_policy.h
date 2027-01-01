// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace COMPILER {

// A proof over repeated records can depend on both the traversal order and
// the values examined in that order. Offsets are relative to the store
// displacement. Classify four-byte footprints modulo the record stride,
// including straddling and wrapping offsets. A client must separately prove
// the width, base, address calculation and reconstruction of live outputs.
struct LoopProofFields {
  enum class Effect { Preserve, ReplaceKey, Invalidate };
  uint32_t Link;
  uint32_t Key;

  static constexpr bool separate(uint32_t A, uint32_t B, unsigned Shift) {
    if (Shift >= 32)
      return false;
    const uint32_t Mask = (1u << Shift) - 1;
    return ((A - B) & Mask) >= 4 && ((B - A) & Mask) >= 4;
  }

  constexpr Effect classify(uint32_t Offset, unsigned Shift) const {
    if (!separate(Offset, Link, Shift))
      return Effect::Invalidate;
    if (separate(Offset, Key, Shift))
      return Effect::Preserve;
    return ((Offset - Key) & ((1u << Shift) - 1)) == 0 ? Effect::ReplaceKey
                                                       : Effect::Invalidate;
  }
};

// A completed inner loop may supply a fact to a later request of an
// enclosing countdown loop. The matcher owns identity, effects, lifetime
// and exit reconstruction. This policy decides only how much work to
// invest in facts whose validity was proved separately.
struct LoopProofPolicy {
  // Prices are thresholds in avoided probe steps. An occupied victim adds
  // an opportunity cost. Only actual shortcuts earn credit.
  // Invalidation prices a future rebuild. It can never authorize
  // retention of the affected fact. A replacement may also evict a
  // still useful entry. The caller establishes both effects.
  enum class Action { Retain, Build, Repair, Invalidate, Replace };
  struct Cost {
    unsigned Build;
    unsigned Displace;
    unsigned Saving;
    unsigned Repair;

    constexpr unsigned debit(Action A) const {
      switch (A) {
      case Action::Retain:
        return 0;
      case Action::Build:
      case Action::Invalidate:
        return Build;
      case Action::Repair:
        return Repair;
      case Action::Replace:
        return Build + Displace;
      }
      return Build + Displace;
    }

    // A rejection that needed the full reduction demonstrates demand
    // for another summary. Waive only the displacement premium. A hit
    // in a simpler filter still has to repay both costs.
    constexpr unsigned usesToRepay(bool UsedReduction = false) const {
      const auto A = UsedReduction ? Action::Build : Action::Replace;
      return (debit(A) + Saving - 1) / Saving;
    }
  };

  // Each decision lowers to one unsigned comparison. Keeping the boundary
  // and direction together lets a backend use a branch or a predicate.
  struct Gate {
    unsigned Threshold;
    bool Below;

    constexpr bool accepts(unsigned Work) const {
      return (Work < Threshold) == Below;
    }
  };

  Cost Price;
  unsigned Capacity;
  unsigned Trial;

  // Timers age in guest requests, never host time. At a pre-latch check
  // include the in-flight request, which has not decremented the clock.
  // A client renews after observing saved work. Discount the trial
  // according to the extra cost relative to one use. This maps work to
  // requests at compile time, leaving one comparison at the edge.
  constexpr Gate maintain(Action A, bool BeforeLatch) const {
    const unsigned Limit =
        Trial * Price.Saving / (Price.Saving + Price.debit(A));
    return {Limit ? Limit - unsigned(BeforeLatch) : 0, false};
  }
  constexpr Gate expire(bool BeforeLatch) const {
    return maintain(Action::Retain, BeforeLatch);
  }

  // Give each resident one chance per required use before allowing a
  // repeated challenger to displace an unpaid primary.
  constexpr Gate reconsider() const {
    return {Capacity * Price.usesToRepay(), false};
  }

  constexpr Gate renew(unsigned Stride = 1) const {
    return {Price.Saving * Stride, false};
  }
  // Require at least one extra comparison per resident in addition
  // to the cost of resuming a scan. The actual distance determines
  // how much of a new trial the reuse earns.
  constexpr Gate suffix(unsigned Stride) const {
    return {(resumeDepth() + Price.debit(Action::Replace)) * Stride, false};
  }

  // Bound the remaining useful lifetime by zero at a root switch. Each
  // independent reuse has already saved at least Saving links. Two uses
  // can therefore cover both prices without assuming a third. A single
  // full-reduction use can qualify only if it saved both prices itself.
  constexpr bool repaid(unsigned Saved, unsigned Uses, bool Reduced) const {
    return renew().accepts(Saved) && Uses >= Price.usesToRepay(Reduced) &&
           (Uses >= Price.usesToRepay() ||
            Saved >= Price.debit(Action::Replace));
  }

  constexpr Gate admit() const {
    return {Window / Price.debit(Action::Build), true};
  }

  // Tagged writes may outlive a sequence of alternating challengers.
  // Allow a fresh observation one request beyond a complete rotation.
  constexpr Gate relearnForeign() const { return {Capacity + 1, false}; }
  // A delayed spare rejection suggests competition. Dense reuse alone
  // should not pin an obsolete working set.
  constexpr Gate stampSpare() const { return {Capacity, false}; }
  constexpr Gate protect(bool Simple = false) const {
    // Leave room to observe each resident again. Simpler filters only
    // get the displacement allowance. A short trial may have no surplus.
    const unsigned Reserve = Capacity * admit().Threshold;
    const unsigned Surplus = Trial > Reserve ? Trial - Reserve : 0;
    return {Simple ? Price.Displace : Surplus, true};
  }

  // Suspend maintenance for cheap queries. Reconsider after more than a
  // full group of probes, then sample a contiguous group per window.
  constexpr unsigned resumeDepth() const { return Capacity + 1; }
  constexpr unsigned sampleMask() const { return Window - Capacity; }

  // Each successful code reuse avoids a whole page build. A second
  // chance can cost at most one other page. Bank at most one such
  // saving per entry, so even a complete workload change clears the
  // old credits within one pass. Entries are ordered newest first.
  template <typename Entry, std::size_t N>
  static constexpr std::size_t replacement(std::array<Entry, N> &Entries) {
    static_assert(N > 0);
    std::size_t Victim = Entries.size() - 1;
    while (Entries[Victim].Reused) {
      Entries[Victim].Reused = 0;
      if (!Victim)
        return Entries.size() - 1;
      --Victim;
    }
    return Victim;
  }

  static constexpr unsigned Window = 64;
  static_assert((Window & (Window - 1)) == 0);

  // A carried result needs one qualifying use. Summary prices are
  // in saved links. A client with only one depth bit uses the base
  // price for all qualifying walks.
  static constexpr LoopProofPolicy positions() {
    return {{3, 0, 3, 3}, 4, Window / 2};
  }
  static constexpr LoopProofPolicy summaries() {
    return {{8, 8, 8, 8}, 2, Window};
  }
};

} // namespace COMPILER
