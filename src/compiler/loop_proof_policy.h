// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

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
  struct Cost {
    unsigned Build;
    unsigned Displace;
    unsigned Saving;

    // A rejection that needed the full reduction demonstrates demand
    // for another summary. Waive only the displacement premium. A hit
    // in a simpler filter still has to repay both costs.
    constexpr unsigned usesToRepay(bool UsedReduction = false) const {
      const unsigned Premium = UsedReduction ? 0 : Displace;
      return (Build + Premium + Saving - 1) / Saving;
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
  constexpr Gate expire(bool BeforeLatch) const {
    return {Trial - unsigned(BeforeLatch), false};
  }
  constexpr Gate renew(unsigned Stride = 1) const {
    return {Price.Saving * Stride, false};
  }
  constexpr Gate admit() const { return {Window / Price.Build, true}; }

  // A delayed consumption after intervening requests suggests competing
  // working sets. Dense use alone should not pin an obsolete working set.
  constexpr Gate contested() const { return {Capacity + 1, false}; }
  // An independently consumed spare can survive one half-trial. A
  // primary that keeps paying after migration cannot renew this lease.
  constexpr Gate protect(bool Simple = false) const {
    return {Simple ? Price.Displace : Trial / 2, true};
  }

  // Suspend maintenance for cheap queries. Reconsider after more than a
  // full group of probes, then sample a contiguous group per window.
  constexpr unsigned resumeDepth() const { return Capacity + 1; }
  constexpr unsigned sampleMask() const { return Window - Capacity; }

  static constexpr unsigned Window = 64;
  static_assert((Window & (Window - 1)) == 0);

  // A carried result needs one qualifying use. A summary needs one
  // use of the reduction or two simpler deep rejections. The prices
  // are work estimates in probes.
  static constexpr LoopProofPolicy positions() {
    return {{3, 0, 3}, 4, Window / 2};
  }
  static constexpr LoopProofPolicy summaries() {
    return {{8, 8, 8}, 2, Window};
  }
};

} // namespace COMPILER
