// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

namespace COMPILER {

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

    constexpr unsigned usesToRepay() const {
      return (Build + Displace + Saving - 1) / Saving;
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

  // Model a carried result as one qualifying use. A full reduction and
  // displacement need two deep rejections. These are lower-bound work
  // estimates, not cycle counts.
  static constexpr LoopProofPolicy positions() {
    return {{3, 0, 3}, 4, Window / 2};
  }
  static constexpr LoopProofPolicy summaries() {
    return {{8, 8, 8}, 2, Window};
  }
};

} // namespace COMPILER
