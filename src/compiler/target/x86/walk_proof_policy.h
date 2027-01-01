// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/loop_proof_policy.h"

namespace COMPILER {

// Profitability only. The walk matcher must prove isolation and register
// availability first. No budget or cost class can authorize a skipped load.
struct WalkProofPolicy {
  static constexpr unsigned Window = LoopProofPolicy::Window;
  static constexpr unsigned TerminalCharge = 4;

  // Additional evidence of traversal shortens the window without
  // doubling the cost of a brief burst after a productive refresh.
  static constexpr unsigned ExtraTraversalCharge = TerminalCharge / 2;

  // A comparison-only hit or immediate repeat does not demonstrate reuse
  // across distinct positions. A hit on an older entry that actually
  // bypasses a successor load also earns a one-check insertion pause.
  static constexpr unsigned ReuseCredit = 1;
  static constexpr unsigned RecentKeys = 0xff;
  static constexpr unsigned CyclicPressure = 0x3f;

  static constexpr unsigned BaseBytes = 1536;

  // Evaluate the same evidence at two different costs. A retained
  // output loop can keep trying an unproductive pair of roots forever.
  // With no renewed credit after half a window, let the plain scan run
  // until the next sampling boundary.
  static constexpr unsigned Trial = LoopProofPolicy::positions().Trial;

  // Bound code size and require several saved steps for renewal.
  static constexpr unsigned ProbeBytes = 512;
  static constexpr unsigned ProbeHistoryBytes = 768;
  static constexpr unsigned ProbeResumeBytes = 224;
  // One out-of-line suffix check and insertion, including high-register
  // encodings.
  static constexpr unsigned ProbeSuffixBytes = 200;
  // Two indexed roots, each with 256 + 128 membership bits, plus
  // the repeated negative path. Other walk budgets are unchanged.
  // Bound displacement accounting, including the two protection
  // intervals, and absorb register-encoding differences before Init.
  static constexpr unsigned FilterAccountingBytes = 96;
  static constexpr unsigned FilterBytes = 736 + FilterAccountingBytes;

  // Optional cold tier for competing, deep read-only chains.
  static constexpr unsigned SharedFilterBytes = 1312;
  // Two scalar probes, the original update and latch, and trial setup.
  static constexpr unsigned PlainTrialBytes = 192;

  // A shared filter amortizes a full walk over more than one pair of
  // roots. Allow two observation windows between successful skips.
  // Include the in-flight request and keep the signed imm8 encoding.
  static constexpr LoopProofPolicy::Gate sharedExpiry() {
    return {2 * LoopProofPolicy::summaries().Trial - 1, false};
  }

  // A new tag costs a second walk. Allow one full rotation of the
  // eight resident roots per required reuse before either deadline.
  static constexpr unsigned SharedRoots = 8;
  // Without depth evidence charge the full replacement price. Once a
  // demanded deep suffix has been reduced, allow the regular reuse window.
  static constexpr unsigned SharedTrial =
      SharedRoots * LoopProofPolicy::summaries().Price.usesToRepay();
  static constexpr unsigned ReplayHorizon =
      SharedRoots * LoopProofPolicy::summaries().Price.usesToRepay(true);
  static constexpr LoopProofPolicy::Gate skipReplay() {
    return {sharedExpiry().Threshold - ReplayHorizon, false};
  }

  // Count guest requests, not time. A completed miss within this
  // interval is evidence for building a summary, never for using one.
  static constexpr unsigned MissInterval =
      LoopProofPolicy::summaries().admit().Threshold;
  static_assert(MissInterval > 1 && MissInterval <= 127);

  // The schedule controls observation and replacement. It cannot
  // strengthen the proof supplied by the matched loop.
  struct Admission {
    unsigned MissGapLimit;
    bool deferred() const { return MissGapLimit != 0; }

    // An exact first position in a read-only region needs no prefix
    // recheck. Only scanned hits may insert while in this mode.
    bool positionsFirst(bool FullHistory) const {
      return deferred() && FullHistory;
    }
  };
  bool CrossRoot;
  bool KeepPosition;

  static constexpr WalkProofPolicy select(bool Retained, bool RootFromKey,
                                          bool CarryKey) {
    const bool CrossRoot = Retained && !RootFromKey;
    return {CrossRoot, CrossRoot && CarryKey};
  }

  constexpr Admission admission(bool HasOutput) const {
    return {KeepPosition && !HasOutput ? MissInterval : 0u};
  }

  constexpr bool sampleOutput(bool HasOutput) const {
    return KeepPosition && HasOutput;
  }

  constexpr unsigned historyLimit() const {
    return byteLimit() + (KeepPosition ? 112 : 0);
  }

  // Bound the additional instructions to the versions that emit them.
  constexpr unsigned byteLimit() const {
    return BaseBytes + (KeepPosition ? 208 : CrossRoot ? 16 : 0);
  }
};

} // namespace COMPILER
