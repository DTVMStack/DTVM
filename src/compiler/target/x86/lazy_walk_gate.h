// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "common/mem_pool.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include "compiler/target/x86/walk_region.h"
#include <cstring>

namespace COMPILER {

// Serial lazy bodies start at a page boundary. Reserve a distinct entry
// offset in unused page padding for an immutable, argument-only gate.
// Never rewrite executable body pages, even when another instance is
// still executing the short version.
struct LazyWalkGate {
  static constexpr unsigned Threshold =
      WalkProofPolicy::sharedExpiry().Threshold;
  static constexpr size_t Size = 14;
  static_assert(Threshold > 0 && Threshold <= 127);
  static_assert(Size < zen::common::CodeMemPool::PageSize);

  static bool installed(const uint8_t *Entry) {
    return (reinterpret_cast<uintptr_t>(Entry) + Size) %
               zen::common::CodeMemPool::PageSize ==
           0;
  }

  // Enter one byte earlier until the first medium batch. Publishing
  // the adjacent gate records demand without a counter or mutable RX data.
  // With no reuse evidence, budget one full observation window per
  // resident root. A repeat demand needs just the bank's own guard.
  static constexpr unsigned Immediate =
      WalkProofPolicy::SharedRoots * (Threshold + 1);

  static uint8_t *body(uint8_t *Gate) {
    int32_t Delta;
    std::memcpy(&Delta, Gate + 10, 4);
    return Gate + Size + Delta;
  }

  // A template returns to the cold body that owns it. Check the entire
  // scan and exit, including result constants, before sharing that entry.
  // Both sides are already RX and belong to this serial module.
  static bool matches(uint8_t *Gate, uint8_t *Previous) {
    if (!Previous)
      return false;
    const auto Size = WalkRegion::storedSize(Gate - 1);
    if (Size != WalkRegion::storedSize(Previous - 1) ||
        std::memcmp(Gate - 1 - Size, Previous - 1 - Size, Size))
      return false;
    // Only a local body is cached, so a matching recipe has a bounded,
    // nonzero body length. Its exit may differ even for identical loops.
    WalkRegion R;
    R.load(Gate - 1);
    return R.LocalBytes &&
           !std::memcmp(body(Gate), body(Previous), R.LocalBytes);
  }

  static uint8_t *promote(uint8_t *Gate, zen::common::CodeMemPool &Pool,
                          uint8_t *&TemplateGate, uint8_t *&TemplateEntry) {
    WalkRegion R;
    R.load(Gate - 1);
    auto *Cold = body(Gate);
    llvm::SmallVector<char, 1024> Code;
    constexpr auto Page = zen::common::CodeMemPool::PageSize;
    const size_t Used = Pool.getMemEnd() - Pool.getMemStart();
    if (!R.generate(Code) || R.ScanOffset + Code.size() + 10 > Page ||
        Used > Pool.MaxCodeSize - 2 * Page)
      return Cold;
    auto *Hot = static_cast<uint8_t *>(Pool.allocate(Page, Page));
    std::memcpy(Hot, Cold, R.ScanOffset);
    auto *Out = Hot + R.ScanOffset;
    std::memcpy(Out, Code.data(), Code.size());
    Out += Code.size();
    // finish() places Slow immediately after the five-byte exit jump.
    // Both edges reuse the original frame, including the remaining trips.
    for (unsigned Target : {R.ExitOffset, R.ScanOffset}) {
      *Out++ = 0xe9;
      const int32_t Disp = Cold + Target - (Out + 4);
      std::memcpy(Out, &Disp, 4);
      Out += 4;
    }
    zen::platform::mprotect(Hot, Page, PROT_READ | PROT_EXEC);
    if (R.LocalBytes) {
      TemplateGate = Gate;
      TemplateEntry = Hot;
    }
    return Hot;
  }

  static uint8_t *emit(uint8_t *Body, size_t Used, size_t Reserved,
                       uint8_t *Stub, const WalkRegion &R) {
    if (Reserved < Used || Reserved - Used < Size + 1 + R.PackedBytes ||
        !installed(Body + Reserved - Size))
      return Body;
    auto *Gate = Body + Reserved - Size;
    // cmp esi, threshold; jae stub+5 (resolver call); jmp body.
    // Both targets are in the same code pool. Re-enter before the
    // prologue, with every argument and the guest stack intact.
    const auto Resolve = (Stub + 5) - (Gate + 9);
    const auto Short = Body - (Gate + Size);
    if (Resolve < INT32_MIN || Resolve > INT32_MAX || Short < INT32_MIN)
      return Body;
    const uint8_t Code[] = {0x83, 0xfe, Threshold, 0x0f, 0x83, 0, 0,
                            0,    0,    0xe9,      0,    0,    0, 0};
    static_assert(sizeof(Code) == Size);
    std::memcpy(Gate, Code, Size);
    const int32_t ToResolver = static_cast<int32_t>(Resolve);
    const int32_t ToShort = static_cast<int32_t>(Short);
    std::memcpy(Gate + 5, &ToResolver, 4);
    std::memcpy(Gate + 10, &ToShort, 4);
    Gate[-1] = 0x90;
    R.store(Gate - 1);
    return Gate - 1;
  }
};

} // namespace COMPILER
