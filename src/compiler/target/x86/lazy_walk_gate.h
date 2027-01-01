// Copyright (C) 2026 the DTVM authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "common/mem_pool.h"
#include "compiler/target/x86/walk_proof_policy.h"
#include "compiler/target/x86/walk_region.h"
#include <cstring>
#include <initializer_list>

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

  // Fallback when the depth sampler is unavailable. Enter one byte
  // earlier until the first medium batch. Publishing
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
  static bool matches(uint8_t *Gate, uint8_t *Previous, const WalkRegion &R) {
    const auto Size = R.PackedBytes;
    return Size == WalkRegion::storedSize(Previous - 1) &&
           !std::memcmp(Gate - 1 - Size, Previous - 1 - Size, Size) &&
           !std::memcmp(body(Gate), body(Previous), R.LocalBytes);
  }

  static uint8_t *promote(uint8_t *Gate, zen::common::CodeMemPool &Pool,
                          const WalkRegion &R) {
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
    return Hot;
  }

  // Execute up to two demanded probes per query in cold page slack.
  // A third probe arms the argument gate for a later invocation. Never
  // restart the current batch: its stores may already be visible.
  // Reserve a recognizable entry offset for the sampler. Keep the
  // 12-byte large-batch guard before the aligned guest prologue.
  static constexpr size_t SampleTail = 1024 + 12;
  static constexpr size_t SampleToGate = SampleTail - Size;
  static_assert(SampleTail < zen::common::CodeMemPool::PageSize);

  static uint8_t *sample(uint8_t *Cold, size_t Used, uint8_t *Gate,
                         uint8_t *Stub, const WalkRegion &R) {
    auto *Fallback = Gate - 1;
    // Only conditional link edits with local code and a dedicated
    // cursor. Keep the locked displacement wholly within one cache line.
    if (!R.LocalBytes || R.LinkIndex >= 16 || !R.Predicate.Size ||
        R.Skip >= 16 || R.Cursor == R.Address || R.Cursor == R.Value ||
        R.InnerOffset >= Used ||
        (reinterpret_cast<uintptr_t>(Stub + 1) & 63) > 60)
      return Fallback;
    if (size_t(Gate - Cold) < Used + SampleToGate)
      return Fallback;
    const size_t Start = Gate - Cold - SampleToGate;
    llvm::SmallVector<char, 320> Code;

    auto Word = [&](int32_t Value) {
      auto *P = reinterpret_cast<const char *>(&Value);
      Code.append(P, P + 4);
    };
    auto Branch = [&](unsigned CC) {
      Code.push_back(0x0f);
      Code.push_back(char(0x80 + CC));
      Word(0);
      return Code.size();
    };
    auto Bind = [&](size_t End, size_t Target) {
      const int32_t Offset = int32_t(Target) - int32_t(End);
      std::memcpy(Code.data() + End - 4, &Offset, 4);
    };
    auto Resume = [&](unsigned Offset) {
      Code.push_back(char(0xe9));
      Word(int32_t(Offset) - int32_t(Start + Code.size() + 4));
    };
    // A few shallow requests cannot predict a whole large batch.
    // Resolve before entering the frame or executing a guest load.
    Code.push_back(char(0x81));
    Code.push_back(char(0xfe)); // cmp esi, Immediate
    Word(Immediate);
    Bind(Branch(3), SampleToGate); // jae gate
    Code.append(Cold, Cold + R.ScanOffset);
    constexpr unsigned Equal = 4, NotEqual = 5;
    const auto Loop = Code.size();
    R.Prefix.appendTo(Code);
    R.Read.appendTo(Code);
    R.Compare.appendTo(Code);
    auto First = Branch(Equal);
    R.Advance.appendTo(Code);
    auto Empty = Branch(Equal);
    R.Read.appendTo(Code);
    R.Compare.appendTo(Code);
    auto Follow = Branch(NotEqual);
    const auto Join = Code.size();
    Bind(First, Join);
    Bind(Empty, Join);
    R.Predicate.appendTo(Code);
    auto Skip = Branch(R.Skip);
    R.Update.appendTo(Code);
    Bind(Skip, Code.size());
    R.Latch.appendTo(Code);
    Bind(Branch(NotEqual), Loop);
    Resume(R.ExitOffset);

    // Keep the second match on the fallthrough edge. Only a mismatch
    // demands another link load, and a null link still joins normally.
    Bind(Follow, Code.size());
    R.Advance.appendTo(Code);
    Bind(Branch(Equal), Join);
    // The wide bank proves all vector aliases dead. Preserve the full
    // GPRs without touching the guest frame. CAS only from this sampler,
    // so a late observation cannot downgrade a promoted stub.
    auto Emit = [&](std::initializer_list<uint8_t> Bytes) {
      Code.append(Bytes.begin(), Bytes.end());
    };
    Emit({0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x6e, 0xc9, 0xb8});
    Word((Cold - Stub) + int64_t(Start) - 5);
    Emit({0xb9});
    Word(Gate - Stub - 5);
    Emit({0xf0, 0x0f, 0xb1, 0x0d}); // lock cmpxchg [rip+disp32], ecx
    Word((Stub - Cold) + 1 - int64_t(Start + Code.size() + 4));
    Emit({0x66, 0x48, 0x0f, 0x7e, 0xc9, 0x66, 0x48, 0x0f, 0x7e, 0xc0});
    Resume(R.InnerOffset);
    if (Start + Code.size() > size_t(Fallback - Cold) - R.PackedBytes)
      return Fallback;
    std::memcpy(Cold + Start, Code.data(), Code.size());
    return Cold + Start;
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
    return sample(Body, Used, Gate, Stub, R);
  }
};

} // namespace COMPILER
