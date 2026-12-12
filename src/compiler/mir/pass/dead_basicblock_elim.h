// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include "compiler/mir/basic_block.h"
#include "compiler/mir/function.h"
#include "compiler/mir/instruction.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/module.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/Support/Casting.h"

namespace COMPILER {

class DeadMBasicBlockElim {
public:
  void runOnMFunction(MFunction &F) {
    uint32_t NumBBs = F.getNumBasicBlocks();
    llvm::BitVector LiveBBs(NumBBs, false);

    MBasicBlock *EntryBB = F.getEntryBasicBlock();
    LiveBBs.set(EntryBB->getIdx());

    llvm::SmallVector<MBasicBlock *, 8> WorkList{EntryBB};
    while (!WorkList.empty()) {
      MBasicBlock *BB = WorkList.pop_back_val();
      for (MBasicBlock *Succ : BB->successors()) {
        uint32_t BBIdx = Succ->getIdx();
        if (!LiveBBs[BBIdx]) {
          LiveBBs.set(BBIdx);
          WorkList.push_back(Succ);
        }
      }
    }

    const bool HasDeadBlocks = !LiveBBs.all();
    for (uint32_t I = 0; I < NumBBs; ++I) {
      MBasicBlock *BB = F.getBasicBlock(I);
      if (!LiveBBs[I]) {
        BB->clear();
        continue;
      }

      if (HasDeadBlocks) {
        // Keep the relative order of the live edges in the MIR.
        BB->removePredecessorsIf(
            [&](const MBasicBlock *Pred) { return !LiveBBs[Pred->getIdx()]; });
      }

      // Only registered phis. Walking every statement calls getOpcode
      // (Phi::classof) on bump payloads; on a 4096-byte LLVM slab the
      // unused tail is ASan-poisoned, and a const-br rewrite's last
      // instruction sits against that slop (CI Release+ASan).
      for (MInstruction *Inst : BB->phis()) {
        auto *Phi = llvm::dyn_cast<PhiInstruction>(Inst);
        if (!Phi) {
          continue;
        }
        for (int J = static_cast<int>(Phi->getNumIncoming()) - 1; J >= 0; --J) {
          MBasicBlock *Incoming = Phi->getIncomingBlock(static_cast<size_t>(J));
          if (Incoming == nullptr || !LiveBBs[Incoming->getIdx()]) {
            Phi->removeIncoming(static_cast<size_t>(J));
          }
        }
      }
    }

#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
    llvm::dbgs() << "\n########## MIR Dump After MIR Dead Code Elimination "
                    "##########\n\n";
    F.dump();
#endif
  }
};

} // namespace COMPILER
