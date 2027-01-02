// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

static void emitWalkMem(SmallVectorImpl<char> &Code, uint8_t Op, unsigned B,
                        unsigned Index, unsigned Reg, bool KeyField = false) {
  // MOVD xmm, m32 uses the same SIB address with a two-byte opcode.
  const bool ToXMM = Op == 0x6e;
  if (ToXMM)
    Code.push_back(0x66);
  unsigned Rex = (Reg >> 3) * 4 + (Index >> 3) * 2 + (B >> 3);
  if (Rex)
    Code.push_back(char(0x40 | Rex));
  if (ToXMM)
    Code.push_back(0x0f);
  Code.push_back(char(Op));
  Code.push_back(char((KeyField ? 0x40 : 0) | ((Reg & 7) << 3) | 4));
  Code.push_back(char(((Index & 7) << 3) | (B & 7)));
  if (KeyField)
    Code.push_back(4);
}

static bool canFoldWalkKey(const CgBasicBlock &Search) {
  auto I = std::next(Search.begin());
  const auto &Value = *I++;
  const auto &Cmp = *I;
  // The checkpoint matcher requires a private nonempty fallthrough.
  // A narrow equality compare needs a key that fits even on a miss.
  // The search neither changes K nor observes non-equality flags.
  const auto &Mask =
      Search.getParent()->getCgBasicBlock(Search.getNumber() - 1)->back();
  const bool Byte = Value.getOpcode() == X86::MOVZX32rm8;
  const bool Word = Value.getOpcode() == X86::MOVZX32rm16;
  return (!Byte && !Word) ||
         (Mask.getOpcode() == X86::AND32ri &&
          Mask.getOperand(0).getReg() == Cmp.getOperand(1).getReg() &&
          Mask.getOperand(2).isImm() &&
          uint64_t(Mask.getOperand(2).getImm()) <= (Byte ? 255u : 65535u));
}

// The caller has matched the search and reversal, proved a nonempty chain
// with disjoint links and payloads, and validated all accesses for this trip.
static bool emitFusedWalk(SmallVectorImpl<char> &Out,
                          const CgBasicBlock &Search,
                          const CgBasicBlock &Reverse, unsigned Hint,
                          bool Forward) {
  auto H = Search.begin();
  const auto &Key = *H++;
  const auto &Value = *H++;
  const auto &Cmp = *H;
  auto I = Reverse.begin();
  const auto &Save = *I++;
  const unsigned B = encodeGPR64(Key.getOperand(1).getReg());
  const unsigned D = encodeGPR64(Key.getOperand(3).getReg());
  const unsigned V = encodeGPR32(Key.getOperand(0).getReg());
  const unsigned K = encodeGPR32(Cmp.getOperand(1).getReg());
  const unsigned C = encodeGPR32(Save.getOperand(1).getReg());
  const unsigned S = encodeGPR32(Save.getOperand(0).getReg());
  const unsigned R = I->getOpcode() == X86::MOV32rr
                         ? encodeGPR32(I++->getOperand(0).getReg())
                         : S;
  const auto &Load = *I++;
  const unsigned P = encodeGPR32(I->getOperand(5).getReg());
  if (Key.getOperand(2).getImm() != 1 || Key.getOperand(4).getImm() != 4 ||
      Key.getOperand(1).getReg() != Load.getOperand(1).getReg() ||
      Key.getOperand(1).getReg() != Value.getOperand(1).getReg() ||
      Value.getOperand(2).getImm() != 1 ||
      Value.getOperand(0).getReg() != Key.getOperand(0).getReg() ||
      (B & 7) == 5)
    return false;
  // Search and reversal may share a temporary or compare operand. Pick
  // a previous-node register whose old value is dead during the search.
  const unsigned Prev = P != V && P != K ? P : S;
  unsigned Seen = 0;
  for (unsigned Reg : {B, D, V, K, C, Hint, Prev}) {
    if (Reg >= 16 || Reg == 4 || (Seen & (1u << Reg)))
      return false;
    Seen |= 1u << Reg;
  }
  for (unsigned Reg : {S, P, R})
    if (Reg >= 16 || Reg == 4 || Reg == D || Reg == Hint || Reg == B ||
        Reg == C)
      return false;
  if (S == P || R == P)
    return false;
  const bool Byte = Value.getOpcode() == X86::MOVZX32rm8;
  const bool Word = Value.getOpcode() == X86::MOVZX32rm16;
  const bool Fold = canFoldWalkKey(Search);
  SmallVector<char, 448> Code;
  auto Jump = [&](uint8_t Op) {
    Code.push_back(char(Op));
    Code.push_back(0);
    return unsigned(Code.size() - 1);
  };
  bool Fits = true;
  auto Bind = [&](unsigned At, unsigned To) {
    int Delta = int(To) - int(At) - 1;
    Fits &= llvm::isInt<8>(Delta);
    Code[At] = char(Delta);
  };
  auto Copy = [&](unsigned From, unsigned To) {
    if (From != To)
      emitRR(Code, 0, 0, 0x89, From, To, false);
  };
  // Under the root-link handoff use the dead reversal cursor C as
  // a fourth lane. This restores the original register assignment after
  // one peeled group and on each backedge. Unfolded walks retain the
  // compact three-way rotation.
  const unsigned Lanes = Forward ? 4 : 3;
  const unsigned Rot[] = {D, Hint, Forward ? C : Prev, Prev};
  auto Lane = [&](unsigned J) { return Rot[J % Lanes]; };
  auto SaveLink = [&](unsigned Old) {
    if (Forward)
      emitRR(Code, 0x66, 0x0f, 0x6e, 0, Old, false);
  };
  emitRR(Code, 0, 0, 0x31, Prev, Prev, false);
  if (Forward)
    emitRR(Code, 0x66, 0x0f, 0x7e, 0, Hint, false);
  // Peel one complete rotation. The preflight proves more than four
  // nodes and all allowed topology edits preserve their count. No null
  // test is needed in the prefix, but every equality test is retained.
  unsigned Start = 0, PrefixHit[4]{}, Hit[4]{}, Miss[3]{}, Join[3]{};
  for (unsigned I = 0; I < (Forward ? 8u : 3u); ++I) {
    const bool Prefix = Forward && I < Lanes;
    const unsigned J = I % Lanes;
    if (!Prefix && !J)
      Start = Code.size();
    unsigned Cur = Lane(J), Next = Lane(J + 1), Old = Lane(J + Lanes - 1);
    if (Forward && I)
      emitWalkMem(Code, 0x8b, B, Cur, Next);
    emitWalkMem(Code, 0x8b, B, Cur, V, true);
    if (!Forward)
      emitWalkMem(Code, 0x8b, B, Cur, Next);
    if (Fold) {
      emitWalkMem(Code, 0x89, B, Cur, Old);
      if (!emitMemOp(Code, Value, 1, Word ? 0x66 : 0, 0, Byte ? 0x38 : 0x39, K,
                     false, Byte && K >= 4))
        return false;
    } else {
      if (!tryFastEncodeInstruction(Value, Code))
        return false;
      emitWalkMem(Code, 0x89, B, Cur, Old);
      if (!tryFastEncodeInstruction(Cmp, Code))
        return false;
    }
    if (Prefix) {
      // Prefix hits share the ordinary hit exits, beyond rel8 reach.
      Code.push_back(0x0f);
      Code.push_back(char(0x84));
      PrefixHit[J] = Code.size();
      appendU32LE(Code, 0);
      continue;
    }
    Hit[J] = Jump(0x74);
    emitRR(Code, 0, 0, 0x85, Next, Next, false);
    if (J + 1 < Lanes)
      Miss[J] = Jump(0x74);
  }
  Bind(Jump(0x75), Start);
  for (unsigned J = Lanes; J--;) {
    if (J + 1 < Lanes)
      Bind(Miss[J], Code.size());
    SaveLink(Lane(J + Lanes - 1));
    Copy(Lane(J), P);
    if (J)
      Join[J - 1] = Jump(0xeb);
  }
  auto BindJoins = [&] {
    for (unsigned J = 0; J + 1 < Lanes; ++J)
      Bind(Join[J], Code.size());
  };
  BindJoins();
  emitRR(Code, 0, 0, 0x31, D, D, false);
  const auto Finish = Jump(0xeb);
  for (unsigned J = 0; J < Lanes; ++J) {
    if (Forward)
      llvm::support::endian::write32le(Code.data() + PrefixHit[J],
                                       Code.size() - PrefixHit[J] - 4);
    Bind(Hit[J], Code.size());
    SaveLink(Lane(J + Lanes - 1));
    // Preserve the matched cursor before restoring its successor.
    if (Lane(J) == C)
      Copy(C, D);
    Copy(Lane(J + 1), C);
    if (Lane(J) != C)
      Copy(Lane(J), D);
    if (J + 1 < Lanes)
      Join[J] = Jump(0xeb);
  }
  BindJoins();
  Copy(D, S);
  emitRR(Code, 0, 0, 0x85, C, C, false);
  const auto Tail = Jump(0x74);
  // Finish the untouched suffix without reading any further payloads.
  const unsigned Loop = Code.size();
  const unsigned Suffix[] = {C, P, S, C, P};
  for (unsigned J = 0; J < 3; ++J) {
    unsigned Cur = Suffix[J], Next = Suffix[J + 1];
    emitWalkMem(Code, 0x8b, B, Cur, Next);
    emitWalkMem(Code, 0x89, B, Cur, Suffix[J + 2]);
    emitRR(Code, 0, 0, 0x85, Next, Next, false);
    if (J < 2)
      Miss[J] = Jump(0x74);
  }
  Bind(Jump(0x75), Loop);
  // Record the predecessor before normalizing the last lane. An
  // empty suffix keeps the predecessor already saved at the hit.
  SaveLink(P);
  Bind(Tail, Code.size());
  Copy(S, P);
  const auto Last = Jump(0xeb);
  Bind(Miss[0], Code.size());
  SaveLink(S);
  Copy(C, P);
  unsigned Skip = Forward ? Jump(0xeb) : 0;
  Bind(Miss[1], Code.size());
  if (Forward) {
    SaveLink(C);
    Bind(Skip, Code.size());
  }
  Bind(Last, Code.size());
  Bind(Finish, Code.size());
  // A folded lane retains the payload pointer in V. Restore the
  // original zero-extended load once unless reversal overwrites V.
  // All link stores were proved disjoint from this payload.
  if (Fold && V != S && V != P && V != R &&
      !tryFastEncodeInstruction(Value, Code))
    return false;
  Copy(P, S);
  if (R != S)
    Copy(P, R);
  emitRR(Code, 0, 0, 0x31, C, C, false);
  if (!Fits)
    return false;
  Out.append(Code.begin(), Code.end());
  return true;
}

// A certificate is valid only inside one closed, versioned outer loop.
// No state survives an exit. Other entries retain the ordinary lowering.
struct WalkVersion {
  using Block = CgBasicBlock;
  static constexpr unsigned Limit = 32;
  SmallVector<char, 768> Code;
  SmallVector<std::pair<unsigned, unsigned>, 16> Jumps;
  // Internal lookup labels are independent of the maximum guest CFG span.
  static constexpr unsigned Restore = Limit + 43, Slow = Restore + 1;
  static constexpr unsigned RelearnWindow = LoopProofPolicy::summaries().Trial;
  unsigned Labels[Slow + 1]{};
  unsigned First, Last;

  static constexpr unsigned Unconditional = 16;

  void jump(unsigned Label, unsigned Cond = Unconditional) {
    if (Cond == Unconditional)
      Code.push_back(char(0xe9));
    else {
      Code.push_back(0x0f);
      Code.push_back(char(0x80 + Cond));
    }
    Jumps.emplace_back(Code.size(), Label);
    appendU32LE(Code, 0);
  }

  // Compare the unsigned age of an observation against a request budget.
  // Each client proves a positive unit countdown. XMM stamps are local to
  // one execution of the region. A zero stamp is older than any trial.
  static unsigned taken(LoopProofPolicy::Gate Gate) {
    return Gate.Below ? X86::COND_B : X86::COND_AE;
  }

  unsigned checkProofAge(unsigned Origin, unsigned Trips, unsigned Scratch,
                         LoopProofPolicy::Gate Gate) {
    ZEN_ASSERT(Gate.Threshold <= 127);
    emitRR(Code, 0x66, 0x0f, 0x7e, Origin, Scratch, false);
    emitRR(Code, 0, 0, 0x29, Trips, Scratch, false);
    emitRR(Code, 0, 0, 0x83, 7, Scratch, false);
    Code.push_back(Gate.Threshold);
    return taken(Gate);
  }

  struct Promotion {
    const CgInstruction *Detach = nullptr;
    unsigned Head = 0;
  };

  // Keep the access recipe separate from the lifetime of its facts.
  // Direct pointers have an empty address prefix. Indexed pools replay
  // that prefix even on a head hit, where the key load itself is elided.
  struct LookupAccess {
    Promotion Move;
    SmallVector<char, 16> Read, Compare, Advance;
    unsigned AddressBytes = 0;
    unsigned AddressShift = 0;
    unsigned Address;
    bool Tagged = false;
    bool GuardScratch = false;
    bool RepairScratch = false;
    // Optional clock for post-store maintenance. A fixed root otherwise
    // needs no XMM7, so keep its original repair path under pressure.
    bool RepairWindow = true;
    // An optional exact negative for mutable lookups. A live XMM10
    // still allows the ordinary key repair in XMM9.
    bool MissingScratch = true;
    bool Measure = false;
    bool CanRepeat = false;
    bool Retain = false;
    bool ComputedKey = false;
    bool RootFromKey = false;
    bool FitsProofs = false;
    bool DisjointWrites = false;
    bool HasOutput = false;
    // Complete key-word replacements can only add a possible member.
    // No topology or exact position may be inferred from this register.
    unsigned PatchKey = 16;
    // A whole link store at a scaled index may change any reachable
    // suffix. Check this address against all learned tail dependencies.
    unsigned LinkIndex = 16;
    bool PatchBeforeLink = false;
    unsigned StoreIndex = 0;
    uint32_t SafeOffsets = 0;
    unsigned StoreValue = 16;
    int32_t KeyDelta = 0;
    unsigned StableHead = 16;
  };

  // Prove that the base still denotes the defined memory and that the
  // temporary XMM registers used by the bounded preflight are dead.
  static bool privateBase(const Block &Outer, unsigned Base, WalkMemory Memory,
                          LookupAccess *Lookup = nullptr,
                          bool *ProbeHistory = nullptr,
                          bool *ProbePairs = nullptr) {
    auto &MF = *Outer.getParent();
    const auto *TRI = &MF.getRegisterInfo();
    bool Found = false;
    unsigned Budget = 1536;
    if (MF.size() > 256)
      return false;
    for (auto *B : MF) {
      if (!B->getNumber() && B->pred_size())
        return false;
      if (B->getNumber() < Outer.getNumber())
        for (auto *Pred : B->predecessors())
          if (Pred->getNumber() >= Outer.getNumber())
            return false;
      for (auto &MI : *B) {
        if (!Budget--)
          return false;
        for (auto &Op : MI) {
          if (!Op.isReg() || !Op.getReg())
            continue;
          if (ProbeHistory && *ProbeHistory &&
              (TRI->regsOverlap(Op.getReg(), X86::XMM5) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM6) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM7) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM8)))
            *ProbeHistory = false;
          if (ProbePairs && *ProbePairs &&
              TRI->regsOverlap(Op.getReg(), X86::XMM9))
            *ProbePairs = false;
          if (Lookup && Lookup->Retain &&
              (TRI->regsOverlap(Op.getReg(), X86::XMM11) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM12) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM13) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM14) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM15)))
            Lookup->Retain = false;
          if (Lookup && Lookup->CanRepeat &&
              (TRI->regsOverlap(Op.getReg(), X86::XMM9) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM10)))
            Lookup->CanRepeat = false;
          if (Lookup && Lookup->RepairScratch &&
              TRI->regsOverlap(Op.getReg(), X86::XMM10))
            Lookup->MissingScratch = false;
          if (Lookup && Lookup->RepairScratch &&
              TRI->regsOverlap(Op.getReg(), X86::XMM7))
            Lookup->RepairWindow = false;
          if (Lookup && Lookup->RepairScratch &&
              TRI->regsOverlap(Op.getReg(), X86::XMM9))
            Lookup->RepairScratch = false;
          if (Lookup && (Lookup->Measure || Lookup->GuardScratch) &&
              TRI->regsOverlap(Op.getReg(), X86::XMM8)) {
            Lookup->Measure = false;
            Lookup->GuardScratch = false;
          }
          if (Lookup && Lookup->Tagged &&
              (TRI->regsOverlap(Op.getReg(), X86::XMM5) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM6) ||
               TRI->regsOverlap(Op.getReg(), X86::XMM7)))
            return false;
          for (unsigned X :
               {X86::XMM0, X86::XMM1, X86::XMM2, X86::XMM3, X86::XMM4})
            if (TRI->regsOverlap(Op.getReg(), X))
              return false;
        }
        if (B->getNumber() >= Outer.getNumber())
          continue;
        if (MI.isCall() || (!Found && MI.isTerminator()))
          return false;
        if (!Found && !B->getNumber() && MI.getOpcode() == X86::MOV64rm &&
            MI.getOperand(0).getReg() == Base &&
            MI.getOperand(1).getReg() == X86::RDI &&
            !MI.getOperand(3).getReg() && MI.getOperand(4).isImm() &&
            uint64_t(MI.getOperand(4).getImm()) == Memory.BaseOffset &&
            !MI.getOperand(5).getReg()) {
          Found = true;
        } else if (MI.modifiesRegister(Found ? Base : unsigned(X86::RDI), TRI))
          return false;
      }
    }
    return Found;
  }

  // p and q are respectively the link address and the pointer at p+4.
  // Bound all preflight reads by the initial size, before any speculative
  // access. Require aligned records, all below every four-byte payload.
  // Reaching null within the budget proves acyclicity.
  void guard(unsigned B, unsigned H, unsigned Trips, uint32_t Pages) {
    emitRR(Code, 0, 0, 0x83, 7, Trips, false);
    Code.push_back(32);
    jump(Slow, X86::COND_L);
    // Only the guard borrows GPRs. Save full-width values, including
    // values live on fallback, without touching the stack or guest.
    unsigned G[5], N = 0;
    for (unsigned R : {0u, 1u, 2u, 6u, 7u, 8u, 9u}) {
      if (R != B && R != H)
        G[N++] = R;
      if (N == 5)
        break;
    }
    for (unsigned I = 0; I < 5; ++I)
      emitRR(Code, 0x66, 0x0f, 0x6e, I, G[I], true);
    const unsigned P = G[0], Q = G[1], Max = G[2], Min = G[3], Left = G[4];
    // Cap speculation at 2 GiB even on a larger initial memory.
    const auto Size = std::min(Pages, 32768u) << 16;
    auto LimitAddress = [&](unsigned Reg, unsigned Width) {
      emitRR(Code, 0, 0, 0x81, 7, Reg, false);
      appendU32LE(Code, Size - Width);
      jump(Restore, X86::COND_A);
      emitRR(Code, 0, 0, 0xf7, 0, Reg, false);
      appendU32LE(Code, Width - 1);
      jump(Restore, X86::COND_NE);
    };
    emitRR(Code, 0, 0, 0x89, H, P, false);
    emitRR(Code, 0, 0, 0x39, H, P, true);
    jump(Restore, X86::COND_NE);
    emitRR(Code, 0, 0, 0x85, P, P, false);
    jump(Restore, X86::COND_E);
    WalkCheckpoint::init(Code, Max, 0);
    WalkCheckpoint::init(Code, Min, ~0u);
    constexpr unsigned MaxProbes = 4096, MinNodes = 20;
    static_assert(MinNodes > 4, "the peeled rotation must have a successor");
    WalkCheckpoint::init(Code, Left, MaxProbes);
    const auto Loop = Code.size();
    LimitAddress(P, 8);
    emitWalkMem(Code, 0x8b, B, P, Q, true);
    LimitAddress(Q, 4);
    emitRR(Code, 0, 0, 0x39, P, Max, false);
    emitRR(Code, 0, 0x0f, 0x42, Max, P, false);
    emitRR(Code, 0, 0, 0x39, Q, Min, false);
    emitRR(Code, 0, 0x0f, 0x47, Min, Q, false);
    emitWalkMem(Code, 0x8b, B, P, P);
    emitRR(Code, 0, 0, 0xff, 1, Left, false);
    jump(Restore, X86::COND_E);
    emitRR(Code, 0, 0, 0x85, P, P, false);
    Code.push_back(0x75);
    ZEN_ASSERT(llvm::isInt<8>(int(Loop) - int(Code.size()) - 1));
    Code.push_back(char(int(Loop) - int(Code.size()) - 1));
    emitRR(Code, 0, 0, 0x81, 7, Left, false);
    appendU32LE(Code, MaxProbes - MinNodes);
    jump(Restore, X86::COND_A);
    emitRR(Code, 0, 0, 0x83, 1, Max, false);
    Code.push_back(7);
    emitRR(Code, 0, 0, 0x39, Min, Max, false);
    jump(Restore, X86::COND_AE);
    for (unsigned I = 0; I < 5; ++I)
      emitRR(Code, 0x66, 0x0f, 0x7e, I, G[I], true);
    if (!Splices.empty())
      emitWalkMem(Code, 0x6e, B, H, 0);
    jump(0);
    Labels[Restore] = Code.size();
    for (unsigned I = 0; I < 5; ++I)
      emitRR(Code, 0x66, 0x0f, 0x7e, I, G[I], true);
    jump(Slow);
  }

  // Follow the acyclic suffix after the reversal. The only optional link
  // edits allowed detach the matched node's successor and insert it after
  // the new head. Read the head link *after* detaching, since the match
  // can itself be the head. This permutation preserves the certificate.
  enum Fact : uint8_t { Unknown, Root, Match, Next, After, Front };
  struct State {
    Fact Values[16]{};
    unsigned Phase = 0;
    bool Hit = false, HasNext = false;
    Fact get(unsigned Reg) const {
      unsigned R = encodeGPR32(Reg);
      if (R >= 16)
        R = encodeGPR64(Reg);
      return R < 16 ? Values[R] : Unknown;
    }
  };
  // Writes completing a proven splice replace the link carried
  // from reversal. Intermediate writes can alias the root, so the
  // carried value cannot be consumed during a partial splice.
  SmallVector<const CgInstruction *, 4> Splices;
  // A join may reach the same load with different facts. Keep a
  // candidate only when every visit proves the pre-splice root link.
  SmallVector<std::pair<const CgInstruction *, bool>, 4> LinkLoads;
  bool forward(const CgInstruction &MI) const {
    if (!Splices.empty() && MI.getOpcode() == X86::MOV32rm)
      for (const auto &Load : LinkLoads)
        if (Load.first == &MI)
          return Load.second;
    return false;
  }
  unsigned Budget = 128;
  bool suffix(const Block &BB, State S, unsigned Base, unsigned Head) {
    const auto *TRI = &BB.getParent()->getRegisterInfo();
    Fact Test = Unknown;
    for (auto &MI : BB) {
      if (!Budget--)
        return false;
      auto Reg = [&](unsigned I) { return MI.getOperand(I).getReg(); };
      const auto Op = MI.getOpcode();
      if (MI.isBranch()) {
        if (BB.getNumber() == Last)
          return (S.Phase == 0 || S.Phase == 3) && S.get(Head) == Root;
        auto *Target = MI.getOperand(0).getMBB();
        if (Op == X86::JMP_1)
          return suffix(*Target, S, Base, Head);
        auto Taken = S;
        auto CC = MI.getOperand(1).getImm();
        if (CC == X86::COND_E || CC == X86::COND_NE) {
          State &Nonzero = CC == X86::COND_E ? S : Taken;
          if (Test == Match)
            Nonzero.Hit = true;
          if (Test == Next)
            Nonzero.HasNext = true;
        }
        if (!suffix(*Target, Taken, Base, Head))
          return false;
        break;
      }
      Test = Unknown;
      if (Op == X86::TEST32rr && Reg(0) == Reg(1))
        Test = S.get(Reg(0));
      Fact Result = Unknown;
      if (Op == X86::MOV32rr)
        Result = S.get(Reg(1));
      auto Link = [&](unsigned I) {
        return Reg(I) == Base && MI.getOperand(I + 1).getImm() == 1 &&
               MI.getOperand(I + 3).isImm() && !MI.getOperand(I + 3).getImm() &&
               !Reg(I + 4);
      };
      if (Op == X86::MOV32rm && Link(1)) {
        const Fact Index = S.get(Reg(3));
        auto It = llvm::find_if(LinkLoads,
                                [&](const auto &L) { return L.first == &MI; });
        bool Available = Index == Root && !S.Phase;
        if (It == LinkLoads.end())
          LinkLoads.emplace_back(&MI, Available);
        else
          It->second &= Available;
        if (Index == Match && S.Hit && !S.Phase)
          Result = Next;
        if (Index == Next && S.HasNext && !S.Phase)
          Result = After;
        if (Index == Root && S.Phase == 1)
          Result = Front;
      }
      if (MI.mayStore()) {
        if ((Op == X86::MOV64mr || Op == X86::MOV32mr) && Reg(0) == X86::RBP &&
            !Reg(2) && !Reg(4) && MI.getOperand(3).isImm() &&
            MI.getOperand(3).getImm() < 0)
          continue;
        if (Op != X86::MOV32mr || !Link(0))
          return false;
        const auto Index = S.get(Reg(2)), Value = S.get(Reg(5));
        if (!S.Phase && Index == Match && Value == After)
          S.Phase = 1;
        else if (S.Phase == 1 && Index == Next && Value == Front)
          S.Phase = 2;
        else if (S.Phase == 2 && Index == Root && Value == Next) {
          S.Phase = 3;
          Splices.push_back(&MI);
        } else
          return false;
        continue;
      }
      for (unsigned I = 0; I < 16; ++I)
        if (S.Values[I] != Unknown && MI.modifiesRegister(GPR[I], TRI))
          S.Values[I] = Unknown;
      if (Result != Unknown)
        S.Values[encodeGPR32(Reg(0))] = Result;
    }
    return BB.getNumber() < Last &&
           suffix(*LoopDispatch::next(BB), S, Base, Head);
  }

  static constexpr unsigned GPR[] = {X86::RAX, X86::RCX, X86::RDX, X86::RBX,
                                     X86::RSP, X86::RBP, X86::RSI, X86::RDI,
                                     X86::R8,  X86::R9,  X86::R10, X86::R11,
                                     X86::R12, X86::R13, X86::R14, X86::R15};
  static bool test(const CgInstruction &I, unsigned Reg) {
    return I.getOpcode() == X86::TEST32rr && I.getOperand(0).getReg() == Reg &&
           I.getOperand(1).getReg() == Reg;
  }

  // Hit and miss must converge directly at the same reversal. The only
  // optional side effects are clearing an already null cursor and testing
  // the non-null root.
  static bool exits(const Block &Search, const Block &Reverse, unsigned D,
                    unsigned H) {
    auto *Hit = Search.back().getOperand(0).getMBB();
    auto *L = LoopDispatch::next(Search);
    auto *Miss = L->back().getOpcode() == X86::JMP_1
                     ? L->back().getOperand(0).getMBB()
                     : LoopDispatch::next(*L);
    for (unsigned I = 0; I < 6 && Miss != Hit; ++I) {
      if (!Miss || !Miss->getNumber())
        return false;
      if (Miss->empty()) {
        Miss = LoopDispatch::next(*Miss);
        continue;
      }
      if (!llvm::hasSingleElement(*Miss))
        return false;
      auto &M = Miss->front();
      if (M.getOpcode() == X86::JMP_1)
        Miss = M.getOperand(0).getMBB();
      else if (M.getOpcode() == X86::XOR32rr && M.getOperand(0).getReg() == D &&
               M.getOperand(1).getReg() == D && M.getOperand(2).getReg() == D)
        Miss = LoopDispatch::next(*Miss);
      else
        return false;
    }
    if (Hit != Miss)
      return false;
    if (!Hit->empty() && test(Hit->front(), H) &&
        std::distance(Hit->begin(), Hit->end()) == 2 &&
        Hit->back().getOpcode() == X86::JCC_1 &&
        Hit->back().getOperand(1).getImm() == X86::COND_NE)
      Hit = Hit->back().getOperand(0).getMBB();
    if (!llvm::hasSingleElement(*Hit) || LoopDispatch::next(*Hit) != &Reverse)
      return false;
    auto &Zero = Hit->front();
    auto P = std::prev(Reverse.end(), 3)->getOperand(0).getReg();
    return Zero.getOpcode() == X86::XOR32rr &&
           Zero.getOperand(0).getReg() == P &&
           Zero.getOperand(1).getReg() == P && Zero.getOperand(2).getReg() == P;
  }

  // For direct indexed loads, an i32 shift fixes the low address bits
  // even across wraparound. Compare byte intervals modulo that alignment,
  // including a store straddling the next record. Widen narrow loads to
  // four bytes conservatively. Indirect payloads have no such alignment.
  static bool separateField(const CgInstruction &Store,
                            const CgInstruction *Previous, unsigned Shift,
                            const CgInstruction &Link,
                            const CgInstruction &Key) {
    const auto Index = Store.getOperand(2).getReg();
    if (Index) {
      if (!Previous || Previous->getOpcode() != X86::SHL32ri ||
          Store.getOperand(1).getImm() != 1)
        return false;
      unsigned R = encodeGPR32(Previous->getOperand(0).getReg());
      if (R >= 16 || GPR[R] != Index)
        return false;
      Shift = std::min(Shift, unsigned(Previous->getOperand(2).getImm()) & 31);
    }
    if (Shift < 3 || !Store.getOperand(3).isImm())
      return false;
    const uint32_t Offset = Store.getOperand(3).getImm();
    for (auto *Load : {&Link, &Key}) {
      if (!Load->getOperand(4).isImm())
        return false;
      const uint32_t Field = Load->getOperand(4).getImm();
      if (!LoopProofFields::separate(Offset, Field, Shift))
        return false;
    }
    return true;
  }

  // Prove the forward-link data flow of a move to the front. The
  // candidate predecessor may come from untrusted memory. Its actual
  // address is checked against the search path at the detach store.
  static Promotion planPromotion(const Block &Update, const Block &Join,
                                 const Block &Latch, unsigned H, unsigned D,
                                 unsigned Shift, const CgInstruction &Link,
                                 const CgInstruction &Key) {
    if (H >= 16 || H == D || Shift < 3 ||
        std::distance(Latch.begin(), Latch.end()) != 3 ||
        !Link.getOperand(4).isImm() || !Key.getOperand(4).isImm())
      return {};
    const auto *TRI = &Join.getParent()->getRegisterInfo();
    for (auto &MI : Join)
      if (MI.modifiesRegister(GPR[D], TRI) || MI.modifiesRegister(GPR[H], TRI))
        return {};
    const auto Base = Link.getOperand(1).getReg();
    const auto Offset = Link.getOperand(4).getImm();
    const auto Field = Key.getOperand(4).getImm();
    if (!LoopProofFields::separate(Offset, Field, Shift))
      return {};

    // Track only the two required edits P.next = D.next, D.next = H,
    // and the new root H = D. Other fields may change independently.
    // No instruction in the update consumes incoming condition codes.
    enum Value { Other, Head, Node, Successor, Scaled, NodeAddress };
    Value Values[16]{};
    Values[D] = Node;
    Values[H] = Head;
    const CgInstruction *Detach = nullptr;
    bool Attached = false;
    for (auto &MI : Update) {
      const auto Op = MI.getOpcode();
      auto Reg = [&](unsigned I) { return MI.getOperand(I).getReg(); };
      auto Get = [&](unsigned I) {
        unsigned R = encodeGPR32(Reg(I));
        if (R >= 16)
          R = encodeGPR64(Reg(I));
        return R < 16 ? Values[R] : Other;
      };
      if (Op == X86::MOV32mr) {
        if (MI.getOperand(1).getImm() != 1 || !MI.getOperand(3).isImm() ||
            (Get(2) != Scaled && Get(2) != NodeAddress))
          return {};
        const auto Disp = MI.getOperand(3).getImm();
        if (LoopProofFields::separate(Disp, Offset, Shift) &&
            LoopProofFields::separate(Disp, Field, Shift))
          continue;
        if (Disp != Offset)
          return {};
        if (!Detach && Get(5) == Successor)
          Detach = &MI;
        else if (Detach && !Attached && Get(2) == NodeAddress && Get(5) == Head)
          Attached = true;
        else
          return {};
        continue;
      }
      if (Op != X86::MOV32rr && Op != X86::SHL32ri && Op != X86::MOV32rm &&
          Op != X86::XOR32rr)
        return {};
      const unsigned R = encodeGPR32(Reg(0));
      if (R >= 16 || R == D)
        return {};
      Value Result = Other;
      if (Op == X86::MOV32rr)
        Result = Get(1);
      if (Op == X86::SHL32ri &&
          (unsigned(MI.getOperand(2).getImm()) & 31) == Shift)
        Result = Get(1) == Node ? NodeAddress : Scaled;
      if (Op == X86::MOV32rm && !Detach && Reg(1) == Base &&
          MI.getOperand(2).getImm() == 1 && Get(3) == NodeAddress &&
          MI.getOperand(4).isImm() && MI.getOperand(4).getImm() == Offset &&
          !Reg(5))
        Result = Successor;
      Values[R] = Result;
    }
    return Attached && Values[H] == Node ? Promotion{Detach, H} : Promotion{};
  }

  // A read-only linear probe has only two changing registers. For a
  // fixed cursor and key its first exit (match, sentinel or exhaustion)
  // fixes both of them. Observe that exit once, never read ahead.
  template <typename Encode>
  bool buildProbe(const Block &Outer, const Block &Latch, WalkMemory Memory,
                  unsigned Trips, const CgInstruction *Decrement,
                  const Encode &Emit) {
    auto &F = *Outer.getParent();
    auto &Scan = *F.getCgBasicBlock(First + 1);
    auto &Next = *F.getCgBasicBlock(First + 2);
    if (!Decrement || std::distance(Scan.begin(), Scan.end()) != 3 ||
        Next.empty())
      return false;
    auto Branch = [](const Block &B, const Block &To, unsigned CC) {
      const auto &J = B.back();
      return J.getOpcode() == X86::JCC_1 && J.getOperand(0).getMBB() == &To &&
             J.getOperand(1).getImm() == CC;
    };
    auto &Load = Scan.front();
    auto &Cmp = *std::next(Scan.begin());
    if (Load.getOpcode() != X86::MOV32rm || Load.getOperand(2).getImm() != 1 ||
        !Load.getOperand(4).isImm() || Load.getOperand(5).getReg() ||
        Cmp.getOpcode() != X86::CMP32rr ||
        Cmp.getOperand(0).getReg() != Load.getOperand(0).getReg() ||
        !Branch(Scan, Latch, X86::COND_E))
      return false;
    const bool Sentinel = test(Next.front(), Load.getOperand(0).getReg());
    if (Sentinel && (std::distance(Next.begin(), Next.end()) != 2 ||
                     !Branch(Next, Latch, X86::COND_E)))
      return false;
    if (First + 2 + Sentinel >= Last)
      return false;
    auto &Step = *F.getCgBasicBlock(First + 2 + Sentinel);
    const auto Size = std::distance(Step.begin(), Step.end());
    if ((Size != 3 && Size != 4) || !Branch(Step, Scan, X86::COND_NE))
      return false;
    for (unsigned I = Step.getNumber() + 1; I < Last; ++I)
      if (!F.getCgBasicBlock(I)->empty())
        return false;
    const auto &Add = Step.front();
    const auto &Stop = *std::prev(Step.end(), 2);
    // AND sets ZF directly when the masked cursor stops at zero.
    const bool MaskTestsZero =
        Sentinel && Size == 3 &&
        (Stop.getOpcode() == X86::AND32ri || Stop.getOpcode() == X86::AND32ri8);
    if (Add.getOpcode() != X86::LEA64_32r || Add.getOperand(3).getReg() ||
        !Add.getOperand(4).isImm() || Add.getOperand(5).getReg() ||
        Add.getOperand(4).getImm() <= 0 || Add.getOperand(4).getImm() > 32 ||
        (!MaskTestsZero && ((Stop.getOpcode() != X86::CMP32ri &&
                             Stop.getOpcode() != X86::CMP32ri8) ||
                            !Stop.getOperand(1).isImm())) ||
        Stop.getOperand(0).getReg() != Add.getOperand(0).getReg())
      return false;
    uint32_t WrapMask = UINT32_MAX;
    if (Size == 4 || MaskTestsZero) {
      const auto &Mask = *std::next(Step.begin());
      if ((Mask.getOpcode() != X86::AND32ri &&
           Mask.getOpcode() != X86::AND32ri8) ||
          Mask.getOperand(0).getReg() != Add.getOperand(0).getReg() ||
          Mask.getOperand(1).getReg() != Add.getOperand(0).getReg() ||
          !Mask.getOperand(2).isImm())
        return false;
      WrapMask = uint32_t(Mask.getOperand(2).getImm());
    }
    const unsigned Base = Load.getOperand(1).getReg();
    const unsigned D = encodeGPR32(Add.getOperand(0).getReg());
    const unsigned V = encodeGPR32(Load.getOperand(0).getReg());
    const unsigned K = encodeGPR32(Cmp.getOperand(1).getReg());
    unsigned Seen = 0;
    for (unsigned R : {unsigned(encodeGPR64(Base)), D, V, K, Trips}) {
      if (R >= 16 || R == 4 || (Seen & (1u << R)))
        return false;
      Seen |= 1u << R;
    }
    if (Add.getOperand(1).getReg() != GPR[D] ||
        Load.getOperand(3).getReg() != GPR[D])
      return false;

    const auto *TRI = &F.getRegisterInfo();
    const CgInstruction *Root = nullptr;
    unsigned Count = 0;
    // The prefix still executes on every request. No writes, calls or
    // incoming flags can connect it to the outcome of an earlier scan.
    for (auto *B : {&Outer, &Latch}) {
      for (auto &MI : *B) {
        if (++Count > 32 || MI.mayStore() || MI.isCall() || MI.isReturn() ||
            (MI.isTerminator() && &MI != &Latch.back()) ||
            MI.modifiesRegister(X86::RSP, TRI) ||
            MI.modifiesRegister(X86::RBP, TRI) ||
            MI.modifiesRegister(Base, TRI) ||
            (&MI != Decrement && MI.modifiesRegister(GPR[Trips], TRI)) ||
            (&MI != &Latch.back() && MI.readsRegister(X86::EFLAGS, TRI)))
          return false;
        if (B == &Outer && MI.modifiesRegister(GPR[D], TRI))
          Root = &MI;
      }
    }
    const uint32_t Bound = MaskTestsZero ? 0 : Stop.getOperand(1).getImm();
    const int64_t Offset = Load.getOperand(4).getImm();
    // Only low-bit ring masks preserve every four-byte successor until wrap.
    // No speculative load may extend past the initial private memory.
    bool Pairs =
        Sentinel && (Size == 4 || MaskTestsZero) &&
        Add.getOperand(4).getImm() == 4 &&
        (MaskTestsZero || Stop.getOpcode() == X86::CMP32ri ||
         llvm::isInt<8>(Stop.getOperand(1).getImm())) &&
        (std::next(Step.begin())->getOpcode() == X86::AND32ri ||
         llvm::isInt<8>(std::next(Step.begin())->getOperand(2).getImm())) &&
        Bound <= WrapMask && WrapMask >= 63 &&
        (WrapMask & (WrapMask + 1)) == 0 && WrapMask < INT32_MAX &&
        Offset >= 0 && Offset <= INT32_MAX &&
        uint64_t(WrapMask) + Offset + 4 <=
            (uint64_t(Memory.InitialPages) << 16);
    // The complete cursor, including its zero upper half, participates
    // in the first load. A subregister write is not sufficient.
    bool Wide = true;
    if (!Root ||
        (Root->getOpcode() != X86::MOV32rm &&
         Root->getOpcode() != X86::LEA64_32r) ||
        Root->getOperand(0).getReg() != Add.getOperand(0).getReg() ||
        !privateBase(Outer, Base, Memory, nullptr, &Wide, &Pairs))
      return false;

    auto Copy = [&](const Block &B) {
      for (auto &MI : *F.getCgBasicBlock(B.getNumber()))
        if (!MI.isTerminator() && !isMetaInstruction(MI) && !Emit(MI, Code))
          return false;
      return true;
    };
    auto Save = [&](unsigned X, unsigned R) {
      emitRR(Code, 0x66, 0x0f, 0x6e, X, R, false);
    };
    auto Reload = [&](unsigned X, unsigned R) {
      emitRR(Code, 0x66, 0x0f, 0x7e, X, R, false);
    };
    // The low lane always carries the newest complete result. Keep the
    // adjacent-only version when scratch is live or the wider clone grows
    // past its budget. Neither version borrows stack or guest storage.
    uint8_t *Hint = nullptr;
    auto Build = [&](bool History, bool RingGroups) {
      enum {
        Tag,
        Query,
        Terminal,
        Value,
        Origin,
        HitWord,
        Tmp,
        Mask,
        Empty,
        Upper
      };
      static_assert(Origin < 5 && Empty < 9 && Upper < 10, "see privateBase");
      constexpr auto Plan = LoopProofPolicy::positions();
      static_assert(!Plan.renew().Below && Plan.renew(32).Threshold <= 127,
                    "renew on unsigned stride threshold");
      static_assert(Plan.Capacity == 4, "one SSE2 history bank");
      static_assert(Plan.Price.usesToRepay() == 1,
                    "one qualifying skip renews the trial");
      const unsigned Result = History ? unsigned(HitWord) : unsigned(Value);
      const unsigned Threshold =
          Plan.renew(Add.getOperand(4).getImm()).Threshold;
      enum {
        Learn,
        Read,
        Complete,
        Warm,
        Charge,
        Commit,
        Expired,
        End,
        Older,
        Grade,
        ColdGroup,
        ColdFound,
        ColdRead,
        ColdDone,
        Group,
        Found,
        Retry,
        ShortScan,
        Direct,
        HeadRead,
        EmptyRun,
        SecondMiss,
        GiveUp,
        Suffix,
        Renewed,
        FinishSuffix,
        PriceDepth,
        RetireTrial,
        ProbeAgain,
        DeepSample,
        Observe,
        Control,
        MarkUnpaid,
        CheckDebt,
        Scheduled,
        ColdStart,
        RestoreLatch,
        PaidEnd,
        LastGroup,
        LastMiss,
        FinalWord
      };
      auto Op = [&](unsigned O, unsigned L, unsigned R) {
        emitRR(Code, 0x66, 0x0f, O, L, R, false);
      };
      auto Slide = [&](unsigned X) {
        Op(0x73, 7, X);
        Code.push_back(4);
      };
      auto Push = [&](unsigned X, unsigned R) {
        if (!History) {
          Save(X, R);
          return;
        }
        Slide(X);
        Save(Tmp, R);
        Op(0xeb, X, Tmp);
      };

      // Only an unmasked four-byte stride can span four consecutive words.
      // The entire prefix through Bound must fit in the initial memory. A
      // changed or unaligned start needs no assumption about the last scan.
      const bool Groups =
          History && !Sentinel && Size == 3 &&
          Add.getOperand(4).getImm() == 4 && Bound >= 32 &&
          (Stop.getOpcode() == X86::CMP32ri ||
           llvm::isInt<8>(Stop.getOperand(1).getImm())) &&
          Offset >= 0 && Offset <= INT32_MAX &&
          uint64_t(Bound) + Offset <= (uint64_t(Memory.InitialPages) << 16);
      const bool ReuseSuffix = Groups || RingGroups;
      if (ReuseSuffix && !Hint && Memory.DeferredWalk &&
          Memory.DeferredWalk->ProbeFeedback)
        Hint = Memory.DeferredWalk->ProbeFeedback->take();
      const bool Feedback = ReuseSuffix && Hint;
      auto Search = [&](unsigned Scalar, unsigned Done, unsigned Group,
                        unsigned Found) {
        if (Groups) {
          Save(Tmp, K);
          Op(0x70, Tmp, Tmp);
          Code.push_back(0);
          // The single group leaves exhaustion and its final loaded
          // word to the scalar tail. Test before adding, including at wrap.
          Labels[Group] = Code.size();
          emitRR(Code, 0, 0, 0x81, 7, D, false);
          // Only the cold scan can borrow HitWord. The bound
          // covers both unaligned loads and leaves exhaustion scalar.
          // PACKSSDW keeps comparison masks in order, with two bits per
          // word. Undo the intermediate advance and double BSF below.
          const bool Pair = Feedback && Group == ColdGroup && Bound >= 64;
          appendU32LE(Code, Bound - (Pair ? 32 : 16));
          jump(Pair ? LastGroup : Scalar, Pair ? X86::COND_A : X86::COND_AE);
          auto CompareGroup = [&](unsigned X) {
            if (!emitMemOp(Code, Load, 1, 0xf3, 0x0f, 0x6f, X, false))
              return false;
            Op(0x76, X, Tmp);
            return true;
          };
          auto AdvanceGroup = [&] {
            emitRR(Code, 0, 0, 0x83, 0, D, false);
            Code.push_back(16);
          };
          if (!CompareGroup(Mask))
            return false;
          if (Pair) {
            AdvanceGroup();
            if (!CompareGroup(HitWord))
              return false;
            Op(0x6b, Mask, HitWord);
          }
          Op(0xd7, V, Mask);
          emitRR(Code, 0, 0, 0x85, V, V, false);
          jump(Found, X86::COND_NE);
          if (Pair) {
            emitRR(Code, 0, 0, 0x81, 7, D, false);
            appendU32LE(Code, Bound - 16);
            jump(FinalWord, X86::COND_E);
          }
          AdvanceGroup();
          jump(Group);
          Labels[Found] = Code.size();
          emitRR(Code, 0, 0x0f, 0xbc, V, V, false);
          if (Pair) {
            emitRR(Code, 0, 0, 0x83, 5, D, false);
            Code.push_back(16);
            emitRR(Code, 0, 0, 0x01, V, D, false);
          }
          emitRR(Code, 0, 0, 0x01, V, D, false);
          emitRR(Code, 0, 0, 0x89, K, V, false);
          jump(Done);
          if (Pair) {
            // At exact exhaustion restore the last word as well as
            // the terminal cursor through the original scalar step.
            Labels[FinalWord] = Code.size();
            emitRR(Code, 0, 0, 0x83, 0, D, false);
            Code.push_back(12);
            jump(Scalar);
            // A shorter remainder can still use one group.
            // Keep the last demanded value on exhaustion in scalar code.
            Labels[LastGroup] = Code.size();
            emitRR(Code, 0, 0, 0x81, 7, D, false);
            appendU32LE(Code, Bound - 16);
            jump(Scalar, X86::COND_AE);
            if (!CompareGroup(Mask))
              return false;
            Op(0xd7, V, Mask);
            emitRR(Code, 0, 0, 0x85, V, V, false);
            jump(LastMiss, X86::COND_E);
            emitRR(Code, 0, 0x0f, 0xbc, V, V, false);
            emitRR(Code, 0, 0, 0x01, V, D, false);
            emitRR(Code, 0, 0, 0x89, K, V, false);
            jump(Done);
            Labels[LastMiss] = Code.size();
            AdvanceGroup();
          }
        }
        Labels[Scalar] = Code.size();
        if (!Copy(Scan))
          return false;
        jump(Done, X86::COND_E);
        if (Sentinel) {
          if (!Copy(Next))
            return false;
          jump(Done, X86::COND_E);
        }
        if (!Copy(Step))
          return false;
        jump(Scalar, X86::COND_NE);
        if (Done != Complete)
          jump(Done);
        return true;
      };
      // Bypass the comparison on the first request. Every path to Warm
      // must have observed and committed one complete search.
      emitRR(Code, 0, 0, 0x83, 7, Trips, false);
      Code.push_back(WalkProofPolicy::Trial);
      jump(Slow, X86::COND_L);
      // Zero offset and zero word are valid. Mark all lanes empty.
      if (History)
        Op(0x76, Empty, Empty);
      Save(Origin, Trips);
      if (RingGroups)
        Op(0xef, Upper, Upper);
      if (!Copy(Outer))
        return false;
      // Unpaid sets both low bits. A compact recovery clears bit
      // zero, leaving a provisional trial. A full admission clears
      // both. No state can validate a match. Advance the high six bits
      // independently on each eligible batch. Adding 16 modulo 63
      // with end-around carry visits every phase before repeating.
      // This avoids locking onto the same power-of-two replay window.
      constexpr unsigned Unpaid = 1;
      constexpr unsigned Provisional = 2;
      constexpr unsigned StateMask = Unpaid | Provisional;
      static_assert(Plan.Capacity < Plan.Trial && Plan.Trial <= 127);
      constexpr unsigned PhaseUnit = 1 << 2;
      constexpr unsigned PhaseStep = 16 * PhaseUnit;
      constexpr unsigned SkipMask = (0x30 | 1) * PhaseUnit;
      constexpr unsigned ExtraSamples = 2;
      constexpr unsigned ControlFloor = 0x80 >> ExtraSamples;
      constexpr unsigned FeedbackBytes = 64;
      // V is dead on entry and before Reload(Result). Address one hint
      // byte with a zero disp8 (rbp/r13) and a SIB for r12.
      auto HintOp = [&](unsigned Opcode, unsigned Extension, unsigned Address,
                        bool ReuseAddress = false) {
        if (!ReuseAddress) {
          Code.push_back(char(0x48 | (Address >> 3)));
          Code.push_back(char(0xb8 | (Address & 7)));
          appendU64LE(Code, reinterpret_cast<uintptr_t>(Hint));
        }
        if (Address >= 8)
          Code.push_back(0x41);
        Code.push_back(char(Opcode));
        Code.push_back(char(0x40 | (Extension << 3) | (Address & 7)));
        if ((Address & 7) == 4)
          Code.push_back(0x24);
        Code.push_back(0);
      };
      if (Feedback) {
        const auto Start = Code.size();
        if (RingGroups) {
          HintOp(0x80, 0, V); // add byte [V], PhaseStep
          Code.push_back(PhaseStep);
          jump(Observe);
          Labels[Control] = Code.size();
        } else {
          HintOp(0x80, 7, V); // cmp byte [V], ControlFloor
          Code.push_back(ControlFloor);
          Code.push_back(0x72); // jb Learn
          Code.push_back(char(FeedbackBytes - (Code.size() + 1 - Start)));
        }
        emitRR(Code, 0, 0, 0x89, Trips, V, false);
        emitRR(Code, 0, 0, 0x83, 0, V, false);
        Code.push_back(Plan.Trial);
        Save(Origin, V);
        Code.push_back(char(0xeb)); // jmp Learn
        Code.push_back(char(FeedbackBytes - (Code.size() + 1 - Start)));

        Labels[RetireTrial] = Code.size();
        // CMP sets carry on ordinary expiry (age Trial-1) and clears
        // it on a control (age Trial). Arrays shift it into the hint.
        // Only expired ring trials set debt. Skip older samples.
        // Concurrent byte updates can only change future sampling.
        emitRR(Code, 0, 0, 0x83, 7, V, false);
        Code.push_back(Plan.Trial);
        jump(Expired, X86::COND_A);
        if (RingGroups)
          jump(MarkUnpaid, X86::COND_B);
        else
          HintOp(0xd0, 3, V); // rcr byte [V], 1
        jump(PriceDepth);
        if (Code.size() > Start + FeedbackBytes)
          return false;
        emitX86NopData(Code, Start + FeedbackBytes - Code.size());
      }
      Labels[Learn] = Code.size();
      Push(Tag, D);
      Push(Query, K);
      if (!Search(Read, Complete, Group, Found))
        return false;
      Labels[Complete] = Code.size();
      Push(Terminal, D);
      Push(Value, V);
      // The low lane records the OR of all new distances in this trial.
      // Testing only the four most recent queries misses sporadic deep runs.
      if (RingGroups) {
        Op(0x6f, Tmp, Terminal);
        Op(0xfa, Tmp, Tag);
        Op(0xeb, Upper, Tmp);
      }
      if (History) {
        Slide(Empty);
        Op(0x6f, HitWord, Value);
      }
      jump(Charge);
      Labels[Warm] = Code.size();
      if (!Copy(Outer))
        return false;
      // V is killed by the first probe on a miss. An exact hit restores
      // every modified GPR, including the final loaded value on exhaustion.
      Reload(Tag, V);
      emitRR(Code, 0, 0, 0x39, D, V, false);
      jump(History ? Older : Learn, X86::COND_NE);
      Reload(Query, V);
      emitRR(Code, 0, 0, 0x39, K, V, false);
      jump(History ? Older : Learn, X86::COND_NE);
      if (History)
        Op(0x6f, HitWord, Value);
      Reload(Terminal, V);
      emitRR(Code, 0, 0, 0x29, D, V, false);
      Reload(Terminal, D);
      Labels[Grade] = Code.size();
      // A single stride across zero must not renew a trial. For arbitrary
      // masks this is only a cost estimate and cannot authorize a hit.
      if (WrapMask != UINT32_MAX) {
        emitRR(Code, 0, 0, 0x81, 4, V, false);
        appendU32LE(Code, WrapMask);
      }
      emitRR(Code, 0, 0, 0x83, 7, V, false);
      Code.push_back(Threshold);
      jump(Charge, X86::COND_B);
      Save(Origin, Trips);
      Labels[Renewed] = Code.size();
      if (RingGroups)
        Op(0xef, Upper, Upper);
      jump(Commit);
      Labels[Charge] = Code.size();
      // The current request has not committed its latch yet.
      const auto Retire = checkProofAge(Origin, Trips, V, Plan.expire(true));
      if (History) {
        jump(Commit, X86::COND_B);
        if (Feedback) {
          jump(RetireTrial, X86::COND_AE);
          Labels[PriceDepth] = Code.size();
        } else
          jump(Expired, X86::COND_A);
        if (RingGroups) {
          // A bit above the low nibble means at least one cursor
          // advanced four strides, counting wrap. Cost estimate only.
          Reload(Upper, V);
          emitRR(Code, 0, 0, 0xf7, 0, V, false);
          appendU32LE(Code, WrapMask & ~15u);
        } else {
          // On the first expiry only, estimate depth over all valid positions.
          // PSUBD pairs each terminal with its own start. Signed PCMPGTD
          // conservatively ignores distances >= 2 GiB. This is only a cost
          // test.
          auto Splat = [&](unsigned X, uint32_t Bits) {
            emitRR(Code, 0, 0, 0xc7, 0, V, false);
            appendU32LE(Code, Bits);
            Save(X, V);
            Op(0x70, X, X);
            Code.push_back(0);
          };
          Op(0x6f, Mask, Terminal);
          Op(0xfa, Mask, Tag);
          if (WrapMask != UINT32_MAX) {
            Splat(Tmp, WrapMask);
            Op(0xdb, Mask, Tmp);
          }
          Splat(Tmp, Threshold - 1);
          Op(0x66, Mask, Tmp);
          Op(0x6f, Tmp, Empty);
          Op(0xdf, Tmp, Mask);
          emitRR(Code, 0, 0x0f, 0x50, V, Tmp, false);
          emitRR(Code, 0, 0, 0x85, V, V, false);
        }
        jump(GiveUp, X86::COND_E);
        if (Feedback)
          jump(DeepSample);
        else
          jump(Expired);
      } else {
        jump(GiveUp, Retire);
      }
      Labels[Commit] = Code.size();
      Reload(Result, V);
      if (!Copy(Latch))
        return false;
      jump(Warm, X86::COND_NE);
      jump(Feedback && RingGroups ? PaidEnd : End);
      // Commit once, preserving the original transition for compact scans.
      Labels[GiveUp] = Code.size();
      Reload(Result, V);
      if (!Copy(Latch))
        return false;
      const auto RetirementEdge = Jumps.size();
      jump(Slow, X86::COND_NE);
      jump(End);
      if (History) {
        Labels[Older] = Code.size();
        auto Compare = [&](unsigned X, unsigned Y, unsigned R) {
          Save(X, R);
          Op(0x70, X, X);
          Code.push_back(0);
          Op(0x76, X, Y);
        };
        // The input pair and membership must match within the same lane.
        Compare(Tmp, Tag, D);
        Compare(HitWord, Query, K);
        Op(0xdb, Tmp, HitWord);
        Op(0x6f, Mask, Empty);
        Op(0xdf, Mask, Tmp);
        emitRR(Code, 0, 0x0f, 0x50, V, Mask, false);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(ReuseSuffix ? Suffix : Learn, X86::COND_E);
        // Insert on misses only. At most one valid slot can contribute.
        auto Reduce = [&](unsigned X) {
          for (unsigned Sh : {0x4e, 0xb1}) {
            Op(0x70, Tmp, X);
            Code.push_back(Sh);
            Op(0xeb, X, Tmp);
          }
        };
        Op(0x6f, HitWord, Value);
        Op(0xdb, HitWord, Mask);
        Op(0xdb, Mask, Terminal);
        Reduce(HitWord);
        Reduce(Mask);
        Reload(Mask, V);
        emitRR(Code, 0, 0, 0x29, D, V, false);
        Reload(Mask, D);
        jump(Grade);
        // A deep but unproductive trial switches to a scan without history
        // maintenance. Sample a contiguous burst so a non-adjacent reuse
        // can renew the trial. A sample always executes its prefix once.
        Labels[Expired] = Code.size();
        Reload(Result, V);
        Labels[ColdDone] = Code.size();
        if (!Copy(Latch))
          return false;
        jump(End, X86::COND_E);
        if (!Copy(Outer))
          return false;
        emitRR(Code, 0, 0, 0xf7, 0, Trips, false);
        appendU32LE(Code, Plan.sampleMask());
        if (Feedback && RingGroups) {
          // The final partial sample cannot fill a complete history
          // bank. Its spare lanes would overstate locality by construction.
          jump(ColdStart, X86::COND_NE);
          emitRR(Code, 0, 0, 0x83, 7, Trips, false);
          Code.push_back(Plan.Capacity);
          jump(Older, X86::COND_AE);
          Labels[ColdStart] = Code.size();
        } else
          jump(Older, X86::COND_E);
        if (RingGroups) {
          // This cold path can borrow Upper until the next trial reset.
          // The first cursor can equal Bound: the stop test is post-step.
          // From D >= Bound no increasing group reaches that stop before
          // wrap. Leave the wrapping step and its last value to scalar code.
          if (Bound) {
            emitRR(Code, 0, 0, 0x81, 7, D, false);
            appendU32LE(Code, Bound);
            jump(ColdRead, X86::COND_B);
          }
          Save(Tmp, K);
          Op(0x70, Tmp, Tmp);
          Code.push_back(0);
          Labels[ColdGroup] = Code.size();
          emitRR(Code, 0, 0, 0x81, 7, D, false);
          appendU32LE(Code, WrapMask - 31);
          jump(ColdRead, X86::COND_AE);
          for (unsigned X : {Mask, Upper}) {
            if (!emitMemOp(Code, Load, 1, 0xf3, 0x0f, 0x6f, X, false))
              return false;
            Op(0xef, HitWord, HitWord);
            Op(0x76, HitWord, X);
            Op(0x76, X, Tmp);
            Op(0xeb, X, HitWord);
            if (X == Mask) {
              emitRR(Code, 0, 0, 0x83, 0, D, false);
              Code.push_back(16);
            }
          }
          // PACKSSDW preserves 0 and -1. PMOVMSKB thus gives two bits per
          // lane. The lowest set bit identifies the first key or zero.
          Op(0x6b, Mask, Upper);
          Op(0xd7, V, Mask);
          emitRR(Code, 0, 0, 0x85, V, V, false);
          jump(ColdFound, X86::COND_NE);
          emitRR(Code, 0, 0, 0x83, 0, D, false);
          Code.push_back(16);
          jump(ColdGroup);
          Labels[ColdFound] = Code.size();
          emitRR(Code, 0, 0x0f, 0xbc, V, V, false);
          emitRR(Code, 0, 0, 0x83, 5, D, false);
          Code.push_back(16);
          emitRR(Code, 0, 0, 0x01, V, D, false);
          emitRR(Code, 0, 0, 0x01, V, D, false);
          if (!Emit(Scan.front(), Code))
            return false;
          jump(ColdDone);
        }
        if (!Search(ColdRead, ColdDone, ColdGroup, ColdFound))
          return false;
      }
      unsigned Budget = History ? WalkProofPolicy::ProbeHistoryBytes
                                : WalkProofPolicy::ProbeBytes;
      if (Feedback)
        Budget += FeedbackBytes + (Groups && Bound >= 64 ? 64 : 0);
      if (Groups || RingGroups) {
        // The optional restart must not displace an otherwise viable
        // grouped version. Redirect the exit only after the suffix fits.
        const auto OriginalSize = Code.size();
        const auto OriginalEdges = Jumps.size();
        const bool Paired = Feedback && RingGroups;
        // A 32-bit latch definition kills the entire key register.
        // If it also ignores its incoming value, fold key and sentinel
        // into one branch without saving or restoring any scratch.
        bool FoldExit = Paired && !Latch.empty() &&
                        Latch.front().getOpcode() == X86::LEA64_32r &&
                        Latch.front().getOperand(0).getReg() ==
                            Cmp.getOperand(1).getReg() &&
                        !Latch.front().readsRegister(GPR[K], TRI);
        // Retry the original scalar restart if copying two more
        // latches and prefixes would exceed the extension budget.
        for (;;) {
          emitX86NopData(Code, (32 - Code.size() % 32) % 32);
          // Match, empty and bound all complete exactly one query.
          // Each backward target points to a copied latch.
          auto CommitIfDone = [&](unsigned Target = Retry) {
            const auto Rel = int64_t(Labels[Target]) - int64_t(Code.size()) - 2;
            if (llvm::isInt<8>(Rel)) {
              Code.push_back(char(0x74));
              Code.push_back(char(Rel));
            } else
              jump(Target, X86::COND_E);
          };
          // Do not serialize predictable exits through a conditional move.
          // Keep the original comparisons for first-word exits and
          // second-word hits. Only a collision followed by another
          // mismatch enters the empty-first path. A later match can
          // then switch to the combined exit.
          if (FoldExit) {
            Labels[Direct] = Code.size();
            if (!Copy(Latch))
              return false;
            jump(End, X86::COND_E);
            Labels[HeadRead] = Code.size();
            if (!Copy(Outer) || !Copy(Scan))
              return false;
            CommitIfDone(Direct);
            if (!Copy(Next))
              return false;
            CommitIfDone(Direct);
            if (!Copy(Step))
              return false;
            CommitIfDone(Direct);
            if (!Copy(Scan))
              return false;
            CommitIfDone(Direct);
            jump(SecondMiss);
          }
          Labels[Retry] = Code.size();
          if (!Copy(Latch))
            return false;
          jump(End, X86::COND_E);
          Labels[ShortScan] = Code.size();
          if (!Copy(Outer))
            return false;
          // Defer all history maintenance until a search would skip
          // more than a whole group. ColdRead continues from the first
          // unvisited cursor and completes without publishing a suffix.
          // A single deeper collision need not switch the rest of a
          // shallow batch to wide probes. Reuse one group twice, using
          // the dead comparison scratch as a one-shot loop flag.
          if (Paired) {
            Op(0x76, Tmp, Tmp);
            Labels[ProbeAgain] = Code.size();
          }
          for (unsigned I = 0;
               I < (Paired ? Plan.Capacity : Plan.resumeDepth()); ++I) {
            if (FoldExit && I == 0) {
              if (!Emit(Load, Code) || !Copy(Next))
                return false;
              // Preserve the full key on failure. A zero word always
              // commits and can replace the key before the comparison.
              emitRR(Code, 0, 0x0f, 0x44, K, V, true);
              if (!Emit(Cmp, Code))
                return false;
            } else {
              if (!Copy(Scan))
                return false;
              if (Sentinel) {
                CommitIfDone();
                if (!Copy(Next))
                  return false;
              }
            }
            CommitIfDone();
            if (!Copy(Step))
              return false;
            CommitIfDone();
          }
          if (Paired) {
            // The next scalar load overwrites V on either edge.
            Op(0xd7, V, Tmp);
            Op(0xef, Tmp, Tmp);
            emitRR(Code, 0, 0, 0x85, V, V, false);
            jump(ProbeAgain, X86::COND_NE);
          }
          jump(ColdRead);
          if (FoldExit) {
            Labels[EmptyRun] = Code.size();
            if (!Copy(Latch))
              return false;
            jump(End, X86::COND_E);
            if (!Copy(Outer))
              return false;
            for (unsigned I = 0; I < Plan.Capacity; ++I) {
              if (!Emit(Load, Code))
                return false;
              // HeadRead already loaded the second word. Resume at
              // its sentinel test without another guest access.
              if (I == 1)
                Labels[SecondMiss] = Code.size();
              if (!Copy(Next))
                return false;
              CommitIfDone(EmptyRun);
              if (!Emit(Cmp, Code))
                return false;
              jump(Retry, X86::COND_E);
              if (!Copy(Step))
                return false;
              CommitIfDone(EmptyRun);
            }
            // Exactly one group remains before ColdRead. Continue at
            // the unvisited cursor with a cleared repeat flag.
            Op(0xef, Tmp, Tmp);
            jump(ProbeAgain);
          }
          const unsigned Resume =
              WalkProofPolicy::ProbeResumeBytes * (FoldExit ? 2 : 1);
          if (Code.size() <= Budget + Resume) {
            Budget += Resume;
            Jumps[RetirementEdge].second = FoldExit ? HeadRead : ShortScan;
            break;
          }
          Code.resize(OriginalSize);
          Jumps.resize(OriginalEdges);
          if (!FoldExit)
            break;
          FoldExit = false;
        }
      }
      // Keep the extra check off the exact-hit paths. Appending it here
      // also keeps the grouped scan and shallow restart in their budgets.
      if (ReuseSuffix) {
        if (Code.size() > Budget)
          return false;
        Labels[Suffix] = Code.size();
        // Warm and sampled probes both have a complete low lane here.
        // Check its full key before looking at its observed interval.
        Reload(Query, V);
        emitRR(Code, 0, 0, 0x39, K, V, false);
        jump(Learn, X86::COND_NE);
        // The initial cursor has not gone through the guest mask yet.
        if (RingGroups) {
          emitRR(Code, 0, 0, 0x81, 7, D, false);
          appendU32LE(Code, WrapMask);
          jump(Learn, X86::COND_A);
        }
        // Let S and T be the newest completed start and terminal.
        // For stride four, a nonzero aligned distance T-D strictly
        // smaller than T-S puts D on the actual path after S and
        // before T. This holds modulo the ring or i32, including
        // starts S outside the ring. A full cycle has zero span.
        // Exclude T itself: on exhaustion T was never loaded.
        auto Distance = [&](unsigned R) {
          if (RingGroups) {
            emitRR(Code, 0, 0, 0x81, 4, R, false);
            appendU32LE(Code, WrapMask);
          }
        };
        Reload(Terminal, V);
        emitRR(Code, 0, 0, 0x29, D, V, false);
        Distance(V);
        emitRR(Code, 0, 0, 0xf7, 0, V, false);
        appendU32LE(Code, 3);
        jump(Learn, X86::COND_NE);
        emitRR(Code, 0, 0, 0x83, 7, V, false);
        // The terminal word (if any) is not included in the credit.
        constexpr unsigned MinBytes = Plan.suffix(4).Threshold;
        static_assert(!Plan.suffix(4).Below && MinBytes > 0 && MinBytes <= 128);
        Code.push_back(MinBytes - 1);
        jump(Learn, X86::COND_BE);
        // Save the actual start. MOVD restores it without changing
        // comparison flags. Both continuations overwrite HitWord.
        Save(HitWord, D);
        Op(0x6f, Tmp, Terminal);
        Op(0xfa, Tmp, Tag);
        Reload(Tmp, D);
        Distance(D);
        emitRR(Code, 0, 0, 0x39, D, V, false);
        Reload(HitWord, D);
        jump(Learn, X86::COND_AE);
        // Keep the original start in lane zero. A derived suffix
        // must not shrink the interval for subsequent starts. Give
        // this proven pair a regular history slot so short rotations
        // need the interval check only once. The older exact lookup
        // proved it absent from every other occupied lane.
        Push(Tag, D);
        Op(0x70, Tag, Tag);
        Code.push_back(0xe1); // [S, D, old1, old2]
        for (unsigned X : {Query, Terminal, Value}) {
          Op(0x70, X, X);
          Code.push_back(0x90); // [old0, old0, old1, old2]
        }
        Slide(Empty);
        // V is still the proven distance T-D. A full trial can
        // use the countdown directly. For shorter intervals, grant
        // one request per avoided stride by biasing the origin by
        // Trial - saved. Do not count a terminal load on exhaustion.
        static_assert(Plan.Trial * 4 <= 128);
        Save(Origin, Trips);
        emitRR(Code, 0, 0, 0x83, 7, V, false);
        Code.push_back(Plan.Trial * 4 - 1);
        jump(FinishSuffix, X86::COND_A);
        emitRR(Code, 0, 0, 0xc1, 5, V, false);
        Code.push_back(2); // shr V, 2
        emitRR(Code, 0, 0, 0x83, 5, V, false);
        Code.push_back(Plan.Trial);
        emitRR(Code, 0, 0, 0x89, Trips, D, false);
        emitRR(Code, 0, 0, 0x29, V, D, false);
        Save(Origin, D);
        Labels[FinishSuffix] = Code.size();
        Op(0x6f, HitWord, Value);
        Reload(Terminal, D);
        jump(Renewed);
        if (Feedback) {
          Labels[DeepSample] = Code.size();
          if (RingGroups) {
            // Both trials and controls use depth locally. Only
            // an expired trial can defer a future admission.
            jump(Expired);
            Labels[MarkUnpaid] = Code.size();
            HintOp(0x80, 1, V); // or byte [V], StateMask
            Code.push_back(StateMask);
            jump(PriceDepth);

            // Entry ADD left the cell address in V and carry in CF.
            // Keep the correction outside the fixed entry block even
            // for extended GPRs. Concurrent updates are advisory.
            Labels[Observe] = Code.size();
            jump(CheckDebt, X86::COND_AE);
            HintOp(0x80, 0, V, true);
            Code.push_back(PhaseUnit);
            Labels[CheckDebt] = Code.size();
            HintOp(0xf6, 0, V, true); // test byte [V], StateMask
            Code.push_back(StateMask);
            jump(Learn, X86::COND_E);
            // Independent retries always get a complete trial.
            HintOp(0xf6, 0, V, true);
            Code.push_back(SkipMask);
            jump(Scheduled, X86::COND_E);
            HintOp(0xf6, 0, V, true);
            Code.push_back(Unpaid);
            jump(Control, X86::COND_NE);
            // A compact sample earns one bank of requests. Reuse in
            // the new batch renews the usual trial. An immediate change
            // in working set pays for only the provisional window.
            HintOp(0x80, 4, V, true);
            Code.push_back(uint8_t(~StateMask));
            emitRR(Code, 0, 0, 0x89, Trips, V, false);
            emitRR(Code, 0, 0, 0x83, 0, V, false);
            Code.push_back(Plan.Trial - Plan.Capacity);
            Save(Origin, V);
            jump(Learn);
            Labels[Scheduled] = Code.size();
            HintOp(0x80, 4, V, true);
            Code.push_back(uint8_t(~StateMask));
            jump(Learn);
            Budget += 120;
          } else {
            HintOp(0xc0, 5, V); // shr byte [V], ExtraSamples
            Code.push_back(ExtraSamples);
            jump(Expired);
            Budget += 24;
          }
        }
        Budget += WalkProofPolicy::ProbeSuffixBytes;
      }
      if (Feedback && RingGroups) {
        // An unrenewed trial expires by the last request. Reaching
        // this exit through Commit therefore proves a paid reuse.
        // Require spare capacity too. A full history cannot distinguish
        // a stable working set from churn with a lucky late match.
        // Trips is zero after the 32-bit latch. Restore it and the
        // latch test flags on both edges without touching the result.
        Labels[PaidEnd] = Code.size();
        emitRR(Code, 0, 0x0f, 0x50, Trips, Empty, false);
        emitRR(Code, 0, 0, 0x85, Trips, Trips, false);
        jump(RestoreLatch, X86::COND_E);
        HintOp(0x80, 4, Trips); // and byte [Trips], ~Unpaid
        Code.push_back(uint8_t(~Unpaid));
        Labels[RestoreLatch] = Code.size();
        emitRR(Code, 0, 0, 0x31, Trips, Trips, false);
        Budget += 40;
      }
      Labels[End] = Code.size();
      return finish(Budget);
    };
    if (Wide && Pairs) {
      if (Build(true, true))
        return true;
      Code.clear();
      Jumps.clear();
    }
    if (MaskTestsZero)
      return false;
    if (Wide) {
      if (Build(true, false))
        return true;
      Code.clear();
      Jumps.clear();
    }
    return Build(false, false);
  }

  // A search can use its first complete miss from this root since
  // the last invalidation as a witness. Until then even the second node may be
  // inaccessible or part of a cycle. Keep the original demand order.
  template <typename Encode>
  bool buildLookup(const Block &Outer, const Block &Latch, WalkMemory Memory,
                   unsigned Trips, const CgInstruction *Decrement,
                   const Encode &Emit) {
    auto &F = *Outer.getParent();
    auto &Scan = *F.getCgBasicBlock(First + 1);
    auto &Step = *F.getCgBasicBlock(First + 2);
    unsigned Join = First + 3;
    while (Join < Last && F.getCgBasicBlock(Join)->empty())
      ++Join;
    const auto N = std::distance(Scan.begin(), Scan.end());
    const bool Indexed = N == 5 || N == 6;
    const bool Indirect = N == 4 || N == 6;
    if (!Decrement || N < 3 || N > 6 ||
        std::distance(Step.begin(), Step.end()) != 3)
      return false;
    auto IsBranch = [](const CgInstruction &MI, const Block &To, unsigned CC) {
      return MI.getOpcode() == X86::JCC_1 && MI.getOperand(0).getMBB() == &To &&
             MI.getOperand(1).getImm() == CC;
    };
    // Hit and miss converge before an optional conditional update.
    // Its taken edge bypasses the writes. Fallthrough must be
    // straight-line guest writes followed by the ordinary countdown.
    const auto &Tail = *F.getCgBasicBlock(Join);
    if (Join != Last && !IsBranch(Tail.back(), Latch, X86::COND_NE) &&
        !IsBranch(Tail.back(), Latch, X86::COND_E))
      return false;
    const auto &Link = Step.front();
    const auto &Test = *std::next(Step.begin());
    const auto &Key = *std::next(Scan.begin(), Indexed ? 2 : 0);
    const auto &Value = *std::prev(Scan.end(), 3);
    const auto &Cmp = *std::prev(Scan.end(), 2);
    if (!IsBranch(Scan.back(), Tail, X86::COND_E) ||
        !IsBranch(Step.back(), Scan, X86::COND_NE) ||
        Link.getOpcode() != X86::MOV32rm ||
        (Indirect && Key.getOpcode() != X86::MOV32rm) ||
        (Value.getOpcode() != X86::MOV32rm &&
         Value.getOpcode() != X86::MOVZX32rm8 &&
         Value.getOpcode() != X86::MOVZX32rm16) ||
        Cmp.getOpcode() != X86::CMP32rr ||
        !test(Test, Link.getOperand(0).getReg()))
      return false;
    LookupAccess Access;
    auto &Read = Access.Read;
    const unsigned D = encodeGPR32(Link.getOperand(0).getReg());
    unsigned &A = Access.Address;
    A = D;
    if (Indexed) {
      // Preserve the wrapping i32 calculation separately from the logical
      // index. Distinct nonzero indices can address the same record.
      const auto &Copy = Scan.front();
      const auto &Shift = *std::next(Scan.begin());
      if (Copy.getOpcode() != X86::MOV32rr ||
          Shift.getOpcode() != X86::SHL32ri ||
          Copy.getOperand(1).getReg() != Link.getOperand(0).getReg() ||
          Copy.getOperand(0).getReg() != Shift.getOperand(0).getReg() ||
          Copy.getOperand(0).getReg() != Shift.getOperand(1).getReg() ||
          !tryFastEncodeInstruction(Copy, Read) ||
          !tryFastEncodeInstruction(Shift, Read))
        return false;
      A = encodeGPR32(Copy.getOperand(0).getReg());
      Access.AddressBytes = Read.size();
      Access.AddressShift = unsigned(Shift.getOperand(2).getImm()) & 31;
    }
    if ((Indirect && !tryFastEncodeInstruction(Key, Read)) ||
        !tryFastEncodeInstruction(Value, Read) ||
        !tryFastEncodeInstruction(Cmp, Access.Compare) ||
        !tryFastEncodeInstruction(Link, Access.Advance) ||
        !tryFastEncodeInstruction(Test, Access.Advance))
      return false;
    const unsigned Base = Link.getOperand(1).getReg();
    const unsigned V = encodeGPR32(Value.getOperand(0).getReg());
    const unsigned K = encodeGPR32(Cmp.getOperand(1).getReg());
    if (D >= 16 || A >= 16 || A == 4 || V >= 16 || K >= 16 ||
        Key.getOperand(0).getReg() != Value.getOperand(0).getReg() ||
        Value.getOperand(0).getReg() != Cmp.getOperand(0).getReg() ||
        Link.getOperand(3).getReg() != GPR[A] ||
        Key.getOperand(3).getReg() != GPR[A] ||
        Value.getOperand(3).getReg() != GPR[Indirect ? V : A])
      return false;
    for (auto *MI : {&Key, &Value, &Link})
      if (MI->getOperand(1).getReg() != Base ||
          MI->getOperand(2).getImm() != 1 || MI->getOperand(5).getReg())
        return false;

    const CgInstruction *RootDef = nullptr;
    bool Defined = false;
    auto *TRI = &F.getRegisterInfo();
    for (auto &MI : Outer) {
      if (MI.isTerminator() || (!Defined && MI.readsRegister(X86::EFLAGS, TRI)))
        return false;
      Defined |= MI.modifiesRegister(X86::EFLAGS, TRI);
      if (MI.modifiesRegister(GPR[D], TRI))
        RootDef = &MI;
      // A key synthesized by arithmetic in the loop prefix may change
      // at every step. Prefer the ordinary scan over a position check.
      // This is only a cost hint and never establishes key equality.
      if (MI.modifiesRegister(GPR[K], TRI))
        Access.ComputedKey = MI.getOpcode() != X86::MOV32rm;
    }
    // The tag is the actual zero-extended cursor after the prefix, never
    // the scaled address or the location from which the root was read.
    if (!RootDef || (RootDef->getOpcode() != X86::MOV32rr &&
                     RootDef->getOpcode() != X86::MOV32rm &&
                     RootDef->getOpcode() != X86::LEA64_32r))
      return false;
    const unsigned H = RootDef->getOpcode() == X86::MOV32rr
                           ? encodeGPR32(RootDef->getOperand(1).getReg())
                           : 16;
    Access.Tagged = H >= 16;
    unsigned Seen = Indexed ? (1u << A) : 0;
    for (unsigned R : {unsigned(encodeGPR64(Base)), D, V, K}) {
      if (R >= 16 || R == 4 || (Seen & (1u << R)))
        return false;
      Seen |= 1u << R;
    }
    unsigned Count = 0;
    bool UpdateWrites = false;
    bool PendingKey = false;
    const CgInstruction *FinalStore = nullptr;
    Access.DisjointWrites = Indexed && !Indirect && Join != Last;
    const unsigned Shift = Indirect ? 0 : Access.AddressShift;
    for (unsigned I = First; I <= Last; ++I) {
      auto &B = *F.getCgBasicBlock(I);
      const bool Update = I > Join && I < Last;
      const CgInstruction *Previous = nullptr;
      for (auto &MI : B) {
        if (MI.mayStore()) {
          if (MI.getOpcode() != X86::MOV32mr ||
              MI.getOperand(0).getReg() != Base || MI.getOperand(4).getReg())
            return false;
          // The latch is copied once on every path. Admit unconditional
          // output stores only when they cannot touch any observed word.
          // The prefix still loads the current root and key on each trip.
          if (!Update && (I != Last || Join != Last || !Shift))
            return false;
          UpdateWrites |= Update;
          if (Shift && separateField(MI, Previous, Shift, Link, Key)) {
            Access.HasOutput |= !Update;
          } else {
            // An aligned key replacement may precede a final link
            // store. Only the last update block can patch this pair.
            if (Update && Access.DisjointWrites && I + 1 == Last &&
                &MI == &B.back())
              FinalStore = &MI;
            const bool Prefix =
                Update && Access.DisjointWrites && I + 1 == Last && !FinalStore;
            Access.DisjointWrites = false;
            const bool KeyStore =
                (!Update || FinalStore || Prefix) && Shift >= 3 &&
                Key.getOpcode() == X86::MOV32rm && Previous &&
                Previous->getOpcode() == X86::SHL32ri &&
                Previous->getOperand(0).getReg() ==
                    Previous->getOperand(1).getReg() &&
                Previous->getOperand(2).isImm() &&
                (Previous->getOperand(2).getImm() & 31) == Shift &&
                MI.getOperand(1).isImm() && MI.getOperand(1).getImm() == 1 &&
                MI.getOperand(2).getReg() == GPR[A] &&
                encodeGPR32(Previous->getOperand(0).getReg()) == A &&
                MI.getOperand(3).isImm() && Key.getOperand(4).isImm() &&
                Link.getOperand(4).isImm() &&
                MI.getOperand(3).getImm() == Key.getOperand(4).getImm() &&
                LoopProofFields::separate(Key.getOperand(4).getImm(),
                                          Link.getOperand(4).getImm(), Shift);
            if (!Update &&
                (!KeyStore || Access.PatchKey < 16 ||
                 MI.getOperand(5).getReg() != Cmp.getOperand(1).getReg()))
              return false;
            if ((FinalStore == &MI || (PendingKey && &MI == &B.back())) &&
                Shift >= 3 && Shift <= 22 && Key.getOpcode() == X86::MOV32rm &&
                MI.getOperand(1).isImm() && MI.getOperand(1).getImm() == 1 &&
                MI.getOperand(2).getReg() && MI.getOperand(3).isImm() &&
                Link.getOperand(4).isImm() && Key.getOperand(4).isImm() &&
                MI.getOperand(3).getImm() == Link.getOperand(4).getImm() &&
                LoopProofFields::separate(Key.getOperand(4).getImm(),
                                          Link.getOperand(4).getImm(), Shift)) {
              const auto Reg = MI.getOperand(2).getReg();
              // The store may compute its replacement after scaling.
              // Require the scaled index still to be its last definition.
              for (auto It = B.end(); It != B.begin();) {
                const auto &Def = *--It;
                if (!Def.modifiesRegister(Reg, TRI))
                  continue;
                if (Def.getOpcode() == X86::SHL32ri &&
                    Def.getOperand(0).getReg() == Def.getOperand(1).getReg() &&
                    Def.getOperand(2).isImm() &&
                    (Def.getOperand(2).getImm() & 31) == Shift &&
                    encodeGPR32(Def.getOperand(0).getReg()) == encodeGPR64(Reg))
                  Access.LinkIndex = encodeGPR64(Reg);
                break;
              }
            }
            Access.PatchBeforeLink = PendingKey && Access.LinkIndex < 16;
            PendingKey =
                Prefix && KeyStore &&
                MI.getOperand(5).getReg() == Cmp.getOperand(1).getReg();
            if (PendingKey) {
              // Patch before the first store. The later link address
              // may reuse the register that held the inserted key.
              for (const auto &Op : B) {
                if (&Op == &MI)
                  break;
                if (Op.modifiesRegister(GPR[K], TRI))
                  PendingKey = false;
              }
            }
            if (KeyStore && !Prefix)
              Access.PatchKey = encodeGPR32(MI.getOperand(5).getReg());
          }
        } else {
          // Consecutive MOV stores can share a single shifted index.
          // Any other instruction breaks the local definition chain.
          Previous = &MI;
        }
        if (!Access.Tagged && MI.modifiesRegister(GPR[H], TRI))
          Access.Tagged = true;
        if (++Count > 48 || MI.isCall() || MI.isReturn() ||
            (MI.isTerminator() && (Update || &MI != &B.back())) ||
            MI.modifiesRegister(X86::RSP, TRI) ||
            MI.modifiesRegister(X86::RBP, TRI) ||
            MI.modifiesRegister(Base, TRI) ||
            (&MI != Decrement && MI.modifiesRegister(GPR[Trips], TRI)))
          return false;
      }
    }
    const bool AlignedUpdate = Access.PatchKey < 16 || Access.LinkIndex < 16;
    Access.Measure = Access.Tagged &&
                     (!UpdateWrites || Access.DisjointWrites || AlignedUpdate);
    Access.CanRepeat = Access.Measure;
    Access.Retain = Access.Measure;
    // The post-store guard can borrow the depth register only when it
    // is dead in the guest and the loop has no history or depth state.
    Access.GuardScratch = FinalStore != nullptr;
    Access.RepairScratch =
        Access.GuardScratch && Key.getOpcode() == X86::MOV32rm;
    if (UpdateWrites != (Join != Last) ||
        !privateBase(Outer, Base, Memory, &Access))
      return false;

    if (AlignedUpdate &&
        (!Access.Measure || !Access.CanRepeat || !Access.Retain ||
         (Join != Last && Join + 2 != Last) ||
         RootDef->getOpcode() != X86::MOV32rm)) {
      if (Join == Last)
        return false;
      Access.PatchKey = Access.LinkIndex = 16;
    }
    if (AlignedUpdate && Join == Last) {
      for (const auto &MI : Latch)
        if (MI.modifiesRegister(GPR[K], TRI))
          return false;
      Access.Measure = Access.CanRepeat = Access.Retain = false;
    }
    if (UpdateWrites) {
      // Keep the original single-root lowering on register pressure.
      Access.Measure = Access.CanRepeat = Access.Retain =
          Access.DisjointWrites && Access.Measure && Access.CanRepeat &&
          Access.Retain;
      Access.HasOutput = Access.Retain;
    }

    if (Access.Tagged && !Access.DisjointWrites && Join + 2 == Last && H < 16 &&
        !(Seen & (1u << H)) &&
        llvm::none_of(Outer, [&](const CgInstruction &MI) {
          return MI.modifiesRegister(GPR[H], TRI);
        }))
      Access.Move = planPromotion(*F.getCgBasicBlock(Join + 1), Tail, Latch, H,
                                  D, Shift, Link, Key);
    // A final store whose index alignment is unknown can still preserve
    // the proof. Earlier writes, if any, have passed separateField.
    // Restore the borrowed GPR and clobber only flags. Require the canonical
    // LEA, TEST, JNE latch so nothing consumes the incoming flags.
    if (FinalStore && Access.GuardScratch && !Access.Move.Detach &&
        Shift >= 3 && std::distance(Latch.begin(), Latch.end()) == 3 &&
        FinalStore->getOperand(2).getReg() &&
        FinalStore->getOperand(1).getImm() == 1 &&
        FinalStore->getOperand(3).isImm() && Link.getOperand(4).isImm() &&
        Key.getOperand(4).isImm()) {
      const unsigned I = encodeGPR64(FinalStore->getOperand(2).getReg());
      const uint32_t Offset = FinalStore->getOperand(3).getImm();
      const LoopProofFields Fields{
          uint32_t(Link.getOperand(4).getImm()) - Offset,
          uint32_t(Key.getOperand(4).getImm()) - Offset};
      // BT on a register tests the low five bits of the byte index.
      // Repeat smaller periods and conservatively project larger ones.
      // A set bit proves separation from both fields, including stores
      // crossing a record boundary or a wrapping i32 offset.
      if (I < 16 && I != 4) {
        Access.StoreIndex = I;
        const unsigned Bits = std::min(Shift, 5u);
        for (unsigned J = 0; J < 32; ++J)
          if (Fields.classify(J, Bits) == LoopProofFields::Effect::Preserve)
            Access.SafeOffsets |= 1u << J;
        // A full key replacement can weaken membership without losing
        // topology. Require exact comparisons in the store's address
        // coordinate system, not just equality of the low index bits.
        const auto StoreDisp = FinalStore->getOperand(3).getImm();
        const auto KeyDisp = Key.getOperand(4).getImm();
        if (Access.RepairScratch &&
            (Access.Tagged ||
             (H < 16 && H != 4 && H != D && H != V && H != A)) &&
            Fields.classify(Fields.Key, Shift) ==
                LoopProofFields::Effect::ReplaceKey &&
            llvm::isInt<32>(StoreDisp) && llvm::isInt<32>(KeyDisp) &&
            llvm::isInt<32>(KeyDisp - StoreDisp)) {
          Access.StoreValue = encodeGPR32(FinalStore->getOperand(5).getReg());
          Access.KeyDelta = int32_t(KeyDisp - StoreDisp);
          Access.StableHead = H;
        }
      }
    }
    // A key-derived table index suggests less cross-root reuse. Even
    // disjoint outputs may change the table, so reload the root.
    // Trace the index back through i32 definitions only. The first
    // definition also proves that the table index is zero-extended.
    // This only suppresses history, never authorizes a cached result.
    auto RootFromKey = [&] {
      if (RootDef->getOpcode() != X86::MOV32rm ||
          RootDef->getOperand(1).getReg() != Base ||
          !RootDef->getOperand(4).isImm() || RootDef->getOperand(5).getReg())
        return false;
      unsigned Index = encodeGPR64(RootDef->getOperand(3).getReg());
      if (Index >= 16)
        return false;
      bool BeforeLoad = false;
      for (auto It = Outer.end(); It != Outer.begin();) {
        const auto &MI = *--It;
        if (&MI == RootDef) {
          BeforeLoad = true;
          continue;
        }
        if (MI.modifiesRegister(GPR[K], TRI))
          return false;
        if (!BeforeLoad || !MI.modifiesRegister(GPR[Index], TRI))
          continue;
        // Once a mask leaves at most one bit, the remaining copies,
        // shifts and masks can select at most two table positions.
        // Use this cost hint only if the full key derivation succeeds.
        if ((MI.getOpcode() == X86::AND32ri ||
             MI.getOpcode() == X86::AND32ri8) &&
            MI.getOperand(2).isImm()) {
          const auto Mask = uint32_t(MI.getOperand(2).getImm());
          Access.FitsProofs |= (Mask & (Mask - 1)) == 0;
        }
        switch (MI.getOpcode()) {
        case X86::MOV32rr:
        case X86::AND32ri:
        case X86::AND32ri8:
        case X86::SHL32ri:
        case X86::SHR32ri:
          Index = encodeGPR32(MI.getOperand(1).getReg());
          if (Index >= 16)
            return false;
          if (Index == K)
            return true;
          break;
        default:
          return false;
        }
      }
      return false;
    };
    Access.RootFromKey = Access.Retain && RootFromKey();
    if (emitLookup(&F, Join, Trips, D, V, K, Memory, Access, Decrement, Emit))
      return true;
    if ((Memory.DeferredWalk && Memory.DeferredWalk->ExitBlock) ||
        !UpdateWrites || !Access.Retain)
      return false;
    // A repeated conditional latch can exhaust a short branch or the
    // code budget. Retry once with the original single-root lowering.
    Code.clear();
    Jumps.clear();
    std::fill(std::begin(Labels), std::end(Labels), 0);
    Access.Measure = Access.CanRepeat = Access.Retain = false;
    Access.HasOutput = Access.RootFromKey = false;
    return emitLookup(&F, Join, Trips, D, V, K, Memory, Access, Decrement,
                      Emit);
  }

  bool emitLookup(
      const CgFunction *F, unsigned Join, unsigned Trips, unsigned D,
      unsigned V, unsigned K, WalkMemory Memory, const LookupAccess &Access,
      const CgInstruction *Decrement,
      llvm::function_ref<bool(CgInstruction &, SmallVectorImpl<char> &)> Emit,
      const WalkRegion *Recipe = nullptr, uint8_t *Hint = nullptr) {
    const auto &Read = Access.Read;
    const auto &Compare = Access.Compare;
    const auto &Advance = Access.Advance;
    const bool Repeat = Access.CanRepeat && Access.Measure;
    const bool Retain = Repeat && Access.Retain;

    // Replay only accepts a prevalidated bank. It has neither a live
    // CgFunction nor a history path that needs further liveness queries.
    ZEN_ASSERT((F != nullptr) != (Recipe != nullptr));
    ZEN_ASSERT(!Recipe || (!Retain && !Access.Move.Detach));
    const bool ConditionalOutput =
        Join != Last && Access.DisjointWrites && Retain;
    const bool Mutable = Join != Last && !ConditionalOutput;
    const bool RepairKey = Access.StoreValue < 16;
    const bool LimitRepair = RepairKey && Access.RepairWindow;
    // Retain and RepairKey are mutually exclusive. A repairable lookup
    // has no position history and may reuse its cursor register.
    const bool RepairMiss = LimitRepair && Access.MissingScratch;
    // Only an immutable root guarantees every warm scan belongs to
    // the same chain. A tagged walk can also scan a foreign root.
    const bool RollingMiss = RepairMiss && !Access.Tagged;
    const auto Skip =
        Recipe ? Recipe->Skip
               : F->getCgBasicBlock(Join)->back().getOperand(1).getImm();
    auto CopyBlock = [&](unsigned Number) {
      if (Recipe) {
        const auto &Part = Number == First  ? Recipe->Prefix
                           : Number == Last ? Recipe->Latch
                           : Number == Join ? Recipe->Predicate
                                            : Recipe->Update;
        Part.appendTo(Code);
        return true;
      }
      for (auto &MI : *F->getCgBasicBlock(Number)) {
        // Recover space for the history path without moving the plain
        // scan on tables where the key already determines the root.
        if (Retain && !Access.RootFromKey && &MI == Decrement) {
          // build() verified LEA32 -1, TEST32 and JNE at the latch.
          // The signed entry guard and sole unit decrement keep Trips
          // positive until the last subtraction. SUB therefore clears
          // CF and OF and produces the same SF, ZF and PF as TEST.
          emitRR(Code, 0, 0, 0x83, 5, Trips, false);
          Code.push_back(1);
          return true;
        }
        if (!MI.isTerminator() && !isMetaInstruction(MI) && !Emit(MI, Code))
          return false;
      }
      return true;
    };
    auto Save = [&](unsigned X, unsigned R) {
      emitRR(Code, 0x66, 0x0f, 0x6e, X, R, false);
    };
    auto Reload = [&](unsigned X, unsigned R) {
      emitRR(Code, 0x66, 0x0f, 0x7e, X, R, false);
    };
    // Every history exit executes the guest latch exactly once. Preserve
    // the update predicate and every effect on its fallthrough edge.
    auto Copy = [&](unsigned Number) {
      if (Number == Last && ConditionalOutput) {
        if (!CopyBlock(Join))
          return false;
        Code.push_back(char(0x70 + Skip));
        const size_t Offset = Code.size();
        Code.push_back(0);
        for (unsigned I = Join + 1; I < Last; ++I)
          if (!CopyBlock(I))
            return false;
        const size_t Delta = Code.size() - Offset - 1;
        if (Delta > 127)
          return false;
        Code[Offset] = char(Delta);
      }
      return CopyBlock(Number);
    };
    enum {
      HeadKey,
      Second,
      Invariant,
      Temp,
      LastKey,
      Tag,
      Pending,
      WindowOrigin,
      ShortCost,
      HitKey,
      HitCursor,
      OldTag,
      OldInvariant,
      OldKey,
      OldMax,
      Maximum
    };
    enum {
      Detach,
      KeepTail,
      Init,
      Shallow,
      Deep,
      ColdHit,
      ColdRepeat,
      WarmHit,
      WarmRepeat,
      CheckRoot,
      Cold,
      Learn,
      Other,
      Expired,
      Probe,
      Next,
      Hot,
      ScanPair,
      Missing,
      ReducedMiss,
      Done,
      End,
      Update,
      Resume,
      Retry,
      OldMissing,
      Previous,
      Consider,
      OneOff,
      Admit,
      Plain,
      PlainProbe,
      PlainDone,
      PlainBody,
      TryColdHits,
      TryWarmHits,
      HistoryCheck,
      HistoryMiss,
      HistoryHit,
      HistoryResume,
      HistoryScan,
      HistoryDone,
      HistoryLatch,
      RestorePosition,
      WarmDepth,
      WarmProbe,
      Fold,
      KnownMember,
      Observe,
      ObservedMiss,
      Paid,
      ExactProbe,
      ExactLatch,
      ExactExit,
      AfterHead,
      ReplaceKey,
      StopRepair,
      BankStart,
      BankDepth,
      BankLearn,
      BankProbe,
      BankHit,
      BankReady,
      BankFold,
      BankAbsent,
      BankTest,
      BankDone,
      BankScan,
      BankWalk,
      BankEmpty,
      BankAdmit,
      BankExit,
      BankRetire,
      HistoryInit,
      BuildSummary
    };
    static_assert(BuildSummary < Restore,
                  "lookup labels overlap reserved exits");
    // A unit countdown measures requests since entry or the last
    // saved traversal, plus the cost of short observations. Charges
    // apply only inside the window and never affect guest state.
    constexpr auto Plan = LoopProofPolicy::summaries();
    using Action = LoopProofPolicy::Action;
    static_assert(!Plan.stampSpare().Below && !Plan.reconsider().Below &&
                      !Plan.maintain(Action::Invalidate, false).Below,
                  "maintenance checks use unsigned ages");
    auto CheckWindow = [&](unsigned R, unsigned N = RelearnWindow) {
      checkProofAge(WindowOrigin, Trips, R, {N, false});
    };
    // Temp is dead on both cold continuations. The latch may have
    // changed V. Restore it in full without clobbering the flags.
    auto CheckRemaining = [&](LoopProofPolicy::Gate Gate) {
      emitRR(Code, 0x66, 0x0f, 0x6e, Temp, V, true);
      checkProofAge(WindowOrigin, Trips, V, Gate);
      emitRR(Code, 0x66, 0x0f, 0x7e, Temp, V, true);
    };
    const auto &Move = Access.Move;
    // A promotion never consumes the old successor or pending root.
    // Use their registers for the last visited node, including when
    // two different logical indices share a wrapping address.
    constexpr unsigned PrevAddress = Second, PrevKey = Pending;
    // A failed dynamic guard rejoins the original update immediately
    // before the first link store. Never repeat even a prefix load.
    auto CopyUpdate = [&](bool Preserve) {
      for (unsigned I = Join + 1; I < Last; ++I) {
        for (auto &MI : *F->getCgBasicBlock(I)) {
          if (&MI == Move.Detach) {
            if (!Preserve)
              Labels[Detach] = Code.size();
            else {
              // Tag the new logical root. Borrow D for the address
              // check, then restore it (including the upper bits).
              emitRR(Code, 0x66, 0x0f, 0x6e, Tag, D, true);
              Reload(PrevAddress, D);
              emitRR(Code, 0, 0, 0x39, encodeGPR64(MI.getOperand(2).getReg()),
                     D, false);
              emitRR(Code, 0x66, 0x0f, 0x7e, Tag, D, true);
              jump(Detach, X86::COND_NE);
              const unsigned Succ = encodeGPR32(MI.getOperand(5).getReg());
              emitRR(Code, 0, 0, 0x85, Succ, Succ, false);
              jump(KeepTail, X86::COND_NE);
              // Removing the tail makes its actual predecessor the
              // new last node. Keep both observable miss results.
              emitRR(Code, 0x66, 0x0f, 0x6f, Temp, PrevAddress, false);
              emitRR(Code, 0x66, 0x0f, 0x6f, LastKey, PrevKey, false);
              Labels[KeepTail] = Code.size();
            }
          }
          if (!isMetaInstruction(MI) && !Emit(MI, Code))
            return false;
        }
      }
      return true;
    };
    auto Reject = [&] {
      emitRR(Code, 0, 0, 0x31, K, V, false);
      Reload(Invariant, D);
      emitRR(Code, 0, 0, 0x85, D, V, false);
    };
    // A key is a pair of signed words. If either word exceeds its
    // observed maximum, no visited key can equal it. The two maxima
    // need not come from the same key. HitKey is dead between scans.
    // Two-sided comparisons cost more on each learned key. Pay only
    // when the two retained proofs can cover the entire root set.
    const bool BothBounds = Access.RootFromKey && Access.FitsProofs;
    auto PairBounds = [&](unsigned X) {
      // Pack key and its ones' complement. Signed per-word max
      // on the high pair tracks the complement of the minimum.
      emitRR(Code, 0x66, 0x0f, 0x76, HitCursor, HitCursor, false);
      emitRR(Code, 0x66, 0x0f, 0xef, HitCursor, X, false);
      emitRR(Code, 0x66, 0x0f, 0x62, X, HitCursor, false);
    };
    // A hit proves the first matching cursor for this exact query, even
    // before a full miss proves anything about the rest of the chain.
    // This fast path reuses consecutive identical requests. The cold scan
    // started at Tag. A warm scan may instead belong to the one-off root
    // in Pending. Neither hit changes the existing membership filter.
    // V holds the matching key. Keep it across the latch and prefix
    // only if neither writes any alias. The indexed address is scratch
    // here: a match reconstructs it, and a miss resumes before the scan.
    auto PreservesKey = [&](unsigned B) {
      return llvm::none_of(
          *F->getCgBasicBlock(B), [&](const CgInstruction &MI) {
            return MI.modifiesRegister(GPR[V], &F->getRegisterInfo());
          });
    };
    bool CarryKey = Retain && Access.AddressBytes && PreservesKey(First);
    for (unsigned I = Join; CarryKey && I <= Last; ++I)
      CarryKey = PreservesKey(I);
    const auto Policy = WalkProofPolicy::select(
        Retain, Access.RootFromKey, CarryKey && !Access.ComputedKey);
    const bool RememberMiss = Policy.KeepPosition;
    // Drop the reconstructed key and address on a proven miss only
    // where the shared tier could discard them for every retained
    // chain. Both scratch values must be dead on exit and until the
    // next probe. Accept only a full independent kill in the prefix.
    auto DeadAfterProbe = [&](unsigned R) {
      // RDX can carry an additional result. Only borrow it for
      // link-tracked searches with a proven scalar i32 return in EAX.
      const unsigned Reg = GPR[R];
      if (Reg == X86::RDX && Access.LinkIndex < 16) {
        const auto *Type = F->getFunction().getFunctionType();
        if (!Type || !Type->getReturnType()->isI32())
          return false;
      } else if (Reg != X86::RCX && Reg != X86::RSI && Reg != X86::RDI &&
                 Reg != X86::R8 && Reg != X86::R9 && Reg != X86::R10 &&
                 Reg != X86::R11)
        return false;
      auto *TRI = &F->getRegisterInfo();
      for (const auto &MI : *F->getCgBasicBlock(Last)) {
        if (MI.readsRegister(Reg, TRI))
          return false;
        // A store may form a new address from the result cursor. A
        // full i32 definition also clears the upper half of its alias.
        // Check reads first so self copies cannot certify a kill.
        if ((Access.HasOutput || (Join == Last && Access.PatchKey < 16)) &&
            R == Access.Address &&
            (MI.getOpcode() == X86::MOV32rr ||
             MI.getOpcode() == X86::MOV32rm) &&
            encodeGPR32(MI.getOperand(0).getReg()) == R)
          return true;
      }
      for (const auto &MI : *F->getCgBasicBlock(First)) {
        if (MI.readsRegister(Reg, TRI))
          return false;
        if ((MI.getOpcode() == X86::MOV32rr || MI.getOpcode() == X86::MOV32rm ||
             MI.getOpcode() == X86::LEA64_32r) &&
            encodeGPR32(MI.getOperand(0).getReg()) == R)
          break;
      }
      return WalkCheckpoint::available(*F->getCgBasicBlock(Last + 1), Reg);
    };
    // Every unconditional latch store passed separateField against both
    // observed words. Replay the latch once per request, including skipped
    // scans. Keep conditional or live-output paths on their original policy.
    const bool DeadTerminal =
        !Recipe && RememberMiss && Access.AddressShift && CarryKey &&
        Join == Last && Last + 1 < F->size() &&
        DeadAfterProbe(Access.Address) && DeadAfterProbe(V);
    const bool SampledOutput = Access.HasOutput && !DeadTerminal;
    const auto Admission = Policy.admission(SampledOutput);
    const bool Fingerprint = Admission.deferred();
    // A shifted terminal address leaves bit zero free even after i32 wrap.
    const bool AlignedSpare = Fingerprint && Access.AddressShift;
    // On both the taken and skipped store edges neither probe output
    // may be consumed before an independent definition.
    const bool DirectPatch = Join == Last && Access.PatchKey < 16;
    const bool LinkPatch = Access.LinkIndex < 16;
    bool PatchBank =
        Recipe || ((DirectPatch || Mutable) && !RepairKey && !Move.Detach &&
                   (Access.PatchKey < 16 || LinkPatch) && !Access.ComputedKey &&
                   Last + 1 < F->size() && DeadAfterProbe(Access.Address) &&
                   DeadAfterProbe(V) && supportsWideLookup());
    // A known countdown below the entry guard cannot start the
    // mutable trial. Leave its entire proof out of the code stream.
    // Unknown or overwritten bounds keep the normal dynamic decision.
    if (!Recipe && PatchBank && First) {
      const auto &Preheader = *F->getCgBasicBlock(First - 1);
      auto I = Preheader.end();
      for (unsigned Left = 12; I != Preheader.begin() && Left; --Left) {
        const auto &MI = *--I;
        if (!MI.modifiesRegister(GPR[Trips], &F->getRegisterInfo()))
          continue;
        if (MI.getOpcode() == X86::MOV32ri &&
            encodeGPR32(MI.getOperand(0).getReg()) == Trips &&
            MI.getOperand(1).isImm() &&
            uint32_t(MI.getOperand(1).getImm()) <
                WalkProofPolicy::sharedExpiry().Threshold)
          return false;
        break;
      }
    }
    if (!Recipe && PatchBank) {
      const auto *TRI = &F->getRegisterInfo();
      // Neither a proof nor its maintenance preserves incoming flags.
      // Require a known flag definition before any consumer. An arbitrary
      // EFLAGS def can be partial (INC) or conditional (variable shift).
      for (unsigned I : {First, Join, Last}) {
        for (const auto &MI : *F->getCgBasicBlock(I)) {
          if (MI.readsRegister(X86::EFLAGS, TRI))
            PatchBank = false;
          const auto Op = MI.getOpcode();
          if (Op == X86::TEST32rr || Op == X86::CMP32rr || Op == X86::CMP32ri ||
              Op == X86::CMP32ri8 || Op == X86::AND32ri || Op == X86::AND32ri8)
            break;
        }
      }
      if (Access.PatchBeforeLink)
        for (const auto &MI : *F->getCgBasicBlock(Join + 1))
          if (MI.readsRegister(X86::EFLAGS, TRI))
            PatchBank = false;
      for (unsigned R : {Access.Address, V}) {
        for (unsigned I = Join; I < Last; ++I) {
          for (const auto &MI : *F->getCgBasicBlock(I)) {
            if (MI.readsRegister(GPR[R], TRI))
              PatchBank = false;
            if ((MI.getOpcode() == X86::MOV32rr ||
                 MI.getOpcode() == X86::MOV32rm) &&
                encodeGPR32(MI.getOperand(0).getReg()) == R)
              break;
          }
        }
      }
    }
    // The serial resolver observed a short i32 parameter. Only defer
    // when the countdown is that parameter, through entry copies.
    if (PatchBank && Memory.DeferredWalk && Memory.DeferredWalk->CanDefer &&
        First == 1) {
      const auto &Entry = *F->getCgBasicBlock(0);
      unsigned Source = Trips;
      for (auto I = Entry.end(); I != Entry.begin();) {
        const auto &MI = *--I;
        if (!MI.modifiesRegister(GPR[Source], &F->getRegisterInfo()))
          continue;
        if (MI.getOpcode() != X86::MOV32rr ||
            encodeGPR32(MI.getOperand(0).getReg()) != Source) {
          Source = 16;
          break;
        }
        Source = encodeGPR32(MI.getOperand(1).getReg());
        if (Source >= 16)
          break;
      }
      if (Source < 16 && GPR[Source] == X86::RSI &&
          (DirectPatch || Join + 2 == Last)) {
        auto &R = *Memory.DeferredWalk;
        R = {};
        auto Capture = [&](unsigned I, WalkRegion::Fragment &Part) {
          const bool OK = CopyBlock(I) && Part.save(Code);
          Code.clear();
          return OK;
        };
        if (Code.empty() && Capture(First, R.Prefix) &&
            Capture(Last, R.Latch) &&
            (DirectPatch ||
             (Capture(Join, R.Predicate) && Capture(Join + 1, R.Update))) &&
            R.Read.save(Read) && R.Compare.save(Compare) &&
            R.Advance.save(Advance)) {
          R.ExitBlock = Last + 1;
          R.Join = Join;
          R.Skip = Skip;
          R.Trips = Trips;
          R.Cursor = D;
          R.Value = V;
          R.Key = K;
          R.Address = Access.Address;
          R.AddressShift = Access.AddressShift;
          R.PatchKey = Access.PatchKey;
          R.LinkIndex = Access.LinkIndex;
          R.PatchBeforeLink = Access.PatchBeforeLink;
          // Reserve a caller-saved register only if the captured code
          // never touches it and every exit path kills it. Key repair
          // also needs the upper half of the pending root.
          if (LinkPatch && !DirectPatch && !Access.PatchBeforeLink) {
            const auto *TRI = &F->getRegisterInfo();
            bool Free = true;
            for (unsigned I = First; I <= Last && Free; ++I)
              for (const auto &MI : *F->getCgBasicBlock(I))
                if (MI.readsRegister(X86::R11, TRI) ||
                    MI.modifiesRegister(X86::R11, TRI)) {
                  Free = false;
                  break;
                }
            R.MeterReplay =
                Free && WalkCheckpoint::available(*F->getCgBasicBlock(Last + 1),
                                                  X86::R11);
          }
          return false;
        }
      }
    }
    if (DirectPatch && !PatchBank)
      return false;
    size_t Challenger = 0;
    auto CheckSpare = [&](unsigned R) {
      if (AlignedSpare) {
        // MOVQ and BT inspect bit zero of the saved terminal address.
        emitRR(Code, 0x66, 0x0f, 0x7e, OldInvariant, R, true);
        emitRR(Code, 0, 0x0f, 0xba, 4, R, true);
        Code.push_back(32);
      } else {
        Reload(OldInvariant, R);
        emitRR(Code, 0, 0, 0x85, R, R, false);
      }
    };
    // Local forward branches over short instruction sequences.
    auto SkipBlock = [&](unsigned CC = Unconditional) {
      Code.push_back(char(CC == Unconditional ? 0xeb : 0x70 + CC));
      Code.push_back(0);
      return Code.size() - 1;
    };
    auto Patch = [&](size_t At) {
      const size_t Distance = Code.size() - At - 1;
      ZEN_ASSERT(Distance <= 127);
      Code[At] = char(Distance);
    };
    auto EmitOther = [&](unsigned Repaid) {
      // Prefer an already proven root. When the spare slot is full,
      // a new observation needs repayment by the current primary.
      // Only rejections saving eight or more probes can earn credit.
      Labels[Other] = Code.size();
      if (Retain) {
        CheckSpare(V);
        jump(Consider, AlignedSpare ? X86::COND_B : X86::COND_E);
        Reload(OldTag, V);
        emitRR(Code, 0, 0, 0x39, V, D, false);
        jump(Previous, X86::COND_E);
        if (AlignedSpare) {
          // The first high word is zero exactly when this primary
          // has covered its own replacement cost.
          emitRR(Code, 0x66, 0x0f, 0xc5, V, Invariant, false);
          Code.push_back(4);
        } else {
          // Generic masks can have nonzero bits only in the high word.
          emitRR(Code, 0x66, 0x0f, 0x70, HitKey, Invariant, false);
          Code.push_back(0x55);
          Reload(HitKey, V);
        }
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(Repaid, X86::COND_E);
      }
      // Otherwise require a second consecutive request. Learn in
      // place without losing the previously retained root.
      Labels[OneOff] = Code.size();
      if (Retain) {
        // One-off roots may never return to Learn. If they stopped
        // paying for observation, continue without repeating First.
        CheckWindow(V);
        jump(PlainProbe, X86::COND_AE);
      }
      // The age in V came from the expiry check above. Give the primary
      // a chance to earn back its build before a pair of requests can
      // displace it. Still record the actual challenger on every scan.
      size_t Defer = 0;
      if (Fingerprint) {
        constexpr auto Delay = Plan.reconsider();
        static_assert(Delay.Threshold <= 127);
        emitRR(Code, 0, 0, 0x83, 7, V, false);
        Code.push_back(Delay.Threshold);
        Defer = SkipBlock(X86::COND_B);
      }
      Reload(Pending, V);
      emitRR(Code, 0, 0, 0x39, V, D, false);
      jump(Learn, X86::COND_E);
      if (Fingerprint)
        Patch(Defer);
      if (RepairKey) {
        // Alternating contenders never pass the consecutive-root test.
        // Relearn after a gap since publication or the last saved walk.
        // Check on a foreign query, independently of the write cadence.
        emitRR(Code, 0, 0x0f, 0x12, HitKey, Tag, false);
        jump(Learn, checkProofAge(HitKey, Trips, V, Plan.relearnForeign()));
      }
      Save(Pending, D);
    };
    // The latch and loop backedges already have fixed displacements.
    // Compress them when possible to leave space for exact history.
    auto JumpBack = [&](unsigned Target, unsigned CC = Unconditional) {
      const auto Delta = int64_t(Labels[Target]) - int64_t(Code.size()) - 2;
      if (Retain && Delta >= -128 && Delta < 0) {
        Code.push_back(char(CC == Unconditional ? 0xeb : 0x70 + CC));
        Code.push_back(char(Delta));
      } else {
        jump(Target, CC);
      }
    };
    constexpr unsigned SmallMap = Second;
    constexpr unsigned SmallBits = 7;
    auto Hash = [&](unsigned Src) {
      // Disjoint slices of one wrapping i32 product. Bits 17..23 select
      // the small map, 24..31 the large one. Neither computes an address.
      emitRR(Code, 0, 0, 0x69, V, Src, false);
      appendU32LE(Code, 2654435769u);
      emitRR(Code, 0, 0, 0xc1, 5, V, false);
      Code.push_back(24 - SmallBits);
    };
    auto TestBit = [&](unsigned Bit) {
      emitRR(Code, 0, 0x0f, 0xba, 4, V, false);
      Code.push_back(Bit);
    };
    auto NextSlice = [&] {
      emitRR(Code, 0, 0, 0xc1, 5, V, false);
      Code.push_back(SmallBits);
    };
    auto MakeBit = [&] {
      // BTS selects a bit modulo 64. Move it to the high qword for
      // bit 6. The next link overwrites D using the scaled address.
      emitRR(Code, 0, 0, 0x31, D, D, false);
      emitRR(Code, 0, 0x0f, 0xab, V, D, true);
      emitRR(Code, 0x66, 0x0f, 0x6e, HitCursor, D, true);
      TestBit(6);
      auto Low = SkipBlock(X86::COND_AE);
      emitRR(Code, 0x66, 0x0f, 0x73, 7, HitCursor, false);
      Code.push_back(8);
      Patch(Low);
    };
    auto Insert = [&] {
      Hash(V);
      MakeBit();
      emitRR(Code, 0x66, 0x0f, 0xeb, SmallMap, HitCursor, false);
      NextSlice();
      MakeBit();
      TestBit(7);
      auto Upper = SkipBlock(X86::COND_B);
      emitRR(Code, 0x66, 0x0f, 0xeb, Maximum, HitCursor, false);
      auto Finish = SkipBlock();
      Patch(Upper);
      emitRR(Code, 0x66, 0x0f, 0xeb, LastKey, HitCursor, false);
      Patch(Finish);
    };
    // D holds the low qword and HitKey holds the high qword. BT
    // returns the selected bit in CF. Only a clear bit proves absence.
    auto CheckBit = [&] {
      emitRR(Code, 0x66, 0x0f, 0x7e, HitKey, Access.Address, true);
      TestBit(6);
      emitRR(Code, 0, 0x0f, 0x42, D, Access.Address, true);
      emitRR(Code, 0, 0x0f, 0xa3, V, D, true);
    };
    auto Meta = [&](unsigned Max) { return Max == Maximum ? Tag : OldTag; };
    auto ReloadLast = [&](unsigned Max) {
      if (!Fingerprint) {
        Reload(Max == Maximum ? LastKey : OldKey, V);
        return;
      }
      emitRR(Code, 0x66, 0x0f, 0x70, HitKey, Meta(Max), false);
      Code.push_back(0x55);
      Reload(HitKey, V);
    };
    // Only shorten local edges on the cross-root path. Rebind after
    // the size retries below and reject the version on a range miss.
    SmallVector<std::pair<size_t, unsigned>, 16> ShortBranches;
    auto Local = [&](unsigned Label, unsigned CC = Unconditional) {
      if (!Retain || Access.RootFromKey) {
        jump(Label, CC);
        return;
      }
      Code.push_back(char(CC == Unconditional ? 0xeb : 0x70 + CC));
      ShortBranches.emplace_back(Code.size(), Label);
      Code.push_back(0);
    };
    auto Above = [&](unsigned Max) {
      if (Fingerprint) {
        // Check the two signed word maxima in dword 2 first.
        Save(HitKey, K);
        emitRR(Code, 0x66, 0x0f, 0x70, HitKey, HitKey, false);
        Code.push_back(0);
        emitRR(Code, 0x66, 0x0f, 0x65, HitKey, Meta(Max), false);
        emitRR(Code, 0x66, 0x0f, 0xd7, V, HitKey, false);
        emitRR(Code, 0, 0, 0xf7, 0, V, false);
        appendU32LE(Code, 0xf00);
        jump(Max == Maximum ? ReducedMiss : OldMissing, X86::COND_NE);
        // Consult the small map first. The spare map is split across
        // the high qwords of OldInvariant and HeadKey. MOVHLPS reads
        // those without disturbing either root or the exact position.
        Hash(K);
        if (Max == Maximum) {
          emitRR(Code, 0x66, 0x0f, 0x7e, SmallMap, D, true);
          emitRR(Code, 0, 0x0f, 0x12, HitKey, SmallMap, false);
        } else {
          emitRR(Code, 0, 0x0f, 0x12, HitKey, OldInvariant, false);
          emitRR(Code, 0x66, 0x0f, 0x7e, HitKey, D, true);
          emitRR(Code, 0, 0x0f, 0x12, HitKey, HeadKey, false);
        }
        CheckBit();
        // Pay for the extra five-byte credit without moving the ordinary
        // scan. The primary exits over the last bitmap test. A short JAE
        // saves four bytes and MOVAPS copies the same bits as MOVDQA
        // without the operand-size prefix. Both operands are registers.
        if (Max == Maximum)
          Local(ReducedMiss, X86::COND_AE);
        else
          jump(OldMissing, X86::COND_AE);
        NextSlice();
        if (Max == Maximum)
          emitRR(Code, 0, 0x0f, 0x28, HitKey, Max, false);
        else
          emitRR(Code, 0x66, 0x0f, 0x6f, HitKey, Max, false);
        TestBit(7);
        auto Lower = SkipBlock(X86::COND_AE);
        emitRR(Code, 0x66, 0x0f, 0x6f, HitKey,
               Max == Maximum ? LastKey : OldKey, false);
        Patch(Lower);
        emitRR(Code, 0x66, 0x0f, 0x7e, HitKey, D, true);
        emitRR(Code, 0x66, 0x0f, 0x70, HitKey, HitKey, false);
        Code.push_back(0xee);
        CheckBit();
        if (Max == OldMax)
          Reload(Pending, D);
        return;
      }
      Save(HitKey, K);
      if (BothBounds)
        PairBounds(HitKey);
      emitRR(Code, 0x66, 0x0f, 0x65, HitKey, Max, false);
      emitRR(Code, 0x66, 0x0f, 0x7e, HitKey, V, BothBounds);
      emitRR(Code, 0, 0, 0x85, V, V, BothBounds);
    };
    // The copied output latch can squeeze optional history out of the
    // code budget. Bound fruitless membership checks even for just two
    // resident roots, which never visit the one-off root expiry path.
    const bool SampleOutput = Policy.sampleOutput(SampledOutput);
    // Budget the extra tier only on peeled history. Compact forms
    // must still fit in their previous space.
    const unsigned FilterBytes = Fingerprint ? WalkProofPolicy::FilterBytes : 0;
    unsigned MaxCodeBytes = Policy.historyLimit() + FilterBytes;
    // Completed misses store the absent key in Max[1] or Tag[3].
    auto CheckAbsent = [&](unsigned Max, unsigned Label) {
      emitRR(Code, 0x66, 0x0f, 0x70, HitKey,
             Fingerprint ? unsigned(Meta(Max)) : Max, false);
      Code.push_back(Fingerprint ? 0xff : 0x55);
      Reload(HitKey, V);
      emitRR(Code, 0, 0, 0x39, K, V, false);
      jump(Label, X86::COND_E);
    };
    // A successful warm scan proves a first position even when membership
    // evidence for this or another root remains useful. Pending is the
    // scanned logical root, including for one-off and spare-root searches.
    // MOVD zeroes the other lanes. Pack [cursor, key, root, 0].
    auto RememberPosition = [&] {
      Save(HitKey, K);
      emitRR(Code, 0x66, 0x0f, 0x62, HitCursor, HitKey, false);
      // A register MOVLHPS has the same two low-qword inputs as
      // PUNPCKLQDQ. Its shorter encoding pays for PEXTRW on ColdHit.
      if (AlignedSpare)
        emitRR(Code, 0, 0x0f, 0x16, HitCursor, Pending, false);
      else
        emitRR(Code, 0x66, 0x0f, 0x6c, HitCursor, Pending, false);
    };
    auto EmitRepeat = [&](bool IsCold) {
      const auto Again = IsCold ? ColdRepeat : WarmRepeat;
      const auto ResumeSearch = IsCold ? Learn : CheckRoot;
      Labels[IsCold ? ColdHit : WarmHit] = Code.size();
      if (IsCold) {
        // Check byte eight of the byte counter or the low dword of
        // the word counter. Both expire at eight failed probes.
        // V equals K on this edge. Restore it and the original flags
        // for both the shallow exit and the first repeated hit.
        if (AlignedSpare) {
          emitRR(Code, 0x66, 0x0f, 0xc5, V, Pending, false);
          Code.push_back(4);
        } else {
          Reload(Pending, V);
        }
        emitRR(Code, 0, 0, 0x85, V, V, false);
        emitRR(Code, 0, 0, 0x89, K, V, false);
        jump(Shallow, X86::COND_NE);
        if (Retain) {
          // The first repeated query would consume one additional unit.
          // Every exact hit renews WindowOrigin before the backedge, so
          // no repeated query thereafter can exhaust the budget.
          CheckWindow(V, RelearnWindow - 1);
          emitRR(Code, 0, 0, 0x89, K, V, false);
          jump(Shallow, X86::COND_AE);
        }
        Code.append(Compare.begin(), Compare.end());
      }
      if (!CarryKey)
        Save(HitKey, V);
      Save(HitCursor, D);
      if (Policy.KeepPosition && !IsCold)
        RememberPosition();
      Labels[Again] = Code.size();
      if (!Copy(Last))
        return false;
      jump(End, X86::COND_E);
      if (IsCold && !Retain) {
        CheckRemaining(Plan.expire(false));
        jump(Slow, X86::COND_AE);
      }
      // Execute the prefix once. A mismatch must resume after it, even
      // if the new root aliases the previous scaled memory offset.
      if (!Copy(First))
        return false;
      if (Retain) {
        // Equal keys with different roots suggest reusable positions,
        // but never authorize using the previous cursor directly.
        if (!CarryKey)
          Reload(HitKey, V);
        Code.append(Compare.begin(), Compare.end());
        // A proven output cannot change the first matching position.
        // After deep cold hits allow a change of either identity to
        // sample the bounded history. History still compares both.
        jump(IsCold && ConditionalOutput && Policy.CrossRoot ? TryColdHits
                                                             : ResumeSearch,
             X86::COND_NE);
        const unsigned Root = CarryKey ? Access.Address : V;
        Reload(IsCold ? Tag : Pending, Root);
        emitRR(Code, 0, 0, 0x39, Root, D, false);
        jump(IsCold ? TryColdHits : TryWarmHits, X86::COND_NE);
        if (!CarryKey)
          emitRR(Code, 0, 0, 0x89, K, V, false);
      } else {
        Reload(IsCold ? Tag : Pending, V);
        emitRR(Code, 0, 0, 0x39, V, D, false);
        jump(ResumeSearch, X86::COND_NE);
        Reload(HitKey, V);
        Code.append(Compare.begin(), Compare.end());
        jump(ResumeSearch, X86::COND_NE);
      }
      // Credit only an actual avoided deep traversal. Reconstruct the
      // guest-visible address and flags without any speculative load.
      Save(WindowOrigin, Trips);
      Reload(HitCursor, D);
      if (Access.AddressBytes) {
        Code.append(Read.begin(), Read.begin() + Access.AddressBytes);
        Code.append(Compare.begin(), Compare.end());
      }
      JumpBack(Again);
      return true;
    };
    auto ReadAndCompare = [&] {
      Code.append(Read.begin(), Read.end());
      Code.append(Compare.begin(), Compare.end());
    };
    auto ExitProbe = [&](unsigned Target, bool Nearby) {
      if (Target == WarmHit || Nearby) {
        Local(Target, X86::COND_E);
        return;
      }
      if (Target == PlainDone || Target == HistoryLatch ||
          Target == HistoryDone)
        JumpBack(Target, X86::COND_E);
      else
        jump(Target, X86::COND_E);
    };
    // Every probe exits on a match before reading its link. Only the
    // last probe in a group can use the loop backedge for the null test.
    auto ProbeNode = [&](unsigned Hit, unsigned Miss, bool LastInGroup,
                         bool Nearby = false) {
      ReadAndCompare();
      ExitProbe(Hit, Nearby);
      if (Move.Detach) {
        Save(PrevAddress, Access.Address);
        Save(PrevKey, V);
      }
      Code.append(Advance.begin(), Advance.end());
      if (!LastInGroup)
        ExitProbe(Miss, Nearby);
    };
    // After two demanded probes, compare [0, key, root, 0] with the
    // saved tuple. MOVMSKPS takes one sign bit per PCMPEQD lane. Only
    // 1110 proves both full identities and a nonzero cursor. Rejoin the
    // existing repeat latch with the original address, key and flags.
    auto RecallPosition = [&] {
      Save(HitKey, K);
      emitRR(Code, 0x66, 0x0f, 0x62, HitKey, Pending, false);
      emitRR(Code, 0x66, 0x0f, 0x73, 7, HitKey, false);
      Code.push_back(4);
      emitRR(Code, 0x66, 0x0f, 0x76, HitKey, HitCursor, false);
      emitRR(Code, 0, 0x0f, 0x50, V, HitKey, false);
      emitRR(Code, 0, 0, 0x83, 7, V, false);
      Code.push_back(0x0e);
      Local(WarmDepth, X86::COND_NE);
      // Only renew if this hit skips at least one successor load.
      // Compare logical indices before the wrapping address shift.
      Reload(HitCursor, Access.Address);
      emitRR(Code, 0, 0, 0x39, Access.Address, D, false);
      emitRR(Code, 0, 0, 0x89, Access.Address, D, false);
      Local(RestorePosition, X86::COND_E);
      Save(WindowOrigin, Trips);
      Labels[RestorePosition] = Code.size();
      Code.append(Read.begin(), Read.begin() + Access.AddressBytes);
      emitRR(Code, 0, 0, 0x89, K, V, false);
      Code.append(Compare.begin(), Compare.end());
      jump(WarmRepeat);
      Labels[WarmDepth] = Code.size();
    };
    auto EmitScan = [&] {
      // The first two probes exit directly in the retained tier.
      // Later hits may be worth repeating at the same root even
      // when tracking positions across roots would cost too much.
      Labels[ScanPair] = Code.size();
      if (Repeat)
        for (unsigned I = 0; I < (Retain ? 2u : 4u); ++I)
          ProbeNode(Done, Done, false);
      if (Retain) {
        if (Policy.KeepPosition)
          RecallPosition();
        if (SampleOutput) {
          // Filtering and exact reuse have already had their chance.
          // Resume at the next demanded node without replaying either
          // the query prefix or any successful probe.
          CheckWindow(V, WalkProofPolicy::Trial);
          jump(PlainProbe, X86::COND_AE);
        }
        const unsigned Depth = Policy.KeepPosition ? HitKey : HitCursor;
        // Borrow only dead scratch until WarmHit. ShortCost is
        // either 16 or zero. Six shifts by five drop bit four after
        // eight mismatches with non-null successors. Once depth is
        // known, a single probe reaches the ordinary pair loop.
        emitRR(Code, 0x66, 0x0f, 0x6f, Depth, ShortCost, false);
        Labels[WarmProbe] = Code.size();
        ProbeNode(WarmHit, Done, false);
        emitRR(Code, 0x66, 0x0f, 0x72, 6, Depth, false);
        Code.push_back(5);
        Reload(Depth, V);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        JumpBack(WarmProbe, X86::COND_NE);
        emitRR(Code, 0x66, 0x0f, 0xef, ShortCost, ShortCost, false);
      }
      Labels[Deep] = Code.size();
      ProbeNode(Repeat ? WarmHit : Done, RollingMiss ? ReducedMiss : Done,
                false);
      ProbeNode(Repeat ? WarmHit : Done, Done, true);
      JumpBack(Deep, X86::COND_NE);
      if (RollingMiss) {
        // Both null exits have consumed the entire chain. Push the
        // absent key into the low lane and discard the oldest. These
        // register-only moves preserve the guest terminal flags.
        Labels[ReducedMiss] = Code.size();
        Save(HitKey, K);
        emitRR(Code, 0x66, 0x0f, 0x73, 7, HitCursor, false);
        Code.push_back(4);
        emitRR(Code, 0xf3, 0x0f, 0x10, HitCursor, HitKey, false);
      }
      jump(Done);
    };
    emitRR(Code, 0, 0, 0x83, 7, Trips, false);
    Code.push_back(PatchBank ? WalkProofPolicy::sharedExpiry().Threshold : 32);
    jump(Slow, X86::COND_L);

    // The shared bank reserves two tag vectors, an age and a scratch.
    // Link updates partition the other twelve YMMs into eight for keys
    // and four for dependencies. Otherwise all twelve hold keys.
    const unsigned A = Access.Address;
    constexpr unsigned Scratch = HitCursor, Low = OldKey, High = OldMax,
                       Age = Maximum;
    bool Dedicated = false;
    bool Wide = PatchBank;
    const bool TrackLinks = PatchBank && LinkPatch;
    auto Bytes = [&](std::initializer_list<unsigned> Sequence) {
      for (auto B : Sequence)
        Code.push_back(B);
    };
    // Register-only 0F instructions. Keep the entire active bank in
    // VEX form to avoid legacy SSE transitions with live upper halves.
    auto VectorRR = [&](unsigned P, unsigned Op, unsigned Reg, unsigned RM,
                        bool Q, bool Long = false) {
      if (!Wide) {
        ZEN_ASSERT(!Long);
        emitRR(Code, P, 0x0f, Op, Reg, RM, Q);
        return;
      }
      // Non-destructive src1 is the old destination. Immediate shifts
      // encode their destination in vvvv, moves and PSHUFD reserve it.
      unsigned Src = Reg;
      switch (Op) {
      case 0x73:
        Src = RM;
        break;
      case 0x28:
      case 0x50:
      case 0x6e:
      case 0x7e:
      case 0x70:
        Src = 0;
        break;
      default:
        break;
      }
      const unsigned PP = P == 0x66 ? 1 : P == 0xf3 ? 2 : 0;
      const unsigned RXB = 0xe1u ^ ((Reg >> 3) << 7) ^ ((RM >> 3) << 5);
      const unsigned WVL =
          (Q ? 128u : 0u) | ((15u ^ Src) << 3) | (Long ? 4u : 0u) | PP;
      Bytes({0xc4, RXB, WVL, Op, 0xc0u | ((Reg & 7) << 3) | (RM & 7)});
    };
    auto Vec = [&](unsigned Op, unsigned X, unsigned Y) {
      VectorRR(0x66, Op, X, Y, false);
    };
    auto SaveBank = [&](unsigned X, unsigned Y) { Vec(0x6e, X, Y); };
    auto LoadBank = [&](unsigned X, unsigned Y) { Vec(0x7e, X, Y); };
    auto BankAge = [&](unsigned X, unsigned T, unsigned R,
                       LoopProofPolicy::Gate G) {
      ZEN_ASSERT(G.Threshold <= 127);
      LoadBank(X, R);
      emitRR(Code, 0, 0, 0x29, T, R, false);
      emitRR(Code, 0, 0, 0x83, 7, R, false);
      Code.push_back(G.Threshold);
      return taken(G);
    };
    // OldInvariant is the last fingerprint vector after skipping
    // Scratch. Its low half covers both terminal fingerprint slices.
    constexpr unsigned Spare = OldInvariant;
    static_assert(Spare == 12 && Scratch == 10);
    // Map 15 hash bits into 1536 or 3072 positions. Without a
    // dedicated hot register, Select folds the last 64
    // positions onto the preceding 64 for both insertion and lookup.
    // This can only add collisions. No fingerprint proves presence.
    auto HashBank = [&](unsigned R) {
      Hash(R);
      if (TrackLinks) {
        emitRR(Code, 0, 0, 0xc1, 5, V, false);
        Code.push_back(4);
        return;
      }
      emitRR(Code, 0, 0, 0x6b, V, V, false);
      Code.push_back(3);
      emitRR(Code, 0, 0, 0xc1, 5, V, false);
      Code.push_back(Wide ? 5 : 6);
    };
    // No data-dependent memory access. Bit 10 (11 on AVX2) selects eight vs
    // four vectors, then halve the range down to one vector. Skip XMM10
    // (MakeBit scratch). Even the eight-leaf arm fits a short jump.
    auto Select = [&](bool Write, bool Footprint = false) {
      auto Tree = [&](auto &&Self, unsigned FirstVector,
                      unsigned Width) -> void {
        if (Width == 1) {
          unsigned Vector = FirstVector + (FirstVector >= Scratch);
          if (Wide) {
            if (Write)
              VectorRR(0x66, 0xeb, Vector, Scratch, false, true); // VPOR
            else if (TrackLinks && !Footprint)
              // VPERMD YMM10, YMM10, Vector
              Bytes({0xc4, 0x62, 0x2d, 0x36, 0xd0u | Vector});
            else
              VectorRR(0, 0x28, Scratch, Vector, false, true); // VMOVAPS
          } else if (Write) {
            // MakeBit leaves the i64 mask in D. At the last leaf
            // always set a bit in the low half, preserving Spare.high.
            if (!Dedicated && Vector == Spare)
              VectorRR(0x66, 0x6e, Scratch, D, true);
            Vec(0xeb, Vector, Scratch); // POR
          } else if (!Dedicated && Vector == Spare) {
            Vec(0x70, Scratch, Spare);
            Code.push_back(0x44); // Duplicate the shared low half.
          } else {
            emitRR(Code, 0, 0x0f, 0x28, Scratch, Vector, false); // MOVAPS
          }
          return;
        }
        unsigned Cut = Width == 12 ? 8 : Width / 2;
        TestBit((Wide ? 8 : 7) + llvm::Log2_32(Cut));
        auto Right = SkipBlock(X86::COND_B);
        Self(Self, FirstVector, Cut);
        auto Exit = SkipBlock();
        Patch(Right);
        Self(Self, FirstVector + Cut, Width - Cut);
        Patch(Exit);
      };
      Tree(Tree, Footprint ? 8 : 0, Footprint ? 4 : TrackLinks ? 8 : 12);
    };
    constexpr unsigned PrefixShift = 16;
    constexpr unsigned WordShift = PrefixShift - 6;
    auto SetPosition = [&](bool Footprint) {
      TestBit(6);
      auto LowWord = SkipBlock(X86::COND_AE);
      Vec(0x73, 7, Scratch);
      Code.push_back(8);
      Patch(LowWord);
      if (Wide) {
        TestBit(7);
        auto LowSlice = SkipBlock(X86::COND_AE);
        // VPERM2I128 YMM10,YMM10,YMM10,8 moves the one bit into
        // the high half. The low half becomes zero.
        Bytes({0xc4, 0x43, 0x2d, 0x46, 0xd2, 8});
        Patch(LowSlice);
      }
      Select(true, Footprint);
    };
    auto TestPosition = [&](bool Footprint) {
      if (TrackLinks && !Footprint) {
        // Select both dwords of the original 64-bit word together.
        // V[7:6] chooses an even dword pair. BT uses V[5:0] as before.
        static_assert(Scratch == 10);
        emitRR(Code, 0, 0, 0x89, V, A, false);
        emitRR(Code, 0, 0, 0xc1, 5, A, false);
        Code.push_back(5);
        emitRR(Code, 0, 0, 0x83, 4, A, false);
        Code.push_back(6);
        VectorRR(0x66, 0x6e, Scratch, A, false);
        emitRR(Code, 0, 0, 0xff, 0, A, false);
        Bytes({0xc4, 0x63u ^ ((A >> 3) << 5), 0x29, 0x22, 0xd0u | (A & 7), 1});
        Select(false);
        VectorRR(0x66, 0x7e, Scratch, A, true);
        emitRR(Code, 0, 0x0f, 0xa3, V, A, true);
        return;
      }
      Select(false, Footprint);
      if (Wide) {
        TestBit(7);
        auto LowSlice = SkipBlock(X86::COND_AE);
        // VEXTRACTI128 XMM10,YMM10,1 selects the matching half.
        Bytes({0xc4, 0x43, 0x7d, 0x39, 0xd2, 1});
        Patch(LowSlice);
      }
      TestBit(6);
      auto UseLow = SkipBlock(X86::COND_AE);
      VectorRR(0, 0x12, Scratch, Scratch, false);
      Patch(UseLow);
      VectorRR(0x66, 0x7e, Scratch, A, true);
      emitRR(Code, 0, 0x0f, 0xa3, V, A, true);
    };
    auto InsertKey = [&] {
      // With the wider bank, spend a second bit in the same word to
      // reject aliasing primary hashes. Use the six bits immediately
      // below the prefix to avoid commonly aligned low bits. ROR makes
      // them the BTS index, then ROL restores the exact i32 key.
      if (Wide) {
        emitRR(Code, 0, 0, 0x31, D, D, false);
        emitRR(Code, 0, 0, 0xc1, 1, V, false);
        Code.push_back(WordShift);
        emitRR(Code, 0, 0x0f, 0xab, V, D, true);
        emitRR(Code, 0, 0, 0xc1, 0, V, false);
        Code.push_back(WordShift);
      }
      HashBank(V);
      if (!Wide)
        emitRR(Code, 0, 0, 0x31, D, D, false);
      emitRR(Code, 0, 0x0f, 0xab, V, D, true);
      VectorRR(0x66, 0x6e, Scratch, D, true);
      SetPosition(false);
    };
    auto ProbeKey = [&] {
      HashBank(K);
      TestPosition(false);
      if (Wide) {
        // BT put the primary bit in CF. Mask the word to zero when
        // it is clear. The second BT now tests both bits without a
        // data-dependent branch. Coincident indices are harmless.
        emitRR(Code, 0, 0, 0x19, V, V, true); // SBB V,V
        emitRR(Code, 0, 0, 0x21, V, A, true);
        emitRR(Code, 0, 0, 0x89, K, V, false);
        emitRR(Code, 0, 0, 0xc1, 5, V, false);
        Code.push_back(WordShift);
        emitRR(Code, 0, 0x0f, 0xa3, V, A, true);
      }
    };
    auto PublishRoot = [&] {
      // Only a null successor certifies the whole chain. Shift the
      // packed tags by one lane and insert the completed nonzero root.
      if (PatchBank) {
        // A link update can toggle between two distinct tails at each
        // root. Use both halves of each tag vector. VPERM2I128 selects
        // the preceding 128-bit lane, then VPALIGNR carries its last
        // dword across the lane boundary. The first lane gets zero.
        static_assert(Scratch == 10 && Low == 13 && High == 14);
        if (TrackLinks) {
          Bytes({0xc4, 0x43, 0x0d, 0x46, 0xd5, 0x03});
          Bytes({0xc4, 0x43, 0x0d, 0x0f, 0xf2, 12});
        }
        Bytes({0xc4, 0x43, 0x15, 0x46, 0xd5, 8});
        Bytes({0xc4, 0x43, 0x15, 0x0f, 0xea, 12});
        VectorRR(0, 0x12, Scratch, Age, false);
        LoadBank(Scratch, V);
        SaveBank(Scratch, V);
        VectorRR(0x66, 0xeb, Low, Scratch, false, true);
        return;
      }
      Vec(0x70, Scratch, Low);
      Code.push_back(0xff);
      Vec(0x73, 3, Scratch);
      Code.push_back(12);
      Vec(0x73, 7, High);
      Code.push_back(4);
      Vec(0xeb, High, Scratch);
      VectorRR(0, 0x12, Scratch, Age, false);
      LoadBank(Scratch, V);
      SaveBank(Scratch, V);
      Vec(0x73, 7, Low);
      Code.push_back(4);
      Vec(0xeb, Low, Scratch);
    };
    if (PatchBank) {

      // Keep the first two comparisons in ordinary guest order. A
      // second mismatch is the first evidence that a longer walk may
      // pay for a trial. Do not charge shallow hits for tracking writes.
      const bool SampleDepth =
          Recipe && TrackLinks && !DirectPatch && D != A && D != V && A != V;
      const bool Feedback = SampleDepth && Hint;
      const bool Meter = Feedback && Recipe->MeterReplay;
      constexpr unsigned Net = 11;
      constexpr unsigned Credit = 0x80;
      constexpr unsigned Pressure = Credit + 3;
      constexpr unsigned Extension = 12;
      constexpr unsigned DepthLimit = 65535;
      constexpr auto Price = LoopProofPolicy::summaries().Price;
      static_assert(Price.usesToRepay(true) == 1 && Price.usesToRepay() == 2);
      static_assert(2048 * Price.usesToRepay() * DepthLimit <= INT32_MAX);
      const unsigned EpochMask = DirectPatch ? 511 : 2047;
      auto StartTrial = [&] {
        if (Meter)
          emitRR(Code, 0, 0, 0x31, Net, Net, false);
        // This tier already requires all sixteen vector aliases to be
        // dead. VZEROALL clears the footprint, keys, tags and quarantine.
        Bytes({0xc5, 0xfc, 0x77});
        // Before the first deep miss, budget one root rotation per use
        // needed to repay an occupied summary. Age is subtracted modulo
        // i32, so biasing the origin needs no check in the scan or latch.
        // Only a completed deep scan or proven shortcut earns more time.
        constexpr unsigned Bias = WalkProofPolicy::sharedExpiry().Threshold -
                                  WalkProofPolicy::SharedTrial;
        static_assert(Bias > 0 && Bias <= 127);
        emitRR(Code, 0, 0, 0x89, Trips, V, false);
        emitRR(Code, 0, 0, 0x83, 0, V, false);
        Code.push_back(Bias);
        SaveBank(Age, V);
      };
      // The two probe outputs are dead at the prefix and the cold
      // backedge. DeadAfterProbe restricts them to caller-saved registers
      // excluding RSP/RBP/R12/R13 (no SIB or displacement below).
      // Only a local promoted template owns a hint. A failed trial
      // records the order of the unserved tail. Suppress retries within
      // two size classes, halving that estimate after each bypass.
      // The sign bit marks a profitable epoch. Its low bits count down
      // a short preference for shared suffixes. Hints only select
      // strategies. A fresh proof is always required to skip a load.
      auto AddressHint = [&] {
        Bytes({0x48u | (V >> 3), 0xb8u | (V & 7)});
        appendU64LE(Code, reinterpret_cast<uintptr_t>(Hint));
      };
      auto HintOp = [&](unsigned Op, unsigned Reg) {
        Bytes({0x40u | ((Reg >> 3) << 2) | (V >> 3), Op,
               ((Reg & 7) << 3) | (V & 7)});
      };
      auto SizeClass = [&] {
        // BSR A, Trips. The signed entry guard and nonzero backedge
        // respectively establish that Trips is positive on both paths.
        emitRR(Code, 0, 0x0f, 0xbd, A, Trips, false);
      };
      if (Feedback) {
        const auto Start = Code.size();
        AddressHint();
        HintOp(0x80, 7); // cmp byte [V], 0
        Code.push_back(0);
        auto Active = SkipBlock(Meter ? X86::COND_LE : X86::COND_E);
        // The smallest eligible batch is large enough that the
        // difference fits in the low byte and all higher bits are zero.
        static_assert(WalkProofPolicy::sharedExpiry().Threshold >= 8);
        SizeClass();
        emitRR(Code, 0, 0, 0x83, 5, A, false);
        Code.push_back(2);
        HintOp(0x38, A); // cmp [V], A.low
        auto Retry = SkipBlock(X86::COND_B);
        // Decay by one class. A concurrent retry may have cleared
        // the cell since CMP. Saturate even in that case.
        HintOp(0x8a, A); // mov A.low, [V]
        if (Meter) {
          // A concurrent successful call can have published a credit.
          emitRR(Code, 0, 0, 0x83, 4, A, false);
          Code.push_back(0x7f);
        }
        emitRR(Code, 0, 0, 0x83, 7, A, false);
        Code.push_back(1);
        emitRR(Code, 0, 0, 0x83, 2, A, false);
        Code.push_back(0xff); // adc A, -1
        HintOp(0x88, A);
        jump(Slow);
        Patch(Retry);
        HintOp(0xc6, 0);
        Code.push_back(0);
        // Leave both the ordinary probes and the bank at their
        // original offsets modulo a cache line.
        emitX86NopData(Code, (Start - Code.size()) & 63);
        Patch(Active);
      }
      auto SetAgeLane = [&](unsigned Lane, unsigned R) {
        Bytes(
            {0xc4, 0x63u ^ ((R >> 3) << 5), 0x01, 0x22, 0xf8u | (R & 7), Lane});
      };
      auto Depth = [&] {
        // VPEXTRD V, XMM15, 3
        Bytes({0xc4, 0x63u ^ ((V >> 3) << 5), 0x79, 0x16, 0xf8u | (V & 7), 3});
      };
      auto Pending = [&] {
        if (Meter)
          SetAgeLane(2, D);
        else {
          SaveBank(Scratch, D);
          VectorRR(0, 0x16, Age, Scratch, false);
        }
      };
      if (SampleDepth) {
        Labels[PlainProbe] = Code.size();
        if (!Copy(First))
          return false;
        ProbeNode(PlainBody, PlainBody, false);
        ReadAndCompare();
        jump(BankWalk, X86::COND_NE);
        Labels[PlainBody] = Code.size();
        if (!Copy(Join))
          return false;
        jump(Plain, Skip);
        if (!CopyBlock(Join + 1))
          return false;
        Labels[Plain] = Code.size();
        if (!Copy(Last))
          return false;
        jump(PlainProbe, X86::COND_NE);
        jump(End);
        Labels[BankWalk] = Code.size();
        StartTrial();
        // Empty tags cannot match D. Reproduce BindSuffix's candidate
        // and depth counter, then resume before the first link check.
        // D and the scaled address A survived the second comparison.
        Pending();
        Vec(0x76, Scratch, Scratch);
        jump(AfterHead);
        // Neither edge falls through. Keep the existing learning loop
        // at the same cache-line offset for long batches.
        const auto Size = Code.size() - Labels[PlainProbe];
        if (Size > WalkProofPolicy::PlainTrialBytes)
          return false;
        emitX86NopData(Code, (64 - Size % 64) % 64);
      }
      Labels[BankStart] = Code.size();
      StartTrial();
      Labels[BankReady] = Code.size();
      if (!Copy(First))
        return false;
      // The head may have changed. Read it in guest order (including
      // index zero) and tag only the non-null suffix it selects now.
      if (TrackLinks) {
        ProbeNode(BankDone, BankDone, false);
      } else {
        emitRR(Code, 0, 0, 0x85, D, D, false);
        jump(BankScan, X86::COND_E);
      }
      auto BindSuffix = [&] {
        for (unsigned X : {Low, High}) {
          SaveBank(Scratch, D);
          Bytes({0xc4, 0x42, 0x7d, 0x58, 0xd2}); // VPBROADCASTD YMM10,XMM10
          VectorRR(0x66, 0x76, Scratch, X, false, true);
          VectorRR(0, 0x50, V, Scratch, false, true);
          emitRR(Code, 0, 0, 0x85, V, V, false);
          jump(BankTest, X86::COND_NE);
          if (!TrackLinks)
            break;
        }
        Pending();
      };
      BindSuffix();
      // Require eight non-null advances. Short searches finish in
      // guest order and cannot renew the filter. Replay the prefix only
      // after the first full miss, never past an undemanded load.
      Vec(0x76, Scratch, Scratch);
      auto LoadExcluded = [&](unsigned R) {
        static_assert(Age == 15);
        // VPEXTRD R, XMM15, 1. Zero denotes no quarantine.
        Bytes({0xc4, 0x63u ^ ((R >> 3) << 5), 0x79, 0x16, 0xf8u | (R & 7), 1});
      };
      auto Learn = [&](bool LastInGroup) {
        if (!TrackLinks) {
          ProbeNode(BankDone, BankDone, LastInGroup);
          return;
        }
        ReadAndCompare();
        jump(BankDone, X86::COND_E);
        if (SampleDepth && !LastInGroup)
          Labels[AfterHead] = Code.size();
        LoadExcluded(V);
        emitRR(Code, 0, 0, 0x39, V, A, false);
        jump(BankScan, X86::COND_E);
        Code.append(Advance.begin(), Advance.end());
        if (!LastInGroup)
          jump(BankDone, X86::COND_E);
      };
      Labels[BankDepth] = Code.size();
      Learn(false);
      Vec(0x73, 2, Scratch);
      Code.push_back(8);
      VectorRR(0x66, 0x7e, Scratch, V, true);
      emitRR(Code, 0, 0, 0x85, V, V, true);
      jump(BankDepth, X86::COND_NE);
      if (TrackLinks && !Access.PatchBeforeLink) {
        // Under recent pressure, start with the deeper candidate
        // immediately. The observed prefix remains in guest order.
        size_t Shared = 0;
        const auto Before = Code.size();
        if (Meter) {
          AddressHint();
          HintOp(0x80, 7);
          Code.push_back(Credit);
          Shared = SkipBlock(X86::COND_A);
        }
        const auto Extra = Code.size() - Before;
        // VPEXTRD V, XMM14, 3. Use the same pressure boundary as
        // publication. Earlier composition can shrink the working set
        // before it earns a trial and force repeated full replays.
        Bytes({0xc4, 0x63u ^ ((V >> 3) << 5), 0x79, 0x16, 0xf0u | (V & 7), 3});
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(BankLearn, X86::COND_E);
        if (Meter)
          Patch(Shared);
        BindSuffix();
        // The low-pressure branch jumps over the padding. Leave the
        // ordinary scan and replay loop at their old cache-line offsets.
        if (Meter)
          emitX86NopData(Code, (64 - Extra % 64) % 64);
      }
      Labels[BankLearn] = Code.size();
      Learn(true);
      jump(BankLearn, X86::COND_NE);
      // A new tag costs a second walk. Count future requests before
      // the next epoch reset, excluding this one, even at wrap.
      emitRR(Code, 0, 0, 0x89, Trips, V, false);
      emitRR(Code, 0, 0, 0x83, 5, V, false);
      Code.push_back(1);
      emitRR(Code, 0, 0, 0x81, 4, V, false);
      appendU32LE(Code, EpochMask);
      emitRR(Code, 0, 0, 0x83, 7, V, false);
      Code.push_back(WalkProofPolicy::ReplayHorizon);
      jump(BankDone, X86::COND_B);
      VectorRR(0, 0x12, Scratch, Age, false);
      LoadBank(Scratch, D);
      // Pack the signed balance above the replay counter. Every
      // completed replay visits distinct non-null i32 indices.
      if (Meter) {
        emitRR(Code, 0, 0, 0xc1, 4, Net, true);
        Code.push_back(32);
      }
      Labels[BankFold] = Code.size();
      if (Meter)
        emitRR(Code, 0, 0, 0xff, 0, Net, true);
      if (TrackLinks) {
        // The low ten bits of D survive i32 scaling. Every link word
        // in a certified tail sets its bit, including the last one.
        emitRR(Code, 0, 0, 0x89, D, V, false);
        emitRR(Code, 0, 0, 0x31, A, A, false);
        emitRR(Code, 0, 0x0f, 0xab, V, A, true);
        VectorRR(0x66, 0x6e, Scratch, A, true);
        SetPosition(true);
      }
      ReadAndCompare();
      InsertKey();
      Code.append(Advance.begin(), Advance.end());
      jump(BankFold, X86::COND_NE);
      if (Meter) {
        // Cap both sides so 2048 requests fit in a signed dword.
        // Count in nodes (one comparison load and one link load).
        emitRR(Code, 0, 0, 0x89, Net, A, false);
        emitRR(Code, 0, 0, 0xc1, 5, Net, true);
        Code.push_back(32);
        if (V >= 8)
          Code.push_back(0x41);
        Code.push_back(0xb8 + (V & 7));
        appendU32LE(Code, DepthLimit);
        emitRR(Code, 0, 0, 0x39, V, A, false);
        emitRR(Code, 0, 0x0f, 0x47, A, V, false);
        emitRR(Code, 0, 0, 0x29, A, Net, false);
        // VEXTRACTI128 XMM10,YMM14,1 followed by VPEXTRD lane 3.
        // A full queue displaces a live tag. Charge an extra replay
        // only in that case, leaving the depth credit unchanged.
        static_assert(High == 14 && Scratch == 10);
        Bytes({0xc4, 0x43, 0x7d, 0x39, 0xf2, 1});
        Bytes({0xc4, 0x63u ^ ((V >> 3) << 5), 0x79, 0x16, 0xd0u | (V & 7), 3});
        emitRR(Code, 0, 0, 0x85, V, V, false);
        auto Free = SkipBlock(X86::COND_E);
        emitRR(Code, 0, 0, 0x29, A, Net, false);
        Patch(Free);
        // All registered suffixes are at least this long. Eviction
        // and quarantine may leave a conservative underestimate.
        Depth();
        emitRR(Code, 0, 0, 0x85, V, V, false);
        auto Empty = SkipBlock(X86::COND_E);
        emitRR(Code, 0, 0, 0x39, V, A, false);
        emitRR(Code, 0, 0x0f, 0x47, A, V, false);
        Patch(Empty);
        SetAgeLane(3, A);
      }
      // An empty tag queue gets one longer trial on its first complete
      // deep scan. Low[0] is always a nonzero root after publication.
      // Preserve quarantine and the pending root in the other age lanes.
      static_assert(Low == 13 && Age == 15);
      Bytes({0xc4, 0x42, 0x79, 0x17, 0xed}); // VPTEST XMM13, XMM13
      auto Occupied = SkipBlock(X86::COND_NE);
      // VPINSRD XMM15, XMM15, Trips, 0
      Bytes({0xc4, 0x63u ^ ((Trips >> 3) << 5), 0x01, 0x22, 0xf8u | (Trips & 7),
             0});
      Patch(Occupied);
      PublishRoot();

      jump(BankDone);
      Labels[BankTest] = Code.size();
      ProbeKey();
      jump(DirectPatch ? BankHit : BankScan, X86::COND_B);
      if (Meter) {
        Depth();
        emitRR(Code, 0, 0, 0x01, V, Net, false);
      }
      // Renew only when a registered root actually avoids a scan.
      if (TrackLinks) {
        SaveBank(Scratch, Trips);
        VectorRR(0xf3, 0x10, Age, Scratch, false);
      } else {
        SaveBank(Age, Trips);
      }
      emitRR(Code, 0, 0, 0x31, D, D, false);
      jump(BankDone);
      Labels[BankScan] = Code.size();
      ProbeNode(BankDone, BankDone, false);
      ProbeNode(BankDone, BankDone, true);
      jump(BankScan, X86::COND_NE);
      // Preserve the full result. A replacement may alias any
      // learned suffix, so add its fingerprint to the entire union.
      auto PatchValue = [&](unsigned R) {
        VectorRR(0x66, 0x6e, Scratch, D, true);
        VectorRR(0, 0x16, Age, Scratch, false);
        emitRR(Code, 0, 0, 0x89, R, V, false);
        InsertKey();
        VectorRR(0, 0x12, Scratch, Age, false);
        VectorRR(0x66, 0x7e, Scratch, D, true);
      };
      Labels[BankDone] = Code.size();
      if (!DirectPatch) {
        if (!Copy(Join))
          return false;
        jump(BankEmpty, Skip);
        if (TrackLinks && Access.PatchBeforeLink)
          PatchValue(K);
        if (!CopyBlock(Join + 1))
          return false;
      }
      if (TrackLinks) {
        // A miss in the projected write set proves disjointness. On
        // possible overlap, revoke all tags before the next lookup.
        // Old fingerprint bits can only cause extra scans.
        emitRR(Code, 0, 0, 0x89, Access.LinkIndex, V, false);
        emitRR(Code, 0, 0, 0xc1, 5, V, false);
        Code.push_back(Access.AddressShift);
        TestPosition(true);
        jump(BankEmpty, X86::COND_AE);
        // A second distinct conflict terminates the trial.
        emitRR(Code, 0, 0, 0xc1, 4, V, false);
        Code.push_back(Access.AddressShift);
        LoadExcluded(A);
        emitRR(Code, 0, 0, 0x39, V, A, false);
        jump(BankEmpty, X86::COND_E);
        emitRR(Code, 0, 0, 0x85, A, A, false);
        auto FirstConflict = SkipBlock(X86::COND_E);
        VectorRR(0, 0x57, Age, Age, false);
        jump(BankEmpty);
        Patch(FirstConflict);
        // VPINSRD XMM15, XMM15, V, 1
        Bytes({0xc4, 0x63u ^ ((V >> 3) << 5), 0x01, 0x22, 0xf8u | (V & 7), 1});
        for (unsigned X : {Low, High})
          VectorRR(0, 0x57, X, X, false);
      } else {
        PatchValue(Access.PatchKey);
      }
      Labels[BankEmpty] = Code.size();
      if (!Copy(Last))
        return false;
      jump(BankExit, X86::COND_E);
      jump(BankRetire, BankAge(Age, Trips, V, WalkProofPolicy::sharedExpiry()));
      emitRR(Code, 0, 0, 0xf7, 0, Trips, false);
      // An unconditional write fills the union faster. Reset tags
      // together with bits at a countdown boundary. Expiry above exits
      // before the next prefix, resuming the unmodified loop.
      appendU32LE(Code, EpochMask);
      jump(BankReady, X86::COND_NE);
      if (Meter) {
        // Keep a profitable bank across the accounting boundary.
        // Revocation remains mandatory on every potentially aliasing
        // edit. Reset only the balance to keep the counter bounded.
        emitRR(Code, 0, 0, 0x85, Net, Net, false);
        jump(BankStart, X86::COND_LE);
        emitRR(Code, 0, 0, 0x31, Net, Net, false);
        jump(BankReady);
      } else {
        jump(BankStart);
      }
      Labels[BankRetire] = Code.size();
      if (Feedback) {
        SizeClass();
        AddressHint();
        if (Meter) {
          // Positive epochs can weather one transient loss. Consume
          // that protection before applying the normal backoff.
          emitRR(Code, 0, 0, 0x85, Net, Net, false);
          auto Loss = SkipBlock(X86::COND_LE);
          HintOp(0xc6, 0);
          Code.push_back(Credit);
          auto Done = SkipBlock();
          Patch(Loss);
          HintOp(0x80, 7);
          Code.push_back(0);
          auto Ordinary = SkipBlock(X86::COND_GE);
          emitRR(Code, 0, 0, 0x31, A, A, false);
          Patch(Ordinary);
          HintOp(0x88, A);
          Patch(Done);
        } else {
          HintOp(0x88, A);
        }
      }
      Bytes({0xc5, 0xf8, 0x77});
      jump(Slow);
      if (DirectPatch) {
        // Positive fingerprints are inconclusive for lookup but prove
        // that inserting the identical query fingerprint changes no bit.
        // Keep the demanded scan and every common latch effect.
        Labels[BankHit] = Code.size();
        ProbeNode(BankEmpty, BankEmpty, true);
        jump(BankHit, X86::COND_NE);
        jump(BankEmpty);
      }
      Labels[BankExit] = Code.size();
      if (Meter) {
        // On normal completion, publish pressure only when the last
        // epoch paid for its replays. Forget stale credits after a loss
        // without charging an incomplete trial a retirement penalty.
        AddressHint();
        emitRR(Code, 0, 0, 0x85, Net, Net, false);
        auto Profitable = SkipBlock(X86::COND_G);
        HintOp(0xc6, 0);
        Code.push_back(0);
        auto NoProfit = SkipBlock();
        Patch(Profitable);
        Bytes({0xc4, 0x63u ^ ((A >> 3) << 5), 0x79, 0x16, 0xf0u | (A & 7), 3});
        emitRR(Code, 0, 0, 0x85, A, A, false);
        // Twelve live tags start a short trial. If the next paid
        // batch contracts to 2..11, allow one extended trial. This
        // is evidence of potential sharing, never an alias proof.
        // At Pressure + 1 return to direct probing without crossing
        // Pressure again. A single remaining tag decays normally.
        auto Busy = SkipBlock(X86::COND_NE);
        emitRR(Code, 0, 0, 0x31, A, A, false);
        HintOp(0x8a, A);
        emitRR(Code, 0, 0, 0x81, 7, A, false);
        appendU32LE(Code, Credit);
        auto Fresh = SkipBlock(X86::COND_BE);
        emitRR(Code, 0, 0, 0x81, 7, A, false);
        appendU32LE(Code, Pressure);
        auto Decay = SkipBlock(X86::COND_NE);
        Bytes({0xc4, 0x63u ^ ((A >> 3) << 5), 0x79, 0x16, 0xe8u | (A & 7), 1});
        emitRR(Code, 0, 0, 0x85, A, A, false);
        auto Single = SkipBlock(X86::COND_E);
        HintOp(0xc6, 0);
        Code.push_back(Pressure + Extension);
        auto Extended = SkipBlock();
        Patch(Single);
        HintOp(0xc6, 0);
        Code.push_back(Pressure - 1);
        auto Migrated = SkipBlock();
        Patch(Busy);
        HintOp(0xc6, 0);
        Code.push_back(Pressure);
        auto Complete = SkipBlock();
        Patch(Decay);
        emitRR(Code, 0, 0, 0x81, 7, A, false);
        appendU32LE(Code, Pressure + 1);
        auto Restart = SkipBlock(X86::COND_E);
        emitRR(Code, 0, 0, 0xff, 1, A, false);
        HintOp(0x88, A);
        auto CompleteSmall = SkipBlock();
        Patch(Restart);
        Patch(Fresh);
        HintOp(0xc6, 0);
        Code.push_back(Credit);
        Patch(Complete);
        Patch(CompleteSmall);
        Patch(Extended);
        Patch(Migrated);
        Patch(NoProfit);
        // Recreate the original countdown test at the exit.
        emitRR(Code, 0, 0, 0x85, Trips, Trips, false);
      }
      Bytes({0xc5, 0xf8, 0x77});
      Labels[End] = Code.size();
      return finish(WalkProofPolicy::SharedFilterBytes +
                    (Meter      ? 384
                     : Feedback ? 96
                                : 0) +
                    (SampleDepth ? WalkProofPolicy::PlainTrialBytes : 0));
    }
    // A tagged query without an aliasing update can scan a different root
    // without using any saved fields. Keep this shared pair before the variable
    // length prefix and learning code so their sizes cannot move it.
    const bool Split = Access.Tagged && !Mutable;
    if (Split) {
      size_t AccountingBytes = 0;
      jump(Init);
      EmitOther(Fingerprint ? Paid : Admit);
      EmitScan();
      if (Repeat) {
        if (!EmitRepeat(false) || !EmitRepeat(true))
          return false;
        if (!Retain) {
          Labels[Shallow] = Code.size();
          Code.append(Compare.begin(), Compare.end());
          Local(Next);
        }
      }
      if (Retain) {
        // The last key represents the invariant bits and reconstructs
        // the terminal load. An inconclusive query still scans from its
        // actual head. Never borrow the active root's head or successor.
        Labels[Previous] = Code.size();
        if (Fingerprint) {
          // A preceding primary lookup can consume work without
          // rejecting a key. Its age alone does not signal contention.
          // Pending is about to become the spare root. Preserve just
          // the equality mask above the unchanged observation clock.
          emitRR(Code, 0x66, 0x0f, 0x76, Pending, Tag, false);
          emitRR(Code, 0, 0x0f, 0x16, WindowOrigin, Pending, false);
          AccountingBytes += Code.size() - Labels[Previous];
        }
        Save(Pending, D);
        ReloadLast(OldMax);
        emitRR(Code, 0, 0, 0x31, K, V, false);
        Reload(OldInvariant, D);
        emitRR(Code, 0, 0, 0x85, D, V, false);
        Reload(Pending, D);
        if (Fingerprint)
          jump(OldMissing, X86::COND_NE);
        else
          Local(OldMissing, X86::COND_NE);
        if (RememberMiss)
          CheckAbsent(OldMax, OldMissing);
        Above(OldMax);
        jump(ScanPair, Fingerprint ? X86::COND_B : X86::COND_E);
        Labels[OldMissing] = Code.size();
        if (Fingerprint) {
          // A delayed spare rejection after a non-primary lookup
          // suggests rotation. This is a hint, not an identity check.
          // Immediate reuse neither erases nor extends the lease.
          emitRR(Code, 0, 0x0f, 0x12, HitKey, WindowOrigin, false);
          Reload(HitKey, D);
          emitRR(Code, 0, 0, 0x85, D, D, false);
          auto Primary = SkipBlock(X86::COND_NE);
          checkProofAge(WindowOrigin, Trips, V, Plan.stampSpare());
          auto Short = SkipBlock(X86::COND_B);
          // Did the primary's initial absent key differ in a common
          // bit? Such streams can benefit from rotating cheap filters.
          // Allow the longer lease only for more costly reductions.
          // Bias the origin once, leaving a single unsigned age check
          // at admission. This never changes either membership proof.
          constexpr unsigned Bias =
              Plan.protect().Threshold - Plan.protect(true).Threshold;
          static_assert(Bias <= 127, "ADD uses a sign-extended byte");
          emitRR(Code, 0x66, 0x0f, 0x70, HitKey, Tag, false);
          Code.push_back(0xff);
          Reload(HitKey, V);
          Reload(HeadKey, D);
          emitRR(Code, 0, 0, 0x31, D, V, false);
          Reload(Invariant, D);
          emitRR(Code, 0, 0, 0x85, D, V, false);
          emitRR(Code, 0, 0, 0x89, Trips, V, false);
          auto Full = SkipBlock(X86::COND_E);
          emitRR(Code, 0, 0, 0x83, 0, V, false);
          Code.push_back(Bias);
          Patch(Full);
          Save(HitKey, V);
          emitRR(Code, 0, 0x0f, 0x16, Temp, HitKey, false);
          Patch(Short);
          Patch(Primary);
          AccountingBytes += Code.size() - Labels[OldMissing];
        }
        Save(WindowOrigin, Trips);
        if (!DeadTerminal) {
          if (Access.AddressBytes) {
            emitRR(Code, 0x66, 0x0f, 0x70, HitKey,
                   Fingerprint ? OldInvariant : OldKey, false);
            Code.push_back(0x55);
            Reload(HitKey, Access.Address);
          }
          ReloadLast(OldMax);
        }
        emitRR(Code, 0, 0, 0x31, D, D, false);
        jump(Done);
        // The primary has earned another build. If the same missing key
        // moves to a third root, try a cheaper, single-query witness
        // first. The old negative cannot answer for this new root.
        if (Fingerprint) {
          Labels[Paid] = Code.size();
          emitRR(Code, 0x66, 0x0f, 0x70, HitKey, Tag, false);
          Code.push_back(0xff);
          Reload(HitKey, V);
          emitRR(Code, 0, 0, 0x39, K, V, false);
          jump(Admit, X86::COND_NE);
          // A rotating stream can exhaust this trial without ever
          // repeating a witness. Resume at the already loaded root.
          CheckWindow(V);
          jump(PlainProbe, X86::COND_AE);
          Save(Pending, D);
          Labels[ExactProbe] = Code.size();
          ReadAndCompare();
          jump(Done, X86::COND_E);
          Code.append(Advance.begin(), Advance.end());
          JumpBack(ExactProbe, X86::COND_NE);
          // Only null proves absence. CarryKey guarantees that the
          // terminal word in V survives the latch and the next prefix.
          // Borrow the position register for the terminal address.
          Save(HitKey, K);
          Save(HitCursor, Access.Address);
          Labels[ExactLatch] = Code.size();
          if (!Copy(Last))
            return false;
          jump(End, X86::COND_E);
          if (!Copy(First))
            return false;
          Reload(Pending, Access.Address);
          emitRR(Code, 0, 0, 0x39, Access.Address, D, false);
          Local(ExactExit, X86::COND_NE);
          Reload(HitKey, Access.Address);
          emitRR(Code, 0, 0, 0x39, Access.Address, K, false);
          Local(ExactExit, X86::COND_NE);
          Save(WindowOrigin, Trips);
          Reload(HitCursor, Access.Address);
          emitRR(Code, 0, 0, 0x31, D, D, false);
          JumpBack(ExactLatch);
          // The prefix has run once. Invalidate the borrowed position
          // before looking up the current request in either real bank.
          Labels[ExactExit] = Code.size();
          emitRR(Code, 0x66, 0x0f, 0xef, HitCursor, HitCursor, false);
          jump(CheckRoot);
        }
        // Fill an empty slot on the first switch once a long walk has
        // been observed. Short-only workloads keep the ordinary gate.
        Labels[Consider] = Code.size();
        Reload(ShortCost, V);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(OneOff, X86::COND_NE);
        // Copy only a completed primary proof. Pack the last loaded
        // key and scaled address together. Do not carry hit positions
        // over to a different root, even if the addresses coincide.
        // A head hit or singleton miss would pay no successor cost.
        // Resolve it without evicting a working root. On a deeper
        // walk carry the head key and next cursor directly into Learn.
        Labels[Admit] = Code.size();
        if (Fingerprint) {
          Save(Pending, D);
          // Do not let a repeated challenger bypass a live spare lease.
          // Scan its actual root. No unverified entry is consumed.
          const auto Protected = Code.size();
          emitRR(Code, 0, 0x0f, 0x12, HitKey, Temp, false);
          Challenger = Jumps.size();
          jump(ScanPair, checkProofAge(HitKey, Trips, V, Plan.protect()));
          AccountingBytes += Code.size() - Protected;
          ReadAndCompare();
          jump(Done, X86::COND_E);
          Code.append(Advance.begin(), Advance.end());
          jump(Done, X86::COND_E);
        }
        emitRR(Code, 0x66, 0x0f, 0x6f, OldTag, Tag, false);
        emitRR(Code, 0x66, 0x0f, 0x6f, OldInvariant, Invariant, false);
        emitRR(Code, 0x66, 0x0f, 0x6f, OldKey, LastKey, false);
        if (Access.AddressBytes)
          emitRR(Code, 0x66, 0x0f, 0x62, Fingerprint ? OldInvariant : OldKey,
                 Temp, false);
        if (Fingerprint) {
          // MOVLHPS preserves the spare mask and terminal address.
          emitRR(Code, 0, 0x0f, 0x16, OldInvariant, SmallMap, false);
          emitRR(Code, 0, 0x0f, 0x12, HitKey, SmallMap, false);
          emitRR(Code, 0, 0x0f, 0x16, HeadKey, HitKey, false);
        }
        emitRR(Code, 0x66, 0x0f, 0x6f, OldMax, Maximum, false);
        if (Fingerprint) {
          emitRR(Code, 0, 0x0f, 0x28, Tag, Pending, false);
          jump(AfterHead);
        } else
          Local(Learn);
      }
      // Both predecessors jump over this gap. Absorb variation in
      // accounting instructions, including REX prefixes, within the
      // reserved alignment interval before initialization.
      if (Fingerprint &&
          AccountingBytes < WalkProofPolicy::FilterAccountingBytes)
        emitX86NopData(Code, WalkProofPolicy::FilterAccountingBytes -
                                 AccountingBytes);
      Labels[Init] = Code.size();
      if (Fingerprint)
        emitRR(Code, 0x66, 0x0f, 0xef, HeadKey, HeadKey, false);
      // Initialize the empty spare with an odd address or a zero mask.
      if (Retain)
        emitRR(Code, 0x66, 0x0f, AlignedSpare ? 0x76 : 0xef, OldInvariant,
               OldInvariant, false);
    }

    // Only a complete demand-ordered miss can publish a membership
    // filter. A partial walk can establish only its exact hit.
    if (Access.Tagged || LimitRepair)
      Save(WindowOrigin, Trips);
    if (Access.Measure) {
      // Charge a quarter of the observation window for learning a tiny
      // bucket. Initialize a packed 16 without borrowing a guest GPR.
      emitRR(Code, 0x66, 0x0f, 0x76, ShortCost, ShortCost, false);
      emitRR(Code, 0x66, 0x0f, 0x72, 2, ShortCost, false);
      Code.push_back(31); // psrld 31 gives one per lane
      emitRR(Code, 0x66, 0x0f, 0x72, 6, ShortCost, false);
      Code.push_back(4); // pslld 4 gives 16 per lane
    }
    // Start the first observation interval at region entry or reset.
    if (Fingerprint)
      Save(OldTag, Trips);
    Labels[Cold] = Code.size();
    if (!Copy(First))
      return false;
    Labels[Learn] = Code.size();
    if (Access.Tagged && !Retain) {
      Save(Tag, D);
      if (RepairKey) {
        // Tag[2] starts the root's trial. Only a completed miss reaches
        // the hot path. Do not renew the global budget on publication.
        Save(HitKey, Trips);
        emitRR(Code, 0, 0x0f, 0x16, Tag, HitKey, false);
      }
      if (Access.Measure)
        emitRR(Code, 0x66, 0x0f, 0x76, Pending, Pending, false);
      else
        Save(Pending, D);
    }
    ReadAndCompare();
    jump(Next, X86::COND_E);
    // A head hit proves nothing about the suffix. Save the logical
    // root only on a mismatch, before the link replaces D. Advance
    // leaves V intact, so a singleton miss needs no reduction state.
    if (Retain)
      Save(Tag, D);
    else
      Save(HeadKey, V);
    Code.append(Advance.begin(), Advance.end());
    jump(Next, X86::COND_E);
    if (Retain) {
      // Preserve the head but wait for a second mismatch before
      // seeding the reduction. The spare may own HeadKey's high half.
      Labels[AfterHead] = Code.size();
      Save(Fingerprint ? Temp : HeadKey, V);
      ReadAndCompare();
      jump(Next, X86::COND_E);
      if (Fingerprint) {
        // MOVSD between registers replaces only the low qword.
        // HeadKey = [head, successor, high half of spare small map].
        Save(Second, D);
        emitRR(Code, 0x66, 0x0f, 0x62, Temp, Second, false);
        emitRR(Code, 0xf2, 0x0f, 0x10, HeadKey, Temp, false);
        emitRR(Code, 0x66, 0x0f, 0xef, SmallMap, SmallMap, false);
        // A published spare owns OldTag.
        // Otherwise its low lane records the last cold miss countdown.
        // Pure hits never need the hash reduction. Observe the suffix
        // in demand order, keeping the usual depth counter for ColdHit.
        // Advance reads via the scaled address and overwrites D. Keep V
        // intact for a sparse miss terminating at the second node.
        CheckSpare(D);
        Local(BuildSummary, AlignedSpare ? X86::COND_AE : X86::COND_NE);
        emitRR(Code, 0x66, 0x0f, 0x76, Pending, Pending, false);
        Labels[Observe] = Code.size();
        emitRR(Code, 0x66, 0x0f, 0x73, 3, Pending, false);
        Code.push_back(AlignedSpare ? 1 : 2);
        Code.append(Advance.begin(), Advance.end());
        Local(ObservedMiss, X86::COND_E);
        ReadAndCompare();
        JumpBack(Observe, X86::COND_NE);
        jump(ColdHit);

        // Trips decreases once per request. Test spacing independently
        // of renewals and short-scan charges. On a sparse miss restore
        // D and the null flags. V and the terminal address are intact.
        Labels[ObservedMiss] = Code.size();
        const auto BuildNow = checkProofAge(OldTag, Trips, D, Plan.admit());
        Save(OldTag, Trips);
        Local(BuildSummary, BuildNow);
        emitRR(Code, 0, 0, 0x31, D, D, false);
        jump(Next);

        // Retrace only an immutable chain that just reached null,
        // or fold directly on admission of a second root. The prefix
        // and the guest latch still execute exactly once.
        Labels[BuildSummary] = Code.size();
        // Both paths enter the common fold at the head. Reconstruct
        // the address only. The saved head still holds the loaded key.
        Reload(Tag, D);
        Code.append(Read.begin(), Read.begin() + Access.AddressBytes);
        emitRR(Code, 0, 0x0f, 0x28, Temp, HeadKey, false);
        emitRR(Code, 0, 0x0f, 0x28, HitKey, HeadKey, false);
        emitRR(Code, 0x66, 0x0f, 0xef, Maximum, Maximum, false);
        emitRR(Code, 0x66, 0x0f, 0xef, LastKey, LastKey, false);
        Reload(HeadKey, V);
      } else {
        emitRR(Code, 0, 0x0f, 0x28, Maximum, HeadKey, false);
        if (BothBounds)
          PairBounds(Maximum);
      }
      emitRR(Code, 0x66, 0x0f, 0x76, Pending, Pending, false);
    }
    if (!Move.Detach && !Fingerprint)
      Save(Second, D);
    emitRR(Code, 0x66, 0x0f, 0xef, Invariant, Invariant, false);
    if (Retain)
      Local(Fold);
    Labels[Probe] = Code.size();
    ReadAndCompare();
    jump(Repeat ? ColdHit : Next, X86::COND_E);
    // A summary starts at the saved head. Only later nodes count
    // towards depth. Other reductions start at the second mismatch.
    if (!Fingerprint)
      Labels[Fold] = Code.size();
    if (Access.Measure) {
      // Aligned indexed summaries distinguish eight and sixteen
      // skipped links. Other paths only need eight or four.
      emitRR(Code, 0x66, 0x0f, 0x73, 3, Pending, false);
      Code.push_back(AlignedSpare ? 1 : Repeat ? 2 : 4);
    }
    // Varying = OR(key XOR head). Complement it only on completion.
    Save(Temp, V);
    if (Fingerprint) {
      emitRR(Code, 0x66, 0x0f, 0xee, HitKey, Temp, false);
      Labels[Fold] = Code.size();
      Insert();
      Reload(Temp, V);
    } else if (Retain) {
      if (BothBounds)
        PairBounds(Temp);
      emitRR(Code, 0x66, 0x0f, 0xee, Maximum, Temp, false);
    }
    emitRR(Code, 0x66, 0x0f, 0xef, Temp, HeadKey, false);
    emitRR(Code, 0x66, 0x0f, 0xeb, Invariant, Temp, false);
    Code.append(Advance.begin(), Advance.end());
    JumpBack(Probe, X86::COND_NE);
    if (Fingerprint) {
      // Only a complete walk publishes [root,last,max,absent].
      // The spare stores its scaled terminal in OldInvariant[1].
      Save(HitCursor, V);
      emitRR(Code, 0x66, 0x0f, 0x62, Tag, HitCursor, false);
      Save(HitCursor, K);
      emitRR(Code, 0x66, 0x0f, 0x62, HitKey, HitCursor, false);
      // Use the shorter register copies here and when restoring Pending
      // to keep the lookup and ordinary scan offsets stable.
      if (AlignedSpare)
        emitRR(Code, 0, 0x0f, 0x16, Tag, HitKey, false);
      else
        emitRR(Code, 0x66, 0x0f, 0x6c, Tag, HitKey, false);
    } else
      Save(LastKey, V);
    // Only a full demand-ordered miss proves absence. This exact
    // negative remains useful even after the invariant mask reaches zero.
    if (RepairMiss)
      Save(HitCursor, K);
    if (RollingMiss) {
      // Duplicate the first miss so all lanes are valid, including zero.
      emitRR(Code, 0x66, 0x0f, 0x70, HitCursor, HitCursor, false);
      Code.push_back(0);
    }
    if (RememberMiss && !Fingerprint) {
      Save(HitKey, K);
      emitRR(Code, 0x66, 0x0f, 0x62, Maximum, HitKey, false);
    }
    emitRR(Code, 0x66, 0x0f, 0x76, Temp, Temp, false);
    emitRR(Code, 0x66, 0x0f, 0xef, Invariant, Temp, false);
    if (AlignedSpare) {
      // For N nodes, a rejection skips N-1 successor loads after the
      // head. Pending dropped one byte per failed non-head probe.
      // Its dwords 0 and 2 are nonzero below 16 and 8 respectively.
      // PACKSSDW preserves zero vs nonzero even for a partial dword.
      // Publish high words [unpaid, unpaid, saved<16, saved<8].
      // Neither the low mask nor its spare validity encoding is debt.
      static_assert(!Plan.repaid(7, 4, true) && Plan.repaid(8, 2, false) &&
                    !Plan.repaid(15, 1, true) && Plan.repaid(16, 1, true) &&
                    !Plan.repaid(16, 1, false));
      emitRR(Code, 0x66, 0x0f, 0x70, HitCursor, Pending, false);
      Code.push_back(0x08);
      emitRR(Code, 0x66, 0x0f, 0x6b, HitCursor, HitCursor, false);
      emitRR(Code, 0x66, 0x0f, 0x62, Temp, HitCursor, false);
      emitRR(Code, 0, 0x0f, 0x16, Invariant, Temp, false);
    }
    // Temp is dead after reduction. The continuation may observe the
    // final scaled offset even on a rejected query. MOVD also clears
    // the spare consumption stamp at every new indexed publication.
    if (Access.AddressBytes)
      Save(Temp, Access.Address);
    if (Access.Tagged) {
      // Repeated successful observations can still be useless on
      // rapidly changing buckets. Check both complete and partial
      // observations. Restore the original null cursor and test flags.
      CheckWindow(D);
      Local(Expired, X86::COND_AE);
      if (Access.Measure) {
        // The two-root policy needs eight avoided probes to justify
        // retention. Keep the shorter observation charge until we see
        // that depth. The single-root policy still uses four probes.
        if (Repeat && !Retain) {
          // Project the eight-word counter onto the original four-probe
          // test. Bit 4 survives exactly zero to three failed probes.
          emitRR(Code, 0x66, 0x0f, 0x73, 3, Pending, false);
          Code.push_back(8);
        }
        if (AlignedSpare) {
          // Duplicate words 4..7. The four ShortCost lanes test bit 4
          // of bytes 8,10,12,14, preserving the 8,6,4,2 cutoffs for
          // both the current charge and later cold history decisions.
          emitRR(Code, 0x66, 0x0f, 0x69, Pending, Pending, false);
        } else if (Retain) {
          // PUNPCKLDQ followed by PSHUFD builds [mask, mask, mask,
          // short]. The last lane is zero only for nine or more nodes.
          // Only the low lane participates in the membership test.
          emitRR(Code, 0x66, 0x0f, 0x62, Invariant, Pending, false);
          emitRR(Code, 0x66, 0x0f, 0x70, Invariant, Invariant, false);
          Code.push_back(0x40);
        }
        emitRR(Code, 0x66, 0x0f, 0xdb, ShortCost, Pending, false);
        emitRR(Code, 0x66, 0x0f, 0xfe, WindowOrigin, ShortCost, false);
        if (AlignedSpare)
          emitRR(Code, 0, 0x0f, 0x28, Pending, Tag, false);
        else
          emitRR(Code, 0x66, 0x0f, 0x6f, Pending, Tag, false);
      }
      if (!AlignedSpare && !RepairMiss) {
        Reload(Invariant, D);
        emitRR(Code, 0, 0, 0x85, D, D, false);
        Local(Next, X86::COND_E);
      }
      // Begin a new membership epoch. Neither the depth scratch nor a
      // cursor-only cold repeat is a complete position certificate.
      if (Policy.KeepPosition)
        emitRR(Code, 0x66, 0x0f, 0xef, HitCursor, HitCursor, false);
      emitRR(Code, 0, 0, 0x31, D, D, false);
      jump(Done);
      Labels[Expired] = Code.size();
      emitRR(Code, 0, 0, 0x31, D, D, false);
      if (Retain) {
        // Expiry leaves the terminal null flags intact. A shallow hit
        // restored V from K, so replay just the comparison and share
        // the latch with the direct head and second-node exits.
        Local(Next);
        Labels[Shallow] = Code.size();
        Code.append(Compare.begin(), Compare.end());
      }
    } else if (Mutable) {
      // A later write can restore useful common bits even if this epoch
      // has none. Keep observing writes instead of abandoning the loop.
      // D, V and the flags still describe the actual terminal load.
      jump(Done);
    } else {
      // Without writes require evidence that the mask can reject a query.
      Reload(HeadKey, V);
      Reject();
      Local(Missing, X86::COND_NE);
      Reload(LastKey, V);
      emitRR(Code, 0, 0, 0x31, D, D, false);
    }

    Labels[Next] = Code.size();
    if (Mutable) {
      if (!Copy(Join))
        return false;
      jump(Retry, Skip);
      // Cold updates have no evidence to preserve. A potentially
      // aliasing hot update rejoins here and forgets all saved facts.
      Labels[Update] = Code.size();
      if (!CopyUpdate(false))
        return false;
      Labels[Retry] = Code.size();
    }
    if (!Copy(Last))
      return false;
    jump(End, X86::COND_E);
    if (Access.Tagged || LimitRepair) {
      // Cold attempts and invalidations share the cost of re-observation
      // at repairable sites. A root switch or write can be phase-locked
      // to the latch, so compare elapsed requests instead.
      CheckRemaining(LimitRepair ? Plan.maintain(Action::Invalidate, false)
                                 : Plan.expire(false));
      jump(Cold, X86::COND_B);
    } else {
      // Keep the original eight-query limit for invariant roots.
      emitRR(Code, 0, 0, 0xf7, 0, Trips, false);
      appendU32LE(Code, 7);
      jump(Cold, X86::COND_NE);
    }
    if (Retain || LimitRepair)
      jump(Plain);
    else
      jump(Slow);

    Labels[Hot] = Code.size();
    if (!Copy(First))
      return false;
    Labels[CheckRoot] = Code.size();
    if (Access.Tagged) {
      Reload(Tag, V);
      emitRR(Code, 0, 0, 0x39, V, D, false);
      jump(Move.Detach ? Learn : Other, X86::COND_NE);
      if (!Move.Detach)
        Save(Pending, D);
    }
    // An exact miss at this logical root needs neither the head
    // address nor a membership check. Pending still records the root.
    if (Fingerprint)
      CheckAbsent(Maximum, Missing);
    if (!Move.Detach)
      Code.append(Read.begin(), Read.begin() + Access.AddressBytes);
    Reload(HeadKey, V);
    if (!Move.Detach) {
      Code.append(Compare.begin(), Compare.end());
      if (Fingerprint)
        jump(Done, X86::COND_E);
      else
        Local(Done, X86::COND_E);
    }
    if (Fingerprint) {
      // The last loaded key proves membership, but an earlier key
      // can be equal. Skip rejection tests, never the ordered scan.
      ReloadLast(Maximum);
      emitRR(Code, 0, 0, 0x31, K, V, false);
      jump(KnownMember, X86::COND_E);
      Reload(Invariant, D);
      emitRR(Code, 0, 0, 0x85, D, V, false);
      jump(Missing, X86::COND_NE);
    } else {
      // After a permutation only the invariant bits of the original
      // head key remain useful. Scan from the actual root on uncertainty.
      Reject();
      Local(Missing, X86::COND_NE);
    }
    if (Retain) {
      if (RememberMiss && !Fingerprint)
        CheckAbsent(Maximum, Missing);
      Above(Maximum);
      Local(Fingerprint ? ReducedMiss : Missing,
            Fingerprint ? X86::COND_AE : X86::COND_NE);
    }
    Labels[KnownMember] = Code.size();
    if (Fingerprint) {
      emitRR(Code, 0x66, 0x0f, 0x70, HitKey, HeadKey, false);
      Code.push_back(0x55);
      Reload(HitKey, D);
    } else
      Reload(Move.Detach ? Tag : Second, D);
    // Broadcast a query or replacement key and return the exact match
    // mask in R. PCMPEQD and MOVMSKPS preserve all 32 key bits.
    auto MatchMissLanes = [&](unsigned Key, unsigned R) {
      Save(HitKey, Key);
      emitRR(Code, 0x66, 0x0f, 0x70, HitKey, HitKey, false);
      Code.push_back(0);
      emitRR(Code, 0x66, 0x0f, 0x76, HitKey, HitCursor, false);
      emitRR(Code, 0, 0x0f, 0x50, R, HitKey, false);
      emitRR(Code, 0, 0, 0x85, R, R, false);
    };
    if (RepairMiss) {
      // Only the active root reaches this point. Demand the second
      // node first, avoiding a comparison when a short chain ends
      // here. A reused negative now saves at least one link load.
      ProbeNode(Done, Done, false);
      Reload(HitCursor, V);
      emitRR(Code, 0, 0, 0x39, K, V, false);
      jump(Missing, X86::COND_E);
      if (RollingMiss) {
        MatchMissLanes(K, V);
        jump(Missing, X86::COND_NE);
      }
    }
    if (Access.Tagged && !Move.Detach) {
      jump(ScanPair);
      if (!Split)
        EmitOther(Fingerprint ? Paid : Admit);
    }
    if (!Split)
      EmitScan();
    // For aligned summaries, [unpaid, unpaid, saved<16, saved<8]
    // becomes [unpaid, short, short, short] on a direct rejection.
    // A full reduction takes the extra step first, so its first word
    // is saved<16 instead. Any second reuse yields four copies of short.
    // Neither shuffle touches the key mask. Other encodings still shift
    // by a dword per credit. A spare never pays the primary's debt.
    auto Credit = [&](bool Reduction) {
      emitRR(Code, AlignedSpare ? 0xf3 : 0x66, 0x0f, 0x70, Invariant, Invariant,
             false);
      Code.push_back(AlignedSpare ? (Reduction ? 0xf9 : 0xfd) : 0xf8);
    };
    if (Fingerprint) {
      Labels[ReducedMiss] = Code.size();
      static_assert(Plan.Price.usesToRepay(true) == 1,
                    "one reduction use pays for a deep summary");
      Credit(true);
    }
    Labels[Missing] = Code.size();
    if (Retain) {
      static_assert(Plan.Price.usesToRepay() == 2 && Plan.Price.Saving == 8,
                    "packed depth and repayment encoding");
      Credit(false);
    }
    if (Access.Tagged || LimitRepair)
      Save(WindowOrigin, Trips);
    if (RepairKey && Access.Tagged)
      emitRR(Code, 0, 0x0f, 0x16, Tag, WindowOrigin, false);
    if (!DeadTerminal) {
      if (Access.AddressBytes)
        Reload(Temp, Access.Address);
      ReloadLast(Maximum);
    }
    emitRR(Code, 0, 0, 0x31, D, D, false);
    Labels[Done] = Code.size();
    if (Mutable) {
      if (!Copy(Join))
        return false;
      if (Access.DisjointWrites || Move.Detach || Access.SafeOffsets ||
          RepairKey) {
        jump(Resume, Skip);
        if (Move.Detach) {
          // Only a non-head hit on a nonzero-root chain has a known
          // predecessor. Do not trust the guest update predicate.
          for (unsigned R : {D, Move.Head}) {
            emitRR(Code, 0, 0, 0x85, R, R, false);
            jump(Update, X86::COND_E);
          }
          emitRR(Code, 0, 0, 0x39, Move.Head, D, false);
          jump(Update, X86::COND_E);
        }
        if (!CopyUpdate(true))
          return false;
        if (Access.SafeOffsets) {
          // Leave the disjoint metadata path unchanged. Move key repair
          // past the hot backedge so only possible aliases pay for it.
          const unsigned R = Access.StoreIndex == D ? V : D;
          emitRR(Code, 0x66, 0x0f, 0x6e, ShortCost, R, true);
          emitRR(Code, 0, 0, 0xc7, 0, R, false);
          appendU32LE(Code, Access.SafeOffsets);
          emitRR(Code, 0, 0x0f, 0xa3, Access.StoreIndex, R, false);
          emitRR(Code, 0x66, 0x0f, 0x7e, ShortCost, R, true);
          jump(RepairKey ? ReplaceKey : Retry, X86::COND_AE);
        } else if (RepairKey)
          jump(ReplaceKey);
        Labels[Resume] = Code.size();
      } else {
        jump(Update, Skip == X86::COND_E ? X86::COND_NE : X86::COND_E);
      }
    }
    if (!Copy(Last))
      return false;
    JumpBack(Hot, X86::COND_NE);
    if (RepairKey) {
      jump(End);
      Labels[ReplaceKey] = Code.size();
      // MOV left both its index and value intact. Borrow a different
      // register and restore it in full on every continuation.
      const unsigned I = Access.StoreIndex, S = Access.StoreValue;
      auto Borrowable = [&](unsigned X) { return X != I && X != S; };
      const unsigned R = Borrowable(D) ? D : Borrowable(V) ? V : Access.Address;
      auto RestoreScratch = [&] {
        emitRR(Code, 0x66, 0x0f, 0x7e, ShortCost, R, true);
      };
      emitRR(Code, 0x66, 0x0f, 0x6e, ShortCost, R, true);
      if (LimitRepair) {
        // A committed write is charged before repairing or abandoning a
        // witness. Only actual avoided traversals reset the trial.
        jump(StopRepair, checkProofAge(WindowOrigin, Trips, R,
                                       Plan.maintain(Action::Repair, true)));
      }
      if (RepairMiss) {
        // A possible insertion retires the negative even on a foreign
        // root. Otherwise the stride check below must still prove a
        // complete key write. Partial and link writes retire all facts.
        if (RollingMiss) {
          // Keep one unaffected negative on partial conflict. Drop
          // all proof state when every lane matches. Otherwise a zero
          // bit exists and at most three rotations bring its witness
          // to lane zero. The stride check still runs before reuse.
          MatchMissLanes(S, R);
          const auto NoConflict = SkipBlock(X86::COND_E);
          emitRR(Code, 0, 0, 0x83, 7, R, false);
          Code.push_back(15);
          jump(StopRepair, X86::COND_E);
          const auto Rotate = Code.size();
          emitRR(Code, 0, 0, 0xd1, 5, R, false);
          const auto Safe = SkipBlock(X86::COND_AE);
          emitRR(Code, 0x66, 0x0f, 0x70, HitCursor, HitCursor, false);
          Code.push_back(0x39);
          Code.push_back(char(0xeb));
          const auto Delta = int64_t(Rotate) - int64_t(Code.size()) - 1;
          ZEN_ASSERT(llvm::isInt<8>(Delta));
          Code.push_back(char(Delta));
          Patch(Safe);
          emitRR(Code, 0x66, 0x0f, 0x70, HitCursor, HitCursor, false);
          Code.push_back(0);
          Patch(NoConflict);
        } else {
          Reload(HitCursor, R);
          emitRR(Code, 0, 0, 0x39, S, R, false);
          jump(StopRepair, X86::COND_E);
        }
      }
      // Test the actual stride, including strides larger than the
      // BT period. Partial keys and possible link writes retire all
      // facts. Do not replay the store or read any guest memory.
      emitRR(Code, 0, 0, 0x89, I, R, false);
      if (Access.KeyDelta) {
        emitRR(Code, 0, 0, 0x81, 5, R, false);
        appendU32LE(Code, Access.KeyDelta);
      }
      emitRR(Code, 0, 0, 0xf7, 0, R, false);
      appendU32LE(Code, (1u << Access.AddressShift) - 1);
      RestoreScratch();
      jump(Retry, X86::COND_NE);

      // The chain is unchanged. Include the replacement even if
      // outside this chain. Retain only invariant bits also shared
      // by the new key, using the old head as the representative.
      Save(HitKey, S);
      emitRR(Code, 0x66, 0x0f, 0xef, HitKey, HeadKey, false);
      emitRR(Code, 0x66, 0x0f, 0xdf, HitKey, Invariant, false);
      emitRR(Code, 0x66, 0x0f, 0x6f, Invariant, HitKey, false);
      // Reconstruct both exact endpoints with full address equality.
      // MOVD preserves flags from CMP for the conditional move.
      auto Repair = [&](unsigned Saved) {
        if (Access.KeyDelta) {
          emitRR(Code, 0, 0, 0x81, 0, R, true);
          appendU32LE(Code, Access.KeyDelta);
        }
        emitRR(Code, 0, 0, 0x39, I, R, true);
        Reload(Saved, R);
        emitRR(Code, 0, 0x0f, 0x44, R, S, false);
        Save(Saved, R);
      };
      // The head is either the unchanged source of MOV32 or the
      // saved tag, including on one-off foreign-root updates.
      // Apply the wrapping i32 shift before the full-width delta.
      if (Access.Tagged)
        Reload(Tag, R);
      else
        emitRR(Code, 0, 0, 0x89, Access.StableHead, R, false);
      emitRR(Code, 0, 0, 0xc1, 4, R, false);
      Code.push_back(Access.AddressShift);
      Repair(HeadKey);
      Reload(Temp, R);
      Repair(LastKey);
      RestoreScratch();
      jump(Resume);
      if (LimitRepair) {
        // The final store already executed. Complete the countdown once,
        // then resume the original loop without its proof.
        Labels[StopRepair] = Code.size();
        RestoreScratch();
        Labels[PlainDone] = Code.size();
        if (!Copy(Last))
          return false;
        jump(End, X86::COND_E);
        Labels[Plain] = Code.size();
        if (!Copy(First))
          return false;
        Labels[PlainBody] = Code.size();
        ReadAndCompare();
        auto Found = SkipBlock(X86::COND_E);
        Code.append(Advance.begin(), Advance.end());
        JumpBack(PlainBody, X86::COND_NE);
        // A full miss is fresh evidence of demand. Next finishes this
        // request without any fact. Only a subsequent cold traversal
        // can publish again. MOVD preserves the terminal flags.
        Save(WindowOrigin, Trips);
        jump(Next);
        Patch(Found);
        if (!Copy(Join))
          return false;
        JumpBack(PlainDone, Skip);
        if (!CopyUpdate(false))
          return false;
        JumpBack(PlainDone);
      }
    }
    // The optional history may be absent or rolled back for size.
    unsigned OnExpiry = PlainProbe;
    if (Retain) {
      // Keep exits behind the probes so mismatches fall through to links.
      // The prefix runs once per query, including on history expiry.
      jump(End);
      Labels[PlainDone] = Code.size();
      if (!Copy(Last))
        return false;
      jump(End, X86::COND_E);
      if (SampleOutput) {
        // Relearn after a bounded pause. Init clears all witnesses
        // before executing the next prefix. The previous latch has
        // already committed its output and checked for a zero count.
        emitRR(Code, 0, 0, 0xf7, 0, Trips, false);
        appendU32LE(Code, RelearnWindow - 1);
        JumpBack(Init, X86::COND_E);
      }
      Labels[Plain] = Code.size();
      if (!Copy(First))
        return false;
      Labels[PlainProbe] = Code.size();
      const auto Entry = Code.size();
      const auto EntryFixups = Jumps.size();
      const auto ShortFixups = ShortBranches.size();
      // Prefer a separate head. At depths 4, 7, 10, ... this removes
      // one taken backedge and never adds one at any other depth.
      // Give the history probes priority under code size pressure.
      for (bool SeparateHead : {true, false}) {
        if (SeparateHead)
          ProbeNode(PlainDone, PlainDone, false);
        Labels[PlainBody] = Code.size();
        constexpr unsigned Group = 3;
        for (unsigned I = 0; I < Group; ++I)
          ProbeNode(PlainDone, PlainDone, I + 1 == Group);
        JumpBack(PlainBody, X86::COND_NE);
        JumpBack(PlainDone);
        // Keep the separate plain probe when cross-root history cannot
        // be entered. Keep both exact root checks as a defensive fallback.
        if (Access.RootFromKey &&
            (!SeparateHead || Code.size() <= MaxCodeBytes)) {
          Labels[TryColdHits] = Labels[Learn];
          Labels[TryWarmHits] = Labels[CheckRoot];
          break;
        }
        const auto WithoutHistory = Code.size();
        const auto Fixups = Jumps.size();
        // Protect productive membership proofs for the full window.
        // Cold repeats renew WindowOrigin. Count deep root changes
        // independently so a stream of short runs can still qualify.
        // Both entries have already executed the next query prefix.
        // Keep the existing gap after the unconditional plain backedge.
        // It stabilizes the entry position of the history probes.
        if (RememberMiss)
          Code.append(12, char(0x90));
        Labels[TryWarmHits] = Code.size();
        CheckWindow(V);
        jump(CheckRoot, X86::COND_B);
        // A same-root repeat is cheap. Do not pay for four exact
        // positions on a root switch until a long walk was observed.
        Reload(ShortCost, V);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        JumpBack(PlainProbe, X86::COND_NE);
        Labels[TryColdHits] = Code.size();
        // ShortCost starts with four copies of the short-chain charge.
        // Drop one on each deep same-key root switch. Remaining lanes
        // are either 16 or zero, with zeros only at the high end.
        // Prior scans may have cleared some or all of them. A warm
        // entry has already earned admission and arrives with zero.
        emitRR(Code, 0x66, 0x0f, 0x73, 3, ShortCost, false);
        Code.push_back(4);
        Reload(ShortCost, V);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(Learn, X86::COND_NE);
        // Leaving membership mode frees its vectors. Each lane holds
        // a logical root, key and first cursor in three parallel FIFOs.
        // Clear all cursor lanes. Zero (including a real slot-zero hit)
        // always means to scan, regardless of the root and key lanes.
        // Repurpose the old window origin as a unary miss budget.
        // Only a history hit replenishes it. The low 32 bits of an
        // all-ones qword stay nonzero through 63 right shifts.
        static_assert(RelearnWindow == 64, "one bit per history miss");
        constexpr unsigned Budget = WindowOrigin;
        auto Renew = [&] {
          emitRR(Code, 0x66, 0x0f, 0x76, Budget, Budget, false);
        };
        // ShortCost is dead once we leave membership mode. Keep a
        // separate ceiling on failed checks after unsuccessful scans.
        // Each terminal miss consumes four bits per half. Only an older
        // hit that skips a link restores this ceiling on the peeled path.
        constexpr unsigned ScanBudget = ShortCost;
        auto RefillScans = [&] {
          emitRR(Code, 0x66, 0x0f, 0x76, ScanBudget, ScanBudget, false);
        };
        // Both entries have run the guest prefix. Reset both budgets
        // and clear every active cursor bank before matching any lane.
        Labels[HistoryInit] = Code.size();
        Renew();
        // MOVQ initializes only the low scan budget. The high qword is
        // a one-shot reserve, earned by RefillScans on useful reuse.
        // A terminal miss ages both qwords in parallel.
        emitRR(Code, 0xf3, 0x0f, 0x7e, ScanBudget, Budget, false);
        emitRR(Code, 0x66, 0x0f, 0xef, LastKey, LastKey, false);
        // Once membership mode ends, three more vectors are dead.
        // Keep evicted entries as a second exact FIFO. Clear its
        // cursors on every admission, just like the primary bank.
        constexpr unsigned ExtraRoots = HitCursor, ExtraKeys = OldTag,
                           ExtraCursors = OldInvariant;
        if (RememberMiss)
          emitRR(Code, 0x66, 0x0f, 0xef, ExtraCursors, ExtraCursors, false);
        // Put the latch before the history probes. Their short backward
        // exits share it with hits that do not need FIFO promotion.
        Local(HistoryCheck);
        Labels[HistoryLatch] = Code.size();
        if (!Copy(Last))
          return false;
        jump(End, X86::COND_E);
        if (!Copy(First))
          return false;
        Labels[HistoryCheck] = Code.size();
        enum {
          Roots = HeadKey,
          Keys = Second,
          Cursors = LastKey,
          Root = Temp,
          Query = Pending,
          Matches = Tag,
          Scratch = Invariant
        };
        Save(Root, D);
        Save(Query, K);
        const auto HistoryBody = Code.size();
        const auto BodyFixups = Jumps.size();
        auto EmitHistory = [&](bool Peel) {
          const bool Extend = Policy.KeepPosition && Peel;
          const bool PositionsFirst = Admission.positionsFirst(Extend);
          const bool PeelFirst = Peel && !PositionsFirst;
          // These local edges are rebound on each size retry. Keep
          // them short so the peeled history still fits on indexed walks.
          auto Forward = [&](unsigned CC) {
            Code.push_back(char(0x70 + CC));
            Code.push_back(0);
            return Code.size() - 1;
          };
          auto Bind = [&](size_t At) {
            const auto Distance = Code.size() - At - 1;
            if (Distance > 127)
              return false;
            Code[At] = char(Distance);
            return true;
          };
          // Keep the original shallow exits for output-producing walks.
          // For immutable full history the saved tuple proves the whole
          // prefix. Move both demanded probes behind the second bank.
          if (PeelFirst) {
            ProbeNode(HistoryLatch, HistoryLatch, false);
            ProbeNode(HistoryLatch, HistoryLatch, false);
          }
          // All matching lanes agree. Zero cursors and unmatched lanes
          // contribute zero to the horizontal OR.
          auto MatchLane = [&](unsigned X, unsigned Q, unsigned History) {
            emitRR(Code, 0x66, 0x0f, 0x70, X, Q, false);
            Code.push_back(0);
            emitRR(Code, 0x66, 0x0f, 0x76, X, History, false);
          };
          MatchLane(Matches, Root, Roots);
          MatchLane(Scratch, Query, Keys);
          // Keep key equality separately for replacement only. This
          // mask must never supply a cursor or skip a memory access.
          if (Peel)
            emitRR(Code, 0, 0x0f, 0x28, OldKey, Scratch, false);
          emitRR(Code, 0x66, 0x0f, 0xdb, Matches, Scratch, false);
          emitRR(Code, 0x66, 0x0f, 0xdb, Matches, Cursors, false);
          // Lane zero is the newest insertion. Save its masked cursor
          // before reducing the lanes. Neither the key nor the cursor
          // alone identifies a lookup when roots share a suffix.
          constexpr unsigned Newest = HitKey;
          if (Peel)
            emitRR(Code, 0x66, 0x0f, 0x6f, Newest, Matches, false);
          // Reduce only one bank at a time. A nonzero primary result
          // is already the first match, including for duplicate entries.
          auto Reduce = [&] {
            for (unsigned Shuffle : {0x4e, 0xb1}) {
              emitRR(Code, 0x66, 0x0f, 0x70, Scratch, Matches, false);
              Code.push_back(Shuffle);
              emitRR(Code, 0x66, 0x0f, 0xeb, Matches, Scratch, false);
            }
            Reload(Matches, V);
            emitRR(Code, 0, 0, 0x85, V, V, false);
          };
          Reduce();
          // Inserting into both banks can exceed a short branch.
          size_t Miss = 0;
          if (Extend)
            jump(HistoryMiss, X86::COND_E);
          else
            Miss = Forward(X86::COND_E);
          Labels[HistoryHit] = Code.size();
          Renew();
          if (Peel) {
            // Start with comparison-only credit. Repeated hits on the
            // newest entry also leave room for the next insertion.
            emitRR(Code, 0x66, 0x0f, 0x73, 2, Budget, false);
            Code.push_back(WalkProofPolicy::ReuseCredit);
          }
          // For a peeled prefix compare the next cursor to grade reuse.
          // PositionsFirst always avoids at least two link reads.
          emitRR(Code, 0, 0, PeelFirst ? 0x87 : 0x89, V, D, false);
          Code.append(Read.begin(), Read.begin() + Access.AddressBytes);
          if (PeelFirst)
            emitRR(Code, 0, 0, 0x39, V, D, false);
          emitRR(Code, 0, 0, 0x89, K, V, false);
          // Equal i32 cursors set exactly the flags of the equal key
          // comparison. MOV restores V without disturbing those flags.
          if (PeelFirst)
            JumpBack(HistoryLatch, X86::COND_E);
          if (Peel) {
            // A newest hit renews checks only. Repeatedly skipping the
            // same suffix cannot pay for unrelated terminal scans. Restore
            // the key with MOV, preserving the equality flags on exit.
            Reload(Newest, V);
            emitRR(Code, 0, 0, 0x39, V, D, false);
            emitRR(Code, 0, 0, 0x89, K, V, false);
            JumpBack(HistoryLatch, X86::COND_E);
          }
          // A non-newest hit that skipped a link earns full credit.
          if (Peel)
            Renew();
          RefillScans();
          if (PositionsFirst) {
            // Keep both banks stable on a validated hit. Reinserting it
            // could evict an independent tuple without adding evidence.
            Code.append(Compare.begin(), Compare.end());
            JumpBack(HistoryLatch);
          }
          // A scan hit enters here without earning credit.
          Labels[HistoryDone] = Code.size();
          size_t Bypass = 0;
          if (Peel) {
            // Replacement only. Shift the unary mask by one so the low
            // byte covers the two newest keys and distinguishes 63-64
            // credits (protect a useful working set) from 47-54 credits
            // (break cyclic eviction). No key mask can restore a cursor.
            emitRR(Code, 0, 0x0f, 0x54, OldKey, Budget, false);
            emitRR(Code, 0x66, 0x0f, 0x73, 6, OldKey, false);
            Code.push_back(WalkProofPolicy::ReuseCredit);
            emitRR(Code, 0x66, 0x0f, 0xd7, V, OldKey, false);
            auto CheckPressure = [&](unsigned Mask) {
              emitRR(Code, 0, 0, 0x80, 7, V, false, V >= 4 && V < 8);
              Code.push_back(char(Mask));
            };
            CheckPressure(WalkProofPolicy::RecentKeys);
            const auto Reused = Forward(X86::COND_E);
            CheckPressure(WalkProofPolicy::CyclicPressure);
            if (!Bind(Reused))
              return false;
            emitRR(Code, 0, 0, 0x89, K, V, false);
            Bypass = Forward(X86::COND_E);
          }
          Code.append(Compare.begin(), Compare.end());
          auto Push = [&](unsigned X, unsigned Y) {
            emitRR(Code, 0x66, 0x0f, 0x73, 7, X, false);
            Code.push_back(4);
            emitRR(Code, 0x66, 0x0f, 0xeb, X, Y, false);
          };

          Save(Scratch, D);
          if (Extend) {
            // Copy lane three before shifting the primary FIFO. A
            // logical triple advances only on an admitted insertion.
            auto Spill = [&](unsigned New, unsigned Old) {
              emitRR(Code, 0, 0x0f, 0x28, Matches, New, false);
              emitRR(Code, 0x66, 0x0f, 0x73, 3, Matches, false);
              Code.push_back(12);
              Push(Old, Matches);
            };
            Spill(Roots, ExtraRoots);
            Spill(Keys, ExtraKeys);
            Spill(Cursors, ExtraCursors);
          }
          Push(Roots, Root);
          Push(Keys, Query);
          Push(Cursors, Scratch);
          if (Peel && !Bind(Bypass))
            return false;
          JumpBack(HistoryLatch);

          // A primary miss leaves Newest zero in lane zero. Intersect
          // both equalities and cursors within the evicted bank alone.
          Labels[HistoryMiss] = Code.size();
          if (Extend) {
            MatchLane(Matches, Root, ExtraRoots);
            MatchLane(Scratch, Query, ExtraKeys);
            emitRR(Code, 0x66, 0x0f, 0xdb, Matches, Scratch, false);
            emitRR(Code, 0x66, 0x0f, 0xdb, Matches, ExtraCursors, false);
            Reduce();
            JumpBack(HistoryHit, X86::COND_NE);
          }
          if (PositionsFirst) {
            ProbeNode(HistoryLatch, HistoryLatch, false);
            ProbeNode(HistoryLatch, HistoryLatch, false);
          }
          // Charge one bit for a failed check, then cap the remaining
          // bits by the scan budget. Both paths resume at D. A terminal
          // miss has no reusable position. Restore the null result and
          // its flags and bypass all FIFO writes.
          if (Miss && !Bind(Miss))
            return false;
          emitRR(Code, 0x66, 0x0f, 0x73, 2, Budget, false);
          Code.push_back(1);
          emitRR(Code, 0x66, 0x0f, 0xdb, Budget, ScanBudget, false);
          Reload(Budget, V);
          emitRR(Code, 0, 0, 0x85, V, V, false);
          const auto Exhausted = Forward(X86::COND_E);
          Labels[HistoryResume] = Code.size();
          // Both a newly charged miss and a reserve refill start at
          // the next demanded suffix cursor. Do not charge a retry or
          // overwrite this observation on an inner backedge.
          const bool MeasureSuffix = Peel && RememberMiss;
          if (MeasureSuffix)
            Save(Scratch, D);
          Labels[HistoryScan] = Code.size();
          ProbeNode(HistoryDone, HistoryDone, true);
          JumpBack(HistoryScan, X86::COND_NE);
          emitRR(Code, 0x66, 0x0f, 0x73, 2, ScanBudget, false);
          Code.push_back(WalkProofPolicy::TerminalCharge);
          // A different terminal offset proves that this scan demanded
          // at least one more suffix node. Apply a partial surcharge.
          // A wrapping alias underestimates cost but cannot prove reuse.
          if (MeasureSuffix) {
            Reload(Scratch, D);
            emitRR(Code, 0, 0, 0xc1, 4, D, false);
            Code.push_back(Access.AddressShift);
            emitRR(Code, 0, 0, 0x39, Access.Address, D, false);
            const auto One = Forward(X86::COND_E);
            emitRR(Code, 0x66, 0x0f, 0x73, 2, ScanBudget, false);
            Code.push_back(WalkProofPolicy::ExtraTraversalCharge);
            if (!Bind(One))
              return false;
          }
          // The null cursor is scratch after the last load. Recreate the
          // null result and flags on both continuations without
          // disturbing the terminal key or its address.
          Reload(ScanBudget, D);
          emitRR(Code, 0, 0, 0x85, D, D, false);
          const auto Empty = Forward(X86::COND_E);
          emitRR(Code, 0, 0, 0x31, D, D, false);
          JumpBack(HistoryLatch);

          if (!Bind(Exhausted))
            return false;
          // Only on exhaustion, consume the reserve (if any) and clear
          // its high qword. Both continuations use the same cursor D.
          // A key-only hit cannot refill either half of ScanBudget.
          emitRR(Code, 0x66, 0x0f, 0x73, 3, ScanBudget, false);
          Code.push_back(8);
          emitRR(Code, 0x66, 0x0f, 0x6f, Budget, ScanBudget, false);
          Reload(Budget, V);
          emitRR(Code, 0, 0, 0x85, V, V, false);
          JumpBack(HistoryResume, X86::COND_NE);
          JumpBack(PlainProbe);
          // Relearn membership only at a query boundary. Finish the
          // current guest latch once and discard all previous proofs.
          if (!Bind(Empty) || !Copy(Last))
            return false;
          jump(Init, X86::COND_NE);
          return true;
        };
        if (!EmitHistory(true))
          return false;
        // Retry with the grouped entry before dropping history probes.
        // Each retry rebinds all the labels in the discarded suffix.
        if (Code.size() > MaxCodeBytes && SeparateHead) {
          Code.resize(Entry);
          Jumps.resize(EntryFixups);
          ShortBranches.resize(ShortFixups);
          continue;
        }
        if (Code.size() > MaxCodeBytes) {
          MaxCodeBytes = Policy.byteLimit() + FilterBytes;
          Code.resize(HistoryBody);
          Jumps.resize(BodyFixups);
          if (!EmitHistory(false))
            return false;
        }
        if (Code.size() > MaxCodeBytes) {
          Code.resize(WithoutHistory);
          Jumps.resize(Fixups);
          ShortBranches.resize(ShortFixups);
          Labels[TryColdHits] = Labels[Learn];
          Labels[TryWarmHits] = Labels[CheckRoot];
        } else {
          // Only commit the handoff after the last size retry.
          OnExpiry = HistoryInit;
        }
        break;
      }
    }
    if (DeadTerminal && Challenger && Code.size() <= MaxCodeBytes) {
      const size_t Start = Code.size();
      const auto Fixups = Jumps.size();
      const auto ShortFixups = ShortBranches.size();
      // Use a caller-saved register only when the entire versioned
      // region leaves it untouched and all exit paths kill it.
      unsigned Hot = 16, PrefixReg = 16;
      for (unsigned R : {10u, 11u}) {
        const auto Reg = GPR[R];
        const auto *TRI = &F->getRegisterInfo();
        bool Free = true;
        for (unsigned I = First; I <= Last && Free; ++I)
          for (const auto &MI : *F->getCgBasicBlock(I))
            if (MI.readsRegister(Reg, TRI) || MI.modifiesRegister(Reg, TRI)) {
              Free = false;
              break;
            }
        if (Free &&
            WalkCheckpoint::available(*F->getCgBasicBlock(Last + 1), Reg)) {
          if (Hot == 16)
            Hot = R;
          else
            PrefixReg = R;
        }
      }
      Dedicated = Hot != 16;
      // Use the wider tier only with both spare registers. This leaves
      // the compact trial and the narrow prefix paths byte-for-byte SSE.
      // privateBase proved that all vector aliases are dead.
      Wide = PrefixReg != 16 && supportsWideLookup();
      // Keep the old history fallthrough out of the shared filter.
      jump(End);
      // Sample two adjacent requests per window. Require a full trial
      // remaining and 64 non-null successors before paying
      // to replay an immutable prefix. A short walk completes normally.
      static_assert(Plan.Trial == 64 && Plan.sampleMask() == 62);
      Labels[BankStart] = Code.size();
      emitRR(Code, 0, 0, 0xf7, 0, Trips, false);
      appendU32LE(Code, Plan.sampleMask());
      jump(ScanPair, X86::COND_NE);
      emitRR(Code, 0, 0, 0x83, 7, Trips, false);
      Code.push_back(Plan.Trial);
      jump(ScanPair, X86::COND_BE);
      Vec(0x76, HitKey, HitKey);
      Labels[BankDepth] = Code.size();
      ProbeNode(Done, Done, false);
      Vec(0x73, 2, HitKey); // PSRLQ counts 64 advances with one probe.
      Code.push_back(1);
      LoadBank(HitKey, V);
      emitRR(Code, 0, 0, 0x85, V, V, false);
      JumpBack(BankDepth, X86::COND_NE);
      LoadBank(Pending, D);
      emitRR(Code, 0, 0, 0x85, D, D, false);
      jump(ScanPair, X86::COND_E);
      // XORPS clears the same 128 bits as PXOR with one less byte.
      // Scratch is overwritten by Save below. Keep the cold byte cap.
      for (unsigned X = 0; X < Age; ++X) {
        if (X != Scratch)
          VectorRR(0, 0x57, X, X, false); // VEX.128 clears the high half.
      }
      // A second unused GPR doubles the projection without growing the
      // proof bank. Otherwise keep the narrow mask in the second lane.
      // Only a fresh bank can replenish it. The high half is
      // overwritten in BankLearn before the first read.
      if (Dedicated)
        emitRR(Code, 0, 0, 0x31, Hot, Hot, false);
      const bool WidePrefix = PrefixReg != 16;
      if (WidePrefix) {
        emitRR(Code, 0, 0, 0x83, 1, PrefixReg, true);
        Code.push_back(0xff); // OR r64, -1
      }
      Vec(0x76, Age, Age);
      SaveBank(Scratch, Trips);
      VectorRR(0xf3, 0x10, Age, Scratch, false); // MOVSS
      jump(BankLearn);
      // Expire after the prefix with D and K intact. History starts
      // empty and has its own bounded trial before plain scanning.
      Labels[BankDone] = Code.size();
      if (!Copy(Last))
        return false;
      jump(Wide ? BankExit : End, X86::COND_E);
      if (!Copy(First))
        return false;
      Labels[BankReady] = Code.size();
      jump(Wide ? unsigned(BankRetire) : OnExpiry,
           BankAge(Age, Trips, V, WalkProofPolicy::sharedExpiry()));
      emitRR(Code, 0, 0, 0x85, D, D, false);
      jump(BankScan, X86::COND_E);
      // A full exact match bypasses both tag and fingerprint probes.
      if (!Dedicated) {
        VectorRR(0, 0x12, Scratch, Age, false);
        VectorRR(0x66, 0x7e, Scratch, V, true);
      }
      emitRR(Code, 0, 0, 0x39, K, Dedicated ? Hot : V, false);
      auto OtherKey = SkipBlock(X86::COND_NE);
      if (Dedicated)
        emitRR(Code, 0, 0, 0x89, Hot, V, true);
      emitRR(Code, 0, 0, 0xc1, 5, V, true);
      Code.push_back(32);
      emitRR(Code, 0, 0, 0x39, V, D, false);
      jump(BankAbsent, X86::COND_E);
      Patch(OtherKey);
      // Zero is an empty tag. A query at root zero still demands a
      // real probe. A full bank scans unfamiliar roots without eviction.
      for (unsigned X : {Low, High}) {
        SaveBank(Scratch, D);
        Vec(0x70, Scratch, Scratch);
        Code.push_back(0);
        Vec(0x76, Scratch, X);
        VectorRR(0, 0x50, V, Scratch, false);
        emitRR(Code, 0, 0, 0x85, V, V, false);
        jump(BankTest, X86::COND_NE);
      }
      Vec(0x70, Scratch, High);
      Code.push_back(0xff);
      LoadBank(Scratch, V);
      emitRR(Code, 0, 0, 0x85, V, V, false);
      jump(BankScan, X86::COND_NE);
      // Probe an unregistered root before paying to fold it. Preserve
      // its full identity above the age. Only reaching null justifies
      // replaying the immutable chain to build the shared filter.
      Labels[BankLearn] = Code.size();
      // MOVD clears the upper lanes. Age[2] borrows the candidate root
      // and Age[3] becomes zero, invalidating any previous exact miss.
      SaveBank(Scratch, D);
      VectorRR(0, 0x16, Age, Scratch, false);
      Labels[BankProbe] = Code.size();
      ProbeNode(BankHit, BankDone, true);
      JumpBack(BankProbe, X86::COND_NE);
      // Trips includes this completed miss. If either deadline is too
      // close, keep the exact miss without publishing or renewing a tag.
      // D is zero and the logical root is still in the high half of Age.
      constexpr unsigned Horizon = WalkProofPolicy::ReplayHorizon;
      static_assert(Horizon < WalkProofPolicy::sharedExpiry().Threshold);
      emitRR(Code, 0, 0, 0x83, 7, Trips, false);
      Code.push_back(Horizon);
      jump(BankEmpty, X86::COND_BE);
      jump(BankEmpty, BankAge(Age, Trips, V, WalkProofPolicy::skipReplay()));
      VectorRR(0, 0x12, Scratch, Age, false);
      LoadBank(Scratch, D);
      // Both BT and BTR on a 64-bit register select (key >> 16)
      // modulo 64. The narrow path uses BTS and BT modulo 32.
      // Keep the original key for the full multiplicative fingerprint.

      Labels[BankFold] = Code.size();
      ReadAndCompare();
      jump(BankDone, X86::COND_E);
      // D is scratch until MakeBit. Advance uses the saved address.
      if (WidePrefix)
        emitRR(Code, 0, 0, 0x89, V, D, false);
      else
        SaveBank(Scratch, V);
      emitRR(Code, 0, 0, 0xc1, 5, V, false);
      Code.push_back(PrefixShift);
      if (WidePrefix) {
        emitRR(Code, 0, 0x0f, 0xb3, V, PrefixReg, true);
        emitRR(Code, 0, 0, 0x89, D, V, false);
      } else {
        emitRR(Code, 0, 0, 0x31, D, D, false);
        emitRR(Code, 0, 0x0f, 0xab, V, D, false);
        LoadBank(Scratch, V);
        SaveBank(Scratch, D);
        Vec(0x73, 7, Scratch);
        Code.push_back(4);
        Vec(0xdf, Scratch, Age); // PANDN clears only the observed prefix.
        emitRR(Code, 0, 0x0f, 0x28, Age, Scratch, false); // MOVAPS
      }
      InsertKey();
      Code.append(Advance.begin(), Advance.end());
      jump(BankFold, X86::COND_NE);
      PublishRoot();
      jump(BankDone);
      // A clear bit and a full tag match prove a miss. Renew only on
      // such a shortcut. Collisions keep the original first-hit order.
      // The prefix mask only loses bits. The fingerprint map only
      // gains bits. Neither set can confirm presence.
      Labels[BankTest] = Code.size();
      if (WidePrefix) {
        emitRR(Code, 0, 0, 0x85, PrefixReg, PrefixReg, true);
      } else {
        VectorRR(0x66, 0x7e, Age, A, true);
        emitRR(Code, 0, 0, 0xc1, 5, A, true);
        Code.push_back(32);
      }
      // TEST and SHR both leave ZF set on saturation.
      auto FullPrefix = SkipBlock(X86::COND_E);
      emitRR(Code, 0, 0, 0x89, K, V, false);
      emitRR(Code, 0, 0, 0xc1, 5, V, false);
      Code.push_back(PrefixShift);
      emitRR(Code, 0, 0x0f, 0xa3, V, WidePrefix ? PrefixReg : A, WidePrefix);
      jump(BankAbsent, X86::COND_B);
      Patch(FullPrefix);
      ProbeKey();
      Local(BankScan, X86::COND_B);
      // Preserve the remaining absent prefixes and candidate root.
      auto Renew = [&] {
        SaveBank(Scratch, Trips);
        VectorRR(0xf3, 0x10, Age, Scratch, false);
      };
      Labels[BankAbsent] = Code.size();
      Renew();
      emitRR(Code, 0, 0, 0x31, D, D, false);
      jump(BankDone);
      Labels[BankScan] = Code.size();
      // Only consult a trial after cheaper exclusions fail. Like the hot
      // pair, a zero root invalidates both lanes, including a zero key.
      const unsigned Trial = Dedicated ? Age : Spare;
      VectorRR(0, 0x12, Scratch, Trial, false);
      VectorRR(0x66, 0x7e, Scratch, V, true);
      emitRR(Code, 0, 0, 0x39, K, V, false);
      auto DifferentKey = SkipBlock(X86::COND_NE);
      emitRR(Code, 0, 0, 0xc1, 5, V, true);
      Code.push_back(32);
      auto InvalidSpare = SkipBlock(X86::COND_E);
      emitRR(Code, 0, 0, 0x39, V, D, false);
      auto MissSpare = SkipBlock(X86::COND_NE);
      // Reuse earns promotion. V holds the matched nonzero root.
      Renew();
      emitRR(Code, 0, 0, 0x31, D, D, false);
      jump(BankAdmit);
      Patch(MissSpare);
      Patch(InvalidSpare);
      Patch(DifferentKey);
      SaveBank(Scratch, D);
      Labels[BankWalk] = Code.size();
      // All fallbacks leave through the same two local exits. Group
      // three nodes per backedge without looking past a hit or null.
      // The earlier learning probe still needs a long jump to BankHit.
      ProbeNode(BankHit, BankEmpty, false, true);
      ProbeNode(BankHit, BankEmpty, false, true);
      ProbeNode(BankHit, BankEmpty, true, true);
      JumpBack(BankWalk, X86::COND_NE);
      // Null successor: D is zero but V still holds the last node key.
      Labels[BankEmpty] = Code.size();
      LoadBank(Scratch, V);
      // V is a zero-extended logical root. Preserve the lower half
      // of either destination, including the final fingerprint bits.
      auto SaveMiss = [&](unsigned Slot) {
        emitRR(Code, 0, 0, 0x89, K, A, false);
        emitRR(Code, 0, 0, 0xc1, 4, A, true);
        Code.push_back(32);
        emitRR(Code, 0, 0, 0x09, V, A, true);
        emitRR(Code, 0, 0, 0xc1, 0, A, true); // ROL swaps the two i32s.
        Code.push_back(32);
        VectorRR(0x66, 0x6e, Scratch, A, true);
        VectorRR(0, 0x16, Slot, Scratch, false);
      };
      SaveMiss(Trial);
      jump(BankDone);
      // A first hit can answer consecutive
      // identical requests. CarryKey preserves V across the latch and
      // prefix. Pack [cursor, root] into Scratch, leaving Age intact.
      // Both fields are logical i32s, including for wrapping aliases.
      // Both mismatch exits have already executed the next prefix.
      Labels[BankHit] = Code.size();
      LoadBank(Scratch, A);
      emitRR(Code, 0, 0, 0xc1, 4, A, true);
      Code.push_back(32);
      emitRR(Code, 0, 0, 0x89, D, D, false);
      emitRR(Code, 0, 0, 0x09, D, A, true);
      VectorRR(0x66, 0x6e, Scratch, A, true);
      if (!Copy(Last))
        return false;
      jump(Wide ? BankExit : End, X86::COND_E);
      if (!Copy(First))
        return false;
      emitRR(Code, 0, 0, 0x39, K, V, false);
      jump(BankReady, X86::COND_NE);
      LoadBank(Scratch, A);
      VectorRR(0x66, 0x7e, Scratch, V, true);
      emitRR(Code, 0, 0, 0xc1, 5, V, true);
      Code.push_back(32);
      emitRR(Code, 0, 0, 0x39, V, D, false);
      jump(BankReady, X86::COND_NE);
      emitRR(Code, 0, 0, 0x89, A, D, false);
      Renew();
      SaveBank(Scratch, V);
      emitRR(Code, 0, 0, 0x89, K, V, false);
      JumpBack(BankHit);
      Labels[BankAdmit] = Code.size();
      // Promote the verified trial and demote the old hot pair.
      if (Dedicated) {
        VectorRR(0, 0x12, Scratch, Age, false);
        VectorRR(0x66, 0x7e, Scratch, A, true);
        VectorRR(0x66, 0x6e, Scratch, Hot, true);
        VectorRR(0, 0x16, Age, Scratch, false);
        emitRR(Code, 0, 0, 0x89, A, Hot, true);
      } else {
        VectorRR(0, 0x12, Scratch, Age, false);
        VectorRR(0, 0x16, Spare, Scratch, false);
        SaveMiss(Age);
      }
      jump(BankDone);
      if (Wide) {
        // Clear upper halves only after the final probe. Both exits
        // keep the original integer flags and guest registers intact.
        Labels[BankRetire] = Code.size();
        Bytes({0xc5, 0xf8, 0x77}); // VZEROUPPER
        jump(OnExpiry);
        Labels[BankExit] = Code.size();
        Bytes({0xc5, 0xf8, 0x77}); // VZEROUPPER
      }
      if (Code.size() - Start <= WalkProofPolicy::SharedFilterBytes) {
        Jumps[Challenger].second = BankStart;
        MaxCodeBytes += WalkProofPolicy::SharedFilterBytes;
      } else {
        Code.resize(Start);
        Jumps.resize(Fixups);
        ShortBranches.resize(ShortFixups);
      }
    }
    for (auto [At, Target] : ShortBranches) {
      const auto Distance = int64_t(Labels[Target]) - int64_t(At) - 1;
      if (Distance < -128 || Distance > 127) {
        return false;
      }
      Code[At] = char(Distance);
    }
    Labels[End] = Code.size();
    return finish(MaxCodeBytes);
  }

  template <typename Validate, typename Encode>
  bool build(const Block &Outer, const Block &Latch, WalkMemory Memory,
             const Validate &Valid, const Encode &Emit) {
    First = Outer.getNumber();
    Last = Latch.getNumber();
    auto &F = *Outer.getParent();
    auto At = [&](unsigned I) { return F.getCgBasicBlock(I); };
    auto *TRI = &F.getRegisterInfo();
    auto &Branch = Latch.back();
    if (Branch.getOpcode() != X86::JCC_1 ||
        Branch.getOperand(0).getMBB() != &Outer ||
        llvm::hasSingleElement(Latch))
      return false;
    auto &Cmp = *std::prev(Latch.end(), 2);
    if (Cmp.getOpcode() != X86::CMP32rr && Cmp.getOpcode() != X86::TEST32rr)
      return false;
    unsigned Trips = encodeGPR32(Cmp.getOperand(1).getReg());
    if (Trips >= 16)
      return false;
    // A profitability gate only. For count-up loops use the invariant
    // upper bound. For countdowns require a unit decrement of the tested
    // register. Neither heuristic is used as a safety proof.
    const auto CC = Branch.getOperand(1).getImm();
    const CgInstruction *Decrement = nullptr;
    if (Cmp.getOpcode() == X86::TEST32rr) {
      if (CC != X86::COND_NE || !test(Cmp, Cmp.getOperand(1).getReg()) ||
          &Cmp == &Latch.front())
        return false;
      Decrement = &*std::prev(Latch.end(), 3);
      if (Decrement->getOpcode() != X86::LEA64_32r ||
          encodeGPR32(Decrement->getOperand(0).getReg()) != Trips ||
          Decrement->getOperand(1).getReg() != GPR[Trips] ||
          Decrement->getOperand(3).getReg() ||
          !Decrement->getOperand(4).isImm() ||
          Decrement->getOperand(4).getImm() != -1)
        return false;
    } else if (CC != X86::COND_L && CC != X86::COND_B)
      return false;

    if (Decrement && Last <= First + 6 && !At(First + 2)->empty()) {
      const auto Op = At(First + 2)->front().getOpcode();
      if (Op == X86::LEA64_32r || Op == X86::TEST32rr)
        return buildProbe(Outer, Latch, Memory, Trips, Decrement, Emit);
    }
    if (Last <= First + 5)
      return buildLookup(Outer, Latch, Memory, Trips, Decrement, Emit);
    if (Decrement && Last <= First + 8) {
      unsigned I = First + 3;
      while (I < Last && At(I)->empty())
        ++I;
      if (I < Last && At(I)->back().getOpcode() == X86::JCC_1 &&
          At(I)->back().getOperand(0).getMBB() == &Latch)
        return buildLookup(Outer, Latch, Memory, Trips, Decrement, Emit);
    }
    WalkCheckpoint Plan;
    unsigned Base = 0, D = 0, H = 0;
    // A region must be a closed natural loop. Branches from outside
    // still target the original blocks and cannot enter the clone.
    // Reuse the ordinary exact loop matches. No changes are published
    // unless the entire version succeeds.
    for (unsigned I = First; I < Last; ++I) {
      auto &B = *At(I);
      if (B.empty() || B.front().getOpcode() != X86::MOV32rm ||
          B.back().getOpcode() != X86::JCC_1)
        continue;
      SmallVector<TextFixup, 16> Fix;
      SmallVector<char, 256> Buf;
      uint32_t Offset = 0;
      if (!tryPairPointerWalk(B, Plan, Offset, Valid, Buf, Fix))
        continue;
      if (!Offset || Plan.Searches.size() > 2)
        return false;
      auto &Key = B.front();
      auto &V = *std::next(B.begin());
      const int Width = V.getOpcode() == X86::MOV32rm       ? 4
                        : V.getOpcode() == X86::MOVZX32rm16 ? 2
                                                            : 1;
      if (V.getOperand(4).getImm() < 0 || V.getOperand(4).getImm() > 4 - Width)
        return false;
      const auto Cur = LoopDispatch::next(B)->front().getOperand(0).getReg();
      if (D && (Cur != D || Base != Key.getOperand(1).getReg()))
        return false;
      Base = Key.getOperand(1).getReg();
      D = Cur;
      H = Plan.Reverse->front().getOperand(1).getReg();
      if (!exits(B, *Plan.Reverse, D, H))
        return false;
    }
    if (!Plan.Reverse || encodeGPR32(H) >= 16 || encodeGPR32(D) >= 16 ||
        Plan.Reverse->getNumber() <= First ||
        Plan.Reverse->getNumber() >= Last || !Plan.covers(*Plan.Reverse) ||
        !privateBase(Outer, Base, Memory))
      return false;
    const auto Rev = Plan.Reverse->getNumber();
    // No indirect exits, calls, unknown stores, changed memory bases or
    // other backedges. Flags must be defined before use on entry.
    unsigned Count = 0;
    for (unsigned I = First; I <= Last; ++I) {
      auto &B = *At(I);
      for (auto &MI : B) {
        if (&MI != Decrement && MI.modifiesRegister(GPR[Trips], TRI))
          return false;
        if (++Count > 128 || MI.isCall() || MI.isReturn() ||
            MI.modifiesRegister(Base, TRI) ||
            MI.modifiesRegister(X86::RBP, TRI) ||
            MI.modifiesRegister(X86::RSP, TRI))
          return false;
        if (I < Rev && (MI.mayStore() || MI.modifiesRegister(H, TRI)))
          return false;
        if (MI.isTerminator()) {
          auto Op = MI.getOpcode();
          if (&MI != &B.back() || (Op != X86::JMP_1 && Op != X86::JCC_1) ||
              !MI.getOperand(0).isMBB())
            return false;
          auto T = MI.getOperand(0).getMBB()->getNumber();
          if (T < First || T > Last || (I > Rev && I < Last && T <= Rev))
            return false;
          if (T <= I && I != Last && I != Rev &&
              (I != T + 1 || !llvm::is_contained(Plan.Searches, At(T))))
            return false;
        }
      }
    }
    auto &Reverse = *Plan.Reverse;
    State S;
    S.Values[encodeGPR32(D)] = Match;
    for (auto It = Reverse.begin(); It->getOpcode() == X86::MOV32rr; ++It)
      S.Values[encodeGPR32(It->getOperand(0).getReg())] = Root;
    if (!suffix(*At(Rev + 1), S, Base, H))
      return false;
    // The extra handoff costs more than it saves on some unfolded
    // walks. Keep it paired with the shorter loop on every search path.
    for (auto *Search : Plan.Searches)
      if (!canFoldWalkKey(*Search))
        Splices.clear();
    guard(encodeGPR64(Base), encodeGPR32(H), Trips, Memory.InitialPages);
    // Compute reachable entry paths in layout order. Never copy a path
    // bypassing the reversal. A certified root is necessarily non-null.
    unsigned Reach = 1;
    unsigned Copied = 0, Flags = 0;
    auto Edge = [&](unsigned From, unsigned To, bool Copy, bool Defined) {
      if (To <= From || To >= Rev)
        return false;
      unsigned Bit = 1u << (To - First);
      if ((Reach & Bit) &&
          (!!(Copied & Bit) != Copy || !!(Flags & Bit) != Defined))
        return false;
      Reach |= Bit;
      if (Copy)
        Copied |= Bit;
      if (Defined)
        Flags |= Bit;
      return true;
    };
    for (unsigned I = First; I <= Last; ++I) {
      auto &B = *At(I);
      unsigned Bit = 1u << (I - First);
      if (I <= Rev && !(Reach & Bit))
        continue;
      Labels[I - First] = Code.size();
      bool Copy = Copied & Bit, Defined = Flags & Bit;
      if (llvm::is_contained(Plan.Searches, &B)) {
        if (!Copy ||
            !emitFusedWalk(Code, B, Reverse, Plan.Hint, !Splices.empty()))
          return false;
        jump(Rev + 1 - First);
        continue;
      }
      bool Fall = true;
      for (auto &MI : B) {
        if (I < Rev) {
          if (!Defined && MI.readsRegister(X86::EFLAGS, TRI))
            return false;
          if (MI.modifiesRegister(X86::EFLAGS, TRI))
            Defined = true;
          if (MI.modifiesRegister(D, TRI))
            Copy = MI.getOpcode() == X86::MOV32rr &&
                   MI.getOperand(0).getReg() == D &&
                   MI.getOperand(1).getReg() == H;
        }
        if (MI.isBranch()) {
          auto T = MI.getOperand(0).getMBB()->getNumber();
          unsigned CC =
              MI.getOpcode() == X86::JMP_1 ? 16 : MI.getOperand(1).getImm();
          if (I < Rev && CC != 16 && &MI != &B.front() &&
              test(*std::prev(B.end(), 2), H)) {
            if (CC == X86::COND_E)
              continue;
            if (CC == X86::COND_NE)
              CC = 16;
          }
          if (I < Rev && !Edge(I, T, Copy, Defined))
            return false;
          if (I > Rev && T <= Rev && I != Last)
            return false;
          jump(T - First, CC);
          Fall = CC != 16;
        } else if (I > Rev && forward(MI)) {
          emitRR(Code, 0x66, 0x0f, 0x7e, 0,
                 encodeGPR32(MI.getOperand(0).getReg()), false);
        } else if (!isMetaInstruction(MI) && !Emit(MI, Code))
          return false;
        if (I > Rev && MI.mayStore() && llvm::is_contained(Splices, &MI))
          emitRR(Code, 0x66, 0x0f, 0x6e, 0,
                 encodeGPR32(MI.getOperand(5).getReg()), false);
      }
      if (I <= Rev && Fall && !Edge(I, I + 1, Copy, Defined))
        return false;
    }
    return finish();
  }

  bool finish(unsigned MaxCodeBytes = WalkProofPolicy::BaseBytes) {
    if (Code.size() > MaxCodeBytes)
      return false;
    // The final external jump to the common exit is forced to rel32.
    // Leave the original loop's alignment unchanged on rejection.
    emitX86NopData(Code, (64 - (Code.size() + 5) % 64) % 64);
    Labels[Slow] = Code.size() + 5;
    for (auto [At, Target] : Jumps)
      llvm::support::endian::write32le(Code.data() + At,
                                       Labels[Target] - At - 4);
    return true;
  }
};
