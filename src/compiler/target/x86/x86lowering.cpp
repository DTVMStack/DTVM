// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#include "compiler/target/x86/x86lowering.h"
#include "compiler/target/x86/x86_constants.h"
#include "compiler/utils/array.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/Support/DivisionByConstantInfo.h"
#include <array>

using namespace COMPILER;
using namespace llvm;

namespace {

static void assertZeroFlagChainOperand(const MInstruction *Operand) {
  const auto *ConstInst = dyn_cast<ConstantInstruction>(Operand);
  ZEN_ASSERT(ConstInst &&
             "x86 ADC/SBB lowering requires a constant carry/borrow operand");

  const auto *IntConst = dyn_cast<MConstantInt>(&ConstInst->getConstant());
  ZEN_ASSERT(
      IntConst && IntConst->getValue().isZero() &&
      "x86 ADC/SBB lowering requires carry/borrow operand to be constant 0");
}

} // namespace

CgRegister X86CgLowering::canonicalizeNaN(MVT VT, CgRegister Value) {
  const bool F64 = VT == MVT::f64;
  MVT IntVT = F64 ? MVT::i64 : MVT::i32;
  auto Result = createReg(TLI.getRegClassFor(VT));
  auto *Cold = MF->createCgBasicBlock();
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), Value, Result);
  // UCOMIS sets PF iff unordered. Keep ordered values in FP registers.
  fastEmitNoDefInst_rr(X86ChooseCmpOpcode(VT), Value, Value);
  fastEmitCondBranch(Cold, X86::COND_P);
  startNewBlockAfterBranch();
  auto *Done = CurBB;
  ColdBlocks.push_back(Cold);
  CurBB = Cold;
  auto NaN = X86MaterializeInt(F64 ? 0x7ff8000000000000ULL : 0x7fc00000, IntVT);
  auto Canonical = fastEmit_r(IntVT, VT, ISD::BITCAST, NaN);
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), Canonical,
                          Result);
  fastEmitBranch(Done);
  CurBB = Done;
  return Result;
}

CgRegister X86CgLowering::tryLowerScalarAVX(const MInstruction &Inst) {
  const auto *Ty = Inst.getType();
  if (!Ty || (!Ty->isF32() && !Ty->isF64()))
    return 0;
  const bool Double = Ty->isF64();
  unsigned Opc;
  switch (Inst.getOpcode()) {
  case OP_add:
    Opc = Double ? X86::VADDSDrr : X86::VADDSSrr;
    break;
  case OP_sub:
    Opc = Double ? X86::VSUBSDrr : X86::VSUBSSrr;
    break;
  case OP_mul:
    Opc = Double ? X86::VMULSDrr : X86::VMULSSrr;
    break;
  case OP_fpdiv:
    Opc = Double ? X86::VDIVSDrr : X86::VDIVSSrr;
    break;
  default:
    return 0;
  }
  auto LHS = lowerExpr(*Inst.getOperand<0>());
  auto RHS = lowerExpr(*Inst.getOperand<1>());
  return fastEmitInst_rr(Opc, Double ? &X86::FR64RegClass : &X86::FR32RegClass,
                         LHS, RHS);
}

X86CgLowering::X86CgLowering(CgFunction &MF, bool UseFastRA, bool WasmWithLoops)
    : CgLowering(MF), Subtarget(&MF.getSubtarget<X86Subtarget>()),
      TRI(Subtarget->getRegisterInfo()),
      UseBMI2Shifts(UseFastRA && Subtarget->hasBMI2()),
      EnableBitSelect(WasmWithLoops && Subtarget->canUseCMOV()) {
  if (_mir_func.mayHaveEvmUmul128Hi()) {
    llvm::DenseSet<const MInstruction *> Visited;
    auto CollectUmul128Hi = [&](auto &&Self, const MInstruction *Inst) -> void {
      if (Inst == nullptr || !Visited.insert(Inst).second) {
        return;
      }

      if (Inst->getKind() == MInstruction::EVM_UMUL128_HI) {
        Umul128NeedHi.insert(Inst->getOperand<0>());
      }

      if (const auto *ICall = llvm::dyn_cast<ICallInstruction>(Inst)) {
        Self(Self, ICall->getCalleeAddr());
      }

      for (OperandNum I = 0; I < Inst->getNumOperands(); ++I) {
        Self(Self, Inst->getOperand(I));
      }
    };

    for (MBasicBlock *MIRBB : _mir_func) {
      for (MInstruction *Inst : *MIRBB) {
        CollectUmul128Hi(CollectUmul128Hi, Inst);
      }
    }
  }

  lower();

  const auto &ExceptionSetBBs = _mir_func.getExceptionSetBBs();
  if (auto GasIt = ExceptionSetBBs.find(ErrorCode::GasLimitExceeded);
      GasIt != ExceptionSetBBs.end() && GasIt->second != nullptr &&
      _mir_func.containsBasicBlock(GasIt->second)) {
    const uint32_t GasBBIdx = GasIt->second->getIdx();
    if (GasBBIdx < BBMap.size()) {
      MF.setGasExceedMBB(BBMap[GasBBIdx]);
    }
  }
#ifdef ZEN_ENABLE_MULTIPASS_JIT_LOGGING
  llvm::dbgs() << "\n########## CgIR Dump After Lowering (Instruction "
                  "Selection) ##########\n\n";
  MF.dump();
#endif
}

CgRegister X86CgLowering::emitAdd64NoCarry(const TargetRegisterClass *RC,
                                           CgRegister LHSReg,
                                           CgRegister RHSReg) {
  return fastEmitInst_rr(X86::ADD64rr, RC, LHSReg, RHSReg);
}

std::pair<CgRegister, CgRegister>
X86CgLowering::emitAdd64WithCarryCounter(const TargetRegisterClass *RC,
                                         CgRegister SumReg, CgRegister CarryReg,
                                         CgRegister TermReg) {
  CgRegister NewSum = fastEmitInst_rr(X86::ADD64rr, RC, SumReg, TermReg);
  CgRegister NewCarry = fastEmitInst_ri(X86::ADC64ri32, RC, CarryReg, 0);
  return {NewSum, NewCarry};
}

CgRegister X86CgLowering::emitAdcx64(const TargetRegisterClass *RC,
                                     CgRegister DstReg, CgRegister SrcReg) {
  return fastEmitInst_rr(X86::ADCX64rr, RC, DstReg, SrcReg);
}

CgRegister X86CgLowering::emitAdox64(const TargetRegisterClass *RC,
                                     CgRegister DstReg, CgRegister SrcReg) {
  return fastEmitInst_rr(X86::ADOX64rr, RC, DstReg, SrcReg);
}

CgRegister X86CgLowering::collectCarryChains(const TargetRegisterClass *RC,
                                             CgRegister CarryReg,
                                             CgRegister ZeroReg) {
  CarryReg = emitAdcx64(RC, CarryReg, ZeroReg);
  CarryReg = emitAdox64(RC, CarryReg, ZeroReg);
  return CarryReg;
}

void X86CgLowering::clearCarryChains(CgRegister ZeroReg) {
  fastEmitNoDefInst_rr(X86::TEST64rr, ZeroReg, ZeroReg);
}

std::pair<CgRegister, CgRegister>
X86CgLowering::emitMulx64(const TargetRegisterClass *RC,
                          CgRegister &MulxSourceReg, CgRegister &DeadMulxHiReg,
                          CgRegister SourceReg, CgRegister OperandReg,
                          bool NeedHigh) {
  if (MulxSourceReg != SourceReg) {
    SmallVector<CgOperand, 2> CopyToRDXOperands{
        CgOperand::createRegOperand(X86::RDX, true),
        CgOperand::createRegOperand(SourceReg, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                            CopyToRDXOperands);
    MulxSourceReg = SourceReg;
  }

  if (!NeedHigh && DeadMulxHiReg == X86::NoRegister) {
    DeadMulxHiReg = createReg(RC);
  }

  CgRegister LoReg = createReg(RC);
  CgRegister HiReg = NeedHigh ? createReg(RC) : DeadMulxHiReg;
  SmallVector<CgOperand, 3> MulxOperands{
      CgOperand::createRegOperand(HiReg, true, false, false, !NeedHigh),
      CgOperand::createRegOperand(LoReg, true),
      CgOperand::createRegOperand(OperandReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(X86::MULX64rr), MulxOperands);
  return {LoReg, NeedHigh ? HiReg : X86::NoRegister};
}

// ==================== Unary Expressions ====================

CgRegister X86CgLowering::lowerNotExpr(MVT VT, CgRegister Operand) {
  ZEN_ASSERT(VT.isInteger());
  // Bitwise NOT via XOR with all-ones mask of the same width
  uint64_t AllOnes = (VT == MVT::i8)    ? 0xFFull
                     : (VT == MVT::i16) ? 0xFFFFull
                     : (VT == MVT::i32) ? 0xFFFF'FFFFull
                                        : 0xFFFF'FFFF'FFFF'FFFFull;
  return fastEmit_ri_(VT, ISD::XOR, Operand, AllOnes, VT);
}

CgRegister X86CgLowering::lowerFPAbsExpr(MVT VT, CgRegister Operand) {
  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);

  MVT IntVT = MVT::getIntegerVT(VT.getSizeInBits());
  const TargetRegisterClass *IntRC = TLI.getRegClassFor(IntVT);

  bool IsF32 = VT == MVT::f32;
  unsigned MOVriOpc = IsF32 ? X86::MOV32ri : X86::MOV64ri;
  unsigned ANDOpc = IsF32 ? X86::ANDPSrr : X86::ANDPDrr;
  uint64_t ANDMask = IsF32 ? INT32_MAX : INT64_MAX;

  CgRegister MaskIntReg = fastEmitInst_i(MOVriOpc, IntRC, ANDMask);
  CgRegister MaskFpReg = fastEmit_r(IntVT, VT, ISD::BITCAST, MaskIntReg);
  return fastEmitInst_rr(ANDOpc, RC, Operand, MaskFpReg);
}

// Refer to the following URL:
// https://github.com/llvm/llvm-project/blob/release%2F15.x/llvm/lib/CodeGen/SelectionDAG/FastISel.cpp#L1600-L1640
CgRegister X86CgLowering::lowerFPNegExpr(MVT VT, CgRegister Operand) {
  MVT IntVT = MVT::getIntegerVT(VT.getSizeInBits());
  CgRegister IntReg = fastEmit_r(VT, IntVT, ISD::BITCAST, Operand);
  uint64_t XORImm = UINT64_C(1) << (VT.getSizeInBits() - 1);
  CgRegister IntResultReg =
      fastEmit_ri_(IntVT, ISD::XOR, IntReg, XORImm, IntVT);
  return fastEmit_r(IntVT, VT, ISD::BITCAST, IntResultReg);
}

CgRegister X86CgLowering::lowerFPSqrtExpr(MVT VT, CgRegister Operand) {
  ZEN_ASSERT(VT.isFloatingPoint());
  unsigned SQRTOpc = VT == MVT::f32 ? X86::SQRTSSr : X86::SQRTSDr;
  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
  return fastEmitInst_r(SQRTOpc, RC, Operand);
}

CgRegister X86CgLowering::lowerFPRoundExpr(MVT VT, Opcode MOpc,
                                           CgRegister Operand) {
  ZEN_ASSERT(VT.isFloatingPoint());
  unsigned Opc = VT == MVT::f32 ? X86::ROUNDSSr : X86::ROUNDSDr;
  uint32_t RoundMode;
  switch (MOpc) {
  case OP_fpround_ceil:
    RoundMode = RoundUp;
    break;
  case OP_fpround_floor:
    RoundMode = RoundDown;
    break;
  case OP_fpround_trunc:
    RoundMode = RoundToZero;
    break;
  case OP_fpround_nearest:
    RoundMode = RoundToNearest;
    break;
  default:
    ZEN_ASSERT(false);
  }

  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
  return fastEmitInst_ri(Opc, RC, Operand, RoundMode);
}

// ==================== Binary Expressions ====================

// Keep the dividend in a virtual register across the implicit RDX:RAX
// clobbers. Both allocators must see the copy out of RDX before correction.
CgRegister X86CgLowering::lowerConstantDivRem64(CgRegister X,
                                                const APInt &Divisor,
                                                Opcode Op) {
  const auto *RC = &X86::GR64RegClass;
  auto MulHigh = [&](const APInt &Magic, unsigned Opc) {
    CgRegister Multiplier =
        fastEmitInst_i(X86::MOV64ri, RC, Magic.getSExtValue());
    SmallVector<CgOperand, 2> ToAX{CgOperand::createRegOperand(X86::RAX, true),
                                   CgOperand::createRegOperand(X, false)};
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), ToAX);
    SmallVector<CgOperand, 1> Mul{
        CgOperand::createRegOperand(Multiplier, false)};
    MF->createCgInstruction(*CurBB, TII.get(Opc), Mul);
    CgRegister High = createReg(RC);
    SmallVector<CgOperand, 2> FromDX{
        CgOperand::createRegOperand(High, true),
        CgOperand::createRegOperand(X86::RDX, false)};
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), FromDX);
    return High;
  };

  const APInt Magnitude =
      Op == OP_sdiv || Op == OP_srem ? Divisor.abs() : Divisor;
  CgRegister Q;
  if (Op == OP_udiv || Op == OP_urem) {
    const auto Info = UnsignedDivisionByConstantInfo::get(Divisor);
    Q = MulHigh(Info.Magic, X86::MUL64r);
    unsigned Shift = Info.ShiftAmount;
    if (Info.IsAdd) {
      // Average X and Q without overflowing. This consumes one shift bit.
      ZEN_ASSERT(Shift > 0);
      CgRegister Diff = fastEmitInst_rr(X86::SUB64rr, RC, X, Q);
      CgRegister Half = fastEmitInst_ri(X86::SHR64ri, RC, Diff, 1);
      Q = fastEmitInst_rr(X86::ADD64rr, RC, Q, Half);
      --Shift;
    }
    if (Shift) {
      Q = fastEmitInst_ri(X86::SHR64ri, RC, Q, Shift);
    }
  } else {
    const auto Info = SignedDivisionByConstantInfo::get(Magnitude);
    Q = MulHigh(Info.Magic, X86::IMUL64r);
    if (Info.Magic.isNegative()) {
      Q = fastEmitInst_rr(X86::ADD64rr, RC, Q, X);
    }
    if (Info.ShiftAmount) {
      Q = fastEmitInst_ri(X86::SAR64ri, RC, Q, Info.ShiftAmount);
    }
    // For a positive magnitude, X gives the sign correction independently
    // of the product. Only a signed quotient needs the divisor sign.
    CgRegister Sign = fastEmitInst_ri(X86::SHR64ri, RC, X, 63);
    Q = fastEmitInst_rr(X86::ADD64rr, RC, Q, Sign);
    if (Op == OP_sdiv && Divisor.isNegative()) {
      Q = fastEmitInst_r(X86::NEG64r, RC, Q);
    }
  }
  if (Op == OP_udiv || Op == OP_sdiv) {
    return Q;
  }
  CgRegister D = fastEmitInst_i(X86::MOV64ri, RC, Magnitude.getSExtValue());
  CgRegister Product = fastEmitInst_rr(X86::IMUL64rr, RC, Q, D);
  return fastEmitInst_rr(X86::SUB64rr, RC, X, Product);
}

CgRegister X86CgLowering::lowerDivRemExpr(const MInstruction &LHS,
                                          const MInstruction &RHS,
                                          const MType &Type, Opcode Opcode) {
  MVT RetVT = getMVT(Type);
  const TargetRegisterClass *RC = TLI.getRegClassFor(RetVT);
  CgRegister LHSReg = lowerExpr(LHS);
  if (Type.isI64()) {
    if (const auto *C = dyn_cast<ConstantInstruction>(&RHS)) {
      const auto &D = cast<MConstantInt>(&C->getConstant())->getValue();
      const bool Signed = Opcode == OP_sdiv || Opcode == OP_srem;
      if (!D.isZero() && !(Signed ? D.abs() : D).isPowerOf2()) {
        return lowerConstantDivRem64(LHSReg, D, Opcode);
      }
    }
  }
  CgRegister ResReg = createReg(RC);
  CgRegister RHSReg = lowerExpr(RHS);

  const unsigned NumTypes = 2; // i32, i64
  const unsigned NumOps = 4;   // SDiv, SRem, UDiv, URem
  const bool S = true;         // IsSigned
  const bool U = false;        // !IsSigned
  const unsigned Copy = TargetOpcode::COPY;
  unsigned MovRIOpc = Type.isI32() ? X86::MOV32ri : X86::MOV64ri;

  const struct DivRemEntry {
    unsigned LowInReg;  // low part of the register pair
    unsigned HighInReg; // high part of the register pair
    // The following portion depends on both the data type and the
    // operation.
    struct DivRemResult {
      unsigned OpDivRem;        // The specific DIV/IDIV opcode to use.
      unsigned OpSignExtend;    // Opcode for sign-extending lowreg into
                                // highreg, or copying a zero into highreg.
      unsigned OpCopy;          // Opcode for copying dividend into lowreg
      unsigned DivRemResultReg; // Register containing the desired result.
      bool IsOpSigned;          // Whether to use signed or unsigned form.
    } ResultTable[4];
  } OpTable[2] = {
      {X86::EAX,
       X86::EDX,
       {
           {X86::IDIV32r, X86::CDQ, Copy, X86::EAX, S},    // SDiv
           {X86::IDIV32r, X86::CDQ, Copy, X86::EDX, S},    // SRem
           {X86::DIV32r, X86::XOR32rr, Copy, X86::EAX, U}, // UDiv
           {X86::DIV32r, X86::XOR32rr, Copy, X86::EDX, U}, // URem
       }},                                                 // i32
      {X86::RAX,
       X86::RDX,
       {
           {X86::IDIV64r, X86::CQO, Copy, X86::RAX, S},    // SDiv
           {X86::IDIV64r, X86::CQO, Copy, X86::RDX, S},    // SRem
           {X86::DIV64r, X86::XOR64rr, Copy, X86::RAX, U}, // UDiv
           {X86::DIV64r, X86::XOR64rr, Copy, X86::RDX, U}, // URem
       }},                                                 // i64
  };

  unsigned TypeIndex, OpIndex;
  TypeIndex = Type.isI32() ? 0 : 1;

  switch (Opcode) {
  default:
    ZEN_ASSERT(false);
  case OP_sdiv:
    OpIndex = 0;
    break;
  case OP_srem:
    OpIndex = 1;
    break;
  case OP_udiv:
    OpIndex = 2;
    break;
  case OP_urem:
    OpIndex = 3;
    break;
  }

  const DivRemEntry &TypeEntry = OpTable[TypeIndex];
  const DivRemEntry::DivRemResult &OpEntry = TypeEntry.ResultTable[OpIndex];
  // Move op0 into low-order input register.
  SmallVector<CgOperand, 2> MOVLOperands{
      CgOperand::createRegOperand(TypeEntry.LowInReg, true),
      CgOperand::createRegOperand(LHSReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(OpEntry.OpCopy), MOVLOperands);
  if (OpEntry.IsOpSigned) {
    SmallVector<CgOperand, 0> CDQOperands{};
    MF->createCgInstruction(*CurBB, TII.get(OpEntry.OpSignExtend), CDQOperands);
  } else {
    SmallVector<CgOperand, 3> XOROperands{
        CgOperand::createRegOperand(TypeEntry.HighInReg, true),
        CgOperand::createRegOperand(TypeEntry.HighInReg, CgOperand::Undef),
        CgOperand::createRegOperand(TypeEntry.HighInReg, CgOperand::Undef),
    };
    MF->createCgInstruction(*CurBB, TII.get(OpEntry.OpSignExtend), XOROperands);
  }

  // Generate the DIV/IDIV instruction.
  SmallVector<CgOperand, 1> DIVOperands{
      CgOperand::createRegOperand(RHSReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(OpEntry.OpDivRem), DIVOperands);

  SmallVector<CgOperand, 2> RESOperands{
      CgOperand::createRegOperand(ResReg, true),
      CgOperand::createRegOperand(OpEntry.DivRemResultReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(Copy), RESOperands);
  return ResReg;
}

CgRegister X86CgLowering::lowerShiftExpr(const MInstruction &LHS,
                                         const MInstruction &RHS,
                                         const MType &Type, Opcode MOpc) {
  MVT RetVT = getMVT(Type);
  const TargetRegisterClass *RC = TLI.getRegClassFor(RetVT);

  unsigned MOpcIndex;

  CgRegister LHSReg = lowerExpr(LHS);

  switch (MOpc) {
  case OP_shl:
    MOpcIndex = 0;
    break;
  case OP_sshr:
    MOpcIndex = 1;
    break;
  case OP_ushr:
    MOpcIndex = 2;
    break;
  case OP_rotl:
    MOpcIndex = 3;
    break;
  case OP_rotr:
    MOpcIndex = 4;
    break;
  default:
    ZEN_ABORT();
  }

  const bool Is32Bits = Type.isI32();
  if (const auto *ConstInst = dyn_cast<ConstantInstruction>(&RHS)) {
    if (auto *IntConst = dyn_cast<MConstantInt>(&ConstInst->getConstant())) {
      const uint64_t RawImm = IntConst->getValue().getZExtValue();
      if ((MOpc == OP_rotl || MOpc == OP_rotr) && Subtarget->hasBMI2() &&
          (Is32Bits || Type.isI64())) {
        const unsigned Bits = Is32Bits ? 32u : 64u;
        const unsigned Masked = static_cast<unsigned>(RawImm & (Bits - 1));
        if (Masked == 0) {
          return LHSReg;
        }
        const unsigned RorAmt = (MOpc == OP_rotl) ? (Bits - Masked) : Masked;
        return fastEmitInst_ri(Is32Bits ? X86::RORX32ri : X86::RORX64ri, RC,
                               LHSReg, RorAmt);
      }
      static unsigned ISDShiftOpcs[5] = {
          ISD::SHL, ISD::SRA, ISD::SRL, ISD::ROTL, ISD::ROTR,
      };
      unsigned ISDOpc = ISDShiftOpcs[MOpcIndex];
      CgRegister ResultReg = fastEmit_ri_(RetVT, ISDOpc, LHSReg, RawImm, RetVT);
      if (ResultReg) {
        return ResultReg;
      }
    }
  }
  CgRegister RHSReg = lowerExpr(RHS);

  // BMI2 shifts mask the count just like the legacy instructions. Their
  // third operand removes the fixed CL register and the tied destination.
  static constexpr unsigned BMI2ShiftOpcs[][2] = {
      {X86::SHLX64rr, X86::SHLX32rr},
      {X86::SARX64rr, X86::SARX32rr},
      {X86::SHRX64rr, X86::SHRX32rr},
  };
  if (UseBMI2Shifts && MOpcIndex < std::size(BMI2ShiftOpcs) &&
      (Is32Bits || Type.isI64())) {
    return fastEmitInst_rr(BMI2ShiftOpcs[MOpcIndex][Is32Bits], RC, LHSReg,
                           RHSReg);
  }

  static constexpr unsigned ShiftOpcs[5][2] = {
      {X86::SHL64rCL, X86::SHL32rCL}, {X86::SAR64rCL, X86::SAR32rCL},
      {X86::SHR64rCL, X86::SHR32rCL}, {X86::ROL64rCL, X86::ROL32rCL},
      {X86::ROR64rCL, X86::ROR32rCL},
  };

  unsigned ShiftOpc = ShiftOpcs[MOpcIndex][Is32Bits];
  unsigned CReg = Is32Bits ? X86::ECX : X86::RCX;

  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), RHSReg, CReg);

  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::KILL), CReg, X86::CL);

  return fastEmitInst_r(ShiftOpc, RC, LHSReg);
}

CgRegister X86CgLowering::lowerFPMinMaxExpr(const MInstruction &LHS,
                                            const MInstruction &RHS,
                                            const MType &Type, bool IsMax) {
  MVT RetVT = getMVT(Type);
  const TargetRegisterClass *RC = TLI.getRegClassFor(RetVT);

  CgRegister LHSReg = lowerExpr(LHS);
  CgRegister RHSReg = lowerExpr(RHS);

  static unsigned MINMAXOpcs[2][2] = {
      {X86::MINSSrr, X86::MAXSSrr},
      {X86::MINSDrr, X86::MAXSDrr},
  };

  static unsigned MergeZeroOpcs[2][2] = {
      {X86::ORPSrr, X86::ANDPSrr},
      {X86::ORPDrr, X86::ANDPDrr},
  };

  bool IsF64 = Type.isF64();
  unsigned SubOpc = IsF64 ? X86::SUBSDrr : X86::SUBSSrr;
  unsigned CmpOpc = X86ChooseCmpOpcode(RetVT);
  unsigned MINMAXOpc = MINMAXOpcs[IsF64][IsMax];
  unsigned MergeZeroOpc = MergeZeroOpcs[IsF64][IsMax];

  CgBasicBlock *NaNMBB = MF->createCgBasicBlock();
  CgBasicBlock *MinMaxMBB = MF->createCgBasicBlock();
  CgBasicBlock *DoneMBB = MF->createCgBasicBlock();

  // Do a vucomisd to catch equality and NaNs, which both require special
  // handling. If the operands are ordered and inequal, we branch straight
  // to the min/max instruction. If we wanted, we could also branch for
  // less-than or greater-than here instead of using min/max, however
  // these conditions will sometimes be hard on the branch predictor.

  CgRegister FloatZeroReg = fastMaterializeFloatZero(RetVT);

  LHSReg = fastEmitInst_rr(SubOpc, RC, LHSReg, FloatZeroReg);

  RHSReg = fastEmitInst_rr(SubOpc, RC, RHSReg, FloatZeroReg);

  fastEmitNoDefInst_rr(CmpOpc, LHSReg, RHSReg);

  fastEmitCondBranch(MinMaxMBB, X86::CondCode::COND_NE);

  startNewBlockAfterBranch();

  fastEmitCondBranch(NaNMBB, X86::CondCode::COND_P);

  // Ordered and equal. The operands are bit-identical unless they are
  // zero and negative zero. These instructions merge the sign bits in
  // that case, and are no-ops otherwise.

  startNewBlockAfterBranch();

  CgRegister ResultReg = fastEmitInst_rr(MergeZeroOpc, RC, LHSReg, RHSReg);

  fastEmitBranch(DoneMBB);

  /* ********** [End] Compare BasicBlock ********** */

  /* ********** [Begin] NaN BasicBlock ********** */

  // x86's min/max are not symmetric; if either operand is a NaN, they
  // return the read-only operand. We need to return a NaN if either
  // operand is a NaN, so we explicitly check for a NaN in the read-write
  // operand.

  setInsertBlock(NaNMBB);

  fastEmitNoDefInst_rr(CmpOpc, LHSReg, LHSReg);

  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), LHSReg,
                          ResultReg);

  fastEmitCondBranch(DoneMBB, X86::CondCode::COND_P);
  CurBB->addSuccessorWithoutProb(MinMaxMBB); // fallthrough

  /* ********** [End] NaN BasicBlock ********** */

  /* ********** [Begin] Min-Max BasicBlock ********** */

  // When the values are inequal, or second is NaN, x86's min and max will
  // return the value we need.

  setInsertBlock(MinMaxMBB);

  MF->createCgInstruction(*CurBB, TII.get(MINMAXOpc), LHSReg, RHSReg,
                          ResultReg);
  CurBB->addSuccessorWithoutProb(DoneMBB); // fallthrough

  /* ********** [End] Min-Max BasicBlock ********** */

  /* ********** [Begin] Finally BasicBlock ********** */

  setInsertBlock(DoneMBB);

  return ResultReg;
}

CgRegister X86CgLowering::lowerFPCopySignExpr(const MInstruction &LHS,
                                              const MInstruction &RHS,
                                              const MType &Type) {
  MVT VT = getMVT(Type);
  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);

  MVT IntVT = MVT::getIntegerVT(VT.getSizeInBits());
  const TargetRegisterClass *IntRC = TLI.getRegClassFor(IntVT);

  CgRegister LHSReg = lowerExpr(LHS);
  CgRegister RHSReg = lowerExpr(RHS);

  bool Is32Bits = Type.is32Bits();
  int64_t ClearSignMask = Is32Bits ? INT32_MAX : INT64_MAX;
  int64_t KeepSignMask = Is32Bits ? INT32_MIN : INT64_MIN;
  unsigned MOVriOpc = Is32Bits ? X86::MOV32ri : X86::MOV64ri;
  unsigned ANDOpc = Is32Bits ? X86::ANDPSrr : X86::ANDPDrr;
  unsigned OROpc = Is32Bits ? X86::ORPSrr : X86::ORPDrr;

  CgRegister MaskIntReg1 = fastEmitInst_i(MOVriOpc, IntRC, ClearSignMask);
  CgRegister MaskFpReg1 = fastEmit_r(IntVT, VT, ISD::BITCAST, MaskIntReg1);
  CgRegister LHSWithoutSign = fastEmitInst_rr(ANDOpc, RC, LHSReg, MaskFpReg1);

  CgRegister MaskIntReg2 = fastEmitInst_i(MOVriOpc, IntRC, KeepSignMask);
  CgRegister MaskFpReg2 = fastEmit_r(IntVT, VT, ISD::BITCAST, MaskIntReg2);
  CgRegister RHSSign = fastEmitInst_rr(ANDOpc, RC, RHSReg, MaskFpReg2);

  return fastEmitInst_rr(OROpc, RC, LHSWithoutSign, RHSSign);
}

// ==================== Conversion Expressions ====================

CgRegister X86CgLowering::lowerIntTruncExpr(llvm::MVT VT, llvm::MVT RetVT,
                                            CgRegister OperandReg) {
  // Avoid `SUBREG_TO_REG(EXTRACT_SUBREG(operand, sub_32bit), sub_32bit)`
  if (VT == MVT::i64 && RetVT == MVT::i32) {
    return fastEmitInst_r(X86::MOV32rr, &X86::GR32RegClass, OperandReg);
  }

  CgRegister ResultReg = fastEmit_r(VT, RetVT, ISD::TRUNCATE, OperandReg);
  if (!ResultReg) {
    throw getError(ErrorCode::NoMatchedInstruction);
  }
  return ResultReg;
}

// In 64-bit mode, 32-bit GPR-defining instructions implicitly zero-extend
// bits [63:32] (Intel SDM Vol. 1 §3.4.1.1; includes zero-count shifts and
// false-predicate CMOVcc). Inspired by LLVM X86TargetLowering zero-extension
// elimination. Never allow COPY, PHI, EXTRACT_SUBREG, SUBREG_TO_REG,
// IMPLICIT_DEF, MOV32rr, or any 8/16-bit write.
static bool isZeroExtending32BitDef(unsigned Opc) {
  switch (Opc) {
  case X86::ADD32rr:
  case X86::ADD32ri:
  case X86::ADD32ri8:
  case X86::ADD32rm:
  case X86::SUB32rr:
  case X86::SUB32ri:
  case X86::SUB32ri8:
  case X86::SUB32rm:
  case X86::AND32rr:
  case X86::AND32ri:
  case X86::AND32ri8:
  case X86::AND32rm:
  case X86::OR32rr:
  case X86::OR32ri:
  case X86::OR32ri8:
  case X86::OR32rm:
  case X86::XOR32rr:
  case X86::XOR32ri:
  case X86::XOR32ri8:
  case X86::XOR32rm:
  case X86::SHL32r1:
  case X86::SHL32ri:
  case X86::SHL32rCL:
  case X86::SHR32r1:
  case X86::SHR32ri:
  case X86::SHR32rCL:
  case X86::SAR32r1:
  case X86::SAR32ri:
  case X86::SAR32rCL:
  case X86::ROL32r1:
  case X86::ROL32ri:
  case X86::ROL32rCL:
  case X86::ROR32r1:
  case X86::ROR32ri:
  case X86::ROR32rCL:
  case X86::RORX32ri:
  case X86::SHLX32rr:
  case X86::SHLX32rm:
  case X86::SHRX32rr:
  case X86::SHRX32rm:
  case X86::SARX32rr:
  case X86::SARX32rm:
  case X86::IMUL32rr:
  case X86::IMUL32rm:
  case X86::IMUL32rri:
  case X86::IMUL32rri8:
  case X86::MOV32rm:
  case X86::MOV32ri:
  case X86::MOV32r0:
  case X86::LEA64_32r:
  case X86::CMOV32rr:
  case X86::CMOV32rm:
  case X86::BSWAP32r:
  case X86::POPCNT32rr:
  case X86::POPCNT32rm:
  case X86::TZCNT32rr:
  case X86::TZCNT32rm:
  case X86::LZCNT32rr:
  case X86::LZCNT32rm:
  case X86::MOVZX32rr8:
  case X86::MOVZX32rr8_NOREX:
  case X86::MOVZX32rm8:
  case X86::MOVZX32rm8_NOREX:
  case X86::MOVZX32rr16:
  case X86::MOVZX32rm16:
  case X86::MOVSX32rr8:
  case X86::MOVSX32rr8_NOREX:
  case X86::MOVSX32rm8:
  case X86::MOVSX32rm8_NOREX:
  case X86::MOVSX32rr16:
  case X86::MOVSX32rm16:
    return true;
  default:
    return false;
  }
}

// Refer to the following URL:
// https://github.com/llvm/llvm-project/blob/release%2F15.x/llvm/lib/Target/X86/X86FastISel.cpp#L1537-L1593
CgRegister X86CgLowering::lowerUExtExpr(llvm::MVT VT, llvm::MVT RetVT,
                                        CgRegister OperandReg) {
  if (RetVT == MVT::i64) {
    // Handle extension to 64-bits via sub-register shenanigans.
    unsigned Opc;

    switch (VT.SimpleTy) {
    case MVT::i8:
      Opc = X86::MOVZX32rr8;
      break;
    case MVT::i16:
      Opc = X86::MOVZX32rr16;
      break;
    case MVT::i32: {
      if (OperandReg.isVirtual()) {
        const auto &MRI = MF->getRegInfo();
        if (X86::GR32RegClass.hasSubClassEq(MRI.getRegClass(OperandReg)) &&
            llvm::hasSingleElement(MRI.def_instructions(OperandReg))) {
          const CgInstruction &DefMI = *MRI.def_instr_begin(OperandReg);
          if (DefMI.getNumOperands() >= 1 && DefMI.getOperand(0).isReg() &&
              DefMI.getOperand(0).isDef() &&
              DefMI.getOperand(0).getReg() == OperandReg &&
              !DefMI.getOperand(0).getSubReg() &&
              isZeroExtending32BitDef(DefMI.getOpcode())) {
            return fastEmitInst_subregtoreg(&X86::GR64RegClass, OperandReg,
                                            X86::sub_32bit);
          }
        }
      }
      Opc = X86::MOV32rr;
      break;
    }
    default:
      llvm_unreachable("Unexpected zext to i64 source type");
    }

    CgRegister Result32Reg =
        fastEmitInst_r(Opc, &X86::GR32RegClass, OperandReg);

    return fastEmitInst_subregtoreg(&X86::GR64RegClass, Result32Reg,
                                    X86::sub_32bit);
  } else if (RetVT == MVT::i16) {
    // i8->i16 doesn't exist in the autogenerated isel table. Need to zero
    // extend to 32-bits and then extract down to 16-bits.
    CgRegister Result32Reg =
        fastEmitInst_r(X86::MOVZX32rr8, &X86::GR32RegClass, OperandReg);
    return fastEmitInst_extractsubreg(MVT::i16, Result32Reg, X86::sub_16bit);
  } else if (RetVT == MVT::i32) {
    return fastEmit_r(VT, RetVT, ISD::ZERO_EXTEND, OperandReg);
  } else {
    throw getErrorWithPhase(ErrorCode::UnexpectedType, ErrorPhase::Compilation,
                            ErrorSubphase::CgIREmission);
  }
}

CgRegister X86CgLowering::lowerFPExtExpr(CgRegister OperandReg) {
  return fastEmitInst_r(X86::CVTSS2SDrr, &X86::FR64RegClass, OperandReg);
}

CgRegister X86CgLowering::lowerFPTruncExpr(CgRegister OperandReg) {
  return fastEmitInst_r(X86::CVTSD2SSrr, &X86::FR32RegClass, OperandReg);
}

CgRegister X86CgLowering::lowerUIToFPExpr(llvm::MVT VT, llvm::MVT RetVT,
                                          CgRegister OperandReg) {
  const TargetRegisterClass *OpRC = TLI.getRegClassFor(VT);
  const TargetRegisterClass *RetRC = TLI.getRegClassFor(RetVT);

  // Use int64 to float/double conversion even if the operand is int32 due to
  // wasm spec
  static unsigned CVTOpcs[2][2] = {
      {X86::CVTSI642SSrr, X86::CVTSI642SDrr},
      {X86::CVTSI642SSrr, X86::CVTSI642SDrr},
  };

  bool IsI64Op = VT.SimpleTy == MVT::i64;
  bool IsF64Ret = RetVT.SimpleTy == MVT::f64;

  unsigned CVTOpc = CVTOpcs[IsI64Op][IsF64Ret];

  /*
   * Deal with converting unsigned 32-bits integer to float specially
   *
   * f32.convert_i32_u
   * f64.convert_i32_u
   */
  if (!IsI64Op) {
    CgRegister Operand64Reg = fastEmitInst_subregtoreg(
        &X86::GR64RegClass, OperandReg, X86::sub_32bit);
    return fastEmitInst_r(CVTOpc, RetRC, Operand64Reg);
  }

  /*
   * Deal with converting unsigned 64-bits integer to float specially
   *
   * f32.convert_i64_u
   * f64.convert_i64_u
   */

  CgBasicBlock *SignedMBB = MF->createCgBasicBlock();
  CgBasicBlock *DoneMBB = MF->createCgBasicBlock();

  // If the input's sign bit is not set we use cvtsq2ss/cvtsq2sd
  // directly. Else, we divide by 2 and keep the LSB, convert to double, and
  // multiply the result by 2.
  fastEmitNoDefInst_rr(X86::TEST64rr, OperandReg, OperandReg);

  fastEmitCondBranch(SignedMBB, X86::CondCode::COND_S);

  startNewBlockAfterBranch(); // Positive Handling MBB

  CgRegister ResultReg = createReg(RetRC);

  CgRegister CVTReg = fastEmitInst_r(CVTOpc, RetRC, OperandReg);

  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CVTReg,
                          ResultReg);

  fastEmitBranch(DoneMBB);

  /* ********** [End] Current BasicBlock ********** */

  /* ********** [Begin] Signed BasicBlock ********** */

  setInsertBlock(SignedMBB); // Negative Handling MBB

  CgRegister SHRPreReg = fastEmitCopy(OpRC, OperandReg);
  CgRegister ShrReg = fastEmitInst_r(X86::SHR64r1, OpRC, SHRPreReg);

  CgRegister ANDPreReg =
      fastEmitInst_extractsubreg(MVT::i32, OperandReg, X86::sub_32bit);
  CgRegister ANDReg =
      fastEmitInst_ri(X86::AND32ri8, &X86::GR32RegClass, ANDPreReg, 1);
  CgRegister ANDPostReg =
      fastEmitInst_subregtoreg(OpRC, ANDReg, X86::sub_32bit);

  CgRegister OrReg = fastEmitInst_rr(X86::OR64rr, OpRC, ShrReg, ANDPostReg);

  CgRegister CVTReg2 = fastEmitInst_r(CVTOpc, RetRC, OrReg);

  unsigned FADDOpc = IsF64Ret ? X86::ADDSDrr : X86::ADDSSrr;
  CgRegister ADDReg = fastEmitInst_rr(FADDOpc, RetRC, CVTReg2, CVTReg2);
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), ADDReg,
                          ResultReg);
  CurBB->addSuccessorWithoutProb(DoneMBB); // fallthrough

  /* ********** [End] Signed BasicBlock ********** */

  /* ********** [Begin] Done BasicBlock ********** */

  setInsertBlock(DoneMBB);
  return ResultReg;
}

CgRegister X86CgLowering::lowerSIToFPExpr(llvm::MVT VT, llvm::MVT RetVT,
                                          CgRegister OperandReg) {
  const TargetRegisterClass *RetRC = TLI.getRegClassFor(RetVT);

  static unsigned CVTOpcs[2][2] = {
      {X86::CVTSI2SSrr, X86::CVTSI2SDrr},
      {X86::CVTSI642SSrr, X86::CVTSI642SDrr},
  };

  bool IsI64Op = VT.SimpleTy == MVT::i64;
  bool IsF64Ret = RetVT.SimpleTy == MVT::f64;

  unsigned CVTOpc = CVTOpcs[IsI64Op][IsF64Ret];

  return fastEmitInst_r(CVTOpc, RetRC, OperandReg);
}

// ==================== Other Expressions ====================

CgRegister X86CgLowering::lowerVariable(uint32_t VarIdx) {
  MType *Type = _mir_func.getVariableType(VarIdx);
  llvm::MVT VT = getMVT(*Type);
  const llvm::TargetRegisterClass *RC = TLI.getRegClassFor(VT);
  return getOrCreateVarReg(VarIdx, RC);
}

CgRegister
X86CgLowering::fastMaterializeConstant(const ConstantInstruction &Inst) {
  MType &Type = *Inst.getType();
  MVT VT = getMVT(Type);
  const MConstant &Constant = Inst.getConstant();
  if (Type.isInteger()) {
    return X86MaterializeInt(cast<MConstantInt>(Constant), VT);
  } else if (Type.isFloat()) {
    return X86MaterializeFP(cast<MConstantFloat>(Constant), VT);
  }
  ZEN_ASSERT_TODO();
}

CgRegister X86CgLowering::X86MaterializeInt(const MConstantInt &IntConstant,
                                            MVT VT) {
  if (VT > MVT::i64) {
    throw getErrorWithPhase(ErrorCode::UnexpectedType, ErrorPhase::Compilation,
                            ErrorSubphase::CgIREmission);
  }

  uint64_t Imm = IntConstant.getValue().getZExtValue();
  return X86MaterializeInt(Imm, VT);
}

CgRegister X86CgLowering::X86MaterializeInt(uint64_t Imm, MVT VT) {
#ifndef ZEN_ENABLE_EVM
  if (Imm == 0) {
    CgRegister SrcReg = fastEmitInst_(X86::MOV32r0, &X86::GR32RegClass);
    switch (VT.SimpleTy) {
    default:
      llvm_unreachable("Unexpected value type");
    case MVT::i8:
      return fastEmitInst_extractsubreg(MVT::i8, SrcReg, X86::sub_8bit);
    case MVT::i16:
      return fastEmitInst_extractsubreg(MVT::i16, SrcReg, X86::sub_16bit);
    case MVT::i32:
      return SrcReg;
    case MVT::i64: {
      return fastEmitInst_subregtoreg(&X86::GR64RegClass, SrcReg,
                                      X86::sub_32bit);
    }
    }
  }
#endif // ZEN_ENABLE_EVM

  unsigned Opc = 0;
  switch (VT.SimpleTy) {
  default:
    llvm_unreachable("Unexpected value type");
  case MVT::i8:
    Opc = X86::MOV8ri;
    break;
  case MVT::i16:
    Opc = X86::MOV16ri;
    break;
  case MVT::i32:
    Opc = X86::MOV32ri;
    break;
  case MVT::i64: {
    if (isUInt<32>(Imm))
      Opc = X86::MOV32ri64;
    else if (isInt<32>(Imm))
      Opc = X86::MOV64ri32;
    else
      Opc = X86::MOV64ri;
    break;
  }
  }

  return fastEmitInst_i(Opc, TLI.getRegClassFor(VT), Imm);
}

CgRegister X86CgLowering::X86MaterializeFP(const MConstantFloat &FloatConstant,
                                           MVT VT) {
  if (FloatConstant.getValue().isExactlyValue(+0.0))
    return fastMaterializeFloatZero(VT);

  const APFloat &Val = FloatConstant.getValue();
  MVT IntVT;
  if (VT == MVT::f32) {
    IntVT = MVT::i32;
  } else {
    ZEN_ASSERT(VT == MVT::f64);
    IntVT = MVT::i64;
  }
  APInt IntVal = Val.bitcastToAPInt();
  CgRegister IntegerReg = X86MaterializeInt(IntVal.getZExtValue(), IntVT);
  CgRegister ResultReg = fastEmit_r(IntVT, VT, ISD::BITCAST, IntegerReg);
  if (!ResultReg) {
    throw getError(ErrorCode::NoMatchedInstruction);
  }
  return ResultReg;
}

CgRegister X86CgLowering::fastMaterializeFloatZero(MVT VT) {
  // MVT VT;
  // if (!isTypeLegal(CF->getType(), VT))
  //   return 0;

  // Get opcode and regclass for the given zero.
  unsigned Opc = 0;
  switch (VT.SimpleTy) {
  case MVT::f16:
    Opc = X86::FsFLD0SH;
    break;
  case MVT::f32:
    Opc = X86::FsFLD0SS;
    break;
  case MVT::f64:
    Opc = X86::FsFLD0SD;
    break;
  default:
    ZEN_ASSERT_TODO();
  }

  return fastEmitInst_(Opc, TLI.getRegClassFor(VT));
}

static std::pair<X86::CondCode, bool>
getX86ConditionCode(CmpInstruction::Predicate Predicate) {
  X86::CondCode CC = X86::COND_INVALID;
  bool NeedSwap = false;
  switch (Predicate) {
  default:
    break;
  // Floating-point Predicates
  case CmpInstruction::FCMP_UEQ:
    CC = X86::COND_E;
    break;
  case CmpInstruction::FCMP_OLT:
    NeedSwap = true;
    LLVM_FALLTHROUGH;
  case CmpInstruction::FCMP_OGT:
    CC = X86::COND_A;
    break;
  case CmpInstruction::FCMP_OLE:
    NeedSwap = true;
    LLVM_FALLTHROUGH;
  case CmpInstruction::FCMP_OGE:
    CC = X86::COND_AE;
    break;
  case CmpInstruction::FCMP_UGT:
    NeedSwap = true;
    LLVM_FALLTHROUGH;
  case CmpInstruction::FCMP_ULT:
    CC = X86::COND_B;
    break;
  case CmpInstruction::FCMP_UGE:
    NeedSwap = true;
    LLVM_FALLTHROUGH;
  case CmpInstruction::FCMP_ULE:
    CC = X86::COND_BE;
    break;
  case CmpInstruction::FCMP_ONE:
    CC = X86::COND_NE;
    break;
  case CmpInstruction::FCMP_UNO:
    CC = X86::COND_P;
    break;
  case CmpInstruction::FCMP_ORD:
    CC = X86::COND_NP;
    break;
  case CmpInstruction::FCMP_OEQ:
    LLVM_FALLTHROUGH;
  case CmpInstruction::FCMP_UNE:
    CC = X86::COND_INVALID;
    break;

  // Integer Predicates
  case CmpInstruction::ICMP_EQ:
    CC = X86::COND_E;
    break;
  case CmpInstruction::ICMP_NE:
    CC = X86::COND_NE;
    break;
  case CmpInstruction::ICMP_UGT:
    CC = X86::COND_A;
    break;
  case CmpInstruction::ICMP_UGE:
    CC = X86::COND_AE;
    break;
  case CmpInstruction::ICMP_ULT:
    CC = X86::COND_B;
    break;
  case CmpInstruction::ICMP_ULE:
    CC = X86::COND_BE;
    break;
  case CmpInstruction::ICMP_SGT:
    CC = X86::COND_G;
    break;
  case CmpInstruction::ICMP_SGE:
    CC = X86::COND_GE;
    break;
  case CmpInstruction::ICMP_SLT:
    CC = X86::COND_L;
    break;
  case CmpInstruction::ICMP_SLE:
    CC = X86::COND_LE;
    break;
  }
  return {CC, NeedSwap};
}

/// If we have a comparison with RHS as the RHS  of the comparison, return an
/// opcode that works for the compare (e.g. CMP32ri) otherwise return 0.
unsigned X86CgLowering::X86ChooseCmpImmediateOpcode(MVT VT, int64_t Val) {
  switch (VT.SimpleTy) {
  case MVT::i8:
    return X86::CMP8ri;
  case MVT::i16:
    if (isInt<8>(Val))
      return X86::CMP16ri8;
    return X86::CMP16ri;
  case MVT::i32:
    if (isInt<8>(Val))
      return X86::CMP32ri8;
    return X86::CMP32ri;
  case MVT::i64:
    if (isInt<8>(Val))
      return X86::CMP64ri8;
    // 64-bit comparisons are only valid if the immediate fits in a
    // 32-bit sext field.
    if (isInt<32>(Val))
      return X86::CMP64ri32;
    return 0;
  default:
    // Otherwise, we can't fold the immediate into this comparison.
    return 0;
  }
}

unsigned X86CgLowering::X86ChooseCmpImmediateOpcode(MVT VT,
                                                    const APInt &Value) {
  return X86ChooseCmpImmediateOpcode(VT, Value.getSExtValue());
}

unsigned X86CgLowering::X86ChooseCmpOpcode(MVT VT) {
  switch (VT.SimpleTy) {
  default:
    ZEN_UNREACHABLE();
  case MVT::i8:
    return X86::CMP8rr;
  case MVT::i16:
    return X86::CMP16rr;
  case MVT::i32:
    return X86::CMP32rr;
  case MVT::i64:
    return X86::CMP64rr;
  case MVT::f32:
    return X86::UCOMISSrr;
  case MVT::f64:
    return X86::UCOMISDrr;
  }
}

void X86CgLowering::lowerFastCompareExpr(const MInstruction *LHS,
                                         const MInstruction *RHS, MVT VT) {
  CgRegister LHSReg = lowerExpr(*LHS);

  // We have two options: compare with register or immediate. If the RHS of the
  // compare is an immediate that we can fold into this compare, use
  // CMPri/Testrr, otherwise use CMPrr.

  if (const auto *ConstInst = dyn_cast<ConstantInstruction>(RHS);
      ConstInst && ConstInst->getType()->isInteger()) {
    const MConstant &Constant = ConstInst->getConstant();
    const MConstantInt &ConstInt = cast<MConstantInt>(Constant);
    const APInt &Value = ConstInt.getValue();
    int64_t Imm = Value.getSExtValue();
    if (Imm == 0) {
      unsigned TestOpc =
          LHS->getType()->isI32() ? X86::TEST32rr : X86::TEST64rr;
      fastEmitNoDefInst_rr(TestOpc, LHSReg, LHSReg);
      return;
    } else if (unsigned CmpImmOpc = X86ChooseCmpImmediateOpcode(VT, Value);
               CmpImmOpc) {
      fastEmitNoDefInst_ri(CmpImmOpc, LHSReg, Value.getSExtValue());
      return;
    }
  }

  unsigned CompareOpc = X86ChooseCmpOpcode(VT);
  CgRegister RHSReg = lowerExpr(*RHS);
  fastEmitNoDefInst_rr(CompareOpc, LHSReg, RHSReg);
}

CgRegister X86CgLowering::lowerCmpExpr(const CmpInstruction &Inst) {
  CmpInstruction::Predicate Predicate = Inst.getPredicate();
  const MInstruction *LHS = Inst.getOperand<0>();
  const MInstruction *RHS = Inst.getOperand<1>();
  MVT VT = getMVT(*LHS->getType());

  // FCMP_OEQ and FCMP_UNE cannot be checked with a single instruction.
  static const uint16_t SETFOpcTable[2][3] = {
      {X86::COND_E, X86::COND_NP, X86::AND8rr},
      {X86::COND_NE, X86::COND_P, X86::OR8rr},
  };
  const uint16_t *SETFOpc = nullptr;
  switch (Predicate) {
  case CmpInstruction::FCMP_OEQ:
    SETFOpc = SETFOpcTable[0];
    break;
  case CmpInstruction::FCMP_UNE:
    SETFOpc = SETFOpcTable[1];
    break;
  default:
    break;
  }

  CgRegister Result8Reg;
  if (SETFOpc) { // FCMP_OEQ or FCMP_UNE
    lowerFastCompareExpr(LHS, RHS, VT);
    CgRegister FlagReg1 =
        fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass, SETFOpc[0]);
    CgRegister FlagReg2 =
        fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass, SETFOpc[1]);
    Result8Reg =
        fastEmitInst_rr(SETFOpc[2], &X86::GR8RegClass, FlagReg1, FlagReg2);
  } else {
    const auto [CC, SwapArgs] = getX86ConditionCode(Predicate);
    ZEN_ASSERT(CC <= X86::LAST_VALID_COND && "Unexpected condition code.");
    if (SwapArgs) {
      std::swap(LHS, RHS);
    }
    lowerFastCompareExpr(LHS, RHS, VT);
    Result8Reg = fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass, CC);
  }

  if (Inst.getType()->isI8()) {
    return Result8Reg;
  }
  return fastEmitInst_r(X86::MOVZX32rr8, &X86::GR32RegClass, Result8Reg);
}

CgRegister X86CgLowering::lowerAdcExpr(const AdcInstruction &Inst) {
  // Use x86 flags with direct ADC and rely on the existing carry chain.
  // The required invariant is that no flag-clobbering instruction is emitted
  // between the ADD/ADC instructions that produce and consume CF.
  const MInstruction *LHS = Inst.getOperand<0>();
  const MInstruction *RHS = Inst.getOperand<1>();
  const MInstruction *Carry = Inst.getOperand<2>();

  MVT VT = getMVT(*Inst.getType());
  ZEN_ASSERT(VT.isInteger());
  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);

  assertZeroFlagChainOperand(Carry);

  CgRegister LHSReg = lowerExpr(*LHS);
  CgRegister RHSReg = lowerExpr(*RHS);

  // Move LHS into destination and consume CF via ADC with RHS.
  CgRegister SumReg = fastEmitCopy(RC, LHSReg);
  switch (VT.SimpleTy) {
  case MVT::i8:
    MF->createCgInstruction(*CurBB, TII.get(X86::ADC8rr), SumReg, RHSReg,
                            SumReg);
    return SumReg;
  case MVT::i16:
    MF->createCgInstruction(*CurBB, TII.get(X86::ADC16rr), SumReg, RHSReg,
                            SumReg);
    return SumReg;
  case MVT::i32:
    MF->createCgInstruction(*CurBB, TII.get(X86::ADC32rr), SumReg, RHSReg,
                            SumReg);
    return SumReg;
  case MVT::i64:
    MF->createCgInstruction(*CurBB, TII.get(X86::ADC64rr), SumReg, RHSReg,
                            SumReg);
    return SumReg;
  default:
    // Should be unreachable: only i8/i16/i32/i64 integer ADC is supported.
    throw getError(ErrorCode::NoMatchedInstruction);
  }
}

CgRegister X86CgLowering::lowerSbbExpr(const SbbInstruction &Inst) {
  // Use x86 flags with direct SBB and rely on the existing borrow chain.
  // The required invariant is that no flag-clobbering instruction is emitted
  // between the SUB/SBB instructions that produce and consume CF.
  const MInstruction *LHS = Inst.getOperand<0>();
  const MInstruction *RHS = Inst.getOperand<1>();
  const MInstruction *Borrow = Inst.getOperand<2>();

  MVT VT = getMVT(*Inst.getType());
  ZEN_ASSERT(VT.isInteger());
  const TargetRegisterClass *RC = TLI.getRegClassFor(VT);

  assertZeroFlagChainOperand(Borrow);

  CgRegister LHSReg = lowerExpr(*LHS);
  CgRegister RHSReg = lowerExpr(*RHS);

  // Move LHS into destination and consume CF via SBB with RHS.
  CgRegister DiffReg = fastEmitCopy(RC, LHSReg);
  switch (VT.SimpleTy) {
  case MVT::i8:
    MF->createCgInstruction(*CurBB, TII.get(X86::SBB8rr), DiffReg, RHSReg,
                            DiffReg);
    return DiffReg;
  case MVT::i16:
    MF->createCgInstruction(*CurBB, TII.get(X86::SBB16rr), DiffReg, RHSReg,
                            DiffReg);
    return DiffReg;
  case MVT::i32:
    MF->createCgInstruction(*CurBB, TII.get(X86::SBB32rr), DiffReg, RHSReg,
                            DiffReg);
    return DiffReg;
  case MVT::i64:
    MF->createCgInstruction(*CurBB, TII.get(X86::SBB64rr), DiffReg, RHSReg,
                            DiffReg);
    return DiffReg;
  default:
    // Should be unreachable: only i8/i16/i32/i64 integer SBB is supported.
    throw getError(ErrorCode::NoMatchedInstruction);
  }
}

CgRegister
X86CgLowering::lowerEvmUmul128Expr(const EvmUmul128Instruction &Inst) {
  // 64x64->128 bit multiplication using x86 MUL64r
  // MUL64r: RAX * r/m64 -> RDX:RAX (high 64 bits in RDX, low 64 bits in RAX)
  const MInstruction *LHS = Inst.getOperand<0>();
  const MInstruction *RHS = Inst.getOperand<1>();

  CgRegister LHSReg = lowerExpr(*LHS);
  CgRegister RHSReg = lowerExpr(*RHS);

  // Copy LHS to RAX (MUL64r implicitly uses RAX as one operand)
  // Use proper CgOperand format: {dst (isDef=true), src}
  SmallVector<CgOperand, 2> CopyToRAXOperands{
      CgOperand::createRegOperand(X86::RAX, true), // dst
      CgOperand::createRegOperand(LHSReg, false),  // src
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                          CopyToRAXOperands);

  // MUL64r: RAX * RHS -> RDX:RAX
  SmallVector<CgOperand, 1> MULOperands{
      CgOperand::createRegOperand(RHSReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(X86::MUL64r), MULOperands);

  CgRegister LoReg = createReg(&X86::GR64RegClass);

  // Copy result from physical registers to virtual registers
  SmallVector<CgOperand, 2> CopyLoOperands{
      CgOperand::createRegOperand(LoReg, true),
      CgOperand::createRegOperand(X86::RAX, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CopyLoOperands);

  if (Umul128NeedHi.contains(&Inst)) {
    CgRegister HiReg = createReg(&X86::GR64RegClass);
    SmallVector<CgOperand, 2> CopyHiOperands{
        CgOperand::createRegOperand(HiReg, true),
        CgOperand::createRegOperand(X86::RDX, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                            CopyHiOperands);
    Umul128HiRegs[&Inst] = HiReg;
  }

  return LoReg;
}

CgRegister
X86CgLowering::lowerEvmUmul128HiExpr(const EvmUmul128HiInstruction &Inst) {
  const MInstruction *MulInst = Inst.getOperand<0>();
  (void)lowerExpr(*MulInst);
  auto It = Umul128HiRegs.find(MulInst);
  ZEN_ASSERT(It != Umul128HiRegs.end());
  return It->second;
}

CgRegister
X86CgLowering::lowerEvmU256MulExpr(const EvmU256MulInstruction &Inst) {
  // This path only exists in the x86 EVM JIT lowering pipeline. Non-JIT EVM
  // execution does not reach this codegen path.
  if (Subtarget->hasBMI2() && Subtarget->hasADX()) {
    return lowerEvmU256MulExprAdx(Inst);
  }
  return lowerEvmU256MulExprLegacy(Inst);
}

CgRegister
X86CgLowering::lowerEvmU256MulExprLegacy(const EvmU256MulInstruction &Inst) {
  static constexpr size_t NumLimbs = 4;
  const TargetRegisterClass *RC = &X86::GR64RegClass;
  CgRegister ZeroReg = X86MaterializeInt(0, MVT::i64);

  std::array<CgRegister, NumLimbs> A = {};
  std::array<CgRegister, NumLimbs> B = {};
  for (size_t I = 0; I < NumLimbs; ++I) {
    A[I] = lowerExpr(*Inst.getOperand(I));
    B[I] = lowerExpr(*Inst.getOperand(NumLimbs + I));
  }

  auto emitMul64 = [&](CgRegister LHSReg, CgRegister RHSReg,
                       bool NeedHigh) -> std::pair<CgRegister, CgRegister> {
    SmallVector<CgOperand, 2> CopyToRAXOperands{
        CgOperand::createRegOperand(X86::RAX, true),
        CgOperand::createRegOperand(LHSReg, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                            CopyToRAXOperands);

    SmallVector<CgOperand, 1> MulOperands{
        CgOperand::createRegOperand(RHSReg, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(X86::MUL64r), MulOperands);

    CgRegister LoReg = createReg(RC);
    SmallVector<CgOperand, 2> CopyLoOperands{
        CgOperand::createRegOperand(LoReg, true),
        CgOperand::createRegOperand(X86::RAX, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                            CopyLoOperands);

    CgRegister HiReg = X86::NoRegister;
    if (NeedHigh) {
      HiReg = createReg(RC);
      SmallVector<CgOperand, 2> CopyHiOperands{
          CgOperand::createRegOperand(HiReg, true),
          CgOperand::createRegOperand(X86::RDX, false),
      };
      MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY),
                              CopyHiOperands);
    }
    return {LoReg, HiReg};
  };

  auto [R0, H00] = emitMul64(A[0], B[0], true);
  auto [L01, H01] = emitMul64(A[0], B[1], true);
  auto [L10, H10] = emitMul64(A[1], B[0], true);

  CgRegister R1 = H00;
  CgRegister C1 = ZeroReg;
  {
    auto [S1, C1a] = emitAdd64WithCarryCounter(RC, R1, C1, L01);
    auto [S2, C1b] = emitAdd64WithCarryCounter(RC, S1, C1a, L10);
    R1 = S2;
    C1 = C1b;
  }

  auto [L02, H02] = emitMul64(A[0], B[2], true);
  auto [L11, H11] = emitMul64(A[1], B[1], true);
  auto [L20, H20] = emitMul64(A[2], B[0], true);

  CgRegister R2 = H01;
  CgRegister C2 = ZeroReg;
  {
    auto [S1, C2a] = emitAdd64WithCarryCounter(RC, R2, C2, H10);
    auto [S2, C2b] = emitAdd64WithCarryCounter(RC, S1, C2a, L02);
    auto [S3, C2c] = emitAdd64WithCarryCounter(RC, S2, C2b, L11);
    auto [S4, C2d] = emitAdd64WithCarryCounter(RC, S3, C2c, L20);
    auto [S5, C2e] = emitAdd64WithCarryCounter(RC, S4, C2d, C1);
    R2 = S5;
    C2 = C2e;
  }

  auto [L03, Unused03] = emitMul64(A[0], B[3], false);
  auto [L12, Unused12] = emitMul64(A[1], B[2], false);
  auto [L21, Unused21] = emitMul64(A[2], B[1], false);
  auto [L30, Unused30] = emitMul64(A[3], B[0], false);
  (void)Unused03;
  (void)Unused12;
  (void)Unused21;
  (void)Unused30;

  CgRegister R3 = H02;
  R3 = emitAdd64NoCarry(RC, R3, H11);
  R3 = emitAdd64NoCarry(RC, R3, H20);
  R3 = emitAdd64NoCarry(RC, R3, L03);
  R3 = emitAdd64NoCarry(RC, R3, L12);
  R3 = emitAdd64NoCarry(RC, R3, L21);
  R3 = emitAdd64NoCarry(RC, R3, L30);
  R3 = emitAdd64NoCarry(RC, R3, C2);

  U256MulResultRegs[&Inst] = {R1, R2, R3};
  return R0;
}

// BMI2+ADX U256 multiply implementation. This path is only reachable from the
// EVMJIT pipeline; the EVM interpreter never calls x86 codegen.
CgRegister
X86CgLowering::lowerEvmU256MulExprAdx(const EvmU256MulInstruction &Inst) {
  static constexpr size_t NumLimbs = 4;
  const TargetRegisterClass *RC = &X86::GR64RegClass;
  CgRegister ZeroReg = X86MaterializeInt(0, MVT::i64);

  std::array<CgRegister, NumLimbs> A = {};
  std::array<CgRegister, NumLimbs> B = {};
  for (size_t I = 0; I < NumLimbs; ++I) {
    A[I] = lowerExpr(*Inst.getOperand(I));
    B[I] = lowerExpr(*Inst.getOperand(NumLimbs + I));
  }

  CgRegister MulxSourceReg = X86::NoRegister;
  CgRegister DeadMulxHiReg = X86::NoRegister;
  auto [R0, H00] =
      emitMulx64(RC, MulxSourceReg, DeadMulxHiReg, A[0], B[0], true);
  std::array<CgRegister, NumLimbs> Acc{R0, H00, ZeroReg, ZeroReg};

  // The final CF/OF left after a row only carry into limb 4, which is outside
  // the truncated 256-bit product, so the next row can start with both chains
  // cleared.
  clearCarryChains(ZeroReg);
  for (size_t J = 1; J < NumLimbs; ++J) {
    bool NeedHigh = (J + 1) < NumLimbs;
    auto [LoReg, HiReg] =
        emitMulx64(RC, MulxSourceReg, DeadMulxHiReg, A[0], B[J], NeedHigh);
    Acc[J] = emitAdcx64(RC, Acc[J], LoReg);
    if (NeedHigh) {
      Acc[J + 1] = emitAdox64(RC, Acc[J + 1], HiReg);
    }
  }

  for (size_t I = 1; I < NumLimbs; ++I) {
    clearCarryChains(ZeroReg);
    for (size_t J = 0; J < NumLimbs - I; ++J) {
      size_t Column = I + J;
      bool NeedHigh = (Column + 1) < NumLimbs;
      auto [LoReg, HiReg] =
          emitMulx64(RC, MulxSourceReg, DeadMulxHiReg, A[I], B[J], NeedHigh);
      Acc[Column] = emitAdcx64(RC, Acc[Column], LoReg);
      if (NeedHigh) {
        Acc[Column + 1] = emitAdox64(RC, Acc[Column + 1], HiReg);
      }
    }
  }

  U256MulResultRegs[&Inst] = {Acc[1], Acc[2], Acc[3]};
  return Acc[0];
}

CgRegister X86CgLowering::lowerEvmU256MulResultExpr(
    const EvmU256MulResultInstruction &Inst) {
  const MInstruction *MulInst = Inst.getMulInst();
  CgRegister LowReg = lowerExpr(*MulInst);
  uint32_t ResultIdx = Inst.getResultIdx();
  if (ResultIdx == 0) {
    return LowReg;
  }

  auto It = U256MulResultRegs.find(MulInst);
  ZEN_ASSERT(It != U256MulResultRegs.end());
  ZEN_ASSERT(ResultIdx <= It->second.size());
  return It->second[ResultIdx - 1];
}

CgRegister
X86CgLowering::lowerEvmUdiv128By64Expr(const EvmUdiv128By64Instruction &Inst) {
  const MInstruction *Hi = Inst.getOperand<0>();
  const MInstruction *Lo = Inst.getOperand<1>();
  const MInstruction *Divisor = Inst.getOperand<2>();

  CgRegister HiReg = lowerExpr(*Hi);
  CgRegister LoReg = lowerExpr(*Lo);
  CgRegister DivReg = lowerExpr(*Divisor);

  SmallVector<CgOperand, 2> CopyToRDX{
      CgOperand::createRegOperand(X86::RDX, true),
      CgOperand::createRegOperand(HiReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CopyToRDX);

  SmallVector<CgOperand, 2> CopyToRAX{
      CgOperand::createRegOperand(X86::RAX, true),
      CgOperand::createRegOperand(LoReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CopyToRAX);

  // DIV64r: RDX:RAX / r64 -> quotient in RAX, remainder in RDX
  SmallVector<CgOperand, 1> DIVOperands{
      CgOperand::createRegOperand(DivReg, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(X86::DIV64r), DIVOperands);

  CgRegister QuotientReg = createReg(&X86::GR64RegClass);
  CgRegister RemainderReg = createReg(&X86::GR64RegClass);

  SmallVector<CgOperand, 2> CopyQuotient{
      CgOperand::createRegOperand(QuotientReg, true),
      CgOperand::createRegOperand(X86::RAX, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CopyQuotient);

  SmallVector<CgOperand, 2> CopyRemainder{
      CgOperand::createRegOperand(RemainderReg, true),
      CgOperand::createRegOperand(X86::RDX, false),
  };
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), CopyRemainder);

  Udiv128RemRegs[&Inst] = RemainderReg;
  return QuotientReg;
}

CgRegister
X86CgLowering::lowerEvmUrem128By64Expr(const EvmUrem128By64Instruction &Inst) {
  const MInstruction *DivInst = Inst.getOperand<0>();
  (void)lowerExpr(*DivInst);
  auto It = Udiv128RemRegs.find(DivInst);
  ZEN_ASSERT(It != Udiv128RemRegs.end());
  return It->second;
}

// Fold select(hiA == hiB, loA <u loB, hiA < hiB) and its relational
// variants into one two-limb subtract. Only i64 local reads participate:
// lowering every input before CMP preserves evaluation and flag ordering.
CgRegister X86CgLowering::tryLowerWideCompare(const SelectInstruction &Inst) {
  auto *Eq = dyn_cast<CmpInstruction>(Inst.getOperand<0>());
  if (!Eq || !Inst.getType()->isI32() ||
      (Eq->getPredicate() != CmpInstruction::ICMP_EQ &&
       Eq->getPredicate() != CmpInstruction::ICMP_NE))
    return 0;
  const bool Equal = Eq->getPredicate() == CmpInstruction::ICMP_EQ;
  auto *Low = dyn_cast<CmpInstruction>(Inst.getOperand(Equal ? 1 : 2));
  auto *High = dyn_cast<CmpInstruction>(Inst.getOperand(Equal ? 2 : 1));
  if (!Low || !High)
    return 0;
  const auto LP = Low->getPredicate(), HP = High->getPredicate();
  const bool Greater =
      LP == CmpInstruction::ICMP_UGT || LP == CmpInstruction::ICMP_UGE;
  const bool Inclusive =
      LP == CmpInstruction::ICMP_ULE || LP == CmpInstruction::ICMP_UGE;
  if (!Greater && LP != CmpInstruction::ICMP_ULT &&
      LP != CmpInstruction::ICMP_ULE)
    return 0;
  const bool Signed =
      Greater
          ? (HP == CmpInstruction::ICMP_SGT || HP == CmpInstruction::ICMP_SGE)
          : (HP == CmpInstruction::ICMP_SLT || HP == CmpInstruction::ICMP_SLE);
  const bool Unsigned =
      Greater
          ? (HP == CmpInstruction::ICMP_UGT || HP == CmpInstruction::ICMP_UGE)
          : (HP == CmpInstruction::ICMP_ULT || HP == CmpInstruction::ICMP_ULE);
  if (!Signed && !Unsigned)
    return 0;
  // A comparison already materialized for another use can describe older
  // local values. Re-reading its operands would lose that boolean snapshot.
  if (Eq->hasLoweredReg() || Low->hasLoweredReg() || High->hasLoweredReg())
    return 0;
  const auto *BB = CurrentMIRBB;
  const auto End = CurrentMIRPosition;
  if (!BB || !End)
    return 0;
  // Shared expression trees may have another owner. Bound this walk too:
  // deeply nested expressions must not make candidate matching quadratic.
  const MInstruction *Owner = &Inst;
  unsigned ParentBudget = 32;
  while (!Owner->isStatement() && ParentBudget) {
    Owner = Owner->getParentInst();
    --ParentBudget;
  }
  if (!Owner->isStatement() || Owner->getParentBB() != BB)
    return 0;
  // Resolve snapshots at their own definition point, not at the latest local
  // write. Stop conservatively after 128 visited statements per operand.
  auto Origin = [&](const MInstruction *Value) {
    auto Pos = End;
    unsigned Budget = 128;
    while (const auto *Read = dyn_cast<DreadInstruction>(Value)) {
      if (!Read->getType()->isI64())
        return std::make_pair(static_cast<const MInstruction *>(nullptr), ~0u);
      const uint32_t Var = Read->getVarIdx();
      bool Found = false;
      while (Pos != BB->begin()) {
        if (!Budget)
          return std::make_pair(static_cast<const MInstruction *>(nullptr),
                                ~0u);
        --Budget;
        const auto *Assign = dyn_cast<DassignInstruction>(*--Pos);
        if (Assign && Assign->getVarIdx() == Var) {
          Value = Assign->getOperand<0>();
          if (!isa<DreadInstruction>(Value))
            return std::make_pair(static_cast<const MInstruction *>(Assign),
                                  0u);
          Found = true;
          break;
        }
      }
      if (!Found)
        return std::make_pair(static_cast<const MInstruction *>(nullptr), Var);
    }
    return std::make_pair(static_cast<const MInstruction *>(nullptr), ~0u);
  };
  auto SameLocal = [&](const MInstruction *A, const MInstruction *B) {
    auto OA = Origin(A), OB = Origin(B);
    return OA.second != ~0u && OA == OB;
  };
  const auto *HA = High->getOperand<0>();
  const auto *HB = High->getOperand<1>();
  if (!((SameLocal(HA, Eq->getOperand<0>()) &&
         SameLocal(HB, Eq->getOperand<1>())) ||
        (SameLocal(HA, Eq->getOperand<1>()) &&
         SameLocal(HB, Eq->getOperand<0>()))))
    return 0;
  const auto *LA = Low->getOperand<0>();
  const auto *LB = Low->getOperand<1>();
  if (!isa<DreadInstruction>(LA) || !isa<DreadInstruction>(LB) ||
      !LA->getType()->isI64() || !LB->getType()->isI64())
    return 0;
  // DREAD's cache maps to the stable virtual register for its variable, not a
  // captured runtime value. Resolve local aliases at the current MIR position.
  CgRegister A = lowerExpr(*LA), B = lowerExpr(*LB);
  CgRegister C = lowerExpr(*HA), D = lowerExpr(*HB);
  if (Greater != Inclusive) {
    std::swap(A, B);
    std::swap(C, D);
  }
  // Materialize/copy every operand before CMP so CF is consumed directly.
  CgRegister Scratch = fastEmitCopy(&X86::GR64RegClass, C);
  fastEmitNoDefInst_rr(X86::CMP64rr, A, B);
  (void)fastEmitInst_rr(X86::SBB64rr, &X86::GR64RegClass, Scratch, D);
  CgRegister Result =
      fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass,
                     Signed ? (Inclusive ? X86::COND_GE : X86::COND_L)
                            : (Inclusive ? X86::COND_AE : X86::COND_B));
  return fastEmitInst_r(X86::MOVZX32rr8, &X86::GR32RegClass, Result);
}

CgRegister X86CgLowering::lowerSelectExpr(const SelectInstruction &Inst) {
  if (CgRegister Result = tryLowerWideCompare(Inst))
    return Result;
  const MType &Type = *Inst.getType();
  const MInstruction *Cond = Inst.getOperand<0>();
  const MInstruction *LHS = Inst.getOperand<1>();
  const MInstruction *RHS = Inst.getOperand<2>();
  CgRegister LHSReg = lowerExpr(*LHS);
  CgRegister RHSReg = lowerExpr(*RHS);

  X86::CondCode CC = X86::COND_NE;

  if (const auto *CI = dyn_cast<CmpInstruction>(Cond); CI) {
    CmpInstruction::Predicate Predicate = CI->getPredicate();

    // FCMP_OEQ and FCMP_UNE cannot be checked with a single instruction.
    static const uint16_t SETFOpcTable[2][3] = {
        {X86::COND_NP, X86::COND_E, X86::TEST8rr},
        {X86::COND_P, X86::COND_NE, X86::OR8rr},
    };
    const uint16_t *SETFOpc = nullptr;
    switch (Predicate) {
    default:
      break;
    case CmpInstruction::FCMP_OEQ:
      SETFOpc = SETFOpcTable[0];
      Predicate = CmpInstruction::ICMP_NE;
      break;
    case CmpInstruction::FCMP_UNE:
      SETFOpc = SETFOpcTable[1];
      Predicate = CmpInstruction::ICMP_NE;
      break;
    }

    bool NeedSwap;
    std::tie(CC, NeedSwap) = getX86ConditionCode(Predicate);
    ZEN_ASSERT(CC <= X86::LAST_VALID_COND && "Unexpected condition code.");

    const MInstruction *CmpLHS = CI->getOperand<0>();
    const MInstruction *CmpRHS = CI->getOperand<1>();
    if (NeedSwap) {
      std::swap(CmpLHS, CmpRHS);
    }
    MVT CmpVT = getMVT(*CmpLHS->getType());
    lowerFastCompareExpr(CmpLHS, CmpRHS, CmpVT);

    if (SETFOpc) { // FCMP_OEQ or FCMP_UNE
      CgRegister FlagReg1 =
          fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass, SETFOpc[0]);
      CgRegister FlagReg2 =
          fastEmitInst_i(X86::SETCCr, &X86::GR8RegClass, SETFOpc[1]);
      const llvm::MCInstrDesc &II = TII.get(SETFOpc[2]);
      if (II.getNumDefs()) {
        fastEmitInst_rr(SETFOpc[2], &X86::GR8RegClass, FlagReg2, FlagReg1);
      } else {
        fastEmitNoDefInst_rr(SETFOpc[2], FlagReg2, FlagReg1);
      }
    }
  } else {
    CgRegister CondReg = lowerExpr(*Cond);
    unsigned TESTOpc = Cond->getType()->isI8() ? X86::TEST8rr : X86::TEST32rr;
    fastEmitNoDefInst_rr(TESTOpc, CondReg, CondReg);
  }

  const TargetRegisterClass *RC = TLI.getRegClassFor(getMVT(Type));

  if (Type.isInteger()) {
    ZEN_ASSERT(Subtarget->canUseCMOV());
    unsigned Opc = X86::getCMovOpcode(TRI->getRegSizeInBits(*RC) / 8);
    return fastEmitInst_rri(Opc, RC, RHSReg, LHSReg, CC);
  } else {
    // Assign LHS as default value to Result
    CgRegister ResultReg = fastEmitCopy(RC, LHSReg);

    CgBasicBlock *SinkMBB = MF->createCgBasicBlock();

    // Jump to SinkMBB if the condition is not zero
    fastEmitCondBranch(SinkMBB, CC);

    /* ********** [End] Condition BasicBlock ********** */

    /* ********** [Begin] False BasicBlock ********** */

    // Overwrite Result with RHS in FalseMBB
    startNewBlockAfterBranch();
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), RHSReg,
                            ResultReg);
    CurBB->addSuccessorWithoutProb(SinkMBB); // fallthrough

    /* ********** [End] False BasicBlock ********** */

    /* ********** [Begin] Finally BasicBlock ********** */

    setInsertBlock(SinkMBB);

    return ResultReg;
  }
}

// ==================== Memory Instructions ====================

static inline unsigned getMovMemToRegOpcode(MType::Kind SrcTypeKind,
                                            MType::Kind DestTypeKind,
                                            bool Sext) {
  // [Src(i8/i16/i32)][Dest(i32/i64)][Sext]
  static unsigned PartialOpcodes[3][2][2] = {
      {
          {X86::MOVZX32rm8, X86::MOVSX32rm8},
          {X86::MOVZX64rm8, X86::MOVSX64rm8},
      },
      {
          {X86::MOVZX32rm16, X86::MOVSX32rm16},
          {X86::MOVZX64rm16, X86::MOVSX64rm16},
      },
      {
          {X86::MOV32rm, X86::MOV32rm},
          {X86::MOV32rm, X86::MOVSX64rm32},
      },
  };

  switch (SrcTypeKind) {
  case MType::I8:
  case MType::I16:
  case MType::I32:
    return PartialOpcodes[SrcTypeKind - MType::I8][DestTypeKind - MType::I32]
                         [Sext];
  case MType::I64:
  case MType::POINTER_TYPE:
    return X86::MOV64rm;
  case MType::F32:
    return X86::MOVSSrm;
  case MType::F64:
    return X86::MOVSDrm;
  default:
    ZEN_ASSERT_TODO();
  }
}

static inline unsigned getMovMemToRegOpcode(MType::Kind TypeKind) {
  return getMovMemToRegOpcode(TypeKind, TypeKind, false);
}

static inline unsigned getMovRegToMemOpcode(MType::Kind TypeKind) {
  switch (TypeKind) {
  case MType::I8:
    return X86::MOV8mr;
  case MType::I16:
    return X86::MOV16mr;
  case MType::I32:
    return X86::MOV32mr;
  case MType::I64:
  case MType::POINTER_TYPE:
    return X86::MOV64mr;
  case MType::F32:
    return X86::MOVSSmr;
  case MType::F64:
    return X86::MOVSDmr;
  default:
    ZEN_ASSERT_TODO();
  }
}

// Fold a constant index operand into the x86 [Base + disp32] displacement (cf.
// LLVM X86ISelDAGToDAG::selectAddr and Cranelift x64 Amode displacement
// folding). I32 indices zero-extend to match sub_32bit; I64 indices
// sign-extend. Non-constant Add(dyn, imm) is never folded here so Wasm wrap32
// semantics stay intact.
static bool tryFoldConstIndexIntoDisp(const MInstruction *IndexExpr,
                                      uint32_t &Scale, int32_t &Displacement) {
  const auto *ConstInst = dyn_cast<ConstantInstruction>(IndexExpr);
  if (!ConstInst) {
    return false;
  }
  const auto *IntConst = dyn_cast<MConstantInt>(&ConstInst->getConstant());
  if (!IntConst) {
    return false;
  }
  const MType *IdxTy = IndexExpr->getType();
  __int128 IdxVal = 0;
  if (IdxTy->isI32()) {
    IdxVal = static_cast<__int128>(IntConst->getValue().getZExtValue());
  } else if (IdxTy->isI64()) {
    IdxVal = static_cast<__int128>(IntConst->getValue().getSExtValue());
  } else {
    return false;
  }
  const __int128 EffectiveDisp = static_cast<__int128>(Displacement) +
                                 IdxVal * static_cast<__int128>(Scale);
  if (EffectiveDisp < static_cast<__int128>(INT32_MIN) ||
      EffectiveDisp > static_cast<__int128>(INT32_MAX)) {
    return false;
  }
  Scale = 1;
  Displacement = static_cast<int32_t>(EffectiveDisp);
  return true;
}

CgRegister X86CgLowering::lowerLoadExpr(const LoadInstruction &Inst) {
  // Index = add(i32_dyn, imm) is lowered as wrap-safe LEA64_32r, then used
  // here. Do not fold that imm into Displacement: x86-64 EA is 64-bit
  // zext(index)+disp, which is not wasm wrap32(index)+offset.
  unsigned Opcode =
      getMovMemToRegOpcode(Inst.getSrcType()->getKind(),
                           Inst.getDestType()->getKind(), Inst.getSext());

  llvm::MVT VT = getMVT(*Inst.getType());
  CgRegister ResultReg = createReg(TLI.getRegClassFor(VT));
  CgRegister BaseReg = lowerExpr(*Inst.getBase());
  uint32_t Scale = Inst.getScale();
  const MInstruction *IndexExpr = Inst.getIndex();
  CgRegister IndexReg = X86::NoRegister;
  int32_t Displacement = Inst.getOffset();
  if (IndexExpr && !tryFoldConstIndexIntoDisp(IndexExpr, Scale, Displacement)) {
    IndexReg = lowerExpr(*IndexExpr);
    if (IndexExpr->getType()->isI32()) {
      // Try enabling the zero-extends below if a memory access error occurs

      // IndexReg = fastEmitInst_r(X86::MOV32rr, &X86::GR32RegClass, IndexReg);
      IndexReg = fastEmitInst_subregtoreg(&X86::GR64RegClass, IndexReg,
                                          X86::sub_32bit);
    }
  }

  SmallVector<CgOperand, 6> LoadOperands{
      CgOperand::createRegOperand(ResultReg, true),
      CgOperand::createRegOperand(BaseReg, false),
      CgOperand::createImmOperand(Scale),
      CgOperand::createRegOperand(IndexReg, false),
      CgOperand::createImmOperand(Displacement),
      CgOperand::createRegOperand(X86::NoRegister, false), // Segment Register
  };

  MF->createCgInstruction(*CurBB, TII.get(Opcode), LoadOperands);
  return ResultReg;
}

void X86CgLowering::lowerStoreStmt(const StoreInstruction &Instr) {
  const MInstruction *Value = Instr.getValue();
  const MInstruction *Base = Instr.getBase();

  unsigned Opcode = getMovRegToMemOpcode(Value->getType()->getKind());

  CgRegister ValueReg = lowerExpr(*Value);
  CgRegister BaseReg = lowerExpr(*Base);
  uint32_t Scale = Instr.getScale();
  const MInstruction *IndexExpr = Instr.getIndex();
  CgRegister IndexReg = X86::NoRegister;
  int32_t Displacement = Instr.getOffset();
  if (IndexExpr && !tryFoldConstIndexIntoDisp(IndexExpr, Scale, Displacement)) {
    IndexReg = lowerExpr(*IndexExpr);
    if (IndexExpr->getType()->isI32()) {
      // Try enabling the zero-extends below if a memory access error occurs

      // IndexReg = fastEmitInst_r(X86::MOV32rr, &X86::GR32RegClass, IndexReg);
      IndexReg = fastEmitInst_subregtoreg(&X86::GR64RegClass, IndexReg,
                                          X86::sub_32bit);
    }
  }

  SmallVector<CgOperand, 6> StoreOperands = {
      CgOperand::createRegOperand(BaseReg, false),
      CgOperand::createImmOperand(Scale),
      CgOperand::createRegOperand(IndexReg, false),
      CgOperand::createImmOperand(Displacement),
      CgOperand::createRegOperand(X86::NoRegister, false), // Segment Register
      CgOperand::createRegOperand(ValueReg, false),
  };

  MF->createCgInstruction(*CurBB, TII.get(Opcode), StoreOperands);
}

// ==================== Control Statements ====================

void X86CgLowering::fastEmitBranch(CgBasicBlock *TargetBB) {
  constexpr unsigned MachineInstOpcode = X86::JMP_1;
  SmallVector<CgOperand, 1> Operands{
      CgOperand::createMBB(TargetBB),
  };
  MF->createCgInstruction(*CurBB, TII.get(MachineInstOpcode), Operands);
  CurBB->addSuccessorWithoutProb(TargetBB);
}

void X86CgLowering::fastEmitCondBranch(CgBasicBlock *TargetBB, unsigned CC) {
  constexpr unsigned MachineInstOpcode = X86::JCC_1;
  SmallVector<CgOperand, 2> Operands{
      CgOperand::createMBB(TargetBB),
      CgOperand::createImmOperand(CC),
  };
  MF->createCgInstruction(*CurBB, TII.get(MachineInstOpcode), Operands);
  CurBB->addSuccessorWithoutProb(TargetBB);
}

void X86CgLowering::lowerBrStmt(const BrInstruction &Inst) {
  MBasicBlock *TargetBB = Inst.getTargetBlock();
  CgBasicBlock *TargetMBB = getOrCreateCgBB(TargetBB);
  fastEmitBranch(TargetMBB);
}

static bool isShortDiamondTrueFallthrough(const BrIfInstruction &Inst) {
  if (!Inst.hasFalseBlock()) {
    return false;
  }

  const auto *CurrentBB = Inst.getBasicBlock();
  const auto *TrueBB = Inst.getTrueBlock();
  const auto *FalseBB = Inst.getFalseBlock();
  if (CurrentBB->getIdx() + 1 != TrueBB->getIdx() ||
      TrueBB->getIdx() + 1 != FalseBB->getIdx()) {
    return false;
  }

  auto PredRange = TrueBB->predecessors();
  auto PredIt = PredRange.begin();
  if (PredIt == PredRange.end() || *PredIt != CurrentBB) {
    return false;
  }
  ++PredIt;
  if (PredIt != PredRange.end() || TrueBB->empty()) {
    return false;
  }

  const auto *Terminator = *std::prev(TrueBB->end());
  const auto *BrInst = dyn_cast<BrInstruction>(Terminator);
  return BrInst != nullptr && BrInst->getTargetBlock() == FalseBB;
}

static unsigned invertX86CC(unsigned CC) {
  ZEN_ASSERT(CC <= X86::LAST_VALID_COND);
  return CC ^ 1u;
}

// Speculate only short, non-trapping integer expressions. In particular, do
// not hoist loads, checked operations, gas accounting or calls out of an arm.
static bool isCheapBitExpr(const MInstruction *I, unsigned Depth) {
  if (!I->getType()->isI32() || I->hasLoweredReg())
    return false;
  switch (I->getOpcode()) {
  case OP_const:
  case OP_dread:
    return true;
  case OP_shl:
  case OP_sshr:
  case OP_ushr:
  case OP_and:
  case OP_or:
  case OP_xor:
    return Depth && isa<ConstantInstruction>(I->getOperand<1>()) &&
           isCheapBitExpr(I->getOperand<0>(), Depth - 1);
  default:
    return false;
  }
}

// For a masked bit test with two small assignments to the same local, emit
// both results using the incoming variable registers, then one CMOV and COPY.
// Keep the original MIR and its predecessor lists intact.
bool X86CgLowering::tryLowerBitSelect(const BrIfInstruction &Inst) {
  const auto *Cond = Inst.getOperand<0>();
  if (!Inst.hasFalseBlock() || Cond->getOpcode() != OP_and ||
      !isCheapBitExpr(Cond, 1) || CurrentMIRPosition + 1 != CurrentMIRBB->end())
    return false;
  const auto *T = Inst.getTrueBlock();
  const auto *F = Inst.getFalseBlock();
  const unsigned N = CurrentMIRBB->getIdx();
  if (T->getIdx() != N + 1 || F->getIdx() != N + 2 || BBMap[N + 1] ||
      BBMap[N + 2])
    return false;
  auto MatchArm = [&](const MBasicBlock *BB) -> const DassignInstruction * {
    auto Preds = BB->predecessors();
    if (BB->getNumStatements() != 2 || !llvm::hasSingleElement(Preds) ||
        *Preds.begin() != CurrentMIRBB)
      return nullptr;
    return dyn_cast<DassignInstruction>(*BB->begin());
  };
  const auto *A = MatchArm(T);
  const auto *B = MatchArm(F);
  if (!A || !B || A->getVarIdx() != B->getVarIdx() ||
      !isCheapBitExpr(A->getOperand<0>(), 2) ||
      !isCheapBitExpr(B->getOperand<0>(), 2))
    return false;
  const auto *TB = dyn_cast<BrInstruction>(*std::prev(T->end()));
  const auto *FB = dyn_cast<BrInstruction>(*std::prev(F->end()));
  if (!TB || !FB || TB->getTargetBlock() != FB->getTargetBlock())
    return false;
  const auto *Join = TB->getTargetBlock();
  if (Join->getIdx() != N + 3 || !Join->phis().empty())
    return false;

  auto TrueReg = lowerExpr(*A->getOperand<0>());
  auto FalseReg = lowerExpr(*B->getOperand<0>());
  auto Test = lowerExpr(*Cond);
  fastEmitNoDefInst_rr(X86::TEST32rr, Test, Test);
  const auto *RC = &X86::GR32RegClass;
  auto Result = fastEmitInst_rri(X86::getCMovOpcode(4), RC, FalseReg, TrueReg,
                                 X86::COND_NE);
  auto Dest = getOrCreateVarReg(A->getVarIdx(), RC);
  MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), Result, Dest);
  CurBB->addSuccessorWithoutProb(getOrCreateCgBB(Join));
  FoldedBlocksRemaining = 2;
  return true;
}

void X86CgLowering::lowerBrIfStmt(const BrIfInstruction &Inst) {
  if (EnableBitSelect && tryLowerBitSelect(Inst))
    return;

  const MInstruction *Operand = Inst.getOperand<0>();
  X86::CondCode TakenCC = X86::COND_NE;
  bool UsedCmpFlags = false;

  // Fold cmp + br_if to cmp + jcc when the compare result has not already
  // been materialized (expression-cache miss). Skip FCMP_OEQ/UNE: those
  // need two flag tests and stay on the setcc path.
  if (const auto *CI = dyn_cast<CmpInstruction>(Operand);
      CI && !CI->hasLoweredReg()) {
    const auto [CC, NeedSwap] = getX86ConditionCode(CI->getPredicate());
    if (CC <= X86::LAST_VALID_COND) {
      const MInstruction *CmpLHS = CI->getOperand<0>();
      const MInstruction *CmpRHS = CI->getOperand<1>();
      if (NeedSwap) {
        std::swap(CmpLHS, CmpRHS);
      }
      lowerFastCompareExpr(CmpLHS, CmpRHS, getMVT(*CmpLHS->getType()));
      TakenCC = CC;
      UsedCmpFlags = true;
    }
  }

  if (!UsedCmpFlags) {
    CgRegister OperandReg = lowerExpr(*Operand);

    // Perform test instruction to determine whether the operand is zero.
    unsigned TESTOpc;
    if (Operand->getType()->isI8()) {
      TESTOpc = X86::TEST8rr;
    } else if (Operand->getType()->isI16()) {
      TESTOpc = X86::TEST16rr;
    } else if (Operand->getType()->isI64() || Operand->getType()->isPointer()) {
      TESTOpc = X86::TEST64rr;
    } else {
      TESTOpc = X86::TEST32rr;
    }
    fastEmitNoDefInst_rr(TESTOpc, OperandReg, OperandReg);
    TakenCC = X86::COND_NE;
  }

  CgBasicBlock *TrueMBB = getOrCreateCgBB(Inst.getTrueBlock());
  if (Inst.hasFalseBlock()) {
    CgBasicBlock *FalseMBB = getOrCreateCgBB(Inst.getFalseBlock());
    if (isShortDiamondTrueFallthrough(Inst)) {
      // Prefer falling through to the next laid-out block and branch away on
      // the false case when the MIR already forms a short diamond that rejoins
      // immediately after the true block.
      fastEmitCondBranch(FalseMBB, invertX86CC(TakenCC));
      CurBB->addSuccessorWithoutProb(TrueMBB);
      return;
    }

    // Jump to the true basic block if the predicate holds.
    fastEmitCondBranch(TrueMBB, TakenCC);
    // Jump to the false basic block otherwise.
    fastEmitBranch(FalseMBB);
  } else {
    // Jump to the true basic block if the predicate holds.
    fastEmitCondBranch(TrueMBB, TakenCC);
    startNewBlockAfterBranch();
  }
}

CgRegister X86CgLowering::tryLowerAddSubImmAsLEA(const MInstruction &Inst) {
  const Opcode Opc = Inst.getOpcode();
  if (Opc != OP_add && Opc != OP_sub) {
    return 0;
  }
  const MType *Ty = Inst.getType();
  // i32 only: LEA does not write CF. EVM 256-bit add uses i64 ADD then ADC
  // (`handleAddU64Const` / limb 0 of `BO_ADD`); LEA64r would drop that carry.
  if (!Ty || !Ty->isI32()) {
    return 0;
  }

  auto matchScaledShift = [](const MInstruction *Expr, const MInstruction *&Idx,
                             uint32_t &Scale) -> bool {
    if (!Expr || Expr->hasLoweredReg() || Expr->getOpcode() != OP_shl ||
        !Expr->getType()->isI32()) {
      return false;
    }
    const auto *CI = dyn_cast<ConstantInstruction>(Expr->getOperand<1>());
    const auto *IntC =
        CI ? dyn_cast<MConstantInt>(&CI->getConstant()) : nullptr;
    if (!IntC) {
      return false;
    }
    const uint64_t ShAmt = IntC->getValue().getZExtValue() & 31u;
    if (ShAmt < 1u || ShAmt > 3u) {
      return false;
    }
    Idx = Expr->getOperand<0>();
    Scale = 1u << ShAmt;
    return true;
  };

  auto emitLEA32 = [&](CgRegister Base32, CgRegister Index32, uint32_t Scale,
                       int64_t Disp) -> CgRegister {
    // Zero-extend i32 inputs into GR64 so LEA64_32r computes
    // trunc32(zext32(base) + zext32(index)*scale + disp) == wrap32(...).
    CgRegister Base64 = Base32.isValid()
                            ? fastEmitInst_subregtoreg(&X86::GR64RegClass,
                                                       Base32, X86::sub_32bit)
                            : CgRegister(X86::NoRegister);
    CgRegister Index64 = Index32.isValid()
                             ? fastEmitInst_subregtoreg(&X86::GR64_NOSPRegClass,
                                                        Index32, X86::sub_32bit)
                             : CgRegister(X86::NoRegister);
    CgRegister ResultReg = createReg(TLI.getRegClassFor(getMVT(*Ty)));
    SmallVector<CgOperand, 6> LEAOperands{
        CgOperand::createRegOperand(ResultReg, true),
        CgOperand::createRegOperand(Base64, false),
        CgOperand::createImmOperand(Scale),
        CgOperand::createRegOperand(Index64, false),
        CgOperand::createImmOperand(Disp),
        CgOperand::createRegOperand(X86::NoRegister, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(X86::LEA64_32r), LEAOperands);
    return ResultReg;
  };

  const MInstruction *LHS = Inst.getOperand<0>();
  const MInstruction *RHS = Inst.getOperand<1>();
  const MInstruction *Dyn = LHS;
  const auto *CI = dyn_cast<ConstantInstruction>(RHS);
  const MConstantInt *IntC =
      CI ? dyn_cast<MConstantInt>(&CI->getConstant()) : nullptr;
  if (!IntC && Opc == OP_add) {
    CI = dyn_cast<ConstantInstruction>(LHS);
    IntC = CI ? dyn_cast<MConstantInt>(&CI->getConstant()) : nullptr;
    if (IntC) {
      Dyn = RHS;
    }
  }

  if (IntC) {
    llvm::APInt DispAP = IntC->getValue();
    if (Opc == OP_sub) {
      DispAP = -DispAP;
    }
    if (!DispAP.isSignedIntN(32) || DispAP.isZero()) {
      return 0;
    }
    const int64_t Imm = DispAP.getSExtValue();

    // Keep 2-component LEA forms ([base + disp] and [0 + idx*scale + disp]);
    // avoid 3-component [base + idx*scale + disp] which is a 3-cycle Port-1
    // slow LEA on Intel Haswell/Skylake and contends with scalar FP adds.
    const MInstruction *Idx = nullptr;
    uint32_t Scale = 1;
    if (matchScaledShift(Dyn, Idx, Scale)) {
      CgRegister Idx32 = lowerExpr(*Idx);
      return emitLEA32(X86::NoRegister, Idx32, Scale, Imm);
    }

    CgRegister SrcReg = lowerExpr(*Dyn);
    return emitLEA32(SrcReg, X86::NoRegister, 1, Imm);
  }

  if (Opc != OP_add) {
    return 0;
  }

  // Scaled i32 add: base + (idx << 1|2|3) -> LEA64_32r [base + idx*scale].
  const MInstruction *Idx = nullptr;
  uint32_t Scale = 1;
  if (matchScaledShift(RHS, Idx, Scale)) {
    CgRegister Base32 = lowerExpr(*LHS);
    CgRegister Idx32 = lowerExpr(*Idx);
    return emitLEA32(Base32, Idx32, Scale, 0);
  }
  if (matchScaledShift(LHS, Idx, Scale)) {
    CgRegister Idx32 = lowerExpr(*Idx);
    CgRegister Base32 = lowerExpr(*RHS);
    return emitLEA32(Base32, Idx32, Scale, 0);
  }

  // Keep self-assign `x = x + y` on compact 2-address ADD32rr (4 ALU ports).
  // Lower non-self-assign i32 `a + b` as three-address LEA64_32r to avoid
  // inserting a MOV before ADD when both operands remain live (e.g. row+col).
  if (CurrentMIRPosition) {
    if (const auto *DA = dyn_cast<DassignInstruction>(*CurrentMIRPosition);
        DA && DA->getOperand<0>() == &Inst) {
      const uint32_t TargetVar = DA->getVarIdx();
      auto readsTarget = [&](const MInstruction *Op) {
        const auto *Dr = dyn_cast<DreadInstruction>(Op);
        return Dr && Dr->getVarIdx() == TargetVar;
      };
      if (readsTarget(LHS) || readsTarget(RHS)) {
        return 0;
      }
    }
  }

  CgRegister Base32 = lowerExpr(*LHS);
  CgRegister Idx32 = lowerExpr(*RHS);
  return emitLEA32(Base32, Idx32, 1, 0);
}

static unsigned getADDriOpcode(bool IsLP64, int64_t Imm) {
  if (IsLP64) {
    if (isInt<8>(Imm))
      return X86::ADD64ri8;
    return X86::ADD64ri32;
  } else {
    if (isInt<8>(Imm))
      return X86::ADD32ri8;
    return X86::ADD32ri;
  }
}

// Recognize small state machines without scanning the CFG. At least two
// case blocks must start by assigning different constants to the selector.
// This is only a dispatch cost heuristic. No value is assumed at runtime.
static bool hasLocalSwitchTransitions(const SwitchInstruction &Inst) {
  const auto *Selector = dyn_cast<DreadInstruction>(Inst.getOperand<0>());
  if (!Selector)
    return false;

  const MConstantInt *First = nullptr;
  for (uint32_t I = 0; I < Inst.getNumCases(); ++I) {
    const MBasicBlock *Target = Inst.getCaseBlock(I);
    if (Target == Inst.getDefaultBlock() || Target->empty())
      continue;
    const auto *Write = dyn_cast<DassignInstruction>(*Target->begin());
    if (!Write || Write->getVarIdx() != Selector->getVarIdx())
      continue;
    const auto *Value = dyn_cast<ConstantInstruction>(Write->getOperand<0>());
    if (!Value)
      continue;
    const auto *Int = dyn_cast<MConstantInt>(&Value->getConstant());
    if (!Int)
      continue;
    if (First && First->getValue() != Int->getValue())
      return true;
    First = Int;
  }
  return false;
}

void X86CgLowering::lowerSwitchStmt(const SwitchInstruction &Inst) {
  uint32_t NumCases = Inst.getNumCases();
  const MBasicBlock *DefaultBB = Inst.getDefaultBlock();
  CgBasicBlock *DefaultMBB = getOrCreateCgBB(DefaultBB);

  bool AllTargetsSame = true;
  for (uint32_t I = 0; I < NumCases; I++) {
    if (Inst.getCaseBlock(I) != DefaultBB) {
      AllTargetsSame = false;
      break;
    }
  }
  if (AllTargetsSame) {
    fastEmitBranch(DefaultMBB);
    return;
  }

  ZEN_ASSERT(NumCases > 0 && "NumCases should be greater than 0");

  const bool Dense = Inst.hasDenseCaseValues();
  CompileVector<int64_t> CaseImmList(MF->getContext().MemPool);
  if (!Dense) {
    CaseImmList.reserve(NumCases);
    for (uint32_t I = 0; I < NumCases; ++I) {
      const auto &Value = Inst.getCaseValue(I)->getConstant();
      CaseImmList.push_back(
          llvm::cast<MConstantInt>(Value).getValue().getSExtValue());
    }
  }
  CompileVector<CgBasicBlock *> CaseMBBList(MF->getContext().MemPool);
  CaseMBBList.reserve(NumCases);
  for (uint32_t I = 0; I < NumCases; ++I)
    CaseMBBList.push_back(getOrCreateCgBB(Inst.getCaseBlock(I)));

  const MInstruction *Operand = Inst.getOperand<0>();
  MVT VT = getMVT(*Operand->getType());
  CgRegister OperandReg = lowerExpr(*Operand);

  // Prefer a short chain for aliased small tables. For up to eight
  // entries, require visible state transitions to avoid lengthening
  // dispatch for invariant and computed selectors.
  const bool ShortDispatch = Dense && NumCases > 3 && NumCases <= 8 &&
                             llvm::is_contained(CaseMBBList, DefaultMBB) &&
                             (NumCases <= 5 || hasLocalSwitchTransitions(Inst));
  if (Dense ? NumCases > 3 && !ShortDispatch
            : isJumpTableSuitable(CaseImmList)) {
    const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
    CgRegister CaseReg = OperandReg;
    const int64_t FirstCase = Dense ? 0 : CaseImmList.front();
    if (FirstCase != 0) {
      unsigned ADDriOpc = getADDriOpcode(VT == MVT::i64, -FirstCase);
      CaseReg = fastEmitInst_ri(ADDriOpc, RC, CaseReg, -FirstCase);
    }
    ZEN_ASSERT(NumCases >= 1);
    fastEmitNoDefInst_ri(X86::CMP32ri, CaseReg, NumCases - 1);
    fastEmitCondBranch(DefaultMBB, X86::CondCode::COND_A);

    startNewBlockAfterBranch();

    CgRegister LEAResultReg = createReg(&X86::GR64RegClass);
    uint32_t JTI = MF->createJumpTableIndex(CaseMBBList);
    SmallVector<CgOperand, 6> LEAOperands{
        CgOperand::createRegOperand(LEAResultReg, true),
        CgOperand::createRegOperand(X86::RIP, false),        // Base Register
        CgOperand::createImmOperand(0),                      // Scale
        CgOperand::createRegOperand(X86::NoRegister, false), // Index Register
        CgOperand::createJTI(JTI), // Offset(Jump Table Index)
        CgOperand::createRegOperand(X86::NoRegister, false), // Segment Register
    };
    MF->createCgInstruction(*CurBB, TII.get(X86::LEA64r), LEAOperands);

    CgRegister IndexReg = CaseReg;
    if (VT == MVT::i32) {
      IndexReg = fastEmitInst_subregtoreg(&X86::GR64RegClass, IndexReg,
                                          X86::sub_32bit);
    }
    CgRegister LoadResultReg = createReg(&X86::GR64RegClass);
    SmallVector<CgOperand, 6> LoadOperands{
        CgOperand::createRegOperand(LoadResultReg, true),
        CgOperand::createRegOperand(LEAResultReg, false),    // Base Register
        CgOperand::createImmOperand(4),                      // Scale: Rel32
        CgOperand::createRegOperand(IndexReg, false),        // Index Register
        CgOperand::createImmOperand(0),                      // Offset
        CgOperand::createRegOperand(X86::NoRegister, false), // Segment Register
    };
    MF->createCgInstruction(*CurBB, TII.get(X86::MOVSX64rm32), LoadOperands);

    CgRegister JumpTargetReg = fastEmitInst_rr(X86::ADD64rr, &X86::GR64RegClass,
                                               LoadResultReg, LEAResultReg);

    SmallVector<CgOperand, 2> JumpOperands{
        CgOperand::createRegOperand(JumpTargetReg, false),
    };
    MF->createCgInstruction(*CurBB, TII.get(X86::JMP64r), JumpOperands);
    if (Dense) {
      llvm::SmallPtrSet<CgBasicBlock *, 8> Linked;
      for (CgBasicBlock *CaseMBB : CaseMBBList) {
        if (Linked.insert(CaseMBB).second)
          CurBB->addSuccessorWithoutProb(CaseMBB);
      }
    } else {
      for (CgBasicBlock *CaseMBB : CaseMBBList)
        CurBB->addSuccessorWithoutProb(CaseMBB);
    }
    return;
  }

#ifdef ZEN_ENABLE_EVM
  // When NumCases is large, use binary search
  static constexpr uint32_t MinBinarySearchCases = 8;
  if (!Dense && NumCases > MinBinarySearchCases) {
    // Sort the case list by case value
    for (uint32_t I = 0; I < NumCases - 1; I++) {
      for (uint32_t J = 0; J < NumCases - I - 1; J++) {
        if (CaseImmList[J] > CaseImmList[J + 1]) {
          std::swap(CaseImmList[J], CaseImmList[J + 1]);
          std::swap(CaseMBBList[J], CaseMBBList[J + 1]);
        }
      }
    }

    // Binary search context for iteration
    struct BinarySearchContext {
      CgBasicBlock *BB;
      uint32_t StartIdx;
      uint32_t EndIdx;
    };
    CompileVector<BinarySearchContext> SearchBlocks(MF->getContext().MemPool);

    // Initial search context
    SearchBlocks.push_back({nullptr, 0, NumCases - 1});

    // Binary search
    while (!SearchBlocks.empty()) {
      BinarySearchContext Context = SearchBlocks.back();
      SearchBlocks.pop_back();
      CgBasicBlock *CurrentBB = Context.BB;
      uint32_t StartIdx = Context.StartIdx;
      uint32_t EndIdx = Context.EndIdx;
      if (CurrentBB) {
        setInsertBlock(CurrentBB);
      }

      if (StartIdx == EndIdx) {
        // Only one case
        fastEmitNoDefInst_ri(X86::CMP32ri, OperandReg, CaseImmList[StartIdx]);
        fastEmitCondBranch(CaseMBBList[StartIdx], X86::CondCode::COND_E);
        fastEmitBranch(DefaultMBB);
      } else if (EndIdx - StartIdx == 1) {
        // Two cases
        fastEmitNoDefInst_ri(X86::CMP32ri, OperandReg, CaseImmList[StartIdx]);
        fastEmitCondBranch(CaseMBBList[StartIdx], X86::CondCode::COND_E);

        startNewBlockAfterBranch();
        fastEmitNoDefInst_ri(X86::CMP32ri, OperandReg, CaseImmList[EndIdx]);
        fastEmitCondBranch(CaseMBBList[EndIdx], X86::CondCode::COND_E);
        fastEmitBranch(DefaultMBB);
      } else {
        // Divide if more than 2 cases left
        uint32_t MidIdx = StartIdx + (EndIdx - StartIdx) / 2;
        int64_t MidValue = CaseImmList[MidIdx];

        // Compare with the middile value
        fastEmitNoDefInst_ri(X86::CMP32ri, OperandReg, MidValue);
        fastEmitCondBranch(CaseMBBList[MidIdx], X86::CondCode::COND_E);

        startNewBlockAfterBranch();
        fastEmitNoDefInst_ri(X86::CMP32ri, OperandReg, MidValue);
        // Create less branch basic block
        CgBasicBlock *LessBB = MF->createCgBasicBlock();
        fastEmitCondBranch(LessBB, X86::CondCode::COND_L);
        CurBB->addSuccessorWithoutProb(LessBB);
        SearchBlocks.push_back({LessBB, StartIdx, MidIdx - 1});

        // Create greater branch basic block
        CgBasicBlock *GreaterBB = MF->createCgBasicBlock();
        fastEmitBranch(GreaterBB);
        CurBB->addSuccessorWithoutProb(GreaterBB);
        SearchBlocks.push_back({GreaterBB, MidIdx + 1, EndIdx});
      }
    }
    fastEmitBranch(DefaultMBB);
    return;
  }
#endif // ZEN_ENABLE_EVM

  // A default alias needs no test, but subsequent indices must stay intact.
  for (uint32_t I = 0; I < NumCases; ++I) {
    if (ShortDispatch && CaseMBBList[I] == DefaultMBB)
      continue;
    fastEmitNoDefInst_ri(Dense ? X86::CMP32ri8 : X86::CMP32ri, OperandReg,
                         Dense ? I : CaseImmList[I]);
    fastEmitCondBranch(CaseMBBList[I], X86::CondCode::COND_E);

    if (I + 1 != NumCases)
      startNewBlockAfterBranch();
  }
  fastEmitBranch(DefaultMBB);
}

static const MCPhysReg GPR8ArgRegs[] = {
    X86::DIL, X86::SIL, X86::DL, X86::CL, X86::R8B, X86::R9B,
};
static const MCPhysReg GPR16ArgRegs[] = {
    X86::DI, X86::SI, X86::DX, X86::CX, X86::R8W, X86::R9W,
};
static const MCPhysReg GPR32ArgRegs[] = {
    X86::EDI, X86::ESI, X86::EDX, X86::ECX, X86::R8D, X86::R9D,
};
static const MCPhysReg GPR64ArgRegs[] = {
    X86::RDI, X86::RSI, X86::RDX, X86::RCX, X86::R8, X86::R9,
};
static const MCPhysReg XMMArgRegs[] = {
    X86::XMM0, X86::XMM1, X86::XMM2, X86::XMM3,
    X86::XMM4, X86::XMM5, X86::XMM6, X86::XMM7,
};

static const uint32_t CSR_64_RegMask[] = {
    0x018003f0, 0x000c0180, 0x00000000, 0x00000000, 0x0000000f,
    0x00000000, 0x00000000, 0x0f000000, 0x0f0f0f0f,
};

static unsigned getCallFrameSize(const CallInstructionBase &Inst) {
  int32_t NumIntOperands = 0;
  int32_t NumFloatOperands = 0;
  const uint32_t NumOperands = Inst.getNumOperands();
  for (uint32_t i = 0; i < NumOperands; ++i) {
    MVT ArgVT = getMVT(*Inst.getOperand(i)->getType());
    if (ArgVT.isInteger()) {
      NumIntOperands++;
    } else {
      ZEN_ASSERT(ArgVT.isFloatingPoint());
      NumFloatOperands++;
    }
  }
  return (std::max(NumIntOperands - 6, 0)) * 8 +
         (std::max(NumFloatOperands - 8, 0)) * 8;
}

static MCPhysReg getReturnRegister(MVT VT) {
  MCPhysReg Reg;
  switch (VT.SimpleTy) {
  case MVT::i8:
    return X86::AL;
  case MVT::i16:
    return X86::AX;
  case MVT::i32:
    return X86::EAX;
  case MVT::i64:
    return X86::RAX;
  case MVT::f32:
  case MVT::f64:
    return X86::XMM0;
  case MVT::isVoid:
    return X86::NoRegister;
  default:
    ZEN_ASSERT_TODO();
  }
}

CgRegister X86CgLowering::lowerCall(const CallInstructionBase &Inst) {
  SmallVector<CgOperand, 8> CallOperands;

  bool IsIndirectCall = llvm::isa<ICallInstruction>(Inst);

  if (IsIndirectCall) {
    const auto &ICallInst = llvm::cast<ICallInstruction>(Inst);
    CgRegister CalleeAddrReg = lowerExpr(*ICallInst.getCalleeAddr());
    CallOperands.push_back(CgOperand::createRegOperand(CalleeAddrReg, false));
  } else {
    const auto &DCallInst = llvm::cast<CallInstruction>(Inst);
    CallOperands.push_back(
        CgOperand::createFuncOperand(DCallInst.getCalleeIdx()));
  }

  // Add a register mask operand representing the call-preserved registers.
  if (Inst.isPreserveAll()) {
    ZEN_ASSERT(Inst.getType()->isVoid() && Inst.getNumOperands() == 0);
    static const auto Mask = [] {
      std::array<uint32_t, (X86::NUM_TARGET_REGS + 31) / 32> M;
      M.fill(~uint32_t(0));
      auto Clobber = [&](unsigned Reg) {
        M[Reg / 32] &= ~(uint32_t(1) << (Reg % 32));
      };
      Clobber(X86::EFLAGS);
      // FXSAVE64 preserves XMM0-15, not AVX/AVX-512 extensions. Keep
      // wider values spillable if the target gains those features later.
      for (unsigned Reg = X86::XMM16; Reg <= X86::ZMM31; ++Reg)
        Clobber(Reg);
      for (unsigned Reg = X86::K0; Reg <= X86::K7; ++Reg)
        Clobber(Reg);
      for (unsigned Reg = X86::K0_K1; Reg <= X86::K6_K7; ++Reg)
        Clobber(Reg);
      return M;
    }();
    CallOperands.push_back(CgOperand::createRegMask(Mask.data()));
  } else {
    CallOperands.push_back(CgOperand::createRegMask(CSR_64_RegMask));
  }

  OperandNum NumOperands = Inst.getNumOperands();
  // Keep the ordinary path for narrow calls. Wide calls can exceed the
  // available registers before argument placement even begins.
  constexpr unsigned WideCallThreshold = 16;
  const bool DeferConstantArgs = NumOperands >= WideCallThreshold;
  SmallVector<CgRegister, 6> ArgVirtRegs;
  for (uint32_t i = 0; i < NumOperands; i++) {
    const MInstruction *Operand = Inst.getOperand(i);
    if (DeferConstantArgs && isa<ConstantInstruction>(Operand) &&
        (Operand->getType()->isI32() || Operand->getType()->isI64())) {
      ArgVirtRegs.push_back(X86::NoRegister);
      continue;
    }
    MVT VT = getMVT(*Operand->getType());
    const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
    CgRegister OperandReg = lowerExpr(*Operand);
    CgRegister ArgVirtReg = fastEmitCopy(RC, OperandReg);
    ArgVirtRegs.push_back(ArgVirtReg);
  }

  unsigned StackAdjustNumBytes = getCallFrameSize(Inst);

  // Issue CALLSEQ_START
  unsigned AdjStackDown = TII.getCallFrameSetupOpcode();
  SmallVector<CgOperand, 3> StackDownOperands{
      CgOperand::createImmOperand(StackAdjustNumBytes),
      CgOperand::createImmOperand(0),
      CgOperand::createImmOperand(0),
  };
  MF->createCgInstruction(*CurBB, TII.get(AdjStackDown), StackDownOperands);

  uint32_t GPRIdx = 0;
  uint32_t FPRIdx = 0;
  uint32_t SpillIdx = 0;
  for (uint32_t i = 0; i < NumOperands; i++) {
    const MInstruction *Operand = Inst.getOperand(i);
    MType *Type = Operand->getType();
    CgRegister ArgVirtReg = ArgVirtRegs[i];
    // Other argument expressions are lowered in their original order above.
    // Materialize an integer literal here, next to its ABI copy or store.
    if (!ArgVirtReg)
      ArgVirtReg = fastMaterializeConstant(cast<ConstantInstruction>(*Operand));
    bool NeedSpill = false;
    MCPhysReg ArgReg;
    if (Type->isI8() && GPRIdx < getArraySize(GPR8ArgRegs)) {
      ArgReg = GPR8ArgRegs[GPRIdx++];
    } else if (Type->isI16() && GPRIdx < getArraySize(GPR16ArgRegs)) {
      ArgReg = GPR16ArgRegs[GPRIdx++];
    } else if (Type->isI32() && GPRIdx < getArraySize(GPR32ArgRegs)) {
      ArgReg = GPR32ArgRegs[GPRIdx++];
    } else if ((Type->isI64() || Type->isPointer()) &&
               GPRIdx < getArraySize(GPR64ArgRegs)) {
      ArgReg = GPR64ArgRegs[GPRIdx++];
    } else if (Type->isFloat() && FPRIdx < getArraySize(XMMArgRegs)) {
      ArgReg = XMMArgRegs[FPRIdx++];
    } else {
      NeedSpill = true;
    }

    if (!NeedSpill) {
      MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), ArgVirtReg,
                              ArgReg);
      CallOperands.push_back(CgOperand::createRegOperand(ArgReg, false, true));
    } else {
      SmallVector<CgOperand, 6> SpillOperands{
          CgOperand::createRegOperand(X86::RSP, false),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(X86::NoRegister, false),
          CgOperand::createImmOperand(SpillIdx * 8),
          CgOperand::createRegOperand(X86::NoRegister, false),
          CgOperand::createRegOperand(ArgVirtReg, false)};
      unsigned Opcode = getMovRegToMemOpcode(Type->getKind());
      MF->createCgInstruction(*CurBB, TII.get(Opcode), SpillOperands);
      SpillIdx++;
    }
  }

  MType *Type = Inst.getType();
  MVT VT = getMVT(*Type);
  CgRegister ReturnReg = getReturnRegister(VT);
  if (!Type->isVoid()) {
    // TODO: need more details of `setPhysRegsDeadExcept`
    CallOperands.push_back(CgOperand::createRegOperand(ReturnReg, true, true));
  }

  unsigned CALLOpc = IsIndirectCall ? X86::CALL64r : X86::CALL64pcrel32;
  MF->createCgInstruction(*CurBB, TII.get(CALLOpc), CallOperands);

  // Issue CALLSEQ_END
  unsigned AdjStackUp = TII.getCallFrameDestroyOpcode();
  SmallVector<CgOperand, 2> StackUpOperands{
      CgOperand::createImmOperand(StackAdjustNumBytes),
      CgOperand::createImmOperand(0),
  };
  MF->createCgInstruction(*CurBB, TII.get(AdjStackUp), StackUpOperands);

  if (!Type->isVoid()) {
    const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
    return fastEmitCopy(RC, ReturnReg);
  }

  return X86::NoRegister;
}

void X86CgLowering::lowerFormalArguments() {
  MFunctionType *FuncType = _mir_func.getFunctionType();
  const auto &ParamTypes = FuncType->getParamTypes();
  uint32_t NumParams = FuncType->getNumParams();

  unsigned GPRIdx = 0;
  unsigned FPRIdx = 0;
  uint32_t ReloadIdx = 0;
  for (uint32_t i = 0; i < NumParams; ++i) {
    MType *Type = ParamTypes[i];
    MVT VT = getMVT(*Type);
    const TargetRegisterClass *RC = TLI.getRegClassFor(VT);
    CgRegister ParamVirtReg = getOrCreateVarReg(i, RC);
    bool NeedReload = false;
    MCPhysReg ParamReg;
    if (Type->isI8() && GPRIdx < getArraySize(GPR8ArgRegs)) {
      ParamReg = GPR8ArgRegs[GPRIdx++];
    } else if (Type->isI16() && GPRIdx < getArraySize(GPR16ArgRegs)) {
      ParamReg = GPR16ArgRegs[GPRIdx++];
    } else if (Type->isI32() && GPRIdx < getArraySize(GPR32ArgRegs)) {
      ParamReg = GPR32ArgRegs[GPRIdx++];
    } else if ((Type->isI64() || Type->isPointer()) &&
               GPRIdx < getArraySize(GPR64ArgRegs)) {
      ParamReg = GPR64ArgRegs[GPRIdx++];
    } else if (Type->isFloat() && FPRIdx < getArraySize(XMMArgRegs)) {
      ParamReg = XMMArgRegs[FPRIdx++];
    } else {
      NeedReload = true;
    }

    if (!NeedReload) {
      MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), ParamReg,
                              ParamVirtReg);
      MF->getRegInfo().addLiveIn(ParamReg, ParamVirtReg);
    } else {
      unsigned Opcode = getMovMemToRegOpcode(Type->getKind());
      int FI = MF->getFrameInfo().CreateFixedObject(Type->getNumBytes(),
                                                    ReloadIdx * 8, true);
      SmallVector<CgOperand, 6> ReloadOperands{
          CgOperand::createRegOperand(ParamVirtReg, true),
          CgOperand::createFI(FI),
          CgOperand::createImmOperand(1),
          CgOperand::createRegOperand(X86::NoRegister, false),
          CgOperand::createImmOperand(0),
          CgOperand::createRegOperand(X86::NoRegister, false),
      };
      MF->createCgInstruction(*CurBB, TII.get(Opcode), ReloadOperands);
      ReloadIdx++;
      // unsigned StackSize = CCInfo.getNextStackOffset();
      // FuncInfo->setArgumentStackSize(StackSize);
    }
  }

#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
  // Insert explicit COPY from R14 to gas register variable
  VariableIdx GasVarIdx = _mir_func.getGasRegisterVarIdx();
  if (GasVarIdx != VariableIdx(-1)) {
    const TargetRegisterClass *RC = &X86::GR64RegClass;
    CgRegister GasVirtReg = getOrCreateVarReg(GasVarIdx, RC);
    // COPY from R14 (physical) to gas virtual register
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), X86::R14,
                            GasVirtReg);
    // Mark R14 as live-in
    MF->getRegInfo().addLiveIn(X86::R14, GasVirtReg);
  }
#endif
}

void X86CgLowering::lowerReturnStmt(llvm::MVT VT, CgRegister OperandReg) {
  unsigned RETOpc = X86::RET64;

  SmallVector<CgOperand, 1> ReturnOperands;

  if (OperandReg.isValid()) {
    MCPhysReg ResultReg = getReturnRegister(VT);
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), OperandReg,
                            ResultReg);
    // The operand of ret instruction is implicit
    ReturnOperands.push_back(
        CgOperand::createRegOperand(ResultReg, false, true));
  }

#ifdef ZEN_ENABLE_EVM_GAS_REGISTER
  // Insert explicit COPY from gas register variable back to R14
  VariableIdx GasVarIdx = _mir_func.getGasRegisterVarIdx();
  if (GasVarIdx != VariableIdx(-1)) {
    const TargetRegisterClass *RC = &X86::GR64RegClass;
    CgRegister GasVirtReg = getOrCreateVarReg(GasVarIdx, RC);
    // COPY from gas virtual register to R14 (physical)
    MF->createCgInstruction(*CurBB, TII.get(TargetOpcode::COPY), GasVirtReg,
                            X86::R14);
  }
#endif

  MF->createCgInstruction(*CurBB, TII.get(RETOpc), ReturnOperands);
}
