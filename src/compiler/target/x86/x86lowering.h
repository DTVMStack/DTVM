// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#ifndef COMPILER_TARGET_X86_X86LOWERING_H
#define COMPILER_TARGET_X86_X86LOWERING_H

#include "compiler/cgir/lowering.h"
#include "compiler/llvm-prebuild/Target/X86/X86Subtarget.h"
#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/DenseSet.h"
#include <array>

namespace COMPILER {

using namespace llvm;

class X86CgLowering : public CgLowering<X86CgLowering> {
public:
  explicit X86CgLowering(CgFunction &MF, bool UseFastRA = false,
                         bool WasmWithLoops = false);
  CgRegister canonicalizeNaN(MVT VT, CgRegister Value);
  CgRegister tryLowerScalarAVX(const MInstruction &Inst);

  // ==================== Unary Expressions ====================

  CgRegister lowerClzExpr(llvm::MVT VT, CgRegister Operand);    // fallback
  CgRegister lowerCtzExpr(llvm::MVT VT, CgRegister Operand);    // fallback
  CgRegister lowerPopcntExpr(llvm::MVT VT, CgRegister Operand); // fallback
  CgRegister lowerNotExpr(llvm::MVT VT, CgRegister Operand);
  CgRegister lowerFPAbsExpr(MVT VT, CgRegister Operand);
  CgRegister lowerFPNegExpr(MVT VT, CgRegister Operand);
  CgRegister lowerFPSqrtExpr(MVT VT, CgRegister Operand);
  CgRegister lowerFPRoundExpr(MVT VT, Opcode MOpc, CgRegister Operand);

  // ==================== Binary Expressions ====================

  CgRegister lowerConstantDivRem64(CgRegister X, const llvm::APInt &Divisor,
                                   Opcode Op);
  CgRegister lowerDivRemExpr(const MInstruction &LHS, const MInstruction &RHS,
                             const MType &Type, Opcode Opcode);
  /// Three-address LEA for i32 add/sub with a disp32 immediate.
  /// Preserves wrap via LEA64_32r; does not fold into load/store disp.
  /// i64 stays ADD/SUB so EFLAGS.CF remains available for EVM ADC chains.
  CgRegister tryLowerAddSubImmAsLEA(const MInstruction &Inst);
  CgRegister lowerShiftExpr(const MInstruction &LHS, const MInstruction &RHS,
                            const MType &Type, Opcode MOpc);
  CgRegister lowerFPMinMaxExpr(const MInstruction &LHS, const MInstruction &RHS,
                               const MType &Type, bool IsMax);
  CgRegister lowerFPCopySignExpr(const MInstruction &LHS,
                                 const MInstruction &RHS, const MType &Type);
  CgRegister lowerWasmOverflowBinaryExpr(const MInstruction &LHS,
                                         const MInstruction &RHS,
                                         const MType &Type, Opcode MOpc);

  // ==================== Conversion Expressions ====================

  CgRegister lowerIntTruncExpr(llvm::MVT VT, llvm::MVT RetVT,
                               CgRegister OperandReg);
  CgRegister lowerUExtExpr(llvm::MVT VT, llvm::MVT RetVT,
                           CgRegister OperandReg);
  CgRegister lowerFPTruncExpr(CgRegister OperandReg);
  CgRegister lowerFPExtExpr(CgRegister OperandReg);
  CgRegister lowerUIToFPExpr(llvm::MVT VT, llvm::MVT RetVT,
                             CgRegister OperandReg);
  CgRegister lowerSIToFPExpr(llvm::MVT VT, llvm::MVT RetVT,
                             CgRegister OperandReg);
  CgRegister lowerWasmTruncSat(llvm::MVT VT, llvm::MVT RetVT, CgRegister X,
                               bool Signed);
  CgRegister lowerWasmFPToSIExpr(llvm::MVT VT, llvm::MVT RetVT,
                                 CgRegister OperandReg);
  CgRegister lowerWasmFPToUIExpr(llvm::MVT VT, llvm::MVT RetVT,
                                 CgRegister OperandReg);
  CgRegister lowerWasmFPToUI32Expr(llvm::MVT VT, llvm::MVT RetVT,
                                   CgRegister OperandReg);
  CgRegister lowerWasmFPToUI64Expr(llvm::MVT VT, llvm::MVT RetVT,
                                   CgRegister OperandReg);

  // ==================== Other Expressions ====================

  CgRegister lowerVariable(uint32_t VarIdx);
  CgRegister fastMaterializeConstant(const ConstantInstruction &Inst);
  CgRegister lowerCmpExpr(const CmpInstruction &Inst);
  CgRegister lowerSelectExpr(const SelectInstruction &Inst);
  CgRegister lowerWasmOverflowI128BinaryExpr(
      const WasmOverflowI128BinaryInstruction &Inst);
  CgRegister lowerEvmUmul128Expr(const EvmUmul128Instruction &Inst);
  CgRegister lowerEvmUmul128HiExpr(const EvmUmul128HiInstruction &Inst);
  CgRegister lowerEvmU256MulExpr(const EvmU256MulInstruction &Inst);
  CgRegister lowerEvmU256MulResultExpr(const EvmU256MulResultInstruction &Inst);
  CgRegister lowerEvmUdiv128By64Expr(const EvmUdiv128By64Instruction &Inst);
  CgRegister lowerEvmUrem128By64Expr(const EvmUrem128By64Instruction &Inst);
  CgRegister lowerAdcExpr(const AdcInstruction &Inst);
  CgRegister lowerSbbExpr(const SbbInstruction &Inst);

  // ==================== Memory Instructions ====================

  CgRegister lowerLoadExpr(const LoadInstruction &Inst);
  void lowerStoreStmt(const StoreInstruction &Inst);

  // ==================== Control Statements ====================

  void lowerBrStmt(const BrInstruction &Inst);
  void lowerBrIfStmt(const BrIfInstruction &Inst);
  void lowerSwitchStmt(const SwitchInstruction &Inst);
  CgRegister lowerCall(const CallInstructionBase &Inst);
  void lowerFormalArguments();
  void lowerReturnStmt(llvm::MVT VT, CgRegister OperandReg);

  // ==================== Wasm Check Statements ====================

  typedef WasmCheckMemoryAccessInstruction WasmCMAI;
  typedef WasmCheckStackBoundaryInstruction WasmCSBI;
  typedef WasmVisitStackGuardInstruction WasmVSGI;
  void lowerWasmCheckMemoryAccessStmt(const WasmCMAI &Inst);
  void lowerWasmCheckStackBoundaryStmt(const WasmCSBI &Inst);
  void lowerWasmVisitStackGuardStmt(const WasmVSGI &Inst);

  // ==================== FastISel Utilities from LLVM  ====================

#define override
#include "compiler/llvm-prebuild/Target/X86/X86GenFastISel.inc"
#undef override

private:
  CgRegister tryLowerWideCompare(const SelectInstruction &Inst);

  // ==================== X86CgLowering Utilities ====================

  static unsigned X86ChooseCmpImmediateOpcode(MVT VT, int64_t Val);
  static unsigned X86ChooseCmpImmediateOpcode(MVT VT, const APInt &Value);
  static unsigned X86ChooseCmpOpcode(MVT VT);
  CgRegister emitAdd64NoCarry(const TargetRegisterClass *RC, CgRegister LHSReg,
                              CgRegister RHSReg);
  std::pair<CgRegister, CgRegister>
  emitAdd64WithCarryCounter(const TargetRegisterClass *RC, CgRegister SumReg,
                            CgRegister CarryReg, CgRegister TermReg);
  CgRegister emitAdcx64(const TargetRegisterClass *RC, CgRegister DstReg,
                        CgRegister SrcReg);
  CgRegister emitAdox64(const TargetRegisterClass *RC, CgRegister DstReg,
                        CgRegister SrcReg);
  CgRegister collectCarryChains(const TargetRegisterClass *RC,
                                CgRegister CarryReg, CgRegister ZeroReg);
  void clearCarryChains(CgRegister ZeroReg);
  std::pair<CgRegister, CgRegister>
  emitMulx64(const TargetRegisterClass *RC, CgRegister &MulxSourceReg,
             CgRegister &DeadMulxHiReg, CgRegister SourceReg,
             CgRegister OperandReg, bool NeedHigh);

  CgRegister lowerEvmU256MulExprLegacy(const EvmU256MulInstruction &Inst);
  CgRegister lowerEvmU256MulExprAdx(const EvmU256MulInstruction &Inst);

  void lowerFastCompareExpr(const MInstruction *LHS, const MInstruction *RHS,
                            MVT VT);

  CgRegister X86MaterializeInt(const MConstantInt &IntConstant, MVT VT);
  CgRegister X86MaterializeInt(uint64_t Imm, MVT VT);
  CgRegister X86MaterializeFP(const MConstantFloat &FloatConstant, MVT VT);
  CgRegister fastMaterializeFloatZero(MVT VT);

  // Emit an unconditional branch to TargetBB
  void fastEmitBranch(CgBasicBlock *TargetBB);
  // Emit a conditional branch to TargetBB
  void fastEmitCondBranch(CgBasicBlock *TargetBB, unsigned CC);

  const X86Subtarget *Subtarget;
  const TargetRegisterInfo *TRI;
  const bool UseBMI2Shifts;
  const bool EnableBitSelect;
  bool tryLowerBitSelect(const BrIfInstruction &Inst);
  llvm::DenseMap<const MInstruction *, CgRegister> Umul128HiRegs;
  llvm::DenseSet<const MInstruction *> Umul128NeedHi;
  llvm::DenseMap<const MInstruction *, std::array<CgRegister, 3>>
      U256MulResultRegs;
  llvm::DenseMap<const MInstruction *, CgRegister> Udiv128RemRegs;
};

} // namespace COMPILER

#endif // COMPILER_TARGET_X86_X86LOWERING_H
