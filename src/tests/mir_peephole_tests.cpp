// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "compiler/context.h"
#include "compiler/llvm-prebuild/Target/X86/MCTargetDesc/X86MCTargetDesc.h"
#include "compiler/mir/basic_block.h"
#include "compiler/mir/constants.h"
#include "compiler/mir/function.h"
#include "compiler/mir/instructions.h"
#include "compiler/mir/opcode.h"
#include "compiler/mir/pass/dead_basicblock_elim.h"
#include "compiler/mir/pass/loop_opt.h"
#include "compiler/mir/pass/peephole.h"
#include "compiler/mir/pass/value_opt.h"
#include "compiler/mir/pass/verifier.h"
#include "compiler/mir/pointer.h"
#include "compiler/mir/type.h"
#include "compiler/utils/magic_div.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"
#include "zetaengine.h"

#include "llvm/ADT/APFloat.h"
#include "llvm/MC/MCDisassembler/MCDisassembler.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/TargetRegistry.h"
#include "llvm/Support/TargetSelect.h"
#include "llvm/Support/raw_ostream.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

using namespace COMPILER;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::common::UntypedValue;
using zen::common::WASMType;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {

std::string dumpFunc(const MFunction &F) {
  std::string S;
  llvm::raw_string_ostream OS(S);
  F.print(OS);
  return OS.str();
}

void finishLitmus(MFunction &F) {
#ifdef NDEBUG
  // Release+ASan: skip walking bump IR (LLVM red zones in ~MFunction).
  // Debug: let the normal destructor deallocate so AllocSizes empties.
  F.detachFromPool();
#else
  (void)F;
#endif
}

struct MirBuilder {
  CompileContext Ctx;
  MFunction F;
  MType *I32;
  MBasicBlock *Entry;

  MirBuilder()
      : F(Ctx, 0), I32(&CompileContext::I32Type), Entry(F.createBasicBlock()) {
    MFunctionType *FT = MFunctionType::create(Ctx, *I32, {I32});
    F.setFunctionType(FT);
    F.appendBlock(Entry);
  }

  MInstruction *param() {
    return F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  }
  MInstruction *iconst(uint64_t V) {
    return F.createInstruction<ConstantInstruction>(
        false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
  }
  MInstruction *unary(Opcode Opc, MInstruction *Op) {
    return F.createInstruction<UnaryInstruction>(false, *Entry, Opc, I32, Op);
  }
  MInstruction *bin(Opcode Opc, MInstruction *L, MInstruction *R) {
    return F.createInstruction<BinaryInstruction>(false, *Entry, Opc, I32, L,
                                                  R);
  }
  MInstruction *cmp(CmpInstruction::Predicate P, MInstruction *L,
                    MInstruction *R) {
    return F.createInstruction<CmpInstruction>(false, *Entry, P, I32, L, R);
  }
  MInstruction *select(MInstruction *C, MInstruction *T, MInstruction *FVal) {
    return F.createInstruction<SelectInstruction>(false, *Entry, I32, C, T,
                                                  FVal);
  }
  void ret(MInstruction *V) {
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, V);
  }
  void run() {
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    DeadMBasicBlockElim DCE;
    DCE.runOnMFunction(F);
  }

  ~MirBuilder() { finishLitmus(F); }
};

std::vector<uint8_t> loadPeepholeWasm() {
  const char *Path = PEEP_WASM_PATH;
  std::ifstream In(Path, std::ios::binary);
  EXPECT_TRUE(In) << "failed to open " << Path;
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(In)),
                              std::istreambuf_iterator<char>());
}

std::unique_ptr<Runtime> makeRuntime(RunMode Mode, bool DisableMT = false,
                                     bool Lazy = false) {
  RuntimeConfig Cfg;
  Cfg.Mode = Mode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Cfg.DisableWASI = true;
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Cfg.DisableMultipassMultithread = DisableMT;
  Cfg.NumMultipassThreads = 4;
  Cfg.EnableMultipassLazy = Lazy;
#endif
  return Runtime::newRuntime(Cfg);
}

// Thread-safe: no gtest macros. Instance must not be shared across threads.
bool tryCallI32(Runtime &RT, Instance &Inst, const char *Name, int32_t Arg,
                int32_t &Out) {
  std::vector<TypedValue> Results;
  if (!RT.callWasmFunction(Inst, Name, {std::to_string(Arg)}, Results)) {
    return false;
  }
  if (Inst.hasError() || Results.size() != 1) {
    return false;
  }
  Out = Results[0].Value.I32;
  return true;
}

bool tryCallNoArg(Runtime &RT, Instance &Inst, const char *Name, int32_t &Out) {
  std::vector<TypedValue> Results;
  if (!RT.callWasmFunction(Inst, Name, {}, Results)) {
    return false;
  }
  if (Inst.hasError() || Results.size() != 1) {
    return false;
  }
  Out = Results[0].Value.I32;
  return true;
}

int32_t callI32(Runtime &RT, Instance &Inst, const char *Name, int32_t Arg) {
  int32_t Out = 0;
  EXPECT_TRUE(tryCallI32(RT, Inst, Name, Arg, Out))
      << (Inst.hasError() ? Inst.getError().getFormattedMessage() : Name);
  return Out;
}

int32_t callI32NoArg(Runtime &RT, Instance &Inst, const char *Name) {
  std::vector<TypedValue> Results;
  const bool Ok = RT.callWasmFunction(Inst, Name, {}, Results);
  EXPECT_TRUE(Ok) << (Inst.hasError() ? Inst.getError().getFormattedMessage()
                                      : Name);
  if (!Ok || Results.size() != 1) {
    EXPECT_EQ(Results.size(), 1u);
    return 0;
  }
  return Results[0].Value.I32;
}

std::unique_ptr<llvm::MCDisassembler> makeX86Disassembler(CompileContext &Ctx) {
  LLVMInitializeX86Disassembler();
  Ctx.initialize();
  const auto &TM = Ctx.getTargetMachine();
  return std::unique_ptr<llvm::MCDisassembler>(
      TM.getTarget().createMCDisassembler(*TM.getMCSubtargetInfo(),
                                          Ctx.getMCContext()));
}

void decodeX86(const llvm::MCDisassembler &Disasm,
               llvm::ArrayRef<uint8_t> Bytes, std::vector<llvm::MCInst> &Code) {
  for (size_t Offset = 0; Offset < Bytes.size();) {
    llvm::MCInst Inst;
    uint64_t Size = 0;
    ASSERT_EQ(Disasm.getInstruction(Inst, Size, Bytes.drop_front(Offset),
                                    Offset, llvm::nulls()),
              llvm::MCDisassembler::Success)
        << "instruction at offset " << Offset;
    ASSERT_GT(Size, 0u);
    Offset += static_cast<size_t>(Size);
    Code.push_back(Inst);
  }
}

bool hasOpcode(llvm::ArrayRef<llvm::MCInst> Code,
               llvm::ArrayRef<unsigned> Opcodes,
               std::optional<int64_t> Immediate = std::nullopt) {
  return std::any_of(Code.begin(), Code.end(), [&](const llvm::MCInst &Inst) {
    if (std::find(Opcodes.begin(), Opcodes.end(), Inst.getOpcode()) ==
        Opcodes.end()) {
      return false;
    }
    return !Immediate ||
           std::any_of(Inst.begin(), Inst.end(), [&](const auto &Op) {
             return Op.isImm() && Op.getImm() == *Immediate;
           });
  });
}

bool hasIntegerDiv(llvm::ArrayRef<llvm::MCInst> Code) {
  return hasOpcode(Code,
                   {llvm::X86::DIV8m, llvm::X86::DIV8r, llvm::X86::DIV16m,
                    llvm::X86::DIV16r, llvm::X86::DIV32m, llvm::X86::DIV32r,
                    llvm::X86::DIV64m, llvm::X86::DIV64r, llvm::X86::IDIV8m,
                    llvm::X86::IDIV8r, llvm::X86::IDIV16m, llvm::X86::IDIV16r,
                    llvm::X86::IDIV32m, llvm::X86::IDIV32r, llvm::X86::IDIV64m,
                    llvm::X86::IDIV64r});
}

const uint8_t *jitFuncBytes(const zen::runtime::Module &Mod, const char *Name,
                            size_t &Len) {
  uint32_t FuncIdx = 0;
  if (!Mod.getExportFunc(Name, FuncIdx)) {
    return nullptr;
  }
  const auto *CE = Mod.getCodeEntry(FuncIdx);
  if (CE == nullptr || CE->JITCodePtr == nullptr) {
    return nullptr;
  }
  const auto *P = CE->JITCodePtr;
  const auto *Base = static_cast<const uint8_t *>(Mod.getJITCode());
  const auto *End = Base + Mod.getJITCodeSize();
  const uint8_t *Next = End;
  const uint32_t Imports = Mod.getNumImportFunctions();
  for (uint32_t I = 0; I < Mod.getNumInternalFunctions(); ++I) {
    const auto *Other = Mod.getCodeEntry(Imports + I);
    if (Other != nullptr && Other->JITCodePtr > P && Other->JITCodePtr < Next) {
      Next = Other->JITCodePtr;
    }
  }
  // The caller compiles one text section. Require a following function
  // as the bound, since the module allocation may end with page padding.
  if (Next == End) {
    return nullptr;
  }
  Len = static_cast<size_t>(Next - P);
  return P;
}

bool tryCallF64(Runtime &RT, Instance &Inst, const char *Name, int32_t Arg,
                double &Out) {
  std::vector<TypedValue> Results;
  if (!RT.callWasmFunction(Inst, Name, {std::to_string(Arg)}, Results)) {
    return false;
  }
  if (Inst.hasError() || Results.size() != 1) {
    return false;
  }
  Out = Results[0].Value.F64;
  return true;
}

double callF64(Runtime &RT, Instance &Inst, const char *Name, int32_t Arg) {
  double Out = 0.0;
  EXPECT_TRUE(tryCallF64(RT, Inst, Name, Arg, Out))
      << (Inst.hasError() ? Inst.getError().getFormattedMessage() : Name);
  return Out;
}

// NaN comparisons with `>` are false, so `abs(D-2)>eps` would accept NaN.
bool isCloseToTwo(double D) {
  return std::isfinite(D) && std::abs(D - 2.0) <= 1e-6;
}

} // namespace

TEST(MIRVerifier, ValidatesSharedConstantOperands) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  MInstruction *Const = B.iconst(7);
  B.ret(B.bin(OP_add, B.param(), B.bin(OP_add, Const, Const)));

  std::string Errors;
  llvm::raw_string_ostream OS(Errors);
  MVerifier Verifier(Mod, B.F, OS);
  EXPECT_TRUE(Verifier.verify()) << Errors;

  // Both operands of the inner add still have the same type. Only the
  // verifier's constant check can detect their mismatch with the literal.
  Const->setType(&CompileContext::I64Type);
  EXPECT_FALSE(Verifier.verify());
  EXPECT_NE(Errors.find("constant type"), std::string::npos);
}

TEST(MIRVerifier, RejectsAnOperandCycle) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  MInstruction *Add = B.bin(OP_add, B.param(), B.iconst(1));
  B.ret(Add);
  Add->getOperand<0>() = Add;

  std::string Errors;
  llvm::raw_string_ostream OS(Errors);
  MVerifier Verifier(Mod, B.F, OS);
  EXPECT_FALSE(Verifier.verify());
  EXPECT_NE(Errors.find("operand graph must be acyclic"), std::string::npos);
}

TEST(U32MagicUDiv, Div20MatchesDocumentedSequence) {
  auto Mag = tryU32MagicUDiv(20);
  ASSERT_TRUE(Mag.has_value());
  EXPECT_EQ(Mag->Magic, 0xCCCCCCCDu);
  EXPECT_FALSE(Mag->IsAdd);
  EXPECT_EQ(Mag->ShiftAmount, 4u);
}

TEST(U32MagicUDiv, RejectsZeroAndPow2) {
  EXPECT_FALSE(tryU32MagicUDiv(0).has_value());
  EXPECT_FALSE(tryU32MagicUDiv(1).has_value());
  EXPECT_FALSE(tryU32MagicUDiv(2).has_value());
  EXPECT_FALSE(tryU32MagicUDiv(8).has_value());
  EXPECT_FALSE(tryU32MagicUDiv(1u << 31).has_value());
  EXPECT_TRUE(tryU32MagicUDiv(3).has_value());
  EXPECT_TRUE(tryU32MagicUDiv(7).has_value());
  EXPECT_TRUE(tryU32MagicUDiv(10).has_value());
  EXPECT_TRUE(tryU32MagicUDiv(0xFFFFFFFFu).has_value());
}

TEST(U32MagicUDiv, MatchesHardwareUDiv) {
  const uint32_t Divisors[] = {3,    5,        6,           7,          9,  10,
                               11,   14,       15,          20,         21, 100,
                               1000, 7u * 13u, 0x80000001u, 0xFFFFFFFFu};
  const uint32_t Numerators[] = {
      0,          1,           2,           3,           6,
      7,          8,           9,           10,          19,
      20,         21,          100,         999,         1000,
      123456789u, 0x7FFFFFFFu, 0x80000000u, 0x80000001u, 0xFFFFFFFEu,
      0xFFFFFFFFu};
  for (uint32_t D : Divisors) {
    auto Mag = tryU32MagicUDiv(D);
    ASSERT_TRUE(Mag.has_value()) << "d=" << D;
    for (uint32_t N : Numerators) {
      EXPECT_EQ(applyU32MagicUDiv(N, *Mag), N / D) << "n=" << N << " d=" << D;
    }
    uint32_t N = 1;
    for (int I = 0; I < 20000; ++I) {
      EXPECT_EQ(applyU32MagicUDiv(N, *Mag), N / D) << "n=" << N << " d=" << D;
      N = N * 1664525u + 1013904223u;
    }
  }
}

TEST(U32MagicUDiv, VariedDivisorsAndQuotientBoundaries) {
  uint32_t State = 634;
  auto Next = [&]() {
    State = State * 1664525u + 1013904223u;
    return State;
  };
  for (unsigned I = 0; I < 4096; ++I) {
    const uint32_t D = Next();
    const auto Mag = tryU32MagicUDiv(D);
    if (!Mag) {
      continue;
    }
    const uint64_t LastMultiple = (uint64_t(UINT32_MAX) / D) * D;
    const uint64_t Boundaries[] = {uint64_t(D) - 1, D,
                                   uint64_t(D) + 1, LastMultiple - 1,
                                   LastMultiple,    LastMultiple + 1,
                                   UINT32_MAX};
    for (uint64_t N : Boundaries) {
      if (N <= UINT32_MAX) {
        EXPECT_EQ(applyU32MagicUDiv(static_cast<uint32_t>(N), *Mag), N / D)
            << "n=" << N << " d=" << D;
      }
    }
    for (unsigned J = 0; J < 32; ++J) {
      const uint32_t N = Next();
      EXPECT_EQ(applyU32MagicUDiv(N, *Mag), N / D) << "n=" << N << " d=" << D;
    }
  }
}

TEST(MIRPeepholeLitmus, UDiv20FoldsToMulShift) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.param(), B.iconst(20)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("mul"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("uext"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("3435973837"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDiv7FoldsToMul) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.param(), B.iconst(7)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("mul"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDiv7KeepsNestedCall) {
  MirBuilder B;
  llvm::ArrayRef<MInstruction *> NoArgs;
  auto *Call = B.F.createInstruction<CallInstruction>(false, *B.Entry, B.I32,
                                                      0u, NoArgs);
  B.ret(B.bin(OP_udiv, Call, B.iconst(7)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("call"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDiv7KeepsNestedLoad) {
  MirBuilder B;
  auto *Ld =
      B.F.createInstruction<LoadInstruction>(false, *B.Entry, B.I32, B.param());
  B.ret(B.bin(OP_udiv, Ld, B.iconst(7)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("load"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDivZeroDoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.param(), B.iconst(0)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDivConstConstFolds) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.iconst(123456), B.iconst(20)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 6172"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, CtzEqzFoldsToBitTest) {
  MirBuilder B;
  B.ret(
      B.cmp(CmpInstruction::ICMP_EQ, B.unary(OP_ctz, B.param()), B.iconst(0)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("ctz"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("ine"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, ClzEqzFoldsToSignTest) {
  MirBuilder B;
  B.ret(
      B.cmp(CmpInstruction::ICMP_EQ, B.unary(OP_clz, B.param()), B.iconst(0)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("clz"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("islt"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, CtzEqFourDoesNotFold) {
  MirBuilder B;
  B.ret(
      B.cmp(CmpInstruction::ICMP_EQ, B.unary(OP_ctz, B.param()), B.iconst(4)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("ctz"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, ClzNeZeroFoldsToSge) {
  MirBuilder B;
  B.ret(
      B.cmp(CmpInstruction::ICMP_NE, B.unary(OP_clz, B.param()), B.iconst(0)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("clz"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("isge"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SelectICmpFoldsToCond) {
  MirBuilder B;
  auto *Sel = B.select(B.param(), B.iconst(7), B.iconst(3));
  B.ret(B.cmp(CmpInstruction::ICMP_EQ, Sel, B.iconst(7)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("select"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("ine"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SelectICmpOtherConstIsZero) {
  MirBuilder B;
  auto *Sel = B.select(B.param(), B.iconst(7), B.iconst(3));
  B.ret(B.cmp(CmpInstruction::ICMP_EQ, Sel, B.iconst(9)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("const.i32 0"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SelectNonConstArmDoesNotFold) {
  MirBuilder B;
  auto *Sel = B.select(B.param(), B.param(), B.iconst(3));
  B.ret(B.cmp(CmpInstruction::ICMP_EQ, Sel, B.iconst(3)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("select"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemPow2FoldsToAnd) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.param(), B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 7"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDivPow2FoldsToUShr) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.param(), B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("ushr"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 3"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDivByOneReturnsOperand) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.param(), B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("ushr"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("return $0"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemByOneIsZero) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.param(), B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 0"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedDivByZero) {
  MirBuilder B;
  auto *Inner = B.bin(OP_udiv, B.param(), B.iconst(0));
  B.ret(B.bin(OP_urem, Inner, B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i32 0"), std::string::npos)
      << "must not replace trapping dividend with a zero: " << Dump;
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedCall) {
  MirBuilder B;
  llvm::ArrayRef<MInstruction *> NoArgs;
  auto *Call = B.F.createInstruction<CallInstruction>(false, *B.Entry, B.I32,
                                                      0u, NoArgs);
  B.ret(B.bin(OP_urem, Call, B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("call"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedLoad) {
  MirBuilder B;
  auto *Ld =
      B.F.createInstruction<LoadInstruction>(false, *B.Entry, B.I32, B.param());
  B.ret(B.bin(OP_urem, Ld, B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("load"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedFPToSI) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, F64, 0);
  auto *Cvt = F.createInstruction<ConversionInstruction>(
      false, *Entry, OP_wasm_fptosi, I32, X);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 1));
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I32, Cvt, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I32, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("wasm_fptosi"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i32 0"), std::string::npos)
      << "must keep trapping fptosi (NaN/overflow): " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedFPToUI) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, F64, 0);
  auto *Cvt = F.createInstruction<ConversionInstruction>(
      false, *Entry, OP_wasm_fptoui, I32, X);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 1));
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I32, Cvt, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I32, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("wasm_fptoui"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i32 0"), std::string::npos)
      << "must keep trapping fptoui (NaN/overflow): " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedEvmUdivZeroDivisor) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *Zero = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0));
  auto *Div = F.createInstruction<EvmUdiv128By64Instruction>(
      false, *Entry, OP_evm_udiv128_by64, I64, Zero, X, Zero);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 1));
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I64, Div, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("evm_udiv128_by64"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i64 0"), std::string::npos)
      << "must keep trapping evm_udiv128_by64 (zero divisor): " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedEvmUdivQuotientOverflow) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *Zero = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0));
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 1));
  // (1:0)/1 does not fit in 64 bits; unguarded DIV64r traps.
  auto *Div = F.createInstruction<EvmUdiv128By64Instruction>(
      false, *Entry, OP_evm_udiv128_by64, I64, One, Zero, One);
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I64, Div, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("evm_udiv128_by64"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i64 0"), std::string::npos)
      << "must keep trapping evm_udiv128_by64 (quotient overflow): " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedEvmUremExtractor) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *Zero = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0));
  auto *Div = F.createInstruction<EvmUdiv128By64Instruction>(
      false, *Entry, OP_evm_udiv128_by64, I64, Zero, X, Zero);
  auto *Rem =
      F.createInstruction<EvmUrem128By64Instruction>(false, *Entry, I64, Div);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 1));
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I64, Rem, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("evm_udiv128_by64"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("evm_urem128_by64"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i64 0"), std::string::npos)
      << "must keep trapping extractor of evm_udiv128_by64: " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemByOneKeepsNestedI128Overflow) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64, I64, I64, I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *LoL = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *HiL = F.createInstruction<DreadInstruction>(false, *Entry, I64, 1);
  auto *LoR = F.createInstruction<DreadInstruction>(false, *Entry, I64, 2);
  auto *HiR = F.createInstruction<DreadInstruction>(false, *Entry, I64, 3);
  auto *Add = F.createInstruction<WasmOverflowI128BinaryInstruction>(
      false, *Entry, I64, OP_wasm_uadd128_overflow, LoL, HiL, LoR, HiR);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 1));
  auto *URem = F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem,
                                                      I64, Add, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("wasm_uadd128_overflow"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("return const.i64 0"), std::string::npos)
      << "must keep trapping i128 overflow: " << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemDreadOfConstPow2FoldsToAnd) {
  MirBuilder B;
  B.F.createVariable(B.I32);
  auto *C8 = B.iconst(8);
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType, C8,
                                            1);
  auto *Dr = B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32, 1);
  B.ret(B.bin(OP_urem, B.param(), Dr));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 7"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, UDivDreadOfConstPow2FoldsToUShr) {
  MirBuilder B;
  B.F.createVariable(B.I32);
  auto *C8 = B.iconst(8);
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType, C8,
                                            1);
  auto *Dr = B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32, 1);
  B.ret(B.bin(OP_udiv, B.param(), Dr));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("ushr"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 3"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, ConstURemFolds) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.iconst(10), B.iconst(8)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("const.i32 2"), std::string::npos)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, ConstUDivFolds) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.iconst(10), B.iconst(8)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("const.i32 1"), std::string::npos)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, ConstUDivNonPow2Folds) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.iconst(10), B.iconst(3)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("const.i32 3"), std::string::npos)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, ConstUDivZeroDoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_udiv, B.iconst(10), B.iconst(0)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("udiv"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, URemHighBitPow2FoldsToAnd) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.param(), B.iconst(0x80000000u)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemI64HighBitPow2FoldsToAnd) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0x8000000000000000ull));
  auto *URem =
      F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem, I64, X, C);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, URemI64WideMaskFoldsToAnd) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0x100000000ull));
  auto *URem =
      F.createInstruction<BinaryInstruction>(false, *Entry, OP_urem, I64, X, C);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, URem);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i64 4294967295"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, ConstURemNonPow2Folds) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.iconst(10), B.iconst(3)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("const.i32 1"), std::string::npos)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, URemZeroDoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.param(), B.iconst(0)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("urem"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, URemNonPow2SixFolds) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.param(), B.iconst(6)));
  B.run();
  EXPECT_EQ(dumpFunc(B.F).find("urem"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, SRemPow2DoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_srem, B.param(), B.iconst(8)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("srem"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, AlgebraIdentities) {
  {
    MirBuilder B;
    B.ret(B.bin(OP_add, B.param(), B.iconst(0)));
    B.run();
    EXPECT_EQ(dumpFunc(B.F).find("add"), std::string::npos) << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    auto *X = B.param();
    B.ret(B.bin(OP_sub, X, X));
    B.run();
    EXPECT_NE(dumpFunc(B.F).find("const.i32 0"), std::string::npos)
        << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    B.ret(B.bin(OP_mul, B.param(), B.iconst(0)));
    B.run();
    EXPECT_NE(dumpFunc(B.F).find("const.i32 0"), std::string::npos)
        << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    auto *X = B.param();
    B.ret(B.bin(OP_xor, X, X));
    B.run();
    EXPECT_NE(dumpFunc(B.F).find("const.i32 0"), std::string::npos)
        << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    B.ret(B.bin(OP_shl, B.param(), B.iconst(0)));
    B.run();
    EXPECT_EQ(dumpFunc(B.F).find("shl"), std::string::npos) << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    B.ret(B.bin(OP_add, B.iconst(2), B.iconst(3)));
    B.run();
    EXPECT_NE(dumpFunc(B.F).find("const.i32 5"), std::string::npos)
        << dumpFunc(B.F);
  }
  {
    MirBuilder B;
    B.ret(B.unary(OP_not, B.unary(OP_not, B.param())));
    B.run();
    EXPECT_EQ(dumpFunc(B.F).find("not"), std::string::npos) << dumpFunc(B.F);
  }
}

TEST(MIRPeepholeLitmus, MulPow2FoldsToShl) {
  MirBuilder B;
  B.ret(B.bin(OP_mul, B.param(), B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("mul"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("shl"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 3"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, MulThreeDoesNotFoldToShl) {
  MirBuilder B;
  B.ret(B.bin(OP_mul, B.param(), B.iconst(3)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("mul"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, AddImmReassoc) {
  MirBuilder B;
  auto *Inner = B.bin(OP_add, B.param(), B.iconst(10408));
  B.ret(B.bin(OP_add, Inner, B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("const.i32 10416"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SubImmCanonicalizesToAdd) {
  MirBuilder B;
  B.ret(B.bin(OP_sub, B.param(), B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("sub"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("add"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SubImmI64PreservesBorrowProducer) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto *One = F.createInstruction<ConstantInstruction>(
      false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 1));
  auto *Sub = F.createInstruction<BinaryInstruction>(false, *Entry, OP_sub, I64,
                                                     X, One);
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, Sub);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("sub"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("add"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, AddImmI64PreservesFinalCarryProducer) {
  CompileContext Ctx;
  MType *I64 = &CompileContext::I64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);
  auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
  auto makeConst = [&](uint64_t V) {
    return F.createInstruction<ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, V));
  };
  auto *Inner = F.createInstruction<BinaryInstruction>(false, *Entry, OP_add,
                                                       I64, X, makeConst(10));
  auto *Outer = F.createInstruction<BinaryInstruction>(
      false, *Entry, OP_add, I64, Inner, makeConst(3));
  F.createInstruction<ReturnInstruction>(true, *Entry, I64, Outer);
  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("const.i64 10"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i64 3"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("const.i64 13"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, AddThenSubImmReassoc) {
  MirBuilder B;
  auto *Inner = B.bin(OP_add, B.param(), B.iconst(10408));
  B.ret(B.bin(OP_sub, Inner, B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("const.i32 10400"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SignedPositivePow2DivFoldsToBiasShift) {
  MirBuilder B;
  B.ret(B.bin(OP_sdiv, B.param(), B.iconst(8)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("sdiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("sshr"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("and"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SignedDivByOneIsIdentity) {
  MirBuilder B;
  B.ret(B.bin(OP_sdiv, B.param(), B.iconst(1)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("sdiv"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("sshr"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, SignedDivBySevenDoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_sdiv, B.param(), B.iconst(7)));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("sdiv"), std::string::npos) << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, SignedDivByNegEightDoesNotFold) {
  MirBuilder B;
  B.ret(B.bin(OP_sdiv, B.param(), B.iconst(static_cast<uint64_t>(-8))));
  B.run();
  EXPECT_NE(dumpFunc(B.F).find("sdiv"), std::string::npos) << dumpFunc(B.F);
}

TEST(PhiIncomingLayout, RemoveIncomingKeepsRemainingPairs) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *B0 = F.createBasicBlock();
  MBasicBlock *B1 = F.createBasicBlock();
  MBasicBlock *B2 = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(B0);
  F.appendBlock(B1);
  F.appendBlock(B2);

  auto makeConst = [&](uint64_t V) {
    return F.createInstruction<ConstantInstruction>(
        false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
  };
  MInstruction *V0 = makeConst(10);
  MInstruction *V1 = makeConst(20);
  MInstruction *V2 = makeConst(30);

  {
    PhiInstruction::Incoming Inc3[] = {{B0, V0}, {B1, V1}, {B2, V2}};
    auto *Phi = F.createInstruction<PhiInstruction>(
        false, *Entry, I32, llvm::ArrayRef<PhiInstruction::Incoming>(Inc3));
    Phi->removeIncoming(1);
    ASSERT_EQ(Phi->getNumIncoming(), 2u);
    EXPECT_EQ(Phi->getIncomingBlock(0), B0);
    EXPECT_EQ(Phi->getIncomingValue(0), V0);
    EXPECT_EQ(Phi->getIncomingBlock(1), B2);
    EXPECT_EQ(Phi->getIncomingValue(1), V2);
  }
  {
    PhiInstruction::Incoming Inc2[] = {{B0, V0}, {B1, V1}};
    auto *Phi = F.createInstruction<PhiInstruction>(
        false, *Entry, I32, llvm::ArrayRef<PhiInstruction::Incoming>(Inc2));
    Phi->removeIncoming(1);
    ASSERT_EQ(Phi->getNumIncoming(), 1u);
    EXPECT_EQ(Phi->getIncomingBlock(0), B0);
    EXPECT_EQ(Phi->getIncomingValue(0), V0);
  }
  {
    PhiInstruction::Incoming Inc3[] = {{B0, V0}, {B1, V1}, {B2, V2}};
    auto *Phi = F.createInstruction<PhiInstruction>(
        false, *Entry, I32, llvm::ArrayRef<PhiInstruction::Incoming>(Inc3));
    Phi->removeIncoming(0);
    ASSERT_EQ(Phi->getNumIncoming(), 2u);
    EXPECT_EQ(Phi->getIncomingBlock(0), B1);
    EXPECT_EQ(Phi->getIncomingValue(0), V1);
    EXPECT_EQ(Phi->getIncomingBlock(1), B2);
    EXPECT_EQ(Phi->getIncomingValue(1), V2);
  }
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, ConstBrIfStripsPhiOnLiveDropTarget) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Left = F.createBasicBlock();
  MBasicBlock *Merge = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Left);
  F.appendBlock(Merge);

  auto *Zero = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 0));
  auto *FromEntry = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 1));
  F.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Zero, Merge, Left);
  Entry->addSuccessor(Merge);
  Entry->addSuccessor(Left);

  auto *FromLeft = F.createInstruction<ConstantInstruction>(
      false, *Left, I32, *MConstantInt::get(Ctx, *I32, 42));
  F.createInstruction<BrInstruction>(true, *Left, Ctx, Merge);
  Left->addSuccessor(Merge);

  PhiInstruction::Incoming Inc[] = {{Entry, FromEntry}, {Left, FromLeft}};
  auto *Phi = F.createInstruction<PhiInstruction>(
      false, *Merge, I32, llvm::ArrayRef<PhiInstruction::Incoming>(Inc));
  Merge->addStatement(Phi);
  F.createInstruction<ReturnInstruction>(true, *Merge, I32, Phi);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  ASSERT_EQ(Phi->getNumIncoming(), 1u);
  EXPECT_EQ(Phi->getIncomingBlock(0), Left);
  EXPECT_EQ(Phi->getIncomingValue(0), FromLeft);
  EXPECT_EQ(dumpFunc(F).find("br_if"), std::string::npos) << dumpFunc(F);
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, ConstZeroBrIfWithoutFalseFallsThrough) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Trap = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Trap);

  auto *Zero = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 0));
  F.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Zero, Trap);
  Entry->addSuccessor(Trap);
  auto *Seven = F.createInstruction<ConstantInstruction>(
      false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 7));
  auto *Add = F.createInstruction<BinaryInstruction>(false, *Entry, OP_add, I32,
                                                     Zero, Seven);
  auto *Ret = F.createInstruction<ReturnInstruction>(true, *Entry, I32, Add);

  auto *Z = F.createInstruction<ConstantInstruction>(
      false, *Trap, I32, *MConstantInt::get(Ctx, *I32, 0));
  F.createInstruction<ReturnInstruction>(true, *Trap, I32, Z);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  DeadMBasicBlockElim DCE;
  DCE.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("br_if"), std::string::npos) << Dump;
  EXPECT_TRUE(llvm::isa<ConstantInstruction>(Ret->getOperand<0>())) << Dump;
  EXPECT_NE(Dump.find("const.i32 7"), std::string::npos) << Dump;
  EXPECT_TRUE(Trap->empty()) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, ConstBrIfBecomesUncondAndKillsDeadBlock) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *BB0 = F.createBasicBlock();
  MBasicBlock *BB1 = F.createBasicBlock();
  MBasicBlock *BB2 = F.createBasicBlock();
  MBasicBlock *BB3 = F.createBasicBlock();
  F.appendBlock(BB0);
  F.appendBlock(BB1);
  F.appendBlock(BB2);
  F.appendBlock(BB3);

  auto *One = F.createInstruction<ConstantInstruction>(
      false, *BB0, I32, *MConstantInt::get(Ctx, *I32, 1));
  F.createInstruction<BrIfInstruction>(true, *BB0, Ctx, One, BB1, BB2);
  BB0->addSuccessor(BB1);
  BB0->addSuccessor(BB2);

  auto *X1 = F.createInstruction<DreadInstruction>(false, *BB1, I32, 0);
  auto *C1 = F.createInstruction<ConstantInstruction>(
      false, *BB1, I32, *MConstantInt::get(Ctx, *I32, 1));
  auto *Add1 =
      F.createInstruction<BinaryInstruction>(false, *BB1, OP_add, I32, X1, C1);
  F.createInstruction<DassignInstruction>(true, *BB1, &Ctx.VoidType, Add1, 0);
  F.createInstruction<BrInstruction>(true, *BB1, Ctx, BB3);
  BB1->addSuccessor(BB3);

  auto *X2 = F.createInstruction<DreadInstruction>(false, *BB2, I32, 0);
  auto *C2 = F.createInstruction<ConstantInstruction>(
      false, *BB2, I32, *MConstantInt::get(Ctx, *I32, 2));
  auto *Add2 =
      F.createInstruction<BinaryInstruction>(false, *BB2, OP_add, I32, X2, C2);
  F.createInstruction<DassignInstruction>(true, *BB2, &Ctx.VoidType, Add2, 0);
  F.createInstruction<BrInstruction>(true, *BB2, Ctx, BB3);
  BB2->addSuccessor(BB3);

  auto *X3 = F.createInstruction<DreadInstruction>(false, *BB3, I32, 0);
  F.createInstruction<ReturnInstruction>(true, *BB3, I32, X3);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);
  DeadMBasicBlockElim DCE;
  DCE.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("br_if"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("br @1"), std::string::npos) << Dump;
  EXPECT_TRUE(BB2->empty()) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, DeadBlockEliminationPreservesLivePredecessorOrder) {
  CompileContext Ctx;
  MType *I32 = &CompileContext::I32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Left = F.createBasicBlock();
  MBasicBlock *Right = F.createBasicBlock();
  MBasicBlock *Dead = F.createBasicBlock();
  MBasicBlock *Merge = F.createBasicBlock();
  for (auto *BB : {Entry, Left, Right, Dead, Merge}) {
    F.appendBlock(BB);
  }

  auto *Cond = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
  F.createInstruction<BrIfInstruction>(true, *Entry, Ctx, Cond, Left, Right);
  Entry->addSuccessor(Left);
  Entry->addSuccessor(Right);
  for (auto *Pred : {Dead, Left, Right}) {
    F.createInstruction<BrInstruction>(true, *Pred, Ctx, Merge);
    Pred->addSuccessor(Merge);
  }
  auto *Result = F.createInstruction<DreadInstruction>(false, *Merge, I32, 0);
  F.createInstruction<ReturnInstruction>(true, *Merge, I32, Result);

  DeadMBasicBlockElim DCE;
  DCE.runOnMFunction(F);

  const auto LiveEdges = Merge->predecessors();
  const std::vector<MBasicBlock *> Predecessors(LiveEdges.begin(),
                                                LiveEdges.end());
  EXPECT_EQ(Predecessors, (std::vector<MBasicBlock *>{Left, Right}));
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, HoistsNonZeroFPConstOutOfNonEntryBlock) {
  CompileContext Ctx;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F64, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Body = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Body);

  F.createInstruction<BrInstruction>(true, *Entry, Ctx, Body);
  Entry->addSuccessor(Body);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Body, F64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Body, F64, *MConstantFloat::get(Ctx, *F64, 0.2));
  auto *Mul = F.createInstruction<BinaryInstruction>(false, *Body, OP_mul, F64,
                                                     Param, C);
  F.createInstruction<ReturnInstruction>(true, *Body, F64, Mul);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("var $1"), std::string::npos) << Dump;
  const auto At0 = Dump.find("@0:");
  const auto At1 = Dump.find("@1:");
  ASSERT_NE(At0, std::string::npos) << Dump;
  ASSERT_NE(At1, std::string::npos) << Dump;
  const std::string EntryDump = Dump.substr(At0, At1 - At0);
  const std::string BodyDump = Dump.substr(At1);
  EXPECT_NE(EntryDump.find("const.f64"), std::string::npos) << Dump;
  EXPECT_EQ(BodyDump.find("const.f64"), std::string::npos) << Dump;
  EXPECT_NE(BodyDump.find("mul"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, DoesNotHoistPlusZeroFPConst) {
  CompileContext Ctx;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F64, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Body = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Body);

  F.createInstruction<BrInstruction>(true, *Entry, Ctx, Body);
  Entry->addSuccessor(Body);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Body, F64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Body, F64, *MConstantFloat::get(Ctx, *F64, 0.0));
  auto *Add = F.createInstruction<BinaryInstruction>(false, *Body, OP_add, F64,
                                                     Param, C);
  F.createInstruction<ReturnInstruction>(true, *Body, F64, Add);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("var $1"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.f64"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, HoistsMinusZeroFPConst) {
  CompileContext Ctx;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F64, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Body = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Body);

  F.createInstruction<BrInstruction>(true, *Entry, Ctx, Body);
  Entry->addSuccessor(Body);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Body, F64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Body, F64,
      *MConstantFloat::get(
          Ctx, *F64,
          llvm::APFloat::getZero(llvm::APFloat::IEEEdouble(), true)));
  auto *Add = F.createInstruction<BinaryInstruction>(false, *Body, OP_add, F64,
                                                     Param, C);
  F.createInstruction<ReturnInstruction>(true, *Body, F64, Add);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("var $1"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, HoistsF32AndDedupsRepeatedConst) {
  CompileContext Ctx;
  MType *F32 = &CompileContext::F32Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F32, {F32}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Body = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Body);

  F.createInstruction<BrInstruction>(true, *Entry, Ctx, Body);
  Entry->addSuccessor(Body);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Body, F32, 0);
  auto *C0 = F.createInstruction<ConstantInstruction>(
      false, *Body, F32, *MConstantFloat::get(Ctx, *F32, 0.2f));
  auto *C1 = F.createInstruction<ConstantInstruction>(
      false, *Body, F32, *MConstantFloat::get(Ctx, *F32, 0.2f));
  auto *Mul = F.createInstruction<BinaryInstruction>(false, *Body, OP_mul, F32,
                                                     Param, C0);
  auto *Add = F.createInstruction<BinaryInstruction>(false, *Body, OP_add, F32,
                                                     Mul, C1);
  F.createInstruction<ReturnInstruction>(true, *Body, F32, Add);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_NE(Dump.find("var $1"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("var $2"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, DoesNotHoistWhenEntryHasPredecessor) {
  CompileContext Ctx;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F64, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  MBasicBlock *Body = F.createBasicBlock();
  F.appendBlock(Entry);
  F.appendBlock(Body);

  F.createInstruction<BrInstruction>(true, *Entry, Ctx, Body);
  Entry->addSuccessor(Body);
  F.createInstruction<BrInstruction>(true, *Body, Ctx, Entry);
  Body->addSuccessor(Entry);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Body, F64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Body, F64, *MConstantFloat::get(Ctx, *F64, 0.2));
  auto *Mul = F.createInstruction<BinaryInstruction>(false, *Body, OP_mul, F64,
                                                     Param, C);
  F.createInstruction<ReturnInstruction>(true, *Body, F64, Mul);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("var $1"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeLitmus, DoesNotHoistFPConstUsedOnlyInEntry) {
  CompileContext Ctx;
  MType *F64 = &CompileContext::F64Type;
  MFunction F(Ctx, 0);
  F.setFunctionType(MFunctionType::create(Ctx, *F64, {F64}));
  MBasicBlock *Entry = F.createBasicBlock();
  F.appendBlock(Entry);

  auto *Param = F.createInstruction<DreadInstruction>(false, *Entry, F64, 0);
  auto *C = F.createInstruction<ConstantInstruction>(
      false, *Entry, F64, *MConstantFloat::get(Ctx, *F64, 0.2));
  auto *Mul = F.createInstruction<BinaryInstruction>(false, *Entry, OP_mul, F64,
                                                     Param, C);
  F.createInstruction<ReturnInstruction>(true, *Entry, F64, Mul);

  MIRPeephole Peep;
  Peep.runOnMFunction(F);

  const std::string Dump = dumpFunc(F);
  EXPECT_EQ(Dump.find("var $1"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.f64"), std::string::npos) << Dump;
  finishLitmus(F);
}

TEST(MIRPeepholeWasm, DivideDetectionIgnoresBytesInsideAnImmediate) {
  CompileContext Ctx;
  auto Disasm = makeX86Disassembler(Ctx);
  ASSERT_NE(Disasm, nullptr);
  // mov eax, 0xf8f7; ret. The immediate contains the byte sequence for IDIV.
  const uint8_t WithImmediate[] = {0xb8, 0xf7, 0xf8, 0x00, 0x00, 0xc3};
  std::vector<llvm::MCInst> Code;
  ASSERT_NO_FATAL_FAILURE(decodeX86(*Disasm, WithImmediate, Code));
  EXPECT_FALSE(hasIntegerDiv(Code));

  const uint8_t WithDiv[] = {0xf7, 0xf8, 0xc3}; // idiv eax; ret
  Code.clear();
  ASSERT_NO_FATAL_FAILURE(decodeX86(*Disasm, WithDiv, Code));
  EXPECT_TRUE(hasIntegerDiv(Code));
}

TEST(MIRPeepholeWasm, MultipassMatchesExpected) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  // The disassembly checks use adjacent function addresses. Compile one
  // text section so their ranges stay within the same object.
  auto RT = makeRuntime(RunMode::MultipassMode, /*DisableMT=*/true);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("peep", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet) << ModRet.getError().getFormattedMessage();
  Isolation *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(**ModRet);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  Instance *Inst = *InstRet;

  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eqz", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eqz", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eqz", 2), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eqz", -1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "clz_eqz", static_cast<int32_t>(0x80000000u)),
            1);
  EXPECT_EQ(callI32(*RT, *Inst, "clz_eqz", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eq4", 16), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "ctz_eq4", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "select_eq_true", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "select_eq_true", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "add0", 42), 42);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u8", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u8", 7), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u8", 8), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u8", 9), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u8", -1), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "div_u8", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "div_u8", 7), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "div_u8", 8), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "div_u8", 9), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "div_u8", -1),
            static_cast<int32_t>(0x1fffffffu));
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u6", 10), 4);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_s8", -5), -5);
  EXPECT_EQ(callI32(*RT, *Inst, "rem_u_hi", static_cast<int32_t>(0x80000001u)),
            1);
  EXPECT_EQ(callI32(*RT, *Inst, "const_if_true", 10), 11);
  EXPECT_EQ(callI32(*RT, *Inst, "const_if_false", 10), 12);
  EXPECT_EQ(callI32(*RT, *Inst, "f8", 9), 9);
  EXPECT_EQ(callI32(*RT, *Inst, "f9", 9), 9);
  EXPECT_EQ(callI32(*RT, *Inst, "f12", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f12", 16), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f13", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f13", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f15", 0), 5);
  EXPECT_EQ(callI32(*RT, *Inst, "const_br_if_fallthrough", 0), 1);

  int32_t TrapOut = 0;
  EXPECT_FALSE(tryCallI32(*RT, *Inst, "div_u0", 1, TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_FALSE(tryCallI32(*RT, *Inst, "rem1_of_div0", 1, TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_FALSE(tryCallI32(*RT, *Inst, "rem1_of_oob_load", 0, TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_FALSE(tryCallNoArg(*RT, *Inst, "rem1_of_trunc_s_nan", TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_FALSE(tryCallNoArg(*RT, *Inst, "rem1_of_trunc_s_ovf", TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_FALSE(tryCallNoArg(*RT, *Inst, "rem1_of_trunc_u_nan", TrapOut));
  EXPECT_TRUE(Inst->hasError()) << Inst->getError().getFormattedMessage();
  Inst->clearError();
  EXPECT_EQ(callI32(*RT, *Inst, "rem1_of_call", 42), 0);
  EXPECT_EQ(callI32NoArg(*RT, *Inst, "g"), 1);

  CompileContext DecodeCtx;
  auto Disasm = makeX86Disassembler(DecodeCtx);
  ASSERT_NE(Disasm, nullptr);
  size_t RemLen = 0;
  const uint8_t *RemBytes = jitFuncBytes(*Inst->getModule(), "rem_u8", RemLen);
  ASSERT_NE(RemBytes, nullptr);
  std::vector<llvm::MCInst> RemCode;
  ASSERT_NO_FATAL_FAILURE(decodeX86(*Disasm, {RemBytes, RemLen}, RemCode));
  EXPECT_FALSE(hasIntegerDiv(RemCode)) << "wasm rem_u by 8 still emits DIV";
  EXPECT_TRUE(hasOpcode(
      RemCode, {llvm::X86::AND32i32, llvm::X86::AND32ri8, llvm::X86::AND32ri},
      7))
      << "wasm rem_u by 8 should AND with 7";
  size_t DivLen = 0;
  const uint8_t *DivBytes = jitFuncBytes(*Inst->getModule(), "div_u8", DivLen);
  ASSERT_NE(DivBytes, nullptr);
  std::vector<llvm::MCInst> DivCode;
  ASSERT_NO_FATAL_FAILURE(decodeX86(*Disasm, {DivBytes, DivLen}, DivCode));
  EXPECT_FALSE(hasIntegerDiv(DivCode)) << "wasm div_u by 8 still emits DIV";
  EXPECT_TRUE(hasOpcode(DivCode, {llvm::X86::SHR32ri}, 3))
      << "wasm div_u by 8 should SHR by 3";
  EXPECT_EQ(callI32(*RT, *Inst, "mul8", 3), 24);
  EXPECT_EQ(callI32(*RT, *Inst, "add_reassoc", 1), 10417);
  EXPECT_EQ(callI32(*RT, *Inst, "count_lt", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "count_lt", 5), 5);
  EXPECT_EQ(callI32(*RT, *Inst, "count_lt", 1), 1);
  EXPECT_DOUBLE_EQ(callF64(*RT, *Inst, "scale02", 0), 0.0);
  EXPECT_DOUBLE_EQ(callF64(*RT, *Inst, "scale02", 5), 2.0);
  EXPECT_EQ(callI32(*RT, *Inst, "i32_slt0", -1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "i32_ult0", -1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "i32_slt_min", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "i32_ult_min", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "i32_ult_min", -1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "i64_slt0", -1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "i64_ult0", -1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_nan", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_lt_nan", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_eq_nan", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_ne_nan", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_eq_signed_zero", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_inf", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_ninf", 0), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "if_slt", -1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "if_slt", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_nan", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_2", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_2", 3), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_lt_2", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_lt_2", 3), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_nan_lhs", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_gt_nan_rhs", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_lt_nan_lhs", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f64_lt_nan_rhs", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f32_gt_2", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f32_gt_2", 3), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f32_lt_2", 1), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "f32_lt_2", 3), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "f32_gt_nan", 1), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_2", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_2", 3), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_2", 1), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_2", 3), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_nan_7_3", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_2_short", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_2_short", 2), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_2_short", 3), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_2_short", 1), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_2_short", 2), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_2_short", 3), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_nan_short", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_gt_nan_short", 3), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f64_lt_nan_lhs_short", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f32_gt_2_short", 1), 3);
  EXPECT_EQ(callI32(*RT, *Inst, "if_f32_gt_2_short", 3), 7);
  EXPECT_EQ(callI32(*RT, *Inst, "div8", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "div8", 8), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "div8", -9), -1);
  EXPECT_EQ(callI32(*RT, *Inst, "div8", static_cast<int32_t>(0x80000000u)),
            static_cast<int32_t>(0xf0000000u));
  EXPECT_EQ(callI32(*RT, *Inst, "udiv20", 0), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv20", 19), 0);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv20", 20), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv20", -1), 214748364);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv7", 13), 1);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv7", 14), 2);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv7", -1), 613566756);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv10", 99), 9);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv10", 100), 10);
  EXPECT_EQ(callI32(*RT, *Inst, "udiv8", 16), 2);
  EXPECT_EQ(callI32(*RT, *Inst, "const_udiv20", 0), 6172);
}

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
TEST(MIRPeepholeWasm, SinglepassMatchesMultipass) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  auto RTM = makeRuntime(RunMode::MultipassMode);
  auto RTS = makeRuntime(RunMode::SinglepassMode);
  ASSERT_NE(RTM, nullptr);
  ASSERT_NE(RTS, nullptr);
  auto ModM = RTM->loadModule("peepm", Bytes.data(), Bytes.size());
  auto ModS = RTS->loadModule("peeps", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModM);
  ASSERT_TRUE(ModS);
  Isolation *IsoM = RTM->createManagedIsolation();
  Isolation *IsoS = RTS->createManagedIsolation();
  auto InstM = IsoM->createInstance(**ModM);
  auto InstS = IsoS->createInstance(**ModS);
  ASSERT_TRUE(InstM);
  ASSERT_TRUE(InstS);

  const int32_t Inputs[] = {0,  1,  2,  4,
                            16, -1, 42, static_cast<int32_t>(0x80000000u)};
  const char *Fns[] = {"udiv20",
                       "udiv10",
                       "udiv7",
                       "udiv8",
                       "mul8",
                       "add_reassoc",
                       "ctz_eqz",
                       "clz_eqz",
                       "ctz_eq4",
                       "select_eq_true",
                       "add0",
                       "rem_u8",
                       "div_u8",
                       "rem_u6",
                       "rem_s8",
                       "f3",
                       "f4",
                       "f8",
                       "f9",
                       "f12",
                       "f13",
                       "f14",
                       "i32_slt0",
                       "i32_ult0",
                       "i32_slt_min",
                       "i32_ult_min",
                       "i64_slt0",
                       "i64_ult0",
                       "if_slt",
                       "f64_gt_nan",
                       "f64_eq_nan",
                       "f64_ne_nan",
                       "f64_eq_signed_zero",
                       "if_f64_gt_nan",
                       "f64_gt_2",
                       "f64_lt_2",
                       "f64_gt_nan_lhs",
                       "f64_gt_nan_rhs",
                       "f64_lt_nan_lhs",
                       "f64_lt_nan_rhs",
                       "f32_gt_2",
                       "f32_lt_2",
                       "f32_gt_nan",
                       "if_f64_gt_2",
                       "if_f64_lt_2",
                       "if_f64_gt_nan_7_3",
                       "if_f64_gt_2_short",
                       "if_f64_lt_2_short",
                       "if_f64_gt_nan_short",
                       "if_f64_lt_nan_lhs_short",
                       "if_f32_gt_2_short"};
  for (const char *Fn : Fns) {
    for (int32_t X : Inputs) {
      EXPECT_EQ(callI32(*RTM, **InstM, Fn, X), callI32(*RTS, **InstS, Fn, X))
          << Fn << " x=" << X;
    }
  }
  // Negative bounds, including INT_MIN, take the signed ge_s exit
  // immediately. Very large positive bounds are the expensive ones.
  const int32_t LoopInputs[] = {
      0, 1, 2, 4, 5, -1, static_cast<int32_t>(0x80000000u)};
  for (int32_t X : LoopInputs) {
    EXPECT_EQ(callI32(*RTM, **InstM, "count_lt", X),
              callI32(*RTS, **InstS, "count_lt", X))
        << "count_lt x=" << X;
    EXPECT_DOUBLE_EQ(callF64(*RTM, **InstM, "scale02", X),
                     callF64(*RTS, **InstS, "scale02", X))
        << "scale02 x=" << X;
  }
}

TEST(MIRPeepholeWasm, SinglepassLinksCallsAcrossCompileRanges) {
  constexpr uint32_t NumFunctions = 160;
  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0};
  auto AppendULEB = [](std::vector<uint8_t> &Bytes, uint32_t Value) {
    while (Value >= 0x80) {
      Bytes.push_back((Value & 0x7f) | 0x80);
      Value >>= 7;
    }
    Bytes.push_back(Value);
  };
  auto AppendSection = [&](uint8_t Id, const std::vector<uint8_t> &Payload) {
    Wasm.push_back(Id);
    AppendULEB(Wasm, Payload.size());
    Wasm.insert(Wasm.end(), Payload.begin(), Payload.end());
  };
  AppendSection(1, {1, 0x60, 0, 1, 0x7f}); // () -> i32
  std::vector<uint8_t> Functions;
  AppendULEB(Functions, NumFunctions);
  Functions.resize(Functions.size() + NumFunctions, 0);
  AppendSection(3, Functions);
  AppendSection(7, {1, 4, 'm', 'a', 'i', 'n', 0, 0});

  std::vector<uint8_t> Code;
  AppendULEB(Code, NumFunctions);
  for (uint32_t I = 0; I < NumFunctions; ++I) {
    // Keep the code section above the parallel compilation threshold.
    std::vector<uint8_t> Body(480, 0x01); // nop
    Body[0] = 0;                          // no locals
    if (I == 0 || I == NumFunctions - 1) {
      Body.push_back(0x10); // call
      AppendULEB(Body, I == 0 ? NumFunctions - 1 : 1);
      Body.insert(Body.end(), {0x41, 1, 0x6a}); // i32.const 1; i32.add
    } else {
      Body.insert(Body.end(), {0x41, 40}); // i32.const 40
    }
    Body.push_back(0x0b); // end
    AppendULEB(Code, Body.size());
    Code.insert(Code.end(), Body.begin(), Body.end());
  }
  AppendSection(10, Code);

  auto RT = makeRuntime(RunMode::SinglepassMode);
  ASSERT_NE(RT, nullptr);
  auto Mod = RT->loadModule("cross-ranges", Wasm.data(), Wasm.size());
  ASSERT_TRUE(Mod);
  auto *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto Inst = Iso->createInstance(**Mod);
  ASSERT_TRUE(Inst);
  EXPECT_EQ(callI32NoArg(*RT, **Inst, "main"), 42);
}
#endif

TEST(MIRPeepholeConcurrent, ParallelCompileAndExecute) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  constexpr int kThreads = 8;
  constexpr int kIters = 40;
  std::atomic<int> Failures{0};
  std::vector<std::thread> Threads;
  Threads.reserve(kThreads);
  for (int T = 0; T < kThreads; ++T) {
    Threads.emplace_back([&, T] {
      for (int I = 0; I < kIters; ++I) {
        auto RT = makeRuntime(RunMode::MultipassMode, /*DisableMT=*/false);
        if (!RT) {
          Failures++;
          return;
        }
        auto ModRet =
            RT->loadModule("peep" + std::to_string(T) + "_" + std::to_string(I),
                           Bytes.data(), Bytes.size());
        if (!ModRet) {
          Failures++;
          return;
        }
        Isolation *Iso = RT->createManagedIsolation();
        auto InstRet = Iso->createInstance(**ModRet);
        if (!InstRet) {
          Failures++;
          return;
        }
        Instance *Inst = *InstRet;
        int32_t V = 0;
        const int32_t Sign = static_cast<int32_t>(0x80000000u);
        if (!tryCallI32(*RT, *Inst, "ctz_eqz", 1, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "clz_eqz", Sign, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "select_eq_true", 1, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "add0", 7, V) || V != 7 ||
            !tryCallI32(*RT, *Inst, "const_if_true", 3, V) || V != 4 ||
            !tryCallI32(*RT, *Inst, "const_if_false", 3, V) || V != 5 ||
            !tryCallI32(*RT, *Inst, "f8", 9, V) || V != 9 ||
            !tryCallI32(*RT, *Inst, "f9", 9, V) || V != 9 ||
            !tryCallI32(*RT, *Inst, "f12", 16, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "f13", 0, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "f15", 0, V) || V != 5 ||
            !tryCallI32(*RT, *Inst, "const_br_if_fallthrough", 0, V) ||
            V != 1 || !tryCallI32(*RT, *Inst, "div8", -9, V) || V != -1 ||
            !tryCallI32(*RT, *Inst, "count_lt", 5, V) || V != 5 ||
            !tryCallI32(*RT, *Inst, "f64_gt_2", 3, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "f64_lt_2", 3, V) || V != 0 ||
            !tryCallI32(*RT, *Inst, "if_f64_gt_2", 3, V) || V != 7 ||
            !tryCallI32(*RT, *Inst, "if_f64_lt_2", 3, V) || V != 3 ||
            !tryCallI32(*RT, *Inst, "if_f64_gt_2_short", 3, V) || V != 7 ||
            !tryCallI32(*RT, *Inst, "if_f64_lt_2_short", 3, V) || V != 3 ||
            !tryCallI32(*RT, *Inst, "if_f64_gt_nan_short", 1, V) || V != 3) {
          Failures++;
          return;
        }
        double D = 0.0;
        if (!tryCallF64(*RT, *Inst, "scale02", 5, D) || !isCloseToTwo(D)) {
          Failures++;
          return;
        }
      }
    });
  }
  for (auto &Th : Threads) {
    Th.join();
  }
  EXPECT_EQ(Failures.load(), 0);
}

#ifdef ZEN_ENABLE_MULTIPASS_JIT
// Per-runtime lazy compile (do not share one Instance across threads).
TEST(MIRPeepholeConcurrent, ParallelLazyCompileAndExecute) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  constexpr int kThreads = 8;
  constexpr int kIters = 20;
  std::atomic<int> Failures{0};
  std::vector<std::thread> Threads;
  Threads.reserve(kThreads);
  for (int T = 0; T < kThreads; ++T) {
    Threads.emplace_back([&, T] {
      for (int I = 0; I < kIters; ++I) {
        auto RT = makeRuntime(RunMode::MultipassMode, /*DisableMT=*/false,
                              /*Lazy=*/true);
        if (!RT) {
          Failures++;
          return;
        }
        auto ModRet = RT->loadModule("lazypeep" + std::to_string(T) + "_" +
                                         std::to_string(I),
                                     Bytes.data(), Bytes.size());
        if (!ModRet) {
          Failures++;
          return;
        }
        Isolation *Iso = RT->createManagedIsolation();
        auto InstRet = Iso->createInstance(**ModRet);
        if (!InstRet) {
          Failures++;
          return;
        }
        Instance *Inst = *InstRet;
        int32_t V = 0;
        const char *Fns[] = {"f0",  "f1",  "f2",  "f3", "f4",  "f5",
                             "f6",  "f7",  "f8",  "f9", "f10", "f11",
                             "f12", "f13", "f14", "f15"};
        for (const char *Fn : Fns) {
          if (!tryCallI32(*RT, *Inst, Fn, 1, V)) {
            Failures++;
            return;
          }
        }
        if (!tryCallI32(*RT, *Inst, "f15", 0, V) || V != 5 ||
            !tryCallI32(*RT, *Inst, "f8", 11, V) || V != 11 ||
            !tryCallI32(*RT, *Inst, "f13", 0, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "count_lt", 5, V) || V != 5 ||
            !tryCallI32(*RT, *Inst, "f64_gt_2", 3, V) || V != 1 ||
            !tryCallI32(*RT, *Inst, "f64_lt_2", 3, V) || V != 0 ||
            !tryCallI32(*RT, *Inst, "if_f64_gt_2_short", 3, V) || V != 7 ||
            !tryCallI32(*RT, *Inst, "if_f64_lt_2_short", 1, V) || V != 7) {
          Failures++;
          return;
        }
        double D = 0.0;
        if (!tryCallF64(*RT, *Inst, "scale02", 5, D) || !isCloseToTwo(D)) {
          Failures++;
          return;
        }
      }
    });
  }
  for (auto &Th : Threads) {
    Th.join();
  }
  EXPECT_EQ(Failures.load(), 0);
}

TEST(MIRPeepholeConcurrent, LazyJitWarmupThenReplay) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  auto RT = makeRuntime(RunMode::MultipassMode, /*DisableMT=*/false,
                        /*Lazy=*/true);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("peeplazy", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet) << ModRet.getError().getFormattedMessage();
  Isolation *Iso = RT->createManagedIsolation();
  auto InstRet = Iso->createInstance(**ModRet);
  ASSERT_TRUE(InstRet) << InstRet.getError().getFormattedMessage();
  Instance *Inst = *InstRet;

  const char *Fns[] = {"f0", "f1", "f2",  "f3",  "f4",  "f5",  "f6",  "f7",
                       "f8", "f9", "f10", "f11", "f12", "f13", "f14", "f15"};
  for (const char *Fn : Fns) {
    (void)callI32(*RT, *Inst, Fn, 1);
  }
  EXPECT_EQ(callI32(*RT, *Inst, "count_lt", 5), 5);
  EXPECT_DOUBLE_EQ(callF64(*RT, *Inst, "scale02", 5), 2.0);
  ASSERT_FALSE(Inst->hasError()) << Inst->getError().getFormattedMessage();

  constexpr int kIters = 200;
  for (int I = 0; I < kIters; ++I) {
    const char *Fn = Fns[static_cast<unsigned>(I) % 16];
    int32_t Arg = (I & 1) ? 1 : static_cast<int32_t>(0x80000000u);
    int32_t Got = callI32(*RT, *Inst, Fn, Arg);
    if (std::string(Fn) == "f15") {
      EXPECT_EQ(Got, 5);
    }
    if (std::string(Fn) == "f8" || std::string(Fn) == "f9") {
      EXPECT_EQ(Got, Arg);
    }
    if (std::string(Fn) == "f12" || std::string(Fn) == "f13") {
      EXPECT_EQ(Got, 1);
    }
    if ((I % 20) == 0) {
      EXPECT_EQ(callI32(*RT, *Inst, "count_lt", 5), 5);
      EXPECT_DOUBLE_EQ(callF64(*RT, *Inst, "scale02", 5), 2.0);
    }
  }
  EXPECT_FALSE(Inst->hasError()) << Inst->getError().getFormattedMessage();
}
#endif

TEST(MIRPeepholePerf, Microbenchmarks) {
  auto Bytes = loadPeepholeWasm();
  ASSERT_FALSE(Bytes.empty());
  auto RT = makeRuntime(RunMode::MultipassMode, /*DisableMT=*/true);
  ASSERT_NE(RT, nullptr);
  auto ModRet = RT->loadModule("peepbench", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet);
  Isolation *Iso = RT->createManagedIsolation();
  auto InstRet = Iso->createInstance(**ModRet);
  ASSERT_TRUE(InstRet);
  Instance *Inst = *InstRet;

  const char *Names[] = {"bench_ctz_eqz",  "bench_select", "bench_algebra",
                         "bench_const_br", "bench_mixed",  "bitmix",
                         "bench_div8",     "bench_udiv20"};
  constexpr int32_t kIters = 2000000;
  std::printf("\nMIR peephole microbench (multipass, %d loop iters, 3 runs)\n",
              kIters);
  for (const char *Name : Names) {
    // Warmup
    (void)callI32(*RT, *Inst, Name, 1000);
    double BestMs = 1e100;
    double SumMs = 0;
    for (int R = 0; R < 3; ++R) {
      auto T0 = std::chrono::steady_clock::now();
      int32_t Ret = callI32(*RT, *Inst, Name, kIters);
      auto T1 = std::chrono::steady_clock::now();
      double Ms = std::chrono::duration<double, std::milli>(T1 - T0).count();
      BestMs = std::min(BestMs, Ms);
      SumMs += Ms;
      (void)Ret;
    }
    std::printf("  %-16s  best=%.3f ms  mean=%.3f ms\n", Name, BestMs,
                SumMs / 3.0);
  }
}

// The long-block constant index must have the same local dataflow semantics as
// prefix scans. Exercise both short and long blocks, including repeated writes.
TEST(MIRPeepholeLitmus, AssignmentLookupUsesPreviousValueDuringSelfUpdate) {
  for (unsigned Padding : {0u, 48u}) {
    SCOPED_TRACE(Padding);
    MirBuilder B;
    B.F.createVariable(B.I32);
    B.F.createVariable(B.I32);
    auto Assign = [&](uint32_t Var, MInstruction *Value) {
      B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                                Value, Var);
    };
    Assign(1, B.iconst(7));
    for (unsigned I = 0; I < Padding; ++I) {
      Assign(2, B.iconst(I));
    }
    auto Read = [&] {
      return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32, 1);
    };
    Assign(1, B.bin(OP_add, Read(), B.iconst(5)));
    B.ret(B.bin(OP_add, Read(), B.iconst(2)));
    B.run();
    auto *Ret = llvm::cast<ReturnInstruction>(*std::prev(B.Entry->end()));
    auto *C = llvm::dyn_cast<ConstantInstruction>(Ret->getOperand<0>());
    ASSERT_NE(C, nullptr) << dumpFunc(B.F);
    EXPECT_EQ(
        llvm::cast<MConstantInt>(C->getConstant()).getValue().getZExtValue(),
        14u);
  }
}

TEST(MIRPeepholeLitmus, DynamicAssignmentKillsEarlierConstant) {
  for (unsigned Padding : {0u, 48u}) {
    SCOPED_TRACE(Padding);
    MirBuilder B;
    B.F.createVariable(B.I32);
    B.F.createVariable(B.I32);
    B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                              B.iconst(7), 1);
    for (unsigned I = 0; I < Padding; ++I) {
      B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                                B.iconst(I), 2);
    }
    B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                              B.param(), 1);
    auto *Read =
        B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32, 1);
    B.ret(B.bin(OP_add, Read, B.iconst(5)));
    B.run();
    auto *Ret = llvm::cast<ReturnInstruction>(*std::prev(B.Entry->end()));
    EXPECT_TRUE(Ret->getOperand<0>()->getKind() == MInstruction::BINARY)
        << dumpFunc(B.F);
  }
}

TEST(MIRPeepholeLitmus, AssignmentIndexDoesNotCrossBlockBoundary) {
  MirBuilder B;
  B.F.createVariable(B.I32);
  B.F.createVariable(B.I32);
  auto *Arm = B.F.createBasicBlock();
  B.F.appendBlock(Arm);
  auto *Next = B.F.createBasicBlock();
  B.F.appendBlock(Next);
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.param(), 1);
  B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(), Arm,
                                         Next);
  B.Entry->addSuccessor(Arm);
  B.Entry->addSuccessor(Next);
  B.F.createInstruction<DassignInstruction>(true, *Arm, &B.Ctx.VoidType,
                                            B.iconst(7), 1);
  for (unsigned I = 0; I < 48; ++I) {
    B.F.createInstruction<DassignInstruction>(true, *Arm, &B.Ctx.VoidType,
                                              B.iconst(I), 2);
  }
  Arm->addSuccessor(Next);
  B.F.createInstruction<BrInstruction>(true, *Arm, B.Ctx, Next);
  for (unsigned I = 0; I < 48; ++I) {
    B.F.createInstruction<DassignInstruction>(true, *Next, &B.Ctx.VoidType,
                                              B.iconst(I), 2);
  }
  auto *Read = B.F.createInstruction<DreadInstruction>(false, *Next, B.I32, 1);
  auto *Sum = B.F.createInstruction<BinaryInstruction>(
      false, *Next, OP_add, B.I32, Read, B.iconst(5));
  auto *Ret = B.F.createInstruction<ReturnInstruction>(true, *Next, B.I32, Sum);
  B.run();
  EXPECT_TRUE(Ret->getOperand<0>()->getKind() == MInstruction::BINARY)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeLitmus, ReusedPassDoesNotReuseAssignmentFromPreviousFunction) {
  MirBuilder A;
  MirBuilder B;
  auto Prepare = [](MirBuilder &M, bool Known) {
    M.F.createVariable(M.I32);
    M.F.createVariable(M.I32);
    if (Known) {
      M.F.createInstruction<DassignInstruction>(true, *M.Entry, &M.Ctx.VoidType,
                                                M.iconst(7), 1);
    }
    for (unsigned I = 0; I < 48; ++I) {
      M.F.createInstruction<DassignInstruction>(true, *M.Entry, &M.Ctx.VoidType,
                                                M.iconst(I), 2);
    }
    auto *Read =
        M.F.createInstruction<DreadInstruction>(false, *M.Entry, M.I32, 1);
    M.ret(M.bin(OP_add, Read, M.iconst(5)));
  };
  Prepare(A, true);
  Prepare(B, false);
  MIRPeephole Pass;
  Pass.runOnMFunction(A.F);
  Pass.runOnMFunction(B.F);
  auto *Ret = llvm::cast<ReturnInstruction>(*std::prev(B.Entry->end()));
  EXPECT_TRUE(Ret->getOperand<0>()->getKind() == MInstruction::BINARY)
      << dumpFunc(B.F);
}

TEST(MIRPeepholeWasm, FastRARegmaskPreservesLongIntegerAndFloatCallChains) {
  std::ifstream In(REGMASK_STRESS_WASM_PATH, std::ios::binary);
  ASSERT_TRUE(In);
  std::vector<uint8_t> Bytes((std::istreambuf_iterator<char>(In)),
                             std::istreambuf_iterator<char>());
  for (bool Lazy : {false, true}) {
    RuntimeConfig Cfg;
    Cfg.Mode = RunMode::MultipassMode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.DisableMultipassMultithread = true;
    Cfg.DisableMultipassGreedyRA = true;
    Cfg.EnableMultipassLazy = Lazy;
    auto RT = Runtime::newRuntime(Cfg);
    ASSERT_NE(RT, nullptr);
    auto Mod = RT->loadModule("regmask-stress", Bytes.data(), Bytes.size());
    ASSERT_TRUE(Mod);
    auto *Iso = RT->createManagedIsolation();
    auto Inst = Iso->createInstance(**Mod);
    ASSERT_TRUE(Inst);
    for (unsigned Repeat = 0; Repeat < 2; ++Repeat) {
      EXPECT_EQ(callI32NoArg(*RT, **Inst, "i32_calls"), 512);
      // Keep several integer/FP values live across both call kinds. This
      // exercises physical aliases and displacement ordering in the large set.
      // Distinct checksum weights also detect permutations of live values.
      EXPECT_EQ(callI32NoArg(*RT, **Inst, "mixed_calls"), 2468416);
      std::vector<TypedValue> Results;
      ASSERT_TRUE(RT->callWasmFunction(**Inst, "f64_calls", {}, Results));
      ASSERT_FALSE((*Inst)->hasError());
      ASSERT_EQ(Results.size(), 1u);
      EXPECT_DOUBLE_EQ(Results[0].Value.F64, 640.0);
    }
  }
}

TEST(MIRPeepholeLitmus, URemNonPow2FoldsToMagicQuotientAndSubtract) {
  for (uint32_t D : {3u, 7u, 10u, 20u, 1900u, 2100u, 65521u, UINT32_MAX}) {
    MirBuilder B;
    B.ret(B.bin(OP_urem, B.param(), B.iconst(D)));
    B.run();
    const std::string Dump = dumpFunc(B.F);
    EXPECT_EQ(Dump.find("urem"), std::string::npos) << D << " " << Dump;
    EXPECT_EQ(Dump.find("udiv"), std::string::npos) << D << " " << Dump;
    EXPECT_NE(Dump.find("mul"), std::string::npos) << D << " " << Dump;
    EXPECT_NE(Dump.find("sub"), std::string::npos) << D << " " << Dump;
  }
}

TEST(MIRPeepholeLitmus, URemNonPow2KeepsRawCall) {
  MirBuilder B;
  llvm::ArrayRef<MInstruction *> NoArgs;
  auto *Call = B.F.createInstruction<CallInstruction>(false, *B.Entry, B.I32,
                                                      0u, NoArgs);
  B.ret(B.bin(OP_urem, Call, B.iconst(7)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("call"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemNonPow2KeepsRawLoad) {
  MirBuilder B;
  auto *Ld =
      B.F.createInstruction<LoadInstruction>(false, *B.Entry, B.I32, B.param());
  B.ret(B.bin(OP_urem, Ld, B.iconst(10)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("load"), std::string::npos) << Dump;
}

TEST(MIRPeepholeLitmus, URemNonPow2KeepsRawTrappingDivision) {
  MirBuilder B;
  B.ret(B.bin(OP_urem, B.bin(OP_udiv, B.param(), B.iconst(0)), B.iconst(20)));
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("urem"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, CopyChainAndDeadDassignEliminated) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *V2 = B.F.createVariable(B.I32);
  auto *V3 = B.F.createVariable(B.I32);
  auto Rd0 = [&] {
    return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32, 0);
  };
  auto Rd1 = [&] {
    return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                   V1->getVarIdx());
  };
  auto Rd2 = [&] {
    return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                   V2->getVarIdx());
  };
  auto Rd3 = [&] {
    return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                   V3->getVarIdx());
  };
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            Rd0(), V1->getVarIdx());
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            Rd1(), V2->getVarIdx());
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.bin(OP_add, Rd2(), Rd1()),
                                            V3->getVarIdx());
  B.ret(Rd3());
  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("$1 ="), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("$2 ="), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("add ($0, $0)"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, DominatedCrossBlockGVNAndConstProp) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *V2 = B.F.createVariable(B.I32);
  auto *V3 = B.F.createVariable(B.I32);
  auto *V4 = B.F.createVariable(B.I32);
  auto *Next = B.F.createBasicBlock();
  B.F.appendBlock(Next);
  B.Entry->addSuccessor(Next);

  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, B.bin(OP_add, B.param(), B.iconst(3)),
      V1->getVarIdx());
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.iconst(4), V2->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *B.Entry, B.Ctx, Next);

  auto *Read0Next =
      B.F.createInstruction<DreadInstruction>(false, *Next, B.I32, 0);
  auto *ReadV2Next = B.F.createInstruction<DreadInstruction>(
      false, *Next, B.I32, V2->getVarIdx());
  auto *ReadV3Next = B.F.createInstruction<DreadInstruction>(
      false, *Next, B.I32, V3->getVarIdx());
  auto *ReadV4Next = B.F.createInstruction<DreadInstruction>(
      false, *Next, B.I32, V4->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *Next, &B.Ctx.VoidType,
      B.F.createInstruction<BinaryInstruction>(
          false, *Next, OP_add, B.I32, Read0Next,
          B.F.createInstruction<ConstantInstruction>(
              false, *Next, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 3))),
      V3->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *Next, &B.Ctx.VoidType,
      B.F.createInstruction<BinaryInstruction>(false, *Next, OP_mul, B.I32,
                                               ReadV3Next, ReadV2Next),
      V4->getVarIdx());
  B.F.createInstruction<ReturnInstruction>(true, *Next, B.I32, ReadV4Next);

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_EQ(Dump.find("$2 ="), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("$3 ="), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("shl ($1, const.i32 2)"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, EdgeFactsRespectOrderAndValueIdentity) {
  using C = CmpInstruction;
  auto Check = [](C::Predicate Repeat, bool Redefine, bool EarlierExit,
                  int ExpectedTrue, int ExpectedFalse) {
    MirBuilder B;
    MModule Mod(B.Ctx);
    auto *Yes = B.F.createBasicBlock();
    auto *No = B.F.createBasicBlock();
    for (auto *BB : {Yes, No}) {
      B.F.appendBlock(BB);
      B.Entry->addSuccessor(BB);
    }
    if (EarlierExit)
      B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(),
                                             Yes);
    B.F.createInstruction<BrIfInstruction>(
        true, *B.Entry, B.Ctx, B.cmp(C::ICMP_ULT, B.param(), B.iconst(42)), Yes,
        No);
    auto Emit = [&](MBasicBlock *BB) {
      auto Read = [&]() {
        return B.F.createInstruction<DreadInstruction>(false, *BB, B.I32, 0);
      };
      auto Const = [&](unsigned V) {
        return B.F.createInstruction<ConstantInstruction>(
            false, *BB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, V));
      };
      if (Redefine)
        B.F.createInstruction<DassignInstruction>(
            true, *BB, &B.Ctx.VoidType,
            B.F.createInstruction<BinaryInstruction>(false, *BB, OP_add, B.I32,
                                                     Read(), Const(1)),
            0);
      // Reverse the operand order on both edges.
      auto *Cmp = B.F.createInstruction<C>(false, *BB, Repeat, B.I32, Const(42),
                                           Read());
      return B.F.createInstruction<ReturnInstruction>(true, *BB, B.I32, Cmp);
    };
    auto *T = Emit(Yes);
    auto *F = Emit(No);
    MIRValueOpt Opt;
    Opt.runOnMFunction(B.F);
    MVerifier Verifier(Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify());
    auto Verify = [&](ReturnInstruction *Ret, int Expected) {
      auto *V = Ret->getOperand<0>();
      if (Expected < 0) {
        EXPECT_TRUE(llvm::isa<C>(V)) << dumpFunc(B.F);
        return;
      }
      auto *CI = llvm::dyn_cast<ConstantInstruction>(V);
      ASSERT_NE(CI, nullptr) << dumpFunc(B.F);
      EXPECT_EQ(
          llvm::cast<MConstantInt>(CI->getConstant()).getValue().getZExtValue(),
          static_cast<uint64_t>(Expected));
    };
    Verify(T, ExpectedTrue);
    Verify(F, ExpectedFalse);
  };
  Check(C::ICMP_UGT, false, false, 1, 0);
  Check(C::ICMP_ULE, false, false, 0, 1);
  Check(C::ICMP_NE, false, false, 1, -1);
  Check(C::ICMP_SGT, false, false, -1, -1);
  Check(C::ICMP_UGT, true, false, -1, -1);
  Check(C::ICMP_UGT, false, true, -1, -1);
}

TEST(MIRValueOptLitmus, SelectOnlySpeculatableFoldedDiamonds) {
  for (bool Forward : {false, true}) {
    for (bool MayTrap : {false, true}) {
      MirBuilder B;
      MModule Mod(B.Ctx);
      const auto Y = B.F.createVariable(B.I32)->getVarIdx();
      const auto Result = B.F.createVariable(B.I32)->getVarIdx();
      auto *Yes = B.F.createBasicBlock();
      auto *Inner = B.F.createBasicBlock();
      auto *No = B.F.createBasicBlock();
      auto *Join = B.F.createBasicBlock();
      for (auto *BB : {Yes, Inner, No, Join})
        B.F.appendBlock(BB);
      auto Read = [&](uint32_t Var) {
        return B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                       Var);
      };
      auto Store = [&](MBasicBlock *BB, uint32_t Var, MInstruction *V) {
        B.F.createInstruction<DassignInstruction>(true, *BB, &B.Ctx.VoidType, V,
                                                  Var);
      };
      auto Cond = [&](MBasicBlock *BB, MBasicBlock *T, MBasicBlock *F) {
        auto *C = B.cmp(CmpInstruction::ICMP_ULT, B.param(), Read(Y));
        B.F.createInstruction<BrIfInstruction>(true, *BB, B.Ctx, C, T, F);
        BB->addSuccessor(T);
        BB->addSuccessor(F);
      };
      auto Finish = [&](MBasicBlock *BB) {
        B.F.createInstruction<BrInstruction>(true, *BB, B.Ctx, Join);
        BB->addSuccessor(Join);
      };
      Store(B.Entry, Y, B.bin(OP_add, B.param(), B.iconst(1)));
      Cond(B.Entry, Yes, No);
      if (Forward) {
        Cond(Yes, Inner, Join);
        Store(Inner, Result, B.bin(OP_xor, B.param(), Read(Y)));
      } else {
        Store(Yes, Result, B.bin(OP_xor, B.param(), Read(Y)));
        Cond(Yes, Join, Inner);
        Store(Inner, Result, B.iconst(17));
      }
      Finish(Inner);
      Store(No, Result, B.bin(MayTrap ? OP_udiv : OP_sub, Read(Y), B.param()));
      Finish(No);
      B.F.createInstruction<ReturnInstruction>(true, *Join, B.I32,
                                               Read(Result));
      MIRValueOpt Opt;
      Opt.runOnMFunction(B.F);
      DeadMBasicBlockElim DCE;
      DCE.runOnMFunction(B.F);
      MVerifier Verifier(Mod, B.F, llvm::errs());
      EXPECT_TRUE(Verifier.verify());
      if (MayTrap) {
        EXPECT_TRUE(llvm::isa<BrIfInstruction>(B.Entry->end()[-1]))
            << dumpFunc(B.F);
        continue;
      }
      ASSERT_TRUE(llvm::hasSingleElement(B.Entry->successors()));
      EXPECT_EQ(*B.Entry->successors().begin(), Join);
      ASSERT_TRUE(llvm::hasSingleElement(Join->predecessors()));
      EXPECT_EQ(*Join->predecessors().begin(), B.Entry);
      EXPECT_TRUE(Yes->empty() && Inner->empty() && No->empty());
      ASSERT_GE(B.Entry->getNumStatements(), 2u);
      auto *DA = llvm::dyn_cast<DassignInstruction>(B.Entry->end()[-2]);
      ASSERT_NE(DA, nullptr);
      EXPECT_EQ(DA->getVarIdx(), Result);
      auto *Sel = llvm::dyn_cast<SelectInstruction>(DA->getOperand<0>());
      ASSERT_NE(Sel, nullptr);
      EXPECT_EQ(Sel->getOperand<1>()->getOpcode(), OP_xor);
      EXPECT_EQ(Sel->getOperand<2>()->getOpcode(), OP_sub);
    }
  }
}

TEST(MIRValueOptLitmus, DeadDassignPreservesTrappingAndCallRHS) {
  MirBuilder B;
  auto *V = B.F.createVariable(B.I32);
  auto *FP = B.F.createVariable(&CompileContext::F64Type);
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, B.bin(OP_udiv, B.param(), B.iconst(0)),
      V->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, B.bin(OP_sdiv, B.param(), B.iconst(-1)),
      V->getVarIdx());
  llvm::ArrayRef<MInstruction *> CallArgs;
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType,
      B.F.createInstruction<CallInstruction>(false, *B.Entry, B.I32, 0u,
                                             CallArgs),
      V->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType,
      B.F.createInstruction<ConversionInstruction>(
          false, *B.Entry, OP_wasm_fptosi, B.I32,
          B.F.createInstruction<DreadInstruction>(
              false, *B.Entry, &CompileContext::F64Type, FP->getVarIdx())),
      V->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, B.bin(OP_add, B.param(), B.iconst(1)),
      V->getVarIdx());
  B.ret(B.param());
  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("sdiv"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("call %0"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("wasm_fptosi"), std::string::npos) << Dump;
  EXPECT_EQ(Dump.find("add ($0, const.i32 1)"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, WasmCheckMemoryAccessSubsumesAndWidensSafely) {
  auto countSubstring = [](const std::string &S, const std::string &Sub) {
    size_t Count = 0, Pos = 0;
    while ((Pos = S.find(Sub, Pos)) != std::string::npos) {
      ++Count;
      Pos += Sub.size();
    }
    return Count;
  };

  // Subsumption: dominated smaller/equal end-offset is removed across blocks.
  {
    MirBuilder B;
    auto *SzVar = B.F.createVariable(B.I32);
    auto *Child = B.F.createBasicBlock();
    B.F.appendBlock(Child);
    B.Entry->addSuccessor(Child);
    B.F.createInstruction<DassignInstruction>(
        true, *B.Entry, &B.Ctx.VoidType, B.iconst(65536), SzVar->getVarIdx());
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 8ULL, 8U,
        B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                SzVar->getVarIdx()));
    B.F.createInstruction<BrInstruction>(true, *B.Entry, B.Ctx, Child);
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *Child, B.Ctx,
        B.F.createInstruction<DreadInstruction>(false, *Child, B.I32, 0), 0ULL,
        4U,
        B.F.createInstruction<DreadInstruction>(false, *Child, B.I32,
                                                SzVar->getVarIdx()));
    B.F.createInstruction<ReturnInstruction>(
        true, *Child, B.I32,
        B.F.createInstruction<DreadInstruction>(false, *Child, B.I32, 0));
    B.run();
    EXPECT_EQ(countSubstring(dumpFunc(B.F), "wasm_check_memory_access"), 1u)
        << dumpFunc(B.F);
  }

  // Straight-line widening without store/call/trap merges consecutive checks.
  {
    MirBuilder B;
    auto *SzVar = B.F.createVariable(B.I32);
    B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                              B.param(), SzVar->getVarIdx());
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 0ULL, 4U,
        B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                SzVar->getVarIdx()));
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 4ULL, 4U,
        B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                SzVar->getVarIdx()));
    B.ret(B.param());
    B.run();
    const std::string Dump = dumpFunc(B.F);
    EXPECT_EQ(countSubstring(Dump, "wasm_check_memory_access"), 1u) << Dump;
    EXPECT_NE(Dump.find("offset = 4, size = 4"), std::string::npos) << Dump;
  }

  // Must NOT widen across Store or Call.
  {
    MirBuilder B;
    auto *PtrVar = B.F.createVariable(MPointerType::create(B.Ctx, *B.I32));
    B.F.createInstruction<DassignInstruction>(
        true, *B.Entry, &B.Ctx.VoidType,
        B.F.createInstruction<ConversionInstruction>(
            false, *B.Entry, OP_inttoptr, MPointerType::create(B.Ctx, *B.I32),
            B.F.createInstruction<ConstantInstruction>(
                false, *B.Entry, &CompileContext::I64Type,
                *MConstantInt::get(B.Ctx, CompileContext::I64Type, 0))),
        PtrVar->getVarIdx());
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 0ULL, 4U, B.param());
    B.F.createInstruction<StoreInstruction>(
        true, *B.Entry, &B.Ctx.VoidType, B.iconst(1),
        B.F.createInstruction<DreadInstruction>(
            false, *B.Entry, MPointerType::create(B.Ctx, *B.I32),
            PtrVar->getVarIdx()));
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 4ULL, 4U, B.param());
    llvm::ArrayRef<MInstruction *> CallArgs;
    B.F.createInstruction<CallInstruction>(true, *B.Entry, &B.Ctx.VoidType, 0u,
                                           CallArgs);
    B.F.createInstruction<WasmCheckMemoryAccessInstruction>(
        true, *B.Entry, B.Ctx, B.param(), 0ULL, 4U, B.param());
    B.ret(B.param());
    B.run();
    EXPECT_EQ(countSubstring(dumpFunc(B.F), "wasm_check_memory_access"), 3u)
        << dumpFunc(B.F);
  }
}

TEST(MIRValueOptLitmus, EvmCarryChainPreserved) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *V2 = B.F.createVariable(B.I32);
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.bin(OP_add, B.param(), B.param()),
                                            V1->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType,
      B.F.createInstruction<AdcInstruction>(false, *B.Entry, B.I32, B.param(),
                                            B.param(), B.iconst(0)),
      V2->getVarIdx());
  B.ret(B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                V2->getVarIdx()));
  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("$1 = add"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("adc ($0, $0, const.i32 0)"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, PhiIncomingKeepsPredecessorAssignLive) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *Arm1 = B.F.createBasicBlock();
  auto *Arm2 = B.F.createBasicBlock();
  auto *Merge = B.F.createBasicBlock();
  B.F.appendBlock(Arm1);
  B.F.appendBlock(Arm2);
  B.F.appendBlock(Merge);
  B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(), Arm1,
                                         Arm2);
  B.Entry->addSuccessor(Arm1);
  B.Entry->addSuccessor(Arm2);

  B.F.createInstruction<DassignInstruction>(
      true, *Arm1, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *Arm1, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 10)),
      V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *Arm1, B.Ctx, Merge);
  Arm1->addSuccessor(Merge);

  B.F.createInstruction<DassignInstruction>(
      true, *Arm2, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *Arm2, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 20)),
      V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *Arm2, B.Ctx, Merge);
  Arm2->addSuccessor(Merge);

  PhiInstruction::Incoming Incs[2] = {
      {Arm1, B.F.createInstruction<DreadInstruction>(false, *Merge, B.I32,
                                                     V1->getVarIdx())},
      {Arm2, B.F.createInstruction<DreadInstruction>(false, *Merge, B.I32,
                                                     V1->getVarIdx())},
  };
  auto *Phi = B.F.createInstruction<PhiInstruction>(true, *Merge, B.I32, Incs);
  B.F.createInstruction<ReturnInstruction>(true, *Merge, B.I32, Phi);

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("const.i32 10"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("const.i32 20"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, FoldConstBrIfKeepsEarlierSingleTargetBrIfSuccessor) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *NormalBB = B.F.createBasicBlock();
  auto *TrapBB = B.F.createBasicBlock();
  B.F.appendBlock(NormalBB);
  B.F.appendBlock(TrapBB);

  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.iconst(-1), V1->getVarIdx());
  B.F.createInstruction<BrIfInstruction>(
      true, *B.Entry, B.Ctx,
      B.F.createInstruction<CmpInstruction>(false, *B.Entry,
                                            CmpInstruction::ICMP_NE, B.I32,
                                            B.param(), B.iconst(-2147483648)),
      NormalBB);
  B.F.createInstruction<BrIfInstruction>(
      true, *B.Entry, B.Ctx,
      B.F.createInstruction<CmpInstruction>(
          false, *B.Entry, CmpInstruction::ICMP_EQ, B.I32,
          B.F.createInstruction<DreadInstruction>(false, *B.Entry, B.I32,
                                                  V1->getVarIdx()),
          B.iconst(-1)),
      TrapBB, NormalBB);
  B.Entry->addSuccessor(NormalBB);
  B.Entry->addSuccessor(TrapBB);

  B.F.createInstruction<ReturnInstruction>(
      true, *NormalBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *NormalBB, B.I32, 0));
  B.F.createInstruction<ReturnInstruction>(
      true, *TrapBB, B.I32,
      B.F.createInstruction<ConstantInstruction>(
          false, *TrapBB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 999)));

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  auto Succs = B.Entry->successors();
  EXPECT_NE(std::find(Succs.begin(), Succs.end(), NormalBB), Succs.end())
      << dumpFunc(B.F);
  EXPECT_NE(std::find(Succs.begin(), Succs.end(), TrapBB), Succs.end())
      << dumpFunc(B.F);
}

TEST(MIRValueOptLitmus, MissingSuccessorEdgeStillInvalidatesMerge) {
  MirBuilder B;
  auto *V1 = B.F.createVariable(B.I32);
  auto *ArmBB = B.F.createBasicBlock();
  auto *ExitBB = B.F.createBasicBlock();
  B.F.appendBlock(ArmBB);
  B.F.appendBlock(ExitBB);

  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.iconst(0), V1->getVarIdx());
  B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(),
                                         ExitBB, ArmBB);
  B.Entry->addSuccessor(ExitBB);
  B.Entry->addSuccessor(ArmBB);

  B.F.createInstruction<DassignInstruction>(
      true, *ArmBB, &B.Ctx.VoidType, B.bin(OP_srem, B.param(), B.iconst(7)),
      V1->getVarIdx());
  // Intentionally omit ArmBB->addSuccessor(ExitBB) to mirror BO_REM_S MIR.
  B.F.createInstruction<BrInstruction>(true, *ArmBB, B.Ctx, ExitBB);

  B.F.createInstruction<ReturnInstruction>(
      true, *ExitBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *ExitBB, B.I32,
                                              V1->getVarIdx()));

  B.run();
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("return $1"), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("srem"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, MidBlockBrIfKeepsPriorAssignLive) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *GuardBB = B.F.createBasicBlock();
  auto *FallbackBB = B.F.createBasicBlock();
  auto *FastExitBB = B.F.createBasicBlock();
  B.F.appendBlock(GuardBB);
  B.F.appendBlock(FallbackBB);
  B.F.appendBlock(FastExitBB);

  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            B.iconst(0), V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *B.Entry, B.Ctx, GuardBB);
  B.Entry->addSuccessor(GuardBB);

  // Mid-block br_if exits to FallbackBB BEFORE $1 = 99 at the end of GuardBB.
  B.F.createInstruction<BrIfInstruction>(true, *GuardBB, B.Ctx, B.param(),
                                         FallbackBB);
  B.F.createInstruction<DassignInstruction>(
      true, *GuardBB, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *GuardBB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 99)),
      V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *GuardBB, B.Ctx, FastExitBB);
  GuardBB->addSuccessor(FallbackBB);
  GuardBB->addSuccessor(FastExitBB);

  B.F.createInstruction<ReturnInstruction>(
      true, *FallbackBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *FallbackBB, B.I32,
                                              V1->getVarIdx()));
  B.F.createInstruction<ReturnInstruction>(
      true, *FastExitBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *FastExitBB, B.I32,
                                              V1->getVarIdx()));

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("$1 = const.i32 0"), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, CseVarExpansionResizesMergeTracking) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *Sub = B.bin(OP_mul, B.bin(OP_add, B.param(), B.iconst(3)), B.iconst(5));
  auto *Sum =
      B.bin(OP_add, Sub,
            B.bin(OP_mul, B.bin(OP_add, B.param(), B.iconst(3)), B.iconst(5)));
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            Sum, V1->getVarIdx());

  MBasicBlock *MergeBB = B.F.createBasicBlock();
  MBasicBlock *AltBB = B.F.createBasicBlock();
  std::vector<MBasicBlock *> Chain;
  for (int I = 0; I < 70; ++I) {
    Chain.push_back(B.F.createBasicBlock());
    B.F.appendBlock(Chain.back());
  }
  B.F.appendBlock(AltBB);
  B.F.appendBlock(MergeBB);

  B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(),
                                         Chain.front(), AltBB);
  B.Entry->addSuccessor(Chain.front());
  B.Entry->addSuccessor(AltBB);
  for (size_t I = 0; I + 1 < Chain.size(); ++I) {
    B.F.createInstruction<BrInstruction>(true, *Chain[I], B.Ctx, Chain[I + 1]);
    Chain[I]->addSuccessor(Chain[I + 1]);
  }
  B.F.createInstruction<BrInstruction>(true, *Chain.back(), B.Ctx, MergeBB);
  Chain.back()->addSuccessor(MergeBB);
  B.F.createInstruction<BrInstruction>(true, *AltBB, B.Ctx, MergeBB);
  AltBB->addSuccessor(MergeBB);
  B.F.createInstruction<ReturnInstruction>(
      true, *MergeBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *MergeBB, B.I32,
                                              V1->getVarIdx()));

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
}

TEST(MIRValueOptLitmus, EvmCarryChainPreservesConstAddAndSub) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  MType *I64 = &CompileContext::I64Type;
  auto *V1 = B.F.createVariable(I64);
  auto *V2 = B.F.createVariable(I64);
  auto *V3 = B.F.createVariable(I64);
  auto *V4 = B.F.createVariable(I64);
  auto ic64 = [&](uint64_t Val) {
    return B.F.createInstruction<ConstantInstruction>(
        false, *B.Entry, I64, *MConstantInt::get(B.Ctx, *I64, Val));
  };
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            ic64(0xe9), V1->getVarIdx());
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            ic64(0xffffffffffffffffULL),
                                            V2->getVarIdx());
  auto *Sub = B.F.createInstruction<BinaryInstruction>(
      false, *B.Entry, OP_sub, I64,
      B.F.createInstruction<DreadInstruction>(false, *B.Entry, I64,
                                              V1->getVarIdx()),
      B.F.createInstruction<DreadInstruction>(false, *B.Entry, I64,
                                              V2->getVarIdx()));
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            Sub, V3->getVarIdx());
  auto *Sbb = B.F.createInstruction<SbbInstruction>(false, *B.Entry, I64,
                                                    ic64(0), ic64(0), ic64(0));
  B.F.createInstruction<DassignInstruction>(true, *B.Entry, &B.Ctx.VoidType,
                                            Sbb, V4->getVarIdx());
  B.ret(B.F.createInstruction<ConversionInstruction>(
      false, *B.Entry, OP_trunc, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *B.Entry, I64,
                                              V4->getVarIdx())));
  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("sub ("), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("sbb ("), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, EvmCarryChainPreservesCrossBlockConstAddAndSub) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  MType *I64 = &CompileContext::I64Type;
  auto *V1 = B.F.createVariable(I64);
  auto *V2 = B.F.createVariable(I64);
  auto *V3 = B.F.createVariable(I64);
  auto *V4 = B.F.createVariable(I64);
  auto *CarryBB = B.F.createBasicBlock();
  B.F.appendBlock(CarryBB);
  auto ic64 = [&](MBasicBlock &BB, uint64_t Val) {
    return B.F.createInstruction<ConstantInstruction>(
        false, BB, I64, *MConstantInt::get(B.Ctx, *I64, Val));
  };
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, ic64(*B.Entry, 0xe9), V1->getVarIdx());
  B.F.createInstruction<DassignInstruction>(
      true, *B.Entry, &B.Ctx.VoidType, ic64(*B.Entry, 0xffffffffffffffffULL),
      V2->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *B.Entry, B.Ctx, CarryBB);
  B.Entry->addSuccessor(CarryBB);

  auto *Sub = B.F.createInstruction<BinaryInstruction>(
      false, *CarryBB, OP_sub, I64,
      B.F.createInstruction<DreadInstruction>(false, *CarryBB, I64,
                                              V1->getVarIdx()),
      B.F.createInstruction<DreadInstruction>(false, *CarryBB, I64,
                                              V2->getVarIdx()));
  B.F.createInstruction<DassignInstruction>(true, *CarryBB, &B.Ctx.VoidType,
                                            Sub, V3->getVarIdx());
  auto *Sbb = B.F.createInstruction<SbbInstruction>(
      false, *CarryBB, I64, ic64(*CarryBB, 0), ic64(*CarryBB, 0),
      ic64(*CarryBB, 0));
  B.F.createInstruction<DassignInstruction>(true, *CarryBB, &B.Ctx.VoidType,
                                            Sbb, V4->getVarIdx());
  B.F.createInstruction<ReturnInstruction>(
      true, *CarryBB, B.I32,
      B.F.createInstruction<ConversionInstruction>(
          false, *CarryBB, OP_trunc, B.I32,
          B.F.createInstruction<DreadInstruction>(false, *CarryBB, I64,
                                                  V4->getVarIdx())));
  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("sub ("), std::string::npos) << Dump;
  EXPECT_NE(Dump.find("sbb ("), std::string::npos) << Dump;
}

TEST(MIRValueOptLitmus, PhiIncomingAfterMidBlockBrIfAndRedefKeepsPriorAssign) {
  MirBuilder B;
  MModule Mod(B.Ctx);
  auto *V1 = B.F.createVariable(B.I32);
  auto *GuardBB = B.F.createBasicBlock();
  auto *ArmBB = B.F.createBasicBlock();
  auto *MergeBB = B.F.createBasicBlock();
  auto *ExitBB = B.F.createBasicBlock();
  B.F.appendBlock(GuardBB);
  B.F.appendBlock(ArmBB);
  B.F.appendBlock(MergeBB);
  B.F.appendBlock(ExitBB);

  B.F.createInstruction<BrIfInstruction>(true, *B.Entry, B.Ctx, B.param(),
                                         GuardBB, ArmBB);
  B.Entry->addSuccessor(GuardBB);
  B.Entry->addSuccessor(ArmBB);

  B.F.createInstruction<DassignInstruction>(
      true, *GuardBB, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *GuardBB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 10)),
      V1->getVarIdx());
  B.F.createInstruction<BrIfInstruction>(
      true, *GuardBB, B.Ctx,
      B.F.createInstruction<DreadInstruction>(false, *GuardBB, B.I32, 0),
      MergeBB);
  B.F.createInstruction<DassignInstruction>(
      true, *GuardBB, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *GuardBB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 99)),
      V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *GuardBB, B.Ctx, ExitBB);
  GuardBB->addSuccessor(MergeBB);
  GuardBB->addSuccessor(ExitBB);

  B.F.createInstruction<DassignInstruction>(
      true, *ArmBB, &B.Ctx.VoidType,
      B.F.createInstruction<ConstantInstruction>(
          false, *ArmBB, B.I32, *MConstantInt::get(B.Ctx, *B.I32, 20)),
      V1->getVarIdx());
  B.F.createInstruction<BrInstruction>(true, *ArmBB, B.Ctx, MergeBB);
  ArmBB->addSuccessor(MergeBB);

  PhiInstruction::Incoming Incs[2] = {
      {GuardBB, B.F.createInstruction<DreadInstruction>(false, *MergeBB, B.I32,
                                                        V1->getVarIdx())},
      {ArmBB, B.F.createInstruction<DreadInstruction>(false, *MergeBB, B.I32,
                                                      V1->getVarIdx())},
  };
  auto *Phi =
      B.F.createInstruction<PhiInstruction>(true, *MergeBB, B.I32, Incs);
  B.F.createInstruction<ReturnInstruction>(true, *MergeBB, B.I32, Phi);
  B.F.createInstruction<ReturnInstruction>(
      true, *ExitBB, B.I32,
      B.F.createInstruction<DreadInstruction>(false, *ExitBB, B.I32,
                                              V1->getVarIdx()));

  B.run();
  MVerifier Verifier(Mod, B.F, llvm::errs());
  EXPECT_TRUE(Verifier.verify());
  const std::string Dump = dumpFunc(B.F);
  EXPECT_NE(Dump.find("$1 = const.i32 10"), std::string::npos) << Dump;
}

namespace {

struct WasmMemLoopOpts {
  bool SoftMemCheck = false;
  bool PreTest = false;
  bool PatternB = false;
  bool TwoStores = false;
  bool StoreInHeader = false;
  bool MismatchLoadType = false;
  bool AliasStore = false;
  bool NonAffineLoad = false;
  bool ExitPhi = false;
  bool NarrowI8Store = false;
  bool CancelIVAddr = false;
};

struct WasmMemLoopBuild {
  CompileContext Ctx;
  MModule Mod;
  MFunction F;
  MType *I32 = &CompileContext::I32Type;
  MType *I64 = &CompileContext::I64Type;
  MType *F64 = &CompileContext::F64Type;
  MType *I8 = &CompileContext::I8Type;
  MBasicBlock *EntryBB = nullptr;
  MBasicBlock *HeaderBB = nullptr;
  MBasicBlock *BodyBB = nullptr;
  MBasicBlock *ExitBB = nullptr;
  MBasicBlock *OobBB = nullptr;
  uint32_t MemBaseVar = 0;
  uint32_t MemSizeVar = 0;
  uint32_t IVar = 0;
  uint32_t JVar = 0;
  uint32_t AccVar = 0;

  explicit WasmMemLoopBuild(const WasmMemLoopOpts &Opts) : Mod(Ctx), F(Ctx, 0) {
    MPointerType *InstPtrTy = MPointerType::create(Ctx, Ctx.VoidType);
    // Params: (0: inst*, 1: out/q1, 2: a/q2, 3: n, 4: b)
    MFunctionType *FT =
        MFunctionType::create(Ctx, *F64, {InstPtrTy, I32, I32, I32, I32});
    Mod.addFuncType(FT);
    F.setFunctionType(FT);

    auto CInt = [&](MBasicBlock &BB, MType *Ty, uint64_t V) -> MInstruction * {
      return F.createInstruction<ConstantInstruction>(
          false, BB, Ty, *MConstantInt::get(Ctx, *Ty, V));
    };
    auto CF64 = [&](MBasicBlock &BB, double V) -> MInstruction * {
      return F.createInstruction<ConstantInstruction>(
          false, BB, F64, *MConstantFloat::get(Ctx, *F64, V));
    };
    auto Dread = [&](MBasicBlock &BB, uint32_t V) -> MInstruction * {
      return F.createInstruction<DreadInstruction>(false, BB,
                                                   F.getVariableType(V), V);
    };
    auto Dassign = [&](MBasicBlock &BB, uint32_t V, MInstruction *Val) {
      F.createInstruction<DassignInstruction>(true, BB, &Ctx.VoidType, Val, V);
    };
    auto Bin = [&](MBasicBlock &BB, Opcode Op, MType *Ty, MInstruction *L,
                   MInstruction *R) -> MInstruction * {
      return F.createInstruction<BinaryInstruction>(false, BB, Op, Ty, L, R);
    };
    auto Cmp = [&](MBasicBlock &BB, CmpInstruction::Predicate P,
                   MInstruction *L, MInstruction *R) -> MInstruction * {
      return F.createInstruction<CmpInstruction>(false, BB, P, I8, L, R);
    };
    auto MemBasePtr = [&](MBasicBlock &BB, MType *ElemTy) -> MInstruction * {
      MPointerType *PtrTy = MPointerType::create(Ctx, *ElemTy);
      return F.createInstruction<ConversionInstruction>(
          false, BB, OP_inttoptr, PtrTy, Dread(BB, MemBaseVar));
    };
    auto EmitCheck = [&](MBasicBlock &BB, MInstruction *Addr, uint32_t Sz) {
      if (!Opts.SoftMemCheck) {
        return;
      }
      F.createInstruction<WasmCheckMemoryAccessInstruction>(
          true, BB, Ctx, Addr, 0ULL, Sz, Dread(BB, MemSizeVar));
      if (std::find(BB.successors().begin(), BB.successors().end(), OobBB) ==
          BB.successors().end()) {
        BB.addSuccessor(OobBB);
      }
    };
    auto LoadMem = [&](MBasicBlock &BB, MType *DstTy, MType *SrcTy,
                       MInstruction *Addr, int32_t Off = 0) -> MInstruction * {
      return F.createInstruction<LoadInstruction>(
          false, BB, DstTy, SrcTy, MemBasePtr(BB, SrcTy), 1u, Addr, Off, false);
    };
    auto StoreMem = [&](MBasicBlock &BB, MInstruction *Val, MInstruction *Addr,
                        int32_t Off = 0) {
      F.createInstruction<StoreInstruction>(true, BB, &Ctx.VoidType, Val,
                                            MemBasePtr(BB, Val->getType()), 1u,
                                            Addr, Off);
    };

    MemBaseVar = F.createVariable(I64)->getVarIdx();
    if (Opts.SoftMemCheck) {
      MemSizeVar = F.createVariable(I32)->getVarIdx();
    }
    IVar = F.createVariable(I32)->getVarIdx();
    JVar = F.createVariable(I32)->getVarIdx();
    AccVar = F.createVariable(F64)->getVarIdx();

    EntryBB = F.createBasicBlock();
    HeaderBB = F.createBasicBlock();
    if (Opts.PreTest) {
      BodyBB = F.createBasicBlock();
    }
    ExitBB = F.createBasicBlock();
    if (Opts.SoftMemCheck) {
      OobBB = F.getOrCreateExceptionSetBB(ErrorCode::OutOfBoundsMemory);
    }
    F.appendBlock(EntryBB);
    F.appendBlock(HeaderBB);
    if (BodyBB) {
      F.appendBlock(BodyBB);
    }
    F.appendBlock(ExitBB);
    if (OobBB) {
      F.appendBlock(OobBB);
    }

    // Wasm prologue matching findWasmLinearMemoryInfo().
    F.createInstruction<WasmVisitStackGuardInstruction>(true, *EntryBB, Ctx);
    constexpr int32_t MemBaseOff =
        static_cast<int32_t>(sizeof(zen::runtime::Instance) +
                             offsetof(zen::runtime::MemoryInstance, MemBase));
    constexpr int32_t MemSizeOff =
        static_cast<int32_t>(sizeof(zen::runtime::Instance) +
                             offsetof(zen::runtime::MemoryInstance, MemSize));
    auto *I64PtrTy = MPointerType::create(Ctx, *I64);
    Dassign(*EntryBB, MemBaseVar,
            F.createInstruction<LoadInstruction>(
                false, *EntryBB, I64, I64,
                F.createInstruction<DreadInstruction>(false, *EntryBB, I64PtrTy,
                                                      0u),
                1u, nullptr, MemBaseOff, false));
    if (Opts.SoftMemCheck) {
      auto *I32PtrTy = MPointerType::create(Ctx, *I32);
      Dassign(*EntryBB, MemSizeVar,
              F.createInstruction<LoadInstruction>(
                  false, *EntryBB, I32, I32,
                  F.createInstruction<DreadInstruction>(false, *EntryBB,
                                                        I32PtrTy, 0u),
                  1u, nullptr, MemSizeOff, false));
    }
    Dassign(*EntryBB, IVar, CInt(*EntryBB, I32, 0));
    Dassign(*EntryBB, JVar, CInt(*EntryBB, I32, 0));
    Dassign(*EntryBB, AccVar, CF64(*EntryBB, 0.0));
    F.createInstruction<BrInstruction>(true, *EntryBB, Ctx, HeaderBB);
    EntryBB->addSuccessor(HeaderBB);

    auto EmitLoopBody = [&](MBasicBlock &BB) {
      MInstruction *ArrIdx =
          Bin(BB, OP_add, I32, Dread(BB, Opts.TwoStores ? 4u : 2u),
              Bin(BB, OP_shl, I32, Dread(BB, IVar), CInt(BB, I32, 3)));
      if (Opts.NonAffineLoad) {
        EmitCheck(BB, ArrIdx, 4);
        ArrIdx = LoadMem(BB, I32, I32, ArrIdx);
      }
      EmitCheck(BB, ArrIdx, 8);
      uint32_t ValVar = F.createVariable(F64)->getVarIdx();
      Dassign(BB, ValVar, LoadMem(BB, F64, F64, ArrIdx));

      MInstruction *InvAddr =
          Opts.CancelIVAddr
              ? Bin(BB, OP_add, I32, Dread(BB, 1),
                    Bin(BB, OP_sub, I32, Dread(BB, IVar), Dread(BB, JVar)))
              : Dread(BB, 1);

      if (Opts.PatternB) {
        EmitCheck(BB, InvAddr, 8);
        uint32_t QVar = F.createVariable(F64)->getVarIdx();
        Dassign(BB, QVar, LoadMem(BB, F64, F64, InvAddr));
        Dassign(BB, QVar,
                Bin(BB, OP_add, F64, Dread(BB, QVar), Dread(BB, ValVar)));
        StoreMem(BB, Dread(BB, QVar), InvAddr);
        if (Opts.TwoStores) {
          MInstruction *InvAddr2 = Dread(BB, 2);
          EmitCheck(BB, InvAddr2, 8);
          uint32_t Q2Var = F.createVariable(F64)->getVarIdx();
          Dassign(BB, Q2Var, LoadMem(BB, F64, F64, InvAddr2));
          Dassign(BB, Q2Var,
                  Bin(BB, OP_add, F64, Dread(BB, Q2Var), Dread(BB, ValVar)));
          StoreMem(BB, Dread(BB, Q2Var), InvAddr2);
        }
      } else {
        if (Opts.MismatchLoadType) {
          EmitCheck(BB, InvAddr, 8);
          uint32_t RawVar = F.createVariable(I64)->getVarIdx();
          Dassign(BB, RawVar, LoadMem(BB, I64, I64, InvAddr));
          (void)RawVar;
        }
        Dassign(BB, AccVar,
                Bin(BB, OP_add, F64, Dread(BB, AccVar), Dread(BB, ValVar)));
        if (Opts.NarrowI8Store) {
          EmitCheck(BB, InvAddr, 1);
          StoreMem(BB,
                   F.createInstruction<ConversionInstruction>(
                       false, BB, OP_trunc, I8, Dread(BB, IVar)),
                   InvAddr);
        } else {
          EmitCheck(BB, InvAddr, 8);
          StoreMem(BB, Dread(BB, AccVar), InvAddr);
        }
        if (Opts.AliasStore) {
          EmitCheck(BB, InvAddr, 8);
          StoreMem(BB, Dread(BB, AccVar), InvAddr);
        }
      }

      Dassign(BB, IVar,
              Bin(BB, OP_add, I32, Dread(BB, IVar), CInt(BB, I32, 1)));
      if (Opts.CancelIVAddr) {
        Dassign(BB, JVar,
                Bin(BB, OP_add, I32, Dread(BB, JVar), CInt(BB, I32, 1)));
      }
    };

    if (Opts.PreTest) {
      if (Opts.StoreInHeader) {
        EmitCheck(*HeaderBB, Dread(*HeaderBB, 1), 8);
        StoreMem(*HeaderBB, Dread(*HeaderBB, AccVar), Dread(*HeaderBB, 1));
      }
      MInstruction *Cond = Cmp(*HeaderBB, CmpInstruction::ICMP_ULT,
                               Dread(*HeaderBB, IVar), Dread(*HeaderBB, 3));
      F.createInstruction<BrIfInstruction>(true, *HeaderBB, Ctx, Cond, BodyBB,
                                           ExitBB);
      HeaderBB->addSuccessor(BodyBB);
      HeaderBB->addSuccessor(ExitBB);
      if (!Opts.StoreInHeader) {
        EmitLoopBody(*BodyBB);
      } else {
        Dassign(*BodyBB, IVar,
                Bin(*BodyBB, OP_add, I32, Dread(*BodyBB, IVar),
                    CInt(*BodyBB, I32, 1)));
      }
      F.createInstruction<BrInstruction>(true, *BodyBB, Ctx, HeaderBB);
      BodyBB->addSuccessor(HeaderBB);
    } else {
      EmitLoopBody(*HeaderBB);
      MInstruction *Cond = Cmp(*HeaderBB, CmpInstruction::ICMP_ULT,
                               Dread(*HeaderBB, IVar), Dread(*HeaderBB, 3));
      F.createInstruction<BrIfInstruction>(true, *HeaderBB, Ctx, Cond, HeaderBB,
                                           ExitBB);
      HeaderBB->addSuccessor(HeaderBB);
      HeaderBB->addSuccessor(ExitBB);
    }

    if (Opts.ExitPhi) {
      PhiInstruction::Incoming Incs[1] = {{HeaderBB, Dread(*ExitBB, AccVar)}};
      auto *Phi = F.createInstruction<PhiInstruction>(true, *ExitBB, F64, Incs);
      F.createInstruction<ReturnInstruction>(true, *ExitBB, F64, Phi);
    } else {
      F.createInstruction<ReturnInstruction>(true, *ExitBB, F64,
                                             Dread(*ExitBB, AccVar));
    }
  }

  ~WasmMemLoopBuild() { finishLitmus(F); }
};

size_t countStores(const MBasicBlock &BB) {
  size_t N = 0;
  for (const MInstruction *S : BB) {
    if (llvm::isa<StoreInstruction>(S)) {
      ++N;
    }
  }
  return N;
}

size_t countLoadsInBlock(const MBasicBlock &BB) {
  size_t N = 0;
  std::function<void(const MInstruction *)> Walk =
      [&](const MInstruction *Inst) {
        if (!Inst) {
          return;
        }
        if (llvm::isa<LoadInstruction>(Inst)) {
          ++N;
        }
        for (OperandNum I = 0; I < Inst->getNumOperands(); ++I) {
          Walk(Inst->getOperand(I));
        }
      };
  for (const MInstruction *S : BB) {
    Walk(S);
  }
  return N;
}

size_t countChecks(const MBasicBlock &BB) {
  size_t N = 0;
  for (const MInstruction *S : BB) {
    if (llvm::isa<WasmCheckMemoryAccessInstruction>(S)) {
      ++N;
    }
  }
  return N;
}

void appendULEB(std::vector<uint8_t> &Out, uint32_t V) {
  do {
    uint8_t B = static_cast<uint8_t>(V & 0x7Fu);
    V >>= 7;
    if (V != 0) {
      B |= 0x80u;
    }
    Out.push_back(B);
  } while (V != 0);
}

void appendSLEB(std::vector<uint8_t> &Out, int32_t V) {
  bool More = true;
  while (More) {
    uint8_t B = static_cast<uint8_t>(V & 0x7F);
    V >>= 7;
    if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
      More = false;
    } else {
      B |= 0x80;
    }
    Out.push_back(B);
  }
}

void appendSection(std::vector<uint8_t> &Out, uint8_t Id,
                   const std::vector<uint8_t> &Body) {
  Out.push_back(Id);
  appendULEB(Out, static_cast<uint32_t>(Body.size()));
  Out.insert(Out.end(), Body.begin(), Body.end());
}

void appendStr(std::vector<uint8_t> &Out, const char *S) {
  const uint32_t Len = static_cast<uint32_t>(std::strlen(S));
  appendULEB(Out, Len);
  Out.insert(Out.end(), S, S + Len);
}

void appendMemOp(std::vector<uint8_t> &B, uint8_t Op, uint32_t Align,
                 uint32_t Off = 0) {
  B.push_back(Op);
  appendULEB(B, Align);
  appendULEB(B, Off);
}

void appendLocalOp(std::vector<uint8_t> &B, uint8_t Op, uint32_t Idx) {
  B.push_back(Op);
  appendULEB(B, Idx);
}

void appendI32Const(std::vector<uint8_t> &B, int32_t V) {
  B.push_back(0x41);
  appendSLEB(B, V);
}

std::vector<uint8_t> buildStorePromoteTestWasm() {
  constexpr uint8_t kI32 = 0x7F, kI64 = 0x7E, kF64 = 0x7C;
  constexpr uint8_t kVoid = 0x40;
  constexpr uint8_t kBlock = 0x02, kLoop = 0x03, kEnd = 0x0B, kBrIf = 0x0D;
  constexpr uint8_t kGet = 0x20, kTee = 0x22;
  constexpr uint8_t kI32Load = 0x28, kF32Load = 0x2A, kF64Load = 0x2B;
  constexpr uint8_t kI32Store = 0x36, kI64Store = 0x37, kF32Store = 0x38,
                    kF64Store = 0x39;
  constexpr uint8_t kI32LtU = 0x49, kI32GeU = 0x4F;
  constexpr uint8_t kI32Add = 0x6A, kI32Shl = 0x74, kI64Add = 0x7C;
  constexpr uint8_t kF32Add = 0x92, kF64Add = 0xA0;
  constexpr uint8_t kI64ExtI32S = 0xAC, kI64ExtI32U = 0xAD;
  constexpr uint8_t kI32ReintF32 = 0xBC, kI64ReintF64 = 0xBD;

  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};

  // Type section:
  // 0: (i32, i32, i32) -> i64
  // 1: (i32, i32, i32, i32, i32) -> i64
  // 2: (i32, i32, i32, i32) -> i64
  // 3: (i32, i32, i32) -> i32
  std::vector<uint8_t> TypeSec;
  appendULEB(TypeSec, 4);
  TypeSec.insert(TypeSec.end(), {0x60, 3, kI32, kI32, kI32, 1, kI64});
  TypeSec.insert(TypeSec.end(),
                 {0x60, 5, kI32, kI32, kI32, kI32, kI32, 1, kI64});
  TypeSec.insert(TypeSec.end(), {0x60, 4, kI32, kI32, kI32, kI32, 1, kI64});
  TypeSec.insert(TypeSec.end(), {0x60, 3, kI32, kI32, kI32, 1, kI32});
  appendSection(Wasm, 1, TypeSec);

  // Function section (6 functions).
  std::vector<uint8_t> FuncSec;
  appendULEB(FuncSec, 6);
  FuncSec.insert(FuncSec.end(), {0, 0, 0, 1, 2, 3});
  appendSection(Wasm, 3, FuncSec);

  // Memory section: 1 page min, 1 page max.
  std::vector<uint8_t> MemSec;
  appendULEB(MemSec, 1);
  MemSec.push_back(0x01);
  appendULEB(MemSec, 1);
  appendULEB(MemSec, 1);
  appendSection(Wasm, 5, MemSec);

  // Export section.
  std::vector<uint8_t> ExpSec;
  appendULEB(ExpSec, 6);
  const char *Names[6] = {"pattern_a_post",   "pattern_a_pre",
                          "pattern_b_single", "pattern_b_two",
                          "pattern_a_i32i64", "pattern_b_f32"};
  for (uint32_t I = 0; I < 6; ++I) {
    appendStr(ExpSec, Names[I]);
    ExpSec.push_back(0x00);
    appendULEB(ExpSec, I);
  }
  appendSection(Wasm, 7, ExpSec);

  auto FinishBody = [](const std::vector<uint8_t> &Locals,
                       const std::vector<uint8_t> &Code) {
    std::vector<uint8_t> Body;
    Body.insert(Body.end(), Locals.begin(), Locals.end());
    Body.insert(Body.end(), Code.begin(), Code.end());
    std::vector<uint8_t> Wrapped;
    appendULEB(Wrapped, static_cast<uint32_t>(Body.size()));
    Wrapped.insert(Wrapped.end(), Body.begin(), Body.end());
    return Wrapped;
  };

  std::vector<uint8_t> CodeSec;
  appendULEB(CodeSec, 6);

  // 0: pattern_a_post(out, a, n) -> i64
  {
    std::vector<uint8_t> B;
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 4);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 3);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    appendLocalOp(B, kTee, 4);
    appendMemOp(B, kF64Store, 3);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 3);
    appendLocalOp(B, kGet, 2);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 4);
    B.push_back(kI64ReintF64);
    B.push_back(kEnd);
    auto W = FinishBody({2, 1, kI32, 1, kF64}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  // 1: pattern_a_pre(out, a, n) -> i64 (0-trip safe)
  {
    std::vector<uint8_t> B;
    B.push_back(kBlock);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 3);
    appendLocalOp(B, kGet, 2);
    B.push_back(kI32GeU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 4);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 3);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    appendLocalOp(B, kTee, 4);
    appendMemOp(B, kF64Store, 3);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 3);
    appendLocalOp(B, kGet, 2);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 4);
    B.push_back(kI64ReintF64);
    B.push_back(kEnd);
    auto W = FinishBody({2, 1, kI32, 1, kF64}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  // 2: pattern_b_single(q, a, n) -> i64
  {
    std::vector<uint8_t> B;
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF64Load, 3);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 3);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    appendMemOp(B, kF64Store, 3);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 3);
    appendLocalOp(B, kGet, 2);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kI64ReintF64);
    B.push_back(kEnd);
    auto W = FinishBody({1, 1, kI32}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  // 3: pattern_b_two(q1, q2, a, b, n) -> i64
  {
    std::vector<uint8_t> B;
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF64Load, 3);
    appendLocalOp(B, kGet, 2);
    appendLocalOp(B, kGet, 5);
    appendI32Const(B, 3);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    appendMemOp(B, kF64Store, 3);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 1);
    appendMemOp(B, kF64Load, 3);
    appendLocalOp(B, kGet, 3);
    appendLocalOp(B, kGet, 5);
    appendI32Const(B, 3);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    appendMemOp(B, kF64Store, 3);
    appendLocalOp(B, kGet, 5);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 5);
    appendLocalOp(B, kGet, 4);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF64Load, 3);
    appendLocalOp(B, kGet, 1);
    appendMemOp(B, kF64Load, 3);
    B.push_back(kF64Add);
    B.push_back(kI64ReintF64);
    B.push_back(kEnd);
    auto W = FinishBody({1, 1, kI32}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  // 4: pattern_a_i32i64(out32, out64, a, n) -> i64
  {
    std::vector<uint8_t> B;
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 5);
    appendLocalOp(B, kGet, 2);
    appendLocalOp(B, kGet, 4);
    appendI32Const(B, 2);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kI32Load, 2);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 5);
    appendMemOp(B, kI32Store, 2);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 6);
    appendLocalOp(B, kGet, 2);
    appendLocalOp(B, kGet, 4);
    appendI32Const(B, 2);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kI32Load, 2);
    B.push_back(kI64ExtI32S);
    B.push_back(kI64Add);
    appendLocalOp(B, kTee, 6);
    appendMemOp(B, kI64Store, 3);
    appendLocalOp(B, kGet, 4);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 4);
    appendLocalOp(B, kGet, 3);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 6);
    appendLocalOp(B, kGet, 5);
    B.push_back(kI64ExtI32U);
    B.push_back(kI64Add);
    B.push_back(kEnd);
    auto W = FinishBody({2, 2, kI32, 1, kI64}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  // 5: pattern_b_f32(q, a, n) -> i32
  {
    std::vector<uint8_t> B;
    B.push_back(kLoop);
    B.push_back(kVoid);
    appendLocalOp(B, kGet, 0);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF32Load, 2);
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 2);
    B.push_back(kI32Shl);
    B.push_back(kI32Add);
    appendMemOp(B, kF32Load, 2);
    B.push_back(kF32Add);
    appendMemOp(B, kF32Store, 2);
    appendLocalOp(B, kGet, 3);
    appendI32Const(B, 1);
    B.push_back(kI32Add);
    appendLocalOp(B, kTee, 3);
    appendLocalOp(B, kGet, 2);
    B.push_back(kI32LtU);
    B.push_back(kBrIf);
    appendULEB(B, 0);
    B.push_back(kEnd);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kF32Load, 2);
    B.push_back(kI32ReintF32);
    B.push_back(kEnd);
    auto W = FinishBody({1, 1, kI32}, B);
    CodeSec.insert(CodeSec.end(), W.begin(), W.end());
  }

  appendSection(Wasm, 10, CodeSec);
  return Wasm;
}

} // namespace

TEST(MIRLoopOptStorePromote, PatternAAndBStructureAndRejections) {
  // Pattern A, PostTest1, SoftMemCheck mode: sinks store to FastExitBB.
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    EXPECT_TRUE(Pass.runOnMFunction(B.F));
    MVerifier Verifier(B.Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify()) << dumpFunc(B.F);
    // Entry(0), Header(1), Exit(2), Oob(3), Guard(4), FastH(5), FastExit(6)
    ASSERT_EQ(B.F.getNumBasicBlocks(), 7u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countChecks(*B.F.getBasicBlock(5)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(6)), 1u) << dumpFunc(B.F);
  }

  // Pattern A, PostTest1, Guarded mode: gated off by profitability check.
  {
    WasmMemLoopOpts Opts;
    WasmMemLoopBuild B(Opts);
    EXPECT_FALSE(MIRLoopOpt().runOnMFunction(B.F)) << dumpFunc(B.F);
  }

  // Pattern B, PostTest1, SoftMemCheck mode: loads once in GuardBB, strips
  // loop load/store/checks, writes back once in FastExitBB.
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.PatternB = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    EXPECT_TRUE(Pass.runOnMFunction(B.F));
    MVerifier Verifier(B.Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify()) << dumpFunc(B.F);
    // Entry(0), Header(1), Exit(2), Oob(3), Guard(4), FastH(5), FastExit(6)
    ASSERT_EQ(B.F.getNumBasicBlocks(), 7u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countChecks(*B.F.getBasicBlock(5)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countLoadsInBlock(*B.F.getBasicBlock(5)), 1u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(6)), 1u) << dumpFunc(B.F);
  }

  // Pattern B, 2 promoted stores (gesummv shape, kMaxPromotedStores = 2).
  {
    WasmMemLoopOpts Opts;
    Opts.PatternB = true;
    Opts.TwoStores = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    EXPECT_TRUE(Pass.runOnMFunction(B.F));
    MVerifier Verifier(B.Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify()) << dumpFunc(B.F);
    ASSERT_EQ(B.F.getNumBasicBlocks(), 6u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(4)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countLoadsInBlock(*B.F.getBasicBlock(4)), 1u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 2u) << dumpFunc(B.F);
  }

  // Pattern A, PreTest2, SoftMemCheck, store in BodyBB: sinks store to
  // FastExitBB and emits zero-init in GuardBB for static dominance.
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.PreTest = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    EXPECT_TRUE(Pass.runOnMFunction(B.F));
    MVerifier Verifier(B.Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify()) << dumpFunc(B.F);
    // Entry(0), Header(1), Body(2), Exit(3), Oob(4), Guard(5), FastH(6),
    // FastB(7), FastExit(8)
    ASSERT_EQ(B.F.getNumBasicBlocks(), 9u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(7)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(8)), 1u) << dumpFunc(B.F);
  }

  // Cancelling IV invariant address (i - j, Step == 0): verifies cleanly and
  // reuses GuardBB-computed address in FastExitBB.
  {
    WasmMemLoopOpts Opts;
    Opts.PatternB = true;
    Opts.CancelIVAddr = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    EXPECT_TRUE(Pass.runOnMFunction(B.F));
    MVerifier Verifier(B.Mod, B.F, llvm::errs());
    EXPECT_TRUE(Verifier.verify()) << dumpFunc(B.F);
    ASSERT_EQ(B.F.getNumBasicBlocks(), 6u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(4)), 0u) << dumpFunc(B.F);
    EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 1u) << dumpFunc(B.F);
  }

  // Rejections: store in PreTest2 HeaderBB, mismatch load type, aliasing store,
  // non-affine load, ExitBB PHI, narrow i8 store, and EnableGuarded=false.
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.PreTest = true;
    Opts.StoreInHeader = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    (void)Pass.runOnMFunction(B.F);
    // Bounds versioning may add Guard+FastH+FastB (3 blocks), never FastExit.
    EXPECT_LE(B.F.getNumBasicBlocks(), 8u) << dumpFunc(B.F);
  }
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.MismatchLoadType = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    (void)Pass.runOnMFunction(B.F);
    EXPECT_LE(B.F.getNumBasicBlocks(), 6u) << dumpFunc(B.F);
    if (B.F.getNumBasicBlocks() == 6u) {
      EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 1u) << dumpFunc(B.F);
    }
  }
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.AliasStore = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    (void)Pass.runOnMFunction(B.F);
    EXPECT_LE(B.F.getNumBasicBlocks(), 6u) << dumpFunc(B.F);
    if (B.F.getNumBasicBlocks() == 6u) {
      EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 2u) << dumpFunc(B.F);
    }
  }
  {
    WasmMemLoopOpts Opts;
    Opts.PatternB = true;
    Opts.NonAffineLoad = true;
    WasmMemLoopBuild B(Opts);
    EXPECT_FALSE(MIRLoopOpt().runOnMFunction(B.F)) << dumpFunc(B.F);
  }
  {
    WasmMemLoopOpts Opts;
    Opts.PatternB = true;
    Opts.ExitPhi = true;
    WasmMemLoopBuild B(Opts);
    EXPECT_FALSE(MIRLoopOpt().runOnMFunction(B.F)) << dumpFunc(B.F);
  }
  {
    WasmMemLoopOpts Opts;
    Opts.SoftMemCheck = true;
    Opts.NarrowI8Store = true;
    WasmMemLoopBuild B(Opts);
    MIRLoopOpt Pass;
    (void)Pass.runOnMFunction(B.F);
    EXPECT_LE(B.F.getNumBasicBlocks(), 6u) << dumpFunc(B.F);
    if (B.F.getNumBasicBlocks() == 6u) {
      EXPECT_EQ(countStores(*B.F.getBasicBlock(5)), 1u) << dumpFunc(B.F);
    }
  }
  {
    WasmMemLoopOpts Opts;
    Opts.PatternB = true;
    WasmMemLoopBuild B(Opts);
    EXPECT_FALSE(
        MIRLoopOpt(/*EnableGuardedLoadHoist=*/false).runOnMFunction(B.F))
        << dumpFunc(B.F);
  }
}

TEST(MIRLoopOptStorePromoteWasm, RuntimeParityGuardedAndSoftMemCheck) {
  const auto Wasm = buildStorePromoteTestWasm();

  struct EngineCfg {
    const char *Name;
    RunMode Mode;
    bool SoftMem;
    bool Lazy;
    bool FastRA;
  };
  std::vector<EngineCfg> Engines = {
      {"interp", RunMode::InterpMode, false, false, false},
  };
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Engines.push_back(
      {"mp-eager-guarded", RunMode::MultipassMode, false, false, false});
  Engines.push_back(
      {"mp-lazy-guarded", RunMode::MultipassMode, false, true, false});
  Engines.push_back(
      {"mp-eager-soft", RunMode::MultipassMode, true, false, false});
  Engines.push_back(
      {"mp-lazy-soft", RunMode::MultipassMode, true, true, false});
  Engines.push_back(
      {"mp-eager-fastr-guarded", RunMode::MultipassMode, false, false, true});
  Engines.push_back(
      {"mp-eager-fastr-soft", RunMode::MultipassMode, true, false, true});
#endif

  struct Outcome {
    bool Trapped = false;
    ErrorCode ErrCode = ErrorCode::NoError;
    uint64_t RetBits = 0;
    std::array<uint8_t, 512> HeadMem{};
    std::array<uint8_t, 64> TailMem{};
  };

  auto RunAll = [&](const EngineCfg &EC) -> std::vector<Outcome> {
    RuntimeConfig Cfg;
    Cfg.Mode = EC.Mode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.DisableWasmMemoryMap = EC.SoftMem;
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    Cfg.DisableMultipassMultithread = true;
    Cfg.EnableMultipassLazy = EC.Lazy;
    Cfg.DisableMultipassGreedyRA = EC.FastRA;
#endif
    auto RT = Runtime::newRuntime(Cfg);
    EXPECT_NE(RT, nullptr) << EC.Name;
    auto Mod = RT->loadModule("store_promote", Wasm.data(), Wasm.size());
    EXPECT_TRUE(Mod) << EC.Name;
    auto *Iso = RT->createManagedIsolation();
    auto InstRet = Iso->createInstance(**Mod);
    EXPECT_TRUE(InstRet) << EC.Name;
    Instance *Inst = *InstRet;

    auto Seed = [&]() {
      auto &Mem = Inst->getDefaultMemoryInst();
      std::memset(Mem.MemBase, 0, Mem.MemSize);
      for (int I = 0; I < 32; ++I) {
        double D = 1.25 * static_cast<double>(I + 1);
        std::memcpy(Mem.MemBase + 128 + I * 8, &D, 8);
        double D2 = -0.5 * static_cast<double>(I + 3);
        std::memcpy(Mem.MemBase + 256 + I * 8, &D2, 8);
        int32_t V32 = (I + 1) * 7;
        std::memcpy(Mem.MemBase + 384 + I * 4, &V32, 4);
        float F = 0.75f * static_cast<float>(I + 2);
        std::memcpy(Mem.MemBase + 448 + I * 4, &F, 4);
      }
      double InitQ1 = 10.5, InitQ2 = -3.25;
      std::memcpy(Mem.MemBase + 16, &InitQ1, 8);
      std::memcpy(Mem.MemBase + 32, &InitQ2, 8);
      float InitF = 2.5f;
      std::memcpy(Mem.MemBase + 48, &InitF, 4);
    };

    auto Exec = [&](const char *Fn,
                    std::initializer_list<int32_t> Args) -> Outcome {
      Inst->clearError();
      Seed();
      std::vector<TypedValue> Params;
      for (int32_t A : Args) {
        Params.emplace_back(UntypedValue(A), WASMType::I32);
      }
      uint32_t FuncIdx = 0;
      EXPECT_TRUE((*Mod)->getExportFunc(Fn, FuncIdx)) << EC.Name << " " << Fn;
      std::vector<TypedValue> Results;
      const bool Ok = RT->callWasmFunction(*Inst, FuncIdx, Params, Results);
      Outcome O;
      if (!Ok || Inst->hasError()) {
        O.Trapped = true;
        O.ErrCode = Inst->getError().getCode();
      } else if (!Results.empty()) {
        if (Results[0].Type == WASMType::I64) {
          O.RetBits = static_cast<uint64_t>(Results[0].Value.I64);
        } else {
          O.RetBits = static_cast<uint32_t>(Results[0].Value.I32);
        }
      }
      auto &Mem = Inst->getDefaultMemoryInst();
      std::memcpy(O.HeadMem.data(), Mem.MemBase, O.HeadMem.size());
      std::memcpy(O.TailMem.data(),
                  Mem.MemBase + Mem.MemSize - O.TailMem.size(),
                  O.TailMem.size());
      return O;
    };

    std::vector<Outcome> Out;
    // Pattern A post-tested: disjoint, adjacent left/right, exact overlap,
    // last-element overlap, partial overlap, OOB trap partial write.
    for (int32_t OutOff : {16, 120, 192, 128, 184, 132}) {
      Out.push_back(Exec("pattern_a_post", {OutOff, 128, 8}));
    }
    Out.push_back(Exec("pattern_a_post", {16, 65536 - 24, 5}));

    // Pattern A pre-tested: disjoint, zero-trip (in-bounds & OOB out), overlap.
    Out.push_back(Exec("pattern_a_pre", {16, 128, 8}));
    Out.push_back(Exec("pattern_a_pre", {16, 128, 0}));
    Out.push_back(Exec("pattern_a_pre", {65532, 128, 0}));
    Out.push_back(Exec("pattern_a_pre", {128, 128, 8}));
    Out.push_back(Exec("pattern_a_pre", {16, 65536 - 24, 5}));

    // Pattern B single f64: disjoint, adjacent, overlap, partial, OOB trap.
    for (int32_t QOff : {16, 120, 192, 128, 184, 132}) {
      Out.push_back(Exec("pattern_b_single", {QOff, 128, 8}));
    }
    Out.push_back(Exec("pattern_b_single", {16, 65536 - 24, 5}));

    // Pattern B two f64 (gesummv shape): disjoint, q1==q2, partial q1/q2,
    // cross-array overlap, OOB trap.
    Out.push_back(Exec("pattern_b_two", {16, 32, 128, 256, 8}));
    Out.push_back(Exec("pattern_b_two", {16, 16, 128, 256, 8}));
    Out.push_back(Exec("pattern_b_two", {16, 20, 128, 256, 8}));
    Out.push_back(Exec("pattern_b_two", {256, 128, 128, 256, 8}));
    Out.push_back(Exec("pattern_b_two", {16, 32, 128, 65536 - 24, 5}));

    // Pattern A i32 + i64: disjoint, out32/out64 overlap, array overlap.
    Out.push_back(Exec("pattern_a_i32i64", {16, 32, 384, 8}));
    Out.push_back(Exec("pattern_a_i32i64", {16, 16, 384, 8}));
    Out.push_back(Exec("pattern_a_i32i64", {384, 32, 384, 8}));

    // Pattern B f32: disjoint, overlap, OOB trap.
    Out.push_back(Exec("pattern_b_f32", {48, 448, 8}));
    Out.push_back(Exec("pattern_b_f32", {448, 448, 8}));
    Out.push_back(Exec("pattern_b_f32", {48, 65536 - 12, 5}));

    return Out;
  };

  const auto Ref = RunAll(Engines[0]);
  const ErrorCode OobCode =
      zen::common::getError(ErrorCode::OutOfBoundsMemory).getCode();
  // Verify the OOB test cases actually trapped with OutOfBoundsMemory.
  for (size_t Idx : {6u, 11u, 18u, 23u, 29u}) {
    ASSERT_TRUE(Ref[Idx].Trapped) << "case=" << Idx;
    ASSERT_EQ(Ref[Idx].ErrCode, OobCode) << "case=" << Idx;
  }
  // Verify zero-trip OOB out did NOT trap.
  ASSERT_FALSE(Ref[9].Trapped);

  for (size_t E = 1; E < Engines.size(); ++E) {
    const auto Got = RunAll(Engines[E]);
    ASSERT_EQ(Got.size(), Ref.size()) << Engines[E].Name;
    for (size_t I = 0; I < Ref.size(); ++I) {
      EXPECT_EQ(Got[I].Trapped, Ref[I].Trapped)
          << Engines[E].Name << " case=" << I;
      EXPECT_EQ(Got[I].ErrCode, Ref[I].ErrCode)
          << Engines[E].Name << " case=" << I;
      EXPECT_EQ(Got[I].RetBits, Ref[I].RetBits)
          << Engines[E].Name << " case=" << I;
      EXPECT_EQ(Got[I].HeadMem, Ref[I].HeadMem)
          << Engines[E].Name << " head mem case=" << I;
      EXPECT_EQ(Got[I].TailMem, Ref[I].TailMem)
          << Engines[E].Name << " tail mem case=" << I;
    }
  }
}

TEST(MIRPeepholeLitmus, RotateRecognitionAndSafety) {
  auto check = [](MType *Ty, Opcode CombOpc, uint64_t ShL, uint64_t ShR,
                  bool ExpectRotl, unsigned ExpectAmt = 0) {
    CompileContext Ctx;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *Ty, {Ty}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeC = [&](uint64_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *Entry, Ty, *MConstantInt::get(Ctx, *Ty, V));
    };
    auto *X1 = F.createInstruction<DreadInstruction>(false, *Entry, Ty, 0);
    auto *X2 = F.createInstruction<DreadInstruction>(false, *Entry, Ty, 0);
    auto *L = F.createInstruction<BinaryInstruction>(false, *Entry, OP_shl, Ty,
                                                     X1, makeC(ShL));
    auto *R = F.createInstruction<BinaryInstruction>(false, *Entry, OP_ushr, Ty,
                                                     X2, makeC(ShR));
    auto *Comb = F.createInstruction<BinaryInstruction>(false, *Entry, CombOpc,
                                                        Ty, L, R);
    F.createInstruction<ReturnInstruction>(true, *Entry, Ty, Comb);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    if (ExpectRotl) {
      EXPECT_NE(Dump.find("rotl"), std::string::npos) << Dump;
      EXPECT_EQ(Dump.find("shl"), std::string::npos) << Dump;
      EXPECT_EQ(Dump.find("ushr"), std::string::npos) << Dump;
      EXPECT_NE(Dump.find(std::to_string(ExpectAmt)), std::string::npos)
          << Dump;
    } else {
      EXPECT_EQ(Dump.find("rotl"), std::string::npos) << Dump;
    }
    finishLitmus(F);
  };

  MType *I32 = &CompileContext::I32Type;
  MType *I64 = &CompileContext::I64Type;
  check(I32, OP_or, 7, 25, true, 7);
  check(I32, OP_xor, 7, 25, true, 7);
  check(I32, OP_or, 39, 25, true, 7); // Wasm shift masking: 39 & 31 == 7
  check(I64, OP_or, 13, 51, true, 13);
  check(I64, OP_xor, 1, 63, true, 1);
  check(I32, OP_or, 7, 24, false);
  check(I32, OP_or, 0, 32, false);

  // Commuted form: (x >>> 25) | (x << 7) -> rotl(x, 7)
  {
    CompileContext Ctx;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeC = [&](uint64_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
    };
    auto *X1 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *X2 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *R = F.createInstruction<BinaryInstruction>(false, *Entry, OP_ushr,
                                                     I32, X1, makeC(25));
    auto *L = F.createInstruction<BinaryInstruction>(false, *Entry, OP_shl, I32,
                                                     X2, makeC(7));
    auto *Comb =
        F.createInstruction<BinaryInstruction>(false, *Entry, OP_or, I32, R, L);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Comb);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_NE(Dump.find("rotl"), std::string::npos) << Dump;
    finishLitmus(F);
  }

  // Must NOT fold trapping operand (udiv) into rotate.
  {
    CompileContext Ctx;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeC = [&](uint64_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
    };
    auto *A = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Bv = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Div = F.createInstruction<BinaryInstruction>(false, *Entry, OP_udiv,
                                                       I32, A, Bv);
    auto *L = F.createInstruction<BinaryInstruction>(false, *Entry, OP_shl, I32,
                                                     Div, makeC(7));
    auto *R = F.createInstruction<BinaryInstruction>(false, *Entry, OP_ushr,
                                                     I32, Div, makeC(25));
    auto *Comb =
        F.createInstruction<BinaryInstruction>(false, *Entry, OP_or, I32, L, R);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Comb);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(Dump.find("rotl"), std::string::npos) << Dump;
    EXPECT_NE(Dump.find("udiv"), std::string::npos) << Dump;
    finishLitmus(F);
  }

  // Constant rotl / rotr fold.
  {
    MirBuilder B;
    B.ret(B.bin(OP_rotl, B.iconst(0x12345678u), B.iconst(8)));
    B.run();
    EXPECT_NE(dumpFunc(B.F).find(std::to_string(0x34567812u)),
              std::string::npos)
        << dumpFunc(B.F);
  }
}

TEST(MIRPeepholeLitmus, BitwiseAssocSelectAndConversionFolds) {
  // (x & 0xFF) & 0x0F -> x & 15
  {
    MirBuilder B;
    B.ret(B.bin(OP_and, B.bin(OP_and, B.param(), B.iconst(0xFF)),
                B.iconst(0x0F)));
    B.run();
    const std::string Dump = dumpFunc(B.F);
    EXPECT_NE(Dump.find("const.i32 15"), std::string::npos) << Dump;
    EXPECT_EQ(Dump.find("255"), std::string::npos) << Dump;
  }
  // (x | 0x0F) | 0xF0 -> x | 255
  {
    MirBuilder B;
    B.ret(
        B.bin(OP_or, B.bin(OP_or, B.param(), B.iconst(0x0F)), B.iconst(0xF0)));
    B.run();
    const std::string Dump = dumpFunc(B.F);
    EXPECT_NE(Dump.find("const.i32 255"), std::string::npos) << Dump;
  }
  // (x ^ 0x55) ^ 0x55 -> x
  {
    MirBuilder B;
    B.ret(B.bin(OP_xor, B.bin(OP_xor, B.param(), B.iconst(0x55)),
                B.iconst(0x55)));
    B.run();
    EXPECT_EQ(dumpFunc(B.F).find("xor"), std::string::npos) << dumpFunc(B.F);
  }
  // Disjoint mask on trapping div must NOT drop div.
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *A = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Bv = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Div = F.createInstruction<BinaryInstruction>(false, *Entry, OP_udiv,
                                                       I32, A, Bv);
    auto makeC = [&](uint64_t V) {
      return F.createInstruction<ConstantInstruction>(
          false, *Entry, I32, *MConstantInt::get(Ctx, *I32, V));
    };
    auto *Inner = F.createInstruction<BinaryInstruction>(false, *Entry, OP_and,
                                                         I32, Div, makeC(0xF0));
    auto *Outer = F.createInstruction<BinaryInstruction>(
        false, *Entry, OP_and, I32, Inner, makeC(0x0F));
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Outer);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    EXPECT_NE(dumpFunc(F).find("udiv"), std::string::npos) << dumpFunc(F);
    finishLitmus(F);
  }
  // select(c, x, x) with distinct Dreads -> x, but trapping cond stays.
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *C = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *X1 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *X2 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Sel =
        F.createInstruction<SelectInstruction>(false, *Entry, I32, C, X1, X2);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Sel);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    EXPECT_EQ(dumpFunc(F).find("select"), std::string::npos) << dumpFunc(F);
    finishLitmus(F);
  }
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *A = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Bv = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Div = F.createInstruction<BinaryInstruction>(false, *Entry, OP_udiv,
                                                       I32, A, Bv);
    auto *X1 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *X2 = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Sel =
        F.createInstruction<SelectInstruction>(false, *Entry, I32, Div, X1, X2);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Sel);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    EXPECT_NE(dumpFunc(F).find("udiv"), std::string::npos) << dumpFunc(F);
    finishLitmus(F);
  }
  // select(cmp_ne(x:i32, 0), a, b) -> select(x, a, b)
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32, I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Z = F.createInstruction<ConstantInstruction>(
        false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 0));
    auto *Cmp = F.createInstruction<CmpInstruction>(
        false, *Entry, CmpInstruction::ICMP_NE, I32, X, Z);
    auto *A = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Bv = F.createInstruction<DreadInstruction>(false, *Entry, I32, 2);
    auto *Sel =
        F.createInstruction<SelectInstruction>(false, *Entry, I32, Cmp, A, Bv);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Sel);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    EXPECT_EQ(dumpFunc(F).find("cmp"), std::string::npos) << dumpFunc(F);
    EXPECT_NE(dumpFunc(F).find("select"), std::string::npos) << dumpFunc(F);
    finishLitmus(F);
  }
  // select(cmp_ne(x:i64, 0), a, b) MUST keep cmp (lowerSelectExpr uses
  // TEST32rr).
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I32, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
    auto *Z = F.createInstruction<ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0));
    auto *Cmp = F.createInstruction<CmpInstruction>(
        false, *Entry, CmpInstruction::ICMP_NE, I32, X, Z);
    auto *A = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    auto *Bv = F.createInstruction<DreadInstruction>(false, *Entry, I32, 2);
    auto *Sel =
        F.createInstruction<SelectInstruction>(false, *Entry, I32, Cmp, A, Bv);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Sel);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    EXPECT_NE(dumpFunc(F).find("cmp"), std::string::npos) << dumpFunc(F);
    finishLitmus(F);
  }
  // trunc(uext(x:i32, i64), i32) -> x ; trunc(and(uext(x), 0x1000000FF), i32)
  // -> and(x, 0xFF) and(ushr(x, 24), 0xFF) -> ushr(x, 24)
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Ext = F.createInstruction<ConversionInstruction>(false, *Entry,
                                                           OP_uext, I64, X);
    auto *Tr = F.createInstruction<ConversionInstruction>(false, *Entry,
                                                          OP_trunc, I32, Ext);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Tr);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(Dump.find("uext"), std::string::npos) << Dump;
    EXPECT_EQ(Dump.find("trunc"), std::string::npos) << Dump;
    finishLitmus(F);
  }
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto *X = F.createInstruction<DreadInstruction>(false, *Entry, I32, 0);
    auto *Ext = F.createInstruction<ConversionInstruction>(false, *Entry,
                                                           OP_uext, I64, X);
    auto *M = F.createInstruction<ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 0x1000000FFULL));
    auto *And = F.createInstruction<BinaryInstruction>(false, *Entry, OP_and,
                                                       I64, Ext, M);
    auto *Tr = F.createInstruction<ConversionInstruction>(false, *Entry,
                                                          OP_trunc, I32, And);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, Tr);
    MIRPeephole Peep;
    Peep.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(Dump.find("uext"), std::string::npos) << Dump;
    EXPECT_EQ(Dump.find("trunc"), std::string::npos) << Dump;
    EXPECT_NE(Dump.find("const.i32 255"), std::string::npos) << Dump;
    finishLitmus(F);
  }
  {
    MirBuilder B;
    B.ret(
        B.bin(OP_and, B.bin(OP_ushr, B.param(), B.iconst(24)), B.iconst(0xFF)));
    B.run();
    const std::string Dump = dumpFunc(B.F);
    EXPECT_EQ(Dump.find("and"), std::string::npos) << Dump;
    EXPECT_NE(Dump.find("ushr"), std::string::npos) << Dump;
  }
}

TEST(MIRPeepholeLitmus, ValueOptStoreToLoadForwardingAndRLE) {
  auto countSubstr = [](const std::string &S, const char *Sub) {
    size_t N = 0, Pos = 0;
    const size_t Len = std::strlen(Sub);
    while ((Pos = S.find(Sub, Pos)) != std::string::npos) {
      ++N;
      Pos += Len;
    }
    return N;
  };

  // Disjoint store at offset 8 keeps store(0, $1) alive; const index folds into
  // offset and both reloads forward within kMaxVarMemReuseDist (zero loads).
  {
    CompileContext Ctx;
    MType *I64 = &CompileContext::I64Type;
    MType *I32 = &CompileContext::I32Type;
    MPointerType *I64Ptr = MPointerType::create(Ctx, *I64);
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64, I64}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeBase = [&]() {
      auto *P = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *Entry,
                                                        OP_inttoptr, I64Ptr, P);
    };
    auto *V = F.createInstruction<DreadInstruction>(false, *Entry, I64, 1);
    auto *Idx0 = F.createInstruction<ConstantInstruction>(
        false, *Entry, I32, *MConstantInt::get(Ctx, *I32, 0));
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, V,
                                          makeBase(), 1, Idx0, 0);
    auto *C8 = F.createInstruction<ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 99));
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, C8,
                                          makeBase(), 1, nullptr, 8);
    auto *L0 = F.createInstruction<LoadInstruction>(
        false, *Entry, I64, I64, makeBase(), 1, nullptr, 0, false);
    auto *L8 = F.createInstruction<LoadInstruction>(
        false, *Entry, I64, I64, makeBase(), 1, nullptr, 8, false);
    auto *Sum = F.createInstruction<BinaryInstruction>(false, *Entry, OP_add,
                                                       I64, L0, L8);
    F.createInstruction<ReturnInstruction>(true, *Entry, I64, Sum);

    MIRValueOpt Opt;
    Opt.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(countSubstr(Dump, "load ("), 0u) << Dump;
    EXPECT_EQ(Dump.find("index = const"), std::string::npos) << Dump;
    EXPECT_NE(Dump.find("const.i64 99"), std::string::npos) << Dump;
    finishLitmus(F);
  }

  // Long-distance (> 4 stmts) non-constant store must NOT extend live range,
  // while constant store at the same distance still forwards.
  {
    CompileContext Ctx;
    MType *I64 = &CompileContext::I64Type;
    MPointerType *I64Ptr = MPointerType::create(Ctx, *I64);
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I64, {I64, I64}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeBase = [&]() {
      auto *P = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *Entry,
                                                        OP_inttoptr, I64Ptr, P);
    };
    auto *V = F.createInstruction<DreadInstruction>(false, *Entry, I64, 1);
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, V,
                                          makeBase(), 1, nullptr, 0);
    auto *C8 = F.createInstruction<ConstantInstruction>(
        false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 77));
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, C8,
                                          makeBase(), 1, nullptr, 8);
    for (int I = 0; I < 5; ++I) {
      auto *CI = F.createInstruction<ConstantInstruction>(
          false, *Entry, I64, *MConstantInt::get(Ctx, *I64, 123 + I));
      F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, CI,
                                            makeBase(), 1, nullptr, 16 + I * 8);
    }
    auto *L0 = F.createInstruction<LoadInstruction>(
        false, *Entry, I64, I64, makeBase(), 1, nullptr, 0, false);
    auto *L8 = F.createInstruction<LoadInstruction>(
        false, *Entry, I64, I64, makeBase(), 1, nullptr, 8, false);
    auto *Sum = F.createInstruction<BinaryInstruction>(false, *Entry, OP_add,
                                                       I64, L0, L8);
    F.createInstruction<ReturnInstruction>(true, *Entry, I64, Sum);
    MIRValueOpt Opt;
    Opt.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(countSubstr(Dump, "load ("), 1u) << Dump;
    EXPECT_NE(Dump.find("const.i64 77"), std::string::npos) << Dump;
    finishLitmus(F);
  }

  // Overlapping store at offset 2 MUST invalidate cached load at offset 0.
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MPointerType *I32Ptr = MPointerType::create(Ctx, *I32);
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeBase = [&]() {
      auto *P = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *Entry,
                                                        OP_inttoptr, I32Ptr, P);
    };
    auto *V = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, V,
                                          makeBase(), 1, nullptr, 0);
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, V,
                                          makeBase(), 1, nullptr, 2);
    auto *L0 = F.createInstruction<LoadInstruction>(
        false, *Entry, I32, I32, makeBase(), 1, nullptr, 0, false);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, L0);
    MIRValueOpt Opt;
    Opt.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(countSubstr(Dump, "load ("), 1u) << Dump;
    finishLitmus(F);
  }

  // Strictly intra-block: store(@0) does NOT forward into @1, and
  // WasmCheckMemoryAccess is strictly preserved.
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MPointerType *I32Ptr = MPointerType::create(Ctx, *I32);
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I32, I64}));
    MBasicBlock *BB0 = F.createBasicBlock();
    MBasicBlock *BB1 = F.createBasicBlock();
    F.appendBlock(BB0);
    F.appendBlock(BB1);
    BB0->addSuccessor(BB1);
    auto makeBase = [&](MBasicBlock *BB) {
      auto *P = F.createInstruction<DreadInstruction>(false, *BB, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *BB, OP_inttoptr,
                                                        I32Ptr, P);
    };
    auto *V = F.createInstruction<DreadInstruction>(false, *BB0, I32, 1);
    F.createInstruction<StoreInstruction>(true, *BB0, &Ctx.VoidType, V,
                                          makeBase(BB0), 1, nullptr, 128);
    F.createInstruction<BrInstruction>(true, *BB0, Ctx, BB1);

    auto *Bnd = F.createInstruction<DreadInstruction>(false, *BB1, I64, 2);
    F.createInstruction<WasmCheckMemoryAccessInstruction>(true, *BB1, Ctx,
                                                          nullptr, 128, 4, Bnd);
    auto *L = F.createInstruction<LoadInstruction>(
        false, *BB1, I32, I32, makeBase(BB1), 1, nullptr, 128, false);
    F.createInstruction<ReturnInstruction>(true, *BB1, I32, L);
    MIRValueOpt Opt;
    Opt.runOnMFunction(F);
    const std::string Dump = dumpFunc(F);
    EXPECT_EQ(countSubstr(Dump, "load ("), 1u) << Dump;
    EXPECT_NE(Dump.find("wasm_check_memory_access"), std::string::npos) << Dump;
    finishLitmus(F);
  }

  // Call barrier MUST prevent forwarding across a call.
  {
    CompileContext Ctx;
    MType *I32 = &CompileContext::I32Type;
    MType *I64 = &CompileContext::I64Type;
    MPointerType *I32Ptr = MPointerType::create(Ctx, *I32);
    MFunction F(Ctx, 0);
    F.setFunctionType(MFunctionType::create(Ctx, *I32, {I64, I32}));
    MBasicBlock *Entry = F.createBasicBlock();
    F.appendBlock(Entry);
    auto makeBase = [&]() {
      auto *P = F.createInstruction<DreadInstruction>(false, *Entry, I64, 0);
      return F.createInstruction<ConversionInstruction>(false, *Entry,
                                                        OP_inttoptr, I32Ptr, P);
    };
    auto *V = F.createInstruction<DreadInstruction>(false, *Entry, I32, 1);
    F.createInstruction<StoreInstruction>(true, *Entry, &Ctx.VoidType, V,
                                          makeBase(), 1, nullptr, 0);
    CompileVector<MInstruction *> Args(Ctx.MemPool);
    F.createInstruction<CallInstruction>(true, *Entry, &Ctx.VoidType, 1, Args);
    auto *L = F.createInstruction<LoadInstruction>(
        false, *Entry, I32, I32, makeBase(), 1, nullptr, 0, false);
    F.createInstruction<ReturnInstruction>(true, *Entry, I32, L);
    MIRValueOpt Opt;
    Opt.runOnMFunction(F);
    EXPECT_EQ(countSubstr(dumpFunc(F), "load ("), 1u) << dumpFunc(F);
    finishLitmus(F);
  }
}

TEST(MIRPeepholeWasm, RotatesSelectHighBitsAndForwardingDiff) {
  auto appendSLEB64 = [](std::vector<uint8_t> &Out, int64_t V) {
    bool More = true;
    while (More) {
      uint8_t B = static_cast<uint8_t>(V & 0x7F);
      V >>= 7;
      if ((V == 0 && (B & 0x40) == 0) || (V == -1 && (B & 0x40) != 0)) {
        More = false;
      } else {
        B |= 0x80;
      }
      Out.push_back(B);
    }
  };
  auto appendI64Const = [&](std::vector<uint8_t> &B, int64_t V) {
    B.push_back(0x42);
    appendSLEB64(B, V);
  };
  auto appendBody = [&](std::vector<uint8_t> &CodeSec,
                        const std::vector<uint8_t> &Locals,
                        const std::vector<uint8_t> &Body) {
    std::vector<uint8_t> Fn = Locals;
    Fn.insert(Fn.end(), Body.begin(), Body.end());
    appendULEB(CodeSec, static_cast<uint32_t>(Fn.size()));
    CodeSec.insert(CodeSec.end(), Fn.begin(), Fn.end());
  };

  constexpr uint8_t kI32 = 0x7F, kI64 = 0x7E, kEnd = 0x0B;
  constexpr uint8_t kDrop = 0x1A, kSelect = 0x1B, kGet = 0x20, kSet = 0x21;
  constexpr uint8_t kI32Load = 0x28, kI64Load = 0x29;
  constexpr uint8_t kI32Store = 0x36, kI64Store = 0x37;
  constexpr uint8_t kMemGrow = 0x40, kI64Ne = 0x52;
  constexpr uint8_t kI32Or = 0x72, kI32Shl = 0x74, kI32ShrU = 0x76;
  constexpr uint8_t kI64Add = 0x7C, kI64Xor = 0x85, kI64Shl = 0x86,
                    kI64ShrU = 0x88;

  std::vector<uint8_t> Wasm = {0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00};

  // Types: 0:(i32)->i32, 1:(i64)->i64, 2:(i64,i32,i32)->i32
  std::vector<uint8_t> TypeSec;
  appendULEB(TypeSec, 3);
  TypeSec.insert(TypeSec.end(), {0x60, 1, kI32, 1, kI32});
  TypeSec.insert(TypeSec.end(), {0x60, 1, kI64, 1, kI64});
  TypeSec.insert(TypeSec.end(), {0x60, 3, kI64, kI32, kI32, 1, kI32});
  appendSection(Wasm, 1, TypeSec);

  // Functions: rot32(0), rot64(1), sel_i64_hi(2), fwd(1), grow_barrier(0)
  std::vector<uint8_t> FuncSec;
  appendULEB(FuncSec, 5);
  FuncSec.insert(FuncSec.end(), {0, 1, 2, 1, 0});
  appendSection(Wasm, 3, FuncSec);

  // Memory: min=1, max=2
  std::vector<uint8_t> MemSec;
  appendULEB(MemSec, 1);
  MemSec.insert(MemSec.end(), {0x01, 1, 2});
  appendSection(Wasm, 5, MemSec);

  // Exports
  std::vector<uint8_t> ExpSec;
  appendULEB(ExpSec, 5);
  const char *Names[] = {"rot32", "rot64", "sel_i64_hi",
                         "fwd_disjoint_and_overlap", "grow_barrier"};
  for (uint32_t I = 0; I < 5; ++I) {
    appendStr(ExpSec, Names[I]);
    ExpSec.push_back(0x00);
    appendULEB(ExpSec, I);
  }
  appendSection(Wasm, 7, ExpSec);

  // Code section
  std::vector<uint8_t> CodeSec;
  appendULEB(CodeSec, 5);
  {
    // rot32: (x << 7) | (x >>> 25)
    std::vector<uint8_t> B;
    appendLocalOp(B, kGet, 0);
    appendI32Const(B, 7);
    B.push_back(kI32Shl);
    appendLocalOp(B, kGet, 0);
    appendI32Const(B, 25);
    B.push_back(kI32ShrU);
    B.push_back(kI32Or);
    B.push_back(kEnd);
    appendBody(CodeSec, {0}, B);
  }
  {
    // rot64: (x << 13) ^ (x >>> 51)
    std::vector<uint8_t> B;
    appendLocalOp(B, kGet, 0);
    appendI64Const(B, 13);
    B.push_back(kI64Shl);
    appendLocalOp(B, kGet, 0);
    appendI64Const(B, 51);
    B.push_back(kI64ShrU);
    B.push_back(kI64Xor);
    B.push_back(kEnd);
    appendBody(CodeSec, {0}, B);
  }
  {
    // sel_i64_hi: select(a, b, x != 0)
    std::vector<uint8_t> B;
    appendLocalOp(B, kGet, 1);
    appendLocalOp(B, kGet, 2);
    appendLocalOp(B, kGet, 0);
    appendI64Const(B, 0);
    B.push_back(kI64Ne);
    B.push_back(kSelect);
    B.push_back(kEnd);
    appendBody(CodeSec, {0}, B);
  }
  {
    // fwd_disjoint_and_overlap(v: i64) -> i64
    std::vector<uint8_t> B;
    appendI32Const(B, 0);
    appendLocalOp(B, kGet, 0);
    appendI64Const(B, 12345);
    B.push_back(kI64Xor);
    appendMemOp(B, kI64Store, 3, 0);

    appendI32Const(B, 8);
    appendI64Const(B, 99);
    appendMemOp(B, kI64Store, 3, 0);

    appendI32Const(B, 0);
    appendMemOp(B, kI64Load, 3, 0);
    appendI32Const(B, 8);
    appendMemOp(B, kI64Load, 3, 0);
    B.push_back(kI64Add);
    appendLocalOp(B, kSet, 1);

    appendI32Const(B, 4);
    appendI32Const(B, 0x11223344);
    appendMemOp(B, kI32Store, 2, 0);

    appendLocalOp(B, kGet, 1);
    appendI32Const(B, 0);
    appendMemOp(B, kI64Load, 3, 0);
    B.push_back(kI64Add);
    B.push_back(kEnd);
    appendBody(CodeSec, {1, 1, kI64}, B);
  }
  {
    // grow_barrier(v: i32) -> i32
    std::vector<uint8_t> B;
    appendI32Const(B, 0);
    appendLocalOp(B, kGet, 0);
    appendMemOp(B, kI32Store, 2, 0);
    appendI32Const(B, 1);
    B.push_back(kMemGrow);
    B.push_back(0x00);
    B.push_back(kDrop);
    appendI32Const(B, 0);
    appendMemOp(B, kI32Load, 2, 0);
    B.push_back(kEnd);
    appendBody(CodeSec, {0}, B);
  }
  appendSection(Wasm, 10, CodeSec);
  ASSERT_FALSE(Wasm.empty());

  struct EngineCfg {
    const char *Name;
    RunMode Mode;
    bool SoftMem;
    bool FastRA;
  };
  const EngineCfg Engines[] = {
      {"interp", RunMode::InterpMode, false, false},
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
      {"singlepass", RunMode::SinglepassMode, false, false},
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
      {"mp-G", RunMode::MultipassMode, false, false},
      {"mp-G-soft", RunMode::MultipassMode, true, false},
      {"mp-F", RunMode::MultipassMode, false, true},
#endif
  };

  auto RunAll = [&](const EngineCfg &EC) -> std::vector<uint64_t> {
    RuntimeConfig Cfg;
    Cfg.Mode = EC.Mode;
#ifdef ZEN_ENABLE_BUILTIN_WASI
    Cfg.DisableWASI = true;
#endif
    Cfg.DisableWasmMemoryMap = EC.SoftMem;
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    Cfg.DisableMultipassMultithread = true;
    Cfg.DisableMultipassGreedyRA = EC.FastRA;
#endif
    auto RT = Runtime::newRuntime(Cfg);
    EXPECT_NE(RT, nullptr) << EC.Name;
    if (!RT) {
      return {};
    }
    auto Mod = RT->loadModule("mir_w12_diff", Wasm.data(), Wasm.size());
    EXPECT_TRUE(Mod) << EC.Name;
    if (!Mod) {
      return {};
    }
    auto *Iso = RT->createManagedIsolation();
    auto InstRet = Iso->createInstance(**Mod);
    EXPECT_TRUE(InstRet) << EC.Name;
    if (!InstRet) {
      return {};
    }
    Instance *Inst = *InstRet;
    auto Exec = [&](const char *Fn, std::vector<TypedValue> Params) {
      uint32_t Idx = 0;
      EXPECT_TRUE((*Mod)->getExportFunc(Fn, Idx)) << Fn;
      std::vector<TypedValue> Res;
      EXPECT_TRUE(RT->callWasmFunction(*Inst, Idx, Params, Res)) << EC.Name;
      EXPECT_FALSE(Inst->hasError()) << EC.Name;
      if (Res.empty()) {
        return uint64_t(0);
      }
      return Res[0].Type == WASMType::I64
                 ? static_cast<uint64_t>(Res[0].Value.I64)
                 : static_cast<uint64_t>(
                       static_cast<uint32_t>(Res[0].Value.I32));
    };
    return std::vector<uint64_t>{
        Exec("rot32", {{UntypedValue(0x12345678), WASMType::I32}}),
        Exec("rot64",
             {{UntypedValue(int64_t(0x0123456789ABCDEFULL)), WASMType::I64}}),
        Exec("sel_i64_hi",
             {{UntypedValue(int64_t(0x100000000ULL)), WASMType::I64},
              {UntypedValue(11), WASMType::I32},
              {UntypedValue(22), WASMType::I32}}),
        Exec("sel_i64_hi", {{UntypedValue(int64_t(0)), WASMType::I64},
                            {UntypedValue(11), WASMType::I32},
                            {UntypedValue(22), WASMType::I32}}),
        Exec("fwd_disjoint_and_overlap",
             {{UntypedValue(int64_t(0x0F0E0D0C0B0A0908ULL)), WASMType::I64}}),
        Exec("grow_barrier", {{UntypedValue(0x5A5A1234), WASMType::I32}}),
    };
  };

  const auto Ref = RunAll(Engines[0]);
  ASSERT_EQ(Ref.size(), 6u);
  EXPECT_EQ(Ref[2], 11u);
  EXPECT_EQ(Ref[3], 22u);
  for (size_t E = 1; E < std::size(Engines); ++E) {
    EXPECT_EQ(RunAll(Engines[E]), Ref) << Engines[E].Name;
  }
}
