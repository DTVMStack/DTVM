// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#include "compiler/target/llvm/backend.h"
#include "compiler/compiler.h"
#include "compiler/mir/module.h"
#include "compiler/wasm_frontend/wasm_mir_compiler.h"
#include "llvm/ExecutionEngine/MCJIT.h"
#include "llvm/ExecutionEngine/SectionMemoryManager.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/TargetSelect.h"
#include <unistd.h>
#ifdef ZEN_ENABLE_MAP_JIT
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

namespace COMPILER::native {
namespace {
#ifdef ZEN_ENABLE_MAP_JIT
// Relocate in ordinary writable memory. Only the final copy needs to
// disable execution on this thread; other threads keep executing JIT code.
class Memory final : public llvm::SectionMemoryManager {
  common::CodeMemPool &Pool;
  struct Section {
    std::unique_ptr<uint8_t, decltype(&std::free)> Buffer;
    size_t Offset;
    size_t Size;
  };
  std::vector<Section> Sections;
  size_t Total = 0;
  uint8_t *Image = nullptr;

  uint8_t *allocate(size_t Size, unsigned Alignment) {
    if (Alignment > unsigned(getpagesize()) || Image)
      throw getError(ErrorCode::ObjectFileCreationFailed);
    size_t Align = std::max<size_t>(Alignment, sizeof(void *));
    size_t Offset = llvm::alignTo(Total, Align);
    Size = std::max<size_t>(Size, 1);
    if (Offset > common::CodeMemPool::MaxCodeSize ||
        Size > common::CodeMemPool::MaxCodeSize - Offset)
      throw getError(ErrorCode::ObjectFileCreationFailed);
    void *Buffer = nullptr;
    if (posix_memalign(&Buffer, Align, Size))
      throw std::bad_alloc();
    std::memset(Buffer, 0, Size);
    Sections.push_back(
        {{static_cast<uint8_t *>(Buffer), &std::free}, Offset, Size});
    Total = Offset + Size;
    return static_cast<uint8_t *>(Buffer);
  }

public:
  explicit Memory(common::CodeMemPool &Pool) : Pool(Pool) {}
  uint8_t *allocateCodeSection(uintptr_t Size, unsigned Alignment, unsigned,
                               llvm::StringRef) override {
    return allocate(Size, Alignment);
  }
  uint8_t *allocateDataSection(uintptr_t Size, unsigned Alignment, unsigned,
                               llvm::StringRef, bool) override {
    return allocate(Size, Alignment);
  }
  void notifyObjectLoaded(llvm::ExecutionEngine *Engine,
                          const llvm::object::ObjectFile &) override {
    if (!Total)
      return;
    Image = Pool.reserveImage(Total);
    for (auto &S : Sections)
      Engine->mapSectionAddress(S.Buffer.get(), uintptr_t(Image + S.Offset));
  }
  bool finalizeMemory(std::string *) override {
    if (!Image)
      return false;
    size_t Length = ZEN_ALIGN(Total, size_t(getpagesize()));
    pthread_jit_write_protect_np(0);
    std::memset(Image, 0, Length);
    for (auto &S : Sections)
      std::memcpy(Image + S.Offset, S.Buffer.get(), S.Size);
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(Image, Total);
    Image = nullptr;
    return false;
  }
};
#else
// A compilation owns complete pages. Concurrent lazy compiles never reopen
// published pages, and code and constant pools outlive the temporary linker.
class Memory final : public llvm::SectionMemoryManager {
  common::CodeMemPool &Pool;
  const size_t Page = getpagesize();
  struct Section {
    uint8_t *Start;
    size_t Size;
    bool Code;
  };
  std::vector<Section> Sections;

  uint8_t *allocate(size_t Size, unsigned Alignment, bool Code, bool ReadOnly) {
    Size = llvm::alignTo(std::max<size_t>(Size, 1), Page);
    auto *P = static_cast<uint8_t *>(
        Pool.allocate(Size, std::max<size_t>(Alignment, Page)));
    platform::mprotect(P, Size, PROT_READ | PROT_WRITE);
    if (ReadOnly || Code)
      Sections.push_back({P, Size, Code});
    return P;
  }

public:
  explicit Memory(common::CodeMemPool &Pool) : Pool(Pool) {}
  uint8_t *allocateCodeSection(uintptr_t Size, unsigned Alignment, unsigned,
                               llvm::StringRef) override {
    return allocate(Size, Alignment, true, false);
  }
  uint8_t *allocateDataSection(uintptr_t Size, unsigned Alignment, unsigned,
                               llvm::StringRef, bool ReadOnly) override {
    return allocate(Size, Alignment, false, ReadOnly);
  }
  bool finalizeMemory(std::string *) override {
    for (auto S : Sections) {
      platform::mprotect(S.Start, S.Size, PROT_READ | (S.Code ? PROT_EXEC : 0));
      if (S.Code) {
        auto *Start = reinterpret_cast<char *>(S.Start);
        __builtin___clear_cache(Start, Start + S.Size);
      }
    }
    Sections.clear();
    return false;
  }
};

#endif

class Unit {
  llvm::LLVMContext Context;

public:
  std::unique_ptr<llvm::Module> IR =
      std::make_unique<llvm::Module>("dtvm", Context);

  Entries link(common::CodeMemPool &Pool, bool Fast) {
    static const bool Initialized = [] {
      return !llvm::InitializeNativeTarget() &&
             !llvm::InitializeNativeTargetAsmPrinter();
    }();
    if (!Initialized || llvm::verifyModule(*IR, &llvm::errs()))
      throw getError(ErrorCode::MIRVerifyingFailed);
    std::vector<std::string> Names;
    for (auto &F : *IR)
      if (!F.isDeclaration())
        Names.push_back(F.getName().str());
    std::string Error;
    llvm::EngineBuilder Builder(std::move(IR));
    Builder.setEngineKind(llvm::EngineKind::JIT)
        .setErrorStr(&Error)
        .setOptLevel(Fast ? llvm::CodeGenOpt::None : llvm::CodeGenOpt::Default)
        .setMCJITMemoryManager(std::make_unique<Memory>(Pool));
    std::unique_ptr<llvm::ExecutionEngine> Engine(Builder.create());
    if (!Engine)
      throw getError(ErrorCode::TargetLookupFailed);
    Engine->finalizeObject();
    Entries Result;
    for (const auto &Name : Names) {
      auto Address = Engine->getFunctionAddress(Name);
      if (!Address || Engine->hasError())
        throw getError(ErrorCode::NoMatchedInstruction);
      Result.push_back(reinterpret_cast<uint8_t *>(Address));
    }
    return Result;
  }
};

uint8_t *resolve(LazyJITCompiler *Compiler, uint32_t Index) {
  return Compiler->compileFunctionOnRequest(Index);
}

void forwardCall(llvm::IRBuilder<> &B, llvm::Function *F, llvm::Value *Body) {
  llvm::SmallVector<llvm::Value *> Args;
  for (auto &A : F->args())
    Args.push_back(&A);
  auto *Call = B.CreateCall(F->getFunctionType(), Body, Args);
  Call->setTailCallKind(llvm::CallInst::TCK_MustTail);
  if (F->getReturnType()->isVoidTy())
    B.CreateRetVoid();
  else
    B.CreateRet(Call);
}

// Only the thread consuming the last tick queues work. Other callers can
// finish on the old body even after its slot has been replaced.
void emitCounter(llvm::IRBuilder<> &B, Counter Tick) {
  static_assert(std::atomic<uint64_t>::is_always_lock_free &&
                sizeof(std::atomic<uint64_t>) == sizeof(uint64_t));
  auto pointer = [&](uintptr_t P) {
    return B.CreateIntToPtr(B.getInt64(P), B.getPtrTy());
  };
  auto *Old = B.CreateAtomicRMW(
      llvm::AtomicRMWInst::Sub, pointer(uintptr_t(Tick.Remaining)),
      B.getInt64(1), llvm::Align(8), llvm::AtomicOrdering::Monotonic);
  if (!Tick.Callback)
    return;
  auto *F = B.GetInsertBlock()->getParent();
  auto *Hot = llvm::BasicBlock::Create(B.getContext(), "", F);
  auto *Resume = llvm::BasicBlock::Create(B.getContext(), "", F);
  B.CreateCondBr(B.CreateICmpEQ(Old, B.getInt64(1)), Hot, Resume);
  B.SetInsertPoint(Hot);
  auto *Ty = llvm::FunctionType::get(B.getVoidTy(), {B.getPtrTy()}, false);
  B.CreateCall(Ty, pointer(uintptr_t(Tick.Callback)),
               {pointer(uintptr_t(Tick.Cookie))});
  B.CreateBr(Resume);
  B.SetInsertPoint(Resume);
}
} // namespace

Entries compileStubs(MModule &Mod, LazyJITCompiler &Compiler, Slot *Slots) {
  static_assert(Slot::is_always_lock_free && sizeof(Slot) == sizeof(void *));
  Unit U;
  llvm::IRBuilder<> B(U.IR->getContext());
  auto pointer = [&](uintptr_t P) {
    return B.CreateIntToPtr(B.getInt64(P), B.getPtrTy());
  };
  auto *ResolverTy = llvm::FunctionType::get(
      B.getPtrTy(), {B.getPtrTy(), B.getInt32Ty()}, false);
  for (unsigned I = 0; I < Mod.getNumFunctions(); ++I) {
    auto *F = declare(*U.IR, Mod.getFuncType(I), I);
    auto block = [&] {
      return llvm::BasicBlock::Create(B.getContext(), "", F);
    };
    auto *Entry = block(), *Cold = block(), *Invoke = block();
    B.SetInsertPoint(Entry);
    auto *Target = B.CreateLoad(B.getPtrTy(), pointer(uintptr_t(Slots + I)));
    Target->setAtomic(llvm::AtomicOrdering::Acquire);
    B.CreateCondBr(B.CreateIsNull(Target), Cold, Invoke);
    B.SetInsertPoint(Cold);
    auto *Resolved =
        B.CreateCall(ResolverTy, pointer(uintptr_t(resolve)),
                     {pointer(uintptr_t(&Compiler)), B.getInt32(I)});
    B.CreateBr(Invoke);
    B.SetInsertPoint(Invoke);
    auto *Body = B.CreatePHI(B.getPtrTy(), 2);
    Body->addIncoming(Target, Entry);
    Body->addIncoming(Resolved, Cold);
    forwardCall(B, F, Body);
  }
  return U.link(*Mod.getContext().CodeMPool, true);
}

uint8_t *compileLoopCounter(MModule &Mod, Counter Tick) {
  Unit U;
  llvm::IRBuilder<> B(U.IR->getContext());
  auto *F = llvm::Function::Create(
      llvm::FunctionType::get(B.getVoidTy(), false),
      llvm::Function::ExternalLinkage, "loop_tick", *U.IR);
  B.SetInsertPoint(llvm::BasicBlock::Create(B.getContext(), "", F));
  // A live profiling frame may outlast the sample. Skip the atomic RMW
  // once the small countdown reaches zero (or races past it).
  auto *Active = llvm::BasicBlock::Create(B.getContext(), "", F);
  auto *Done = llvm::BasicBlock::Create(B.getContext(), "", F);
  auto *Remaining = B.CreateLoad(
      B.getInt64Ty(),
      B.CreateIntToPtr(B.getInt64(uintptr_t(Tick.Remaining)), B.getPtrTy()));
  // Before MCJIT sets the target layout, i64 loads can default to 4-byte
  // alignment and lower to an unresolved out-of-line atomic helper.
  Remaining->setAlignment(llvm::Align(8));
  Remaining->setAtomic(llvm::AtomicOrdering::Monotonic);
  B.CreateCondBr(B.CreateICmpSGT(Remaining, B.getInt64(0)), Active, Done);
  B.SetInsertPoint(Active);
  emitCounter(B, Tick);
  B.CreateBr(Done);
  B.SetInsertPoint(Done);
  B.CreateRetVoid();
  return U.link(*Mod.getContext().CodeMPool, true).front();
}

Entries compileWasm(WasmFrontendContext &Ctx, MModule &Mod, bool Fast,
                    const Entries &Stubs, unsigned Index,
                    const Counter *Entry) {
  Unit U;
  auto &Wasm = Ctx.getWasmMod();
  unsigned End = Stubs.empty() ? Mod.getNumFunctions() : Index + 1;
  for (unsigned I = Index; I < End; ++I)
    declare(*U.IR, Mod.getFuncType(I), I);
  for (unsigned I = Index; I < End; ++I) {
    Ctx.MemPool = CompileMemPool();
    unsigned Real = I + Wasm.getNumImportFunctions();
    Ctx.setCurFunc(I, Wasm.getFunctionType(Real), Wasm.getCodeEntry(Real));
    MFunction Func(Ctx, I);
    Func.setFunctionType(Mod.getFuncType(I));
    FunctionMirBuilder Builder(Ctx, Func, false);
    Builder.compile(&Ctx);
    JITCompilerBase::optimizeMIR(Mod, Func);
    lower(*U.IR, Func, Stubs);
  }
  if (Entry) {
    // Co-link the entry gate with its lazy body, avoiding a second MCJIT
    // invocation and page allocation on the foreground path.
    auto *Body = &*U.IR->begin();
    auto *Gate = llvm::Function::Create(Body->getFunctionType(),
                                        llvm::Function::ExternalLinkage,
                                        "entry_tick", *U.IR);
    llvm::IRBuilder<> B(U.IR->getContext());
    B.SetInsertPoint(llvm::BasicBlock::Create(B.getContext(), "", Gate));
    emitCounter(B, *Entry);
    forwardCall(B, Gate, Body);
  }
  return U.link(*Ctx.CodeMPool, Fast);
}

uint8_t *compileOSR(MFunction &Func, const Entries &Stubs,
                    std::atomic<uint64_t> &EntriesTaken) {
  Unit U;
  auto *F = declare(*U.IR, Func.getFunctionType(), Func.getFuncIdx());
  lower(*U.IR, Func, Stubs);
  // Count actual continuation entries, not just publications or requests.
  llvm::IRBuilder<> B(&F->getEntryBlock(), F->getEntryBlock().begin());
  auto *Addr =
      B.CreateIntToPtr(B.getInt64(uintptr_t(&EntriesTaken)), B.getPtrTy());
  B.CreateAtomicRMW(llvm::AtomicRMWInst::Add, Addr, B.getInt64(1),
                    llvm::Align(8), llvm::AtomicOrdering::Monotonic);
  return U.link(*Func.getContext().CodeMPool, false).front();
}

uint8_t *compileEVM(MFunction &Func, bool Fast) {
  Unit U;
  declare(*U.IR, Func.getFunctionType(), 0);
  lower(*U.IR, Func, {});
  return U.link(*Func.getContext().CodeMPool, Fast).front();
}
} // namespace COMPILER::native
