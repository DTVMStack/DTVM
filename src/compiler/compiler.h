// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_COMPILER_COMPILER_H
#define ZEN_COMPILER_COMPILER_H

#include "compiler/common/common_defs.h"
#include "compiler/lazy_initial_ra_policy.h"
#if defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) &&   \
    !defined(ZEN_ENABLE_DWASM) && !defined(ZEN_USE_LLVM_IR)
#include "compiler/target/x86/walk_template_cache.h"
#endif
#ifdef ZEN_USE_LLVM_IR
#include "compiler/target/llvm/backend.h"
#else
#include "compiler/stub/stub_builder.h"
#endif

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
namespace zen::singlepass {
struct OSRLoopSite;
class Tier0SinglepassCompiler;
} // namespace zen::singlepass
#endif

namespace COMPILER {
struct WalkRegion;

class CompileContext;
class WasmFrontendContext;
class MModule;
class MFunction;
class CgFunction;
class LazyPromotionBudget;

class JITCompilerBase : public NonCopyable {
protected:
  virtual ~JITCompilerBase() = default;

public:
  static void optimizeMIR(MModule &Mod, MFunction &Func, bool VerifyMIR = true);

protected:
  static void compileMIRToCgIR(MModule &Mod, MFunction &MFunc,
                               CgFunction &CgFunc, bool DisableGreedyRA,
                               bool KeepFirstParamInRegister = false,
                               bool VerifyMIR = true,
                               bool WasmWithLoops = false);
  static void emitObjectBuffer(CompileContext *Ctx);
};

class WasmJITCompiler : public JITCompilerBase {
protected:
  WasmJITCompiler(runtime::Module *WasmMod)
      : WasmMod(WasmMod),
        NumInternalFunctions(WasmMod->getNumInternalFunctions()),
        Config(WasmMod->getRuntime()->getConfig()),
        Stats(WasmMod->getRuntime()->getStatistics()),
        InitialRAPolicy({!Config.DisableLazyAutoGreedy,
                         Config.LazyAutoGreedyMaxModuleBytes,
                         Config.LazyAutoGreedyMaxFunctionBytes,
                         uint64_t(Config.LazyAutoGreedyBudgetMs) * 1000000},
                        WasmMod->getBinarySize()) {}

  ~WasmJITCompiler() override = default;

  bool compileWasmToMC(WasmFrontendContext &Ctx, MModule &Mod, uint32_t FuncIdx,
                       bool DisableGreedyRA, uint8_t *LoopTick = nullptr,
                       bool AllowLoopGreedy = false,
                       const LazyInitialRAPolicy::Timer *CompileTimer = nullptr,
                       bool CollectPrivateMetadata = false,
                       WalkRegion *DeferredWalk = nullptr);

  runtime::Module *WasmMod;
  const uint32_t NumInternalFunctions;
  const runtime::RuntimeConfig &Config;
  utils::Statistics &Stats;
  LazyInitialRAPolicy InitialRAPolicy;
};

class EagerJITCompiler final : public WasmJITCompiler {
public:
  EagerJITCompiler(runtime::Module *WasmMod) : WasmJITCompiler(WasmMod) {}

  ~EagerJITCompiler() override = default;

  void compile();
};

class LazyJITCompiler final : public WasmJITCompiler {
public:
  LazyJITCompiler(runtime::Module *WasmMod);

  ~LazyJITCompiler() override;

  void dispatchCompileTask(uint32_t FuncIdx);

  void dispatchEntryCompileTasks(WasmFrontendContext &Ctx);

  void precompile();

  uint8_t *compileFunction(WasmFrontendContext &Ctx, uint32_t FuncIdx,
                           bool DisableGreedyRA, uint8_t *LoopTick = nullptr,
                           bool AllowLoopGreedy = false,
                           bool *SelectedLoopGreedy = nullptr,
                           bool CollectPrivateMetadata = false,
                           WalkRegion *DeferredWalk = nullptr);

  void compileFunctionInBackgroud(WasmFrontendContext &Ctx, uint32_t FuncIdx);

#ifdef ZEN_USE_LLVM_IR
  uint8_t *compileFunctionOnRequest(uint32_t FuncIdx);
#else
  uint8_t *compileFunctionOnRequest(uint8_t *FuncStubCodePtr,
                                    uint32_t FirstArg = UINT32_MAX);
#endif

  /// Test seam: false for single-internal-function lazy modules (no FastRA
  /// FG / Greedy BG split) and for single-thread lazy.
  bool hasBackgroundCompilePool() const {
    return static_cast<bool>(ThreadPool);
  }

  /// Attempt/start counts: incremented when a compile path is entered, before
  /// the body is produced, `Done` is stored, or the stub is patched. An acquire
  /// load is not a completion barrier. Use `getBackgroundPublishCount()` for
  /// completed background Greedy publication.
  uint32_t getForegroundCompileCount() const {
    return ForegroundCompileCount.load(std::memory_order_acquire);
  }
  // Finished foreground compiles selected by the numeric-loop policy.
  // This is not a stub-publication barrier; inspect after the call returns.
  uint32_t getForegroundLoopGreedyCount() const {
    return ForegroundLoopGreedyCount.load(std::memory_order_acquire);
  }
  uint32_t getForegroundTier0CompileCount() const {
    return ForegroundTier0CompileCount.load(std::memory_order_acquire);
  }
  uint32_t getBackgroundCompileCount() const {
    return BackgroundCompileCount.load(std::memory_order_acquire);
  }

  /// Completed background Greedy publications. Incremented with release after
  /// the canonical pointer store, `Done`, and stub `xchg`. An acquire load that
  /// observes N happens-after those N publishes.
  uint32_t getBackgroundPublishCount() const {
    return BackgroundPublishCount.load(std::memory_order_acquire);
  }

  /// Canonical background GreedyRA body, or nullptr if there is no pool or
  /// this function has not been published yet.
  const uint8_t *getGreedyRACodePtr(uint32_t FuncIdx) const {
    if (!GreedyRACodePtrs || FuncIdx >= NumInternalFunctions) {
      return nullptr;
    }
    return GreedyRACodePtrs[FuncIdx].load(std::memory_order_acquire);
  }

  struct PrivateTieringStats {
    uint32_t AdmittedFunctions = 0;
    uint64_t AdmittedBytes = 0;
    uint64_t CompileTimeNs = 0;
    uint32_t ProfilingPublishes = 0;
    uint32_t GreedyPublishes = 0;
  };
  PrivateTieringStats getPrivateTieringStats() const;
  uint64_t getObservedLoopHeat(uint32_t FuncIdx) const;

  struct OSRStats {
    uint32_t QueuedSites = 0;
    uint32_t CompiledSites = 0;
    uint32_t PromotedFunctions = 0;
    uint32_t FailedSites = 0;
#ifdef ZEN_USE_LLVM_IR
    uint64_t LLVMEntries = 0;
#endif
  };
  OSRStats getOSRStats() const;
  uint32_t getOSRCompiledCount() const {
    return OSRCompiledCount.load(std::memory_order_acquire);
  }
  uint32_t getOSRPromotedCount() const {
    return OSRPromotedCount.load(std::memory_order_acquire);
  }

private:
#ifndef ZEN_USE_LLVM_IR
  uint8_t *resolveFunction(uint8_t *Stub, uint32_t FirstArg, bool DeepBatch);
#endif
  bool tryDispatchCompileTask(uint32_t FuncIdx);
  uint32_t findDeferredWasiEntry() const;
  bool isExportedOrStartFunc(uint32_t RealFuncIdx) const;
  bool canUseTier0Singlepass() const;
  uint8_t *compileTier0Function(uint32_t FuncIdx);
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  struct OSRPromoteRecord {
    LazyJITCompiler *Owner = nullptr;
    zen::singlepass::OSRLoopSite *Site = nullptr;
    uint8_t *RealOSRPtr = nullptr;
    uint32_t FuncIdx = 0;
    alignas(8) std::atomic<uint64_t> Remaining{0};
    std::atomic<bool> Dispatched{false};
  };
  static void osrPromoteCallback(void *Cookie) noexcept;
  static uint8_t *requestLoopOSR(runtime::Instance *Inst,
                                 zen::singlepass::OSRLoopSite *Site) noexcept;
  void compileLoopOSR(WasmFrontendContext &Ctx,
                      zen::singlepass::OSRLoopSite *Site);
#endif

  enum class CompileStatus : uint8_t {
    None,
    Pending,
    InProgress,
    /// Background GreedyRA is the canonical body in GreedyRACodePtrs. After
    /// Done, foreground FastRA must not patch the stub (monotonic publish).
    Done,
  };

  enum class PrivateStatus : uint8_t {
    Cold,
    ProfilingPending,
    Profiling,
    WaitingHeat,
    GreedyPending,
    Done,
    Stopped
  };
  struct PrivateFunction {
    LazyJITCompiler *Owner = nullptr;
    uint32_t Index = 0;
    PrivateStatus Status = PrivateStatus::Cold;
    alignas(8) std::atomic<uint64_t> EntryRemaining{0};
    alignas(8) std::atomic<uint64_t> LoopRemaining{0};
    uint64_t ObservedLoops = 0;
    uint64_t EstimatedLoops = 0;
    uint64_t CountedCalls = 0;
    uint64_t EntryQuantum = 0;
    uint64_t SampledCalls = 0;
    uint64_t SampledLoops = 0;
    alignas(8) std::atomic<uint64_t> SampleEntries{0};
    uint64_t FastCompileNs = 0;
    uint64_t ProfileCompileNs = 0;
    uint32_t SpillSlots = 0;
    bool FromTier0 = false;
    uint8_t *OriginalFast = nullptr;
    uint8_t *ProfileFast = nullptr;
    uint8_t *ProfileEntryGate = nullptr;
    uint8_t *EntryGate = nullptr;
    uint8_t *LoopGate = nullptr;
  };
  static void privateLoopCallback(void *Cookie) noexcept;
  void recordPrivateLoops(uint32_t FuncIdx) noexcept;
  uint8_t *installPrivateEntryGate(uint32_t FuncIdx, uint8_t *FuncStubCodePtr,
                                   uint8_t *FastCodePtr, uint32_t SpillSlots,
                                   uint64_t FastCompileNs, bool FromTier0);
  uint8_t *handlePrivateEntry(uint32_t FuncIdx);
  bool replacePrivateTarget(uint32_t FuncIdx, uint8_t *Expected,
                            uint8_t *Target);
  void stopPrivateLoopCounter(PrivateFunction &P);
  void stopPrivateProfiling(uint32_t FuncIdx);
  void compilePrivateProfile(WasmFrontendContext &Ctx, uint32_t FuncIdx);
  void compilePrivateGreedy(WasmFrontendContext &Ctx, uint32_t FuncIdx);
  bool canInstallPrivateGate() const;
  bool isPrivateCandidate(uint32_t FuncIdx) const;
  void retireExhaustedProfilers();
  mutable std::mutex PrivateMutex;
  std::mutex ForegroundMutex;
  std::unique_ptr<PrivateFunction[]> PrivateFunctions;
  std::unique_ptr<LazyPromotionBudget> PrivateBudget;
  std::atomic<uint32_t> PrivateEntryGates{0};
  std::atomic<bool> PrivateProfilersRetired{false};
  std::atomic<uint32_t> PrivateProfilePublishes{0};
  std::atomic<uint32_t> PrivateGreedyPublishes{0};

#ifdef ZEN_USE_LLVM_IR
  friend struct LazyJITTestPeer;
  // Installed only while foreground callers are quiescent. Warm stubs
  // bypass the resolver and never consult these synchronization points.
  struct ResolverHooks {
    std::function<void()> BeforeLock;
    std::function<void(uint32_t)> BeforeCompile;
    std::function<void(uint32_t)> BeforePublish;
  };
  ResolverHooks *TestHooks = nullptr;
  native::Entries Stubs;
  std::unique_ptr<native::Slot[]> Slots;
#else
  JITStubBuilder StubBuilder;
#endif
  WasmFrontendContext *MainContext;
  MModule *Mod;

#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  // Declared before Tier0Compiler and ThreadPool so workers join and
  // OSRLoopSites are torn down before records are freed.
  std::mutex OSRPromoteMutex;
  std::deque<OSRPromoteRecord> OSRPromoteRecords;
  std::once_flag Tier0InitOnce;
  std::unique_ptr<zen::singlepass::Tier0SinglepassCompiler> Tier0Compiler;
#endif

  // Background pool fields: only when multithread lazy is on and the module
  // has more than one internal function. One-internal-function modules skip
  // the FastRA FG / Greedy BG split as a measured policy for fib-like
  // workloads (a large one-fn module can still theoretically benefit from
  // FastRA-first tiering).
  std::vector<WasmFrontendContext> AuxContexts;
  uint32_t DeferredWasiEntry = -1u;
  bool CompactReactor = false;
  uint8_t ProbedLoops = 0; // protected by ForegroundMutex
  // must be declared before ThreadPool
  std::unique_ptr<std::atomic<CompileStatus>[]> CompileStatuses;
  // must be declared before ThreadPool
  std::unique_ptr<std::atomic<uint8_t *>[]> GreedyRACodePtrs;
  std::unique_ptr<common::ThreadPool<WasmFrontendContext>> ThreadPool;
  std::atomic<uint32_t> ForegroundCompileCount{0};
  std::atomic<uint32_t> ForegroundLoopGreedyCount{0};
  std::atomic<uint32_t> ForegroundTier0CompileCount{0};
  std::atomic<uint32_t> BackgroundCompileCount{0};
  std::atomic<uint32_t> BackgroundPublishCount{0};
  std::atomic<uint32_t> OSRQueuedCount{0};
  std::atomic<uint32_t> OSRCompiledCount{0};
  std::atomic<uint32_t> OSRPromotedCount{0};
  std::atomic<uint32_t> OSRFailedCount{0};
#ifdef ZEN_USE_LLVM_IR
  std::atomic<uint64_t> LLVMOSREntries{0};
#elif defined(ZEN_BUILD_TARGET_X86_64) && defined(ZEN_BUILD_PLATFORM_LINUX) && \
    !defined(ZEN_ENABLE_DWASM)
  WalkTemplateCache WalkTemplates;
  friend struct WalkFeedbackTestPeer;
  // A published template outlives its directory entry. Never recycle a
  // hint while its code can still execute. Only the foreground lock grows
  // the cursor. Generated code uses aligned x86 loads/stores on the cells.
  static constexpr unsigned FeedbackSlots = 256;
  std::unique_ptr<uint8_t[]> WalkFeedback;
  unsigned NextFeedback = 0;
#endif
};

class MIRTextJITCompiler final : public JITCompilerBase {
public:
  MIRTextJITCompiler() = default;

  ~MIRTextJITCompiler() override = default;

  std::pair<std::unique_ptr<MModule>, std::vector<void *>>
  compile(CompileContext &Context, const char *Ptr, size_t Size);
};

} // namespace COMPILER

#endif // ZEN_COMPILER_COMPILER_H
