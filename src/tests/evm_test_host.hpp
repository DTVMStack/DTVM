// Copyright (C) 2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
#ifndef ZEN_TESTS_EVM_TEST_HOST_HPP
#define ZEN_TESTS_EVM_TEST_HOST_HPP

#include "evm/interpreter.h"
#include "evm_precompiles.hpp"
#include "evmc/mocked_host.hpp"
#include "host/evm/crypto.h"
#include "runtime/evm_instance.h"
#include "runtime/evm_memory_specialization.h"
#include "runtime/isolation.h"
#include "utils/evm.h"
#include "utils/rlp_encoding.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

using namespace zen;
using namespace zen::runtime;

namespace zen::evm {
constexpr evmc::address DEFAULT_DEPLOYER_ADDRESS =
    evmc::literals::operator""_address(
        "1000000000000000000000000000000000000000");

/// Recursive Host that can execute CALL instructions by creating new
/// interpreters
class ZenMockedEVMHost : public evmc::MockedHost {
private:
  static evmc::Result
  makeInternalExecutionFailure(const evmc_message &Msg) noexcept {
    return evmc::Result(EVMC_INTERNAL_ERROR, Msg.gas, 0, nullptr, 0);
  }

  struct IsolationDeleter {
    Runtime *RT = nullptr;
    void operator()(Isolation *Iso) const {
      if (Iso && RT) {
        RT->deleteManagedIsolation(Iso);
      }
    }
  };
  using IsolationPtr = std::unique_ptr<Isolation, IsolationDeleter>;

  Runtime *RT = nullptr;
  std::vector<uint8_t> ReturnData;
  size_t VMCalls = 0;
  size_t JITCalls = 0;

  void executeVM(EVMInstance &Inst, evmc_message &Msg, evmc::Result &Result) {
    ++VMCalls;
#ifdef ZEN_ENABLE_JIT
    const auto *Module = Inst.getModule();
    if (RT->getConfig().Mode == common::RunMode::MultipassMode &&
        !Module->ShouldFallbackToInterp && Module->getJITCode() &&
        Module->getJITCodeSize()) {
      ++JITCalls;
    }
#endif
    RT->callEVMMain(Inst, Msg, Result);
  }
  static inline std::atomic<uint64_t> ModuleCounter = 0;
  evmc_revision Revision = zen::evm::DEFAULT_REVISION;
  struct InternalCallModuleCacheKey {
    evmc::address CodeAddress{};
    evmc::bytes32 AccountCodeHash{};
    uint64_t CodeFingerprint = 0;
    size_t CodeSize = 0;
    evmc_revision Revision = zen::evm::DEFAULT_REVISION;
    runtime::EVMMemorySpecializationCodegenKey MemoryKey{};
  };

  struct InternalCallModuleCacheKeyHash {
    size_t operator()(const InternalCallModuleCacheKey &Key) const noexcept {
      size_t H = std::hash<evmc::address>{}(Key.CodeAddress);
      H ^= std::hash<evmc::bytes32>{}(Key.AccountCodeHash) +
           0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
      H ^= std::hash<uint64_t>{}(Key.CodeFingerprint) + 0x9e3779b97f4a7c15ULL +
           (H << 6) + (H >> 2);
      H ^= std::hash<size_t>{}(Key.CodeSize) + 0x9e3779b97f4a7c15ULL +
           (H << 6) + (H >> 2);
      H ^= std::hash<int>{}(static_cast<int>(Key.Revision)) +
           0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
      H ^= std::hash<uint8_t>{}(Key.MemoryKey.SkipLeadingZeroLimbStores) +
           0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
      return H;
    }
  };

  struct InternalCallModuleCacheKeyEqual {
    bool operator()(const InternalCallModuleCacheKey &LHS,
                    const InternalCallModuleCacheKey &RHS) const noexcept {
      return LHS.CodeAddress == RHS.CodeAddress &&
             LHS.AccountCodeHash == RHS.AccountCodeHash &&
             LHS.CodeFingerprint == RHS.CodeFingerprint &&
             LHS.CodeSize == RHS.CodeSize && LHS.Revision == RHS.Revision &&
             LHS.MemoryKey.SkipLeadingZeroLimbStores ==
                 RHS.MemoryKey.SkipLeadingZeroLimbStores;
    }
  };

  std::unordered_map<InternalCallModuleCacheKey, EVMModule *,
                     InternalCallModuleCacheKeyHash,
                     InternalCallModuleCacheKeyEqual>
      InternalCallModuleCache;
  std::unordered_map<evmc::address, std::unordered_set<evmc::bytes32>>
      PrewarmStorageKeys;
  std::unordered_set<evmc::address> AccessedAccounts;
  std::unordered_set<evmc::address> CreatedInTx;
  std::unordered_set<evmc::address> PendingSelfdestructs;
  uint64_t CallStipendRefund = 0; // track CALL stipend refunds for prepaid fees
  bool FeesPrepaidInTx = false;

public:
  struct AccountInitEntry {
    evmc::address Address{};
    evmc::MockedAccount Account{};
  };

  struct AccessListEntry {
    evmc::address Address;
    std::vector<evmc::bytes32> StorageKeys;
  };

  struct TransactionExecutionConfig {
    std::string ModuleName;
    const uint8_t *Bytecode = nullptr;
    size_t BytecodeSize = 0;
    evmc_message Message{};
    uint64_t GasLimit = 0;
    uint64_t GasLimitMultiplier = 1;
    uint64_t IntrinsicGas = 0;
    std::optional<evmc::uint256be> MaxPriorityFeePerGas;
    std::optional<evmc::uint256be> MaxFeePerBlobGas;
    std::vector<AccessListEntry> AccessList;
    evmc_revision Revision = zen::evm::DEFAULT_REVISION;
  };

  struct TransactionExecutionResult {
    bool Success = false; // indicates host infrastructure success
    uint64_t GasUsed = 0;
    uint64_t GasCharged = 0;
    uint64_t GasRefund = 0;
    int64_t RemainingGas = 0;
    evmc_status_code Status = EVMC_INTERNAL_ERROR;
    std::string ErrorMessage;
  };

  static uint64_t refundLimitForRevision(const evmc_revision Revision,
                                         const uint64_t GasUsed) {
    return Revision >= EVMC_LONDON ? GasUsed / 5 : GasUsed / 2;
  }

  ZenMockedEVMHost() = default;

  void setRuntime(Runtime *NewRT) {
    if (RT != NewRT) {
      clearInternalCallModuleCache();
    }
    RT = NewRT;
  }
  size_t getVMCalls() const { return VMCalls; }
  size_t getJITCalls() const { return JITCalls; }
  const std::vector<uint8_t> &getReturnData() const { return ReturnData; }
  Runtime *getRuntime() const { return RT; }
  size_t getInternalCallModuleCacheSize() const {
    return InternalCallModuleCache.size();
  }
  void clearInternalCallModuleCache() { InternalCallModuleCache.clear(); }

  void loadInitialState(const evmc_tx_context &Context,
                        const std::vector<AccountInitEntry> &Accounts,
                        bool ClearExisting = true) {
    clearInternalCallModuleCache();
    tx_context = Context;
    if (ClearExisting) {
      accounts.clear();
      recorded_logs.clear();
      PrewarmStorageKeys.clear();
    }
    for (const auto &Entry : Accounts) {
      accounts[Entry.Address] = Entry.Account;
    }
  }

  TransactionExecutionResult
  executeTransaction(const TransactionExecutionConfig &Config) {
    TransactionExecutionResult Result;
    if (!RT) {
      Result.ErrorMessage = "Runtime is not attached to ZenMockedEVMHost";
      return Result;
    }
    clearInternalCallModuleCache();
    const evmc_revision ActiveRevision = Config.Revision;
    recorded_account_accesses.clear();
    AccessedAccounts.clear();
    const bool IsCreateTx = Config.Message.kind == EVMC_CREATE ||
                            Config.Message.kind == EVMC_CREATE2;
    const evmc::address &PrecompileAddr =
        (Config.Message.kind == EVMC_CALLCODE ||
         Config.Message.kind == EVMC_DELEGATECALL)
            ? Config.Message.code_address
            : Config.Message.recipient;
    const bool IsPrecompile =
        precompile::isModExpPrecompile(PrecompileAddr) ||
        precompile::isBlake2bPrecompile(PrecompileAddr, ActiveRevision) ||
        precompile::isIdentityPrecompile(PrecompileAddr) ||
        precompile::isBnAddPrecompile(PrecompileAddr, ActiveRevision) ||
        precompile::isBnMulPrecompile(PrecompileAddr, ActiveRevision) ||
        precompile::isBnPairingPrecompile(PrecompileAddr, ActiveRevision);
    if (!Config.Bytecode && Config.BytecodeSize != 0) {
      Result.ErrorMessage = "Bytecode buffer is null";
      return Result;
    }

    uint64_t GasLimit = Config.GasLimit;
    Revision = ActiveRevision;
    CreatedInTx.clear();
    PendingSelfdestructs.clear();
    FeesPrepaidInTx = false;
    if (GasLimit == 0) {
      if (Config.Message.gas < 0) {
        Result.ErrorMessage = "Invalid gas provided in message";
        return Result;
      }
      GasLimit = static_cast<uint64_t>(Config.Message.gas);
    }
    if (Config.GasLimitMultiplier > 1) {
      if (GasLimit >
          std::numeric_limits<uint64_t>::max() / Config.GasLimitMultiplier) {
        Result.ErrorMessage = "Gas limit overflow detected";
        return Result;
      }
      GasLimit *= Config.GasLimitMultiplier;
    }

    // EIP-2929/EIP-3651: Pre-warm transaction-level accounts.
    // For CREATE/CREATE2, the parsed message recipient is not the effective
    // created address at this point, so avoid pre-warming it here.
    const evmc::address TransactionRecipient =
        (Config.Message.kind == EVMC_CREATE ||
         Config.Message.kind == EVMC_CREATE2)
            ? evmc::address{}
            : Config.Message.recipient;
    zen::utils::prewarmTransactionAccounts(
        *this, ActiveRevision, Config.Message.sender, TransactionRecipient,
        tx_context.block_coinbase);

    uint64_t AvailableGas = GasLimit;

    evmc_message Msg = Config.Message;
    Msg.gas = static_cast<int64_t>(AvailableGas);

    // Warm access list addresses and storage slots
    for (const auto &AccessEntry : Config.AccessList) {
      access_account(AccessEntry.Address);

      auto AccIt = accounts.find(AccessEntry.Address);
      if (AccIt != accounts.end()) {
        auto &Account = AccIt->second;
        for (const auto &StorageKey : AccessEntry.StorageKeys) {
          auto &StorageSlot = Account.storage[StorageKey];
          StorageSlot.access_status = EVMC_ACCESS_WARM;
        }
      } else {
        auto &Keys = PrewarmStorageKeys[AccessEntry.Address];
        for (const auto &StorageKey : AccessEntry.StorageKeys) {
          Keys.insert(StorageKey);
        }
      }
    }

    uint64_t TotalGasLimit = GasLimit;
    if (Config.IntrinsicGas > 0) {
      if (TotalGasLimit >
          std::numeric_limits<uint64_t>::max() - Config.IntrinsicGas) {
        Result.ErrorMessage = "Gas limit overflow detected";
        return Result;
      }
      TotalGasLimit += Config.IntrinsicGas;
    }
    const bool FeesPrepaid =
        Config.MaxFeePerBlobGas && tx_context.blob_hashes_count > 0;
    FeesPrepaidInTx = FeesPrepaid;
    if (FeesPrepaid &&
        !prepayGasAndBlobFees(TotalGasLimit, Config, Msg, Result)) {
      return Result;
    }

    if (!IsCreateTx && IsPrecompile) {
      auto StateSnapshot = captureHostState();
      if (!applyPreExecutionState(Msg, Result)) {
        restoreHostState(StateSnapshot);
        return Result;
      }

      evmc::Result PrecompileResult = call(Msg);
      if (shouldRevertState(PrecompileResult.status_code)) {
        restoreHostState(StateSnapshot);
        auto &SenderAccount = accounts[Msg.sender];
        ensureAccountHasCodeHash(SenderAccount);
        SenderAccount.nonce++;
      }

      Result.Status = PrecompileResult.status_code;
      Result.Success = true;
      Result.RemainingGas = PrecompileResult.gas_left;
      if (PrecompileResult.output_data && PrecompileResult.output_size > 0) {
        ReturnData.assign(PrecompileResult.output_data,
                          PrecompileResult.output_data +
                              PrecompileResult.output_size);
      } else {
        ReturnData.clear();
      }

      Result.GasUsed =
          AvailableGas > static_cast<uint64_t>(Result.RemainingGas)
              ? AvailableGas - static_cast<uint64_t>(Result.RemainingGas)
              : 0;
      Result.GasUsed += Config.IntrinsicGas;
      uint64_t GasRefund = static_cast<uint64_t>(
          std::max<int64_t>(0, PrecompileResult.gas_refund));
      const uint64_t RefundLimit =
          zen::utils::computeRefundCap(ActiveRevision, Result.GasUsed);
      Result.GasRefund = std::min(GasRefund, RefundLimit);
      Result.GasCharged = Result.GasUsed > Result.GasRefund
                              ? Result.GasUsed - Result.GasRefund
                              : 0;

      if (Result.GasCharged != 0) {
        settleGasCharges(Result.GasCharged, TotalGasLimit, Config, Msg, Result,
                         FeesPrepaid);
      }
      finalizeSelfdestructs();
      return Result;
    }

    if (IsCreateTx) {
      auto SenderIt = accounts.find(Msg.sender);
      uint64_t SenderNonceBefore =
          SenderIt != accounts.end() ? SenderIt->second.nonce : 0;
      auto CreateResult = handleCreate(Msg);

      if (CreateResult.output_data && CreateResult.output_size > 0) {
        ReturnData.assign(CreateResult.output_data,
                          CreateResult.output_data + CreateResult.output_size);
      } else {
        ReturnData.clear();
      }

      Result.Status = CreateResult.status_code;
      Result.Success = true;
      Result.RemainingGas = CreateResult.gas_left;
      const uint64_t GasLeft = Result.RemainingGas > 0
                                   ? static_cast<uint64_t>(Result.RemainingGas)
                                   : 0;
      Result.GasUsed = AvailableGas > GasLeft ? AvailableGas - GasLeft : 0;
      Result.GasUsed += Config.IntrinsicGas;
      uint64_t GasRefund =
          static_cast<uint64_t>(std::max<int64_t>(0, CreateResult.gas_refund));
      const uint64_t RefundLimit =
          zen::utils::computeRefundCap(ActiveRevision, Result.GasUsed);
      Result.GasRefund = std::min(GasRefund, RefundLimit);
      Result.GasCharged = Result.GasUsed > Result.GasRefund
                              ? Result.GasUsed - Result.GasRefund
                              : 0;
      if (Result.GasCharged != 0) {
        settleGasCharges(Result.GasCharged, TotalGasLimit, Config, Msg, Result,
                         FeesPrepaid);
      }
      SenderIt = accounts.find(Msg.sender);
      if (SenderIt != accounts.end()) {
        SenderIt->second.nonce = SenderNonceBefore + 1;
      } else {
        auto &SenderAcc = accounts[Msg.sender];
        ensureAccountHasCodeHash(SenderAcc);
        SenderAcc.nonce = SenderNonceBefore + 1;
      }
      finalizeSelfdestructs();
      return Result;
    }

    static const uint8_t STOP_BYTE = 0x00;
    const uint8_t *BytecodePtr = Config.Bytecode;
    size_t BytecodeSize = Config.BytecodeSize;
    if (BytecodeSize == 0) {
      BytecodePtr = &STOP_BYTE;
      BytecodeSize = 1;
    }

    uint64_t Counter = ModuleCounter++;
    std::string ModuleName =
        Config.ModuleName.empty()
            ? ("tx_exec_mod_" + std::to_string(Counter))
            : (Config.ModuleName + "_" + std::to_string(Counter));

    auto ModRet = RT->loadEVMModule(ModuleName, BytecodePtr, BytecodeSize,
                                    ActiveRevision);
    if (!ModRet) {
      Result.ErrorMessage = "Failed to load EVM module: " + ModuleName;
      return Result;
    }
    EVMModule *Mod = *ModRet;

    IsolationPtr Iso(nullptr, IsolationDeleter{RT});
    Iso.reset(RT->createManagedIsolation());
    if (!Iso) {
      Result.ErrorMessage = "Failed to create managed isolation";
      return Result;
    }

    auto InstRet = Iso->createEVMInstance(*Mod, AvailableGas);
    if (!InstRet) {
      Result.ErrorMessage =
          "Failed to create EVM instance for module " + ModuleName;
      return Result;
    }
    EVMInstance *Inst = *InstRet;
    Inst->setRevision(ActiveRevision);

    uint64_t OriginalGas = static_cast<uint64_t>(Inst->getGas());

    auto StateSnapshot = captureHostState();
    if (!applyPreExecutionState(Msg, Result)) {
      restoreHostState(StateSnapshot);
      return Result;
    }

    evmc::Result ExecResult{};
    try {
      executeVM(*Inst, Msg, ExecResult);
    } catch (const std::exception &E) {
      Result.ErrorMessage = E.what();
      Result.Success = false;
      Result.Status = EVMC_INTERNAL_ERROR;
      Result.RemainingGas = Inst->getGas();
      ReturnData.clear();
      return Result;
    }
    if (shouldRevertState(ExecResult.status_code)) {
      restoreHostState(StateSnapshot);
      auto &SenderAccount = accounts[Msg.sender];
      ensureAccountHasCodeHash(SenderAccount);
      SenderAccount.nonce++;
    }

    Result.Status = ExecResult.status_code;
    Result.Success = true;
    Result.RemainingGas = Inst->getGas();
    if (ExecResult.output_data && ExecResult.output_size > 0) {
      ReturnData.assign(ExecResult.output_data,
                        ExecResult.output_data + ExecResult.output_size);
    } else {
      ReturnData.clear();
    }

    Result.GasUsed =
        OriginalGas > static_cast<uint64_t>(Result.RemainingGas)
            ? OriginalGas - static_cast<uint64_t>(Result.RemainingGas)
            : 0;

    Result.GasUsed += Config.IntrinsicGas;
    uint64_t GasRefund =
        static_cast<uint64_t>(std::max<int64_t>(0, Inst->getGasRefund()));
    const uint64_t RefundLimit =
        zen::utils::computeRefundCap(ActiveRevision, Result.GasUsed);
    Result.GasRefund = std::min(GasRefund, RefundLimit);
    Result.GasCharged = Result.GasUsed > Result.GasRefund
                            ? Result.GasUsed - Result.GasRefund
                            : 0;

    if (Result.GasCharged != 0) {
      settleGasCharges(Result.GasCharged, TotalGasLimit, Config, Msg, Result,
                       FeesPrepaid);
    }

    finalizeSelfdestructs();
    return Result;
  }

  void setRevision(evmc_revision NewRev) { Revision = NewRev; }

  evmc_access_status
  access_account(const evmc::address &Addr) noexcept override {
    // MockedHost's recorded-access vector is capped at 200 entries, so it is
    // only a debugging journal.  Bypass the base implementation here: it has a
    // quadratic-over-cap bound when checking existing entries and cannot track
    // warmth beyond the cap.  For example, a large EIP-2930 access list can
    // fill the vector before pre-warming reaches later precompiles.
    if (AccessedAccounts.insert(Addr).second) {
      if (recorded_account_accesses.size() <
          evmc::MockedHost::max_recorded_account_accesses) {
        recorded_account_accesses.push_back(Addr);
      }
    } else {
      return EVMC_ACCESS_WARM;
    }

    // Preserve the established EVMC precompile range semantics.
    static const evmc::address FirstPrecompile =
        evmc::literals::operator""_address(
            "0000000000000000000000000000000000000001");
    static const evmc::address LastPrecompile =
        evmc::literals::operator""_address(
            "0000000000000000000000000000000000000009");
    if (Addr >= FirstPrecompile && Addr <= LastPrecompile) {
      return EVMC_ACCESS_WARM;
    }
    return EVMC_ACCESS_COLD;
  }

  bool account_exists(const evmc::address &Addr) const noexcept override {
    auto It = accounts.find(Addr);
    if (It == accounts.end()) {
      return false;
    }
    const auto &Acc = It->second;
    // EIP-161's empty-account semantics take effect only from Spurious Dragon.
    // Older forks must distinguish a previously-created empty account from an
    // absent account.
    if (Revision < EVMC_SPURIOUS_DRAGON) {
      return true;
    }

    // EIP-161: An account is empty when nonce, balance, and code are all
    // zero.  Do not use a zero code hash as evidence of a non-empty account:
    // persisted prestate accounts may legitimately have a zeroed code hash.
    if (Acc.nonce != 0 || !Acc.code.empty()) {
      return true;
    }
    return toUint256Bytes(Acc.balance) != 0;
  }

  bool selfdestruct(const evmc::address &Addr,
                    const evmc::address &Beneficiary) noexcept override {
    const bool First = evmc::MockedHost::selfdestruct(Addr, Beneficiary);

    auto It = accounts.find(Addr);
    if (It == accounts.end()) {
      return First;
    }

    auto &SelfAcc = It->second;
    ensureAccountHasCodeHash(SelfAcc);

    const bool CreatedThisTx = CreatedInTx.count(Addr) > 0;
    const bool ShouldDelete = (Revision < EVMC_CANCUN) || CreatedThisTx;

    intx::uint256 SelfBalance = toUint256Bytes(SelfAcc.balance);
    if (SelfBalance != 0) {
      if (Beneficiary != Addr || ShouldDelete) {
        if (Beneficiary != Addr) {
          auto &BenefAcc = accounts[Beneficiary];
          ensureAccountHasCodeHash(BenefAcc);
          intx::uint256 BenefBalance = toUint256Bytes(BenefAcc.balance);
          BenefBalance += SelfBalance;
          BenefAcc.balance = toBytes32(BenefBalance);
        }
        SelfAcc.balance = toBytes32(intx::uint256{0});
      }
    }

    if (ShouldDelete) {
      PendingSelfdestructs.insert(Addr);
    }

    return First;
  }

  evmc::Result call(const evmc_message &Msg) noexcept override {
    if (!RT) {
      ZEN_LOG_ERROR("Runtime is not attached to ZenMockedEVMHost");
      return evmc::MockedHost::call(Msg);
    }
    if (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2) {
      return handleCreate(Msg);
    }
    evmc::Result ParentResult = evmc::MockedHost::call(Msg);

    const evmc::address &PrecompileAddr =
        (Msg.kind == EVMC_CALLCODE || Msg.kind == EVMC_DELEGATECALL)
            ? Msg.code_address
            : Msg.recipient;
    if (precompile::isBlake2bPrecompile(PrecompileAddr, Revision)) {
      return precompile::executeBlake2b(Msg, ReturnData);
    }
    if (precompile::isModExpPrecompile(PrecompileAddr)) {
      return precompile::executeModExp(Msg, Revision, ReturnData);
    }
    if (precompile::isIdentityPrecompile(PrecompileAddr)) {
      return precompile::executeIdentity(Msg, ReturnData);
    }
    if (precompile::isBnAddPrecompile(PrecompileAddr, Revision)) {
      return precompile::executeBnAdd(Msg, Revision, ReturnData);
    }
    if (precompile::isBnMulPrecompile(PrecompileAddr, Revision)) {
      return precompile::executeBnMul(Msg, Revision, ReturnData);
    }
    if (precompile::isBnPairingPrecompile(PrecompileAddr, Revision)) {
      return precompile::executeBnPairing(Msg, Revision, ReturnData);
    }

    // For CALLCODE and DELEGATECALL, code comes from code_address, not
    // recipient
    const evmc::address &CodeAddr =
        (Msg.kind == EVMC_CALLCODE || Msg.kind == EVMC_DELEGATECALL)
            ? Msg.code_address
            : Msg.recipient;

    auto It = accounts.find(CodeAddr);
    if (It == accounts.end() || It->second.code.empty()) {
      // No contract found, return parent result
      ZEN_LOG_DEBUG(
          "No contract found for code address %s, return parent result",
          evmc::hex(evmc::bytes_view(CodeAddr.bytes, 20)).c_str());
      if (Msg.kind == EVMC_CALL && !applyCallValueTransfer(Msg)) {
        return ParentResult;
      }
      if (ParentResult.status_code == EVMC_SUCCESS &&
          ParentResult.gas_left == 0) {
        ParentResult.gas_left = Msg.gas;
      }
      if (FeesPrepaidInTx && Msg.kind == EVMC_CALL &&
          toUint256Bytes(Msg.value) != intx::uint256{0} &&
          ParentResult.status_code == EVMC_SUCCESS &&
          ParentResult.gas_left < Msg.gas) {
        this->CallStipendRefund += CALL_GAS_STIPEND;
      }
      return ParentResult;
    }

    auto StateSnapshot = captureHostState();
    try {
      const auto &ContractCode = It->second.code;
      if (ContractCode.empty()) {
        ZEN_LOG_DEBUG(
            "Contract code is empty for recipient %s",
            evmc::hex(evmc::bytes_view(Msg.recipient.bytes, 20)).c_str());
        return ParentResult;
      }
      EVMModule *Mod = getOrLoadInternalCallModule(CodeAddr, It->second);
      if (!Mod) {
        ZEN_LOG_ERROR("Failed to load EVM module for code address: %s",
                      evmc::hex(evmc::bytes_view(CodeAddr.bytes, 20)).c_str());
        restoreHostState(StateSnapshot);
        return makeInternalExecutionFailure(Msg);
      }

      IsolationPtr Iso(nullptr, IsolationDeleter{RT});
      Iso.reset(RT->createManagedIsolation());
      if (!Iso) {
        ZEN_LOG_ERROR("Failed to create isolation for module: %s",
                      Mod->getName());
        restoreHostState(StateSnapshot);
        return makeInternalExecutionFailure(Msg);
      }

      // Create EVM instance
      auto InstRet = Iso->createEVMInstance(*Mod, Msg.gas);
      if (!InstRet) {
        ZEN_LOG_ERROR("Failed to create EVM instance for module: %s",
                      Mod->getName());
        restoreHostState(StateSnapshot);
        return makeInternalExecutionFailure(Msg);
      }

      EVMInstance *Inst = *InstRet;
      Inst->setRevision(Revision);

      evmc_message CallMsg = Msg;
      evmc::Result ExecResult{};

      try {
        if (!applyCallValueTransfer(CallMsg)) {
          restoreHostState(StateSnapshot);
          return makeInternalExecutionFailure(Msg);
        }
        executeVM(*Inst, CallMsg, ExecResult);
      } catch (const std::exception &E) {
        ZEN_LOG_ERROR("Error in recursive call: %s", E.what());
        restoreHostState(StateSnapshot);
        return makeInternalExecutionFailure(Msg);
      }

      if (ExecResult.output_data && ExecResult.output_size > 0) {
        ReturnData.assign(ExecResult.output_data,
                          ExecResult.output_data + ExecResult.output_size);
      } else {
        ReturnData.clear();
      }
      int64_t RemainingGas = ExecResult.gas_left;
      if (RemainingGas < 0) {
        RemainingGas = static_cast<int64_t>(Inst->getGas());
      }
      int64_t GasRefund = static_cast<int64_t>(Inst->getGasRefund());
      if (shouldRevertState(ExecResult.status_code)) {
        restoreHostState(StateSnapshot);
      }
      return evmc::Result(ExecResult.status_code, RemainingGas, GasRefund,
                          ReturnData.empty() ? nullptr : ReturnData.data(),
                          ReturnData.size());

    } catch (const std::exception &E) {
      // On error, return parent result
      ZEN_LOG_ERROR("Error in recursive call: %s", E.what());
      restoreHostState(StateSnapshot);
      return makeInternalExecutionFailure(Msg);
    }
  }
  using hash256 = evmc::bytes32;
  evmc::address computeCreateAddress(const evmc::address &Sender,
                                     uint64_t SenderNonce) noexcept {
    static constexpr auto ADDRESS_SIZE = sizeof(Sender);

    std::vector<uint8_t> SenderBytes(Sender.bytes, Sender.bytes + ADDRESS_SIZE);

    evmc_uint256be NonceUint256 = {};
    intx::be::store(NonceUint256.bytes, intx::uint256{SenderNonce});
    std::vector<uint8_t> NonceMinimalBytes =
        zen::utils::uint256beToBytes(NonceUint256);

    std::vector<std::vector<uint8_t>> RlpListItems = {SenderBytes,
                                                      NonceMinimalBytes};
    auto EncodedList = zen::evm::rlp::encodeList(RlpListItems);

    const auto BaseHash = zen::host::evm::crypto::keccak256(EncodedList);
    evmc::address Addr;
    std::copy_n(&BaseHash.data()[BaseHash.size() - ADDRESS_SIZE], ADDRESS_SIZE,
                Addr.bytes);
    return Addr;
  }
  hash256 keccak256(evmc::bytes_view Data) noexcept {
    std::vector<uint8_t> Tmp(Data.begin(), Data.end());
    auto BytesVec = zen::host::evm::crypto::keccak256(Tmp);
    hash256 Result{};
    std::memcpy(Result.bytes, BytesVec.data(), sizeof(Result.bytes));
    return Result;
  }
  evmc::address computeCreate2Address(const evmc::address &Sender,
                                      const evmc::bytes32 &Salt,
                                      evmc::bytes_view InitCode) noexcept {
    const auto InitCodeHash = keccak256(InitCode);
    uint8_t Buffer[1 + sizeof(Sender) + sizeof(Salt) + sizeof(InitCodeHash)];
    static_assert(std::size(Buffer) == 85);
    auto *It = std::begin(Buffer);
    *It++ = 0xff;
    It = std::copy_n(Sender.bytes, sizeof(Sender), It);
    It = std::copy_n(Salt.bytes, sizeof(Salt), It);
    std::copy_n(InitCodeHash.bytes, sizeof(InitCodeHash), It);
    const auto BaseHash = keccak256({Buffer, std::size(Buffer)});
    evmc::address Addr;
    std::copy_n(&BaseHash.bytes[sizeof(BaseHash) - sizeof(Addr)], sizeof(Addr),
                Addr.bytes);
    return Addr;
  }
  bool isCreateCollision(const evmc::MockedAccount &Acc) const noexcept {
    if (Acc.nonce != 0)
      return true;
    if (Acc.codehash != EMPTY_CODE_HASH)
      return true;
    if (Revision >= EVMC_PARIS) {
      for (const auto &Slot : Acc.storage) {
        if (!evmc::is_zero(Slot.second.current))
          return true;
      }
    }
    return false;
  }
  evmc_message prepareMessage(evmc_message Msg) noexcept {
    if (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2) {
      const auto &SenderAcc = accounts[Msg.sender];
      if (Msg.kind == EVMC_CREATE)
        Msg.recipient = computeCreateAddress(Msg.sender, SenderAcc.nonce);
      else if (Msg.kind == EVMC_CREATE2) {
        Msg.recipient = computeCreate2Address(Msg.sender, Msg.create2_salt,
                                              {Msg.input_data, Msg.input_size});
      }
    }
    return Msg;
  }
  evmc::Result handleCreate(const evmc_message &OrigMsg) noexcept {
    // 1 Calculate the contract address
    if (!RT) {
      ZEN_LOG_ERROR("Runtime is not attached to ZenMockedEVMHost");
      return evmc::Result{EVMC_FAILURE, OrigMsg.gas, 0, evmc::address{}};
    }
    evmc_message Msg = prepareMessage(OrigMsg);
    evmc::address NewAddr = Msg.recipient;
    auto StateSnapshot = captureHostState();
    try {
      // 2 Check for address conflicts (if the address already exists and is not
      // empty, creation will fail)
      // EIP-2929 / Cancun generic_create: the parent frame marks NewAddr warm
      // before init runs. The mark belongs to the parent and must survive
      // init failure (REVERT or exceptional halt).
      if (Revision >= EVMC_BERLIN) {
        access_account(NewAddr);
      }
      auto It = accounts.find(NewAddr);
      const bool IsNewAccount = (It == accounts.end());
      if (!IsNewAccount) {
        ensureAccountHasCodeHash(It->second);
        if (isCreateCollision(It->second)) {
          ZEN_LOG_ERROR("Create collision at address %s",
                        evmc::hex(NewAddr).c_str());
          auto SenderIt = accounts.find(Msg.sender);
          if (SenderIt != accounts.end() &&
              (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2)) {
            SenderIt->second.nonce++;
          }
          return evmc::Result{EVMC_FAILURE, 0, 0, NewAddr};
        }
      }
      // Create EVM module and instance for the new contract
      uint64_t Counter = ModuleCounter++;
      std::string ModName =
          "evm_create_mod_" +
          evmc::hex(evmc::bytes_view(Msg.recipient.bytes, 20)) + "_" +
          std::to_string(Counter);
      static const uint8_t STOP_BYTE = 0x00;
      const uint8_t *InitcodePtr = Msg.input_data;
      size_t InitcodeSize = Msg.input_size;
      if (InitcodeSize == 0) {
        InitcodePtr = &STOP_BYTE;
        InitcodeSize = 1;
      }
      auto ModRet =
          RT->loadEVMModule(ModName, InitcodePtr, InitcodeSize, Revision);
      if (!ModRet) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        ZEN_LOG_ERROR("Failed to load EVM module: %s", ModName.c_str());
        return evmc::Result{EVMC_FAILURE, Msg.gas, 0, NewAddr};
      }
      EVMModule *Mod = *ModRet;

      IsolationPtr Iso(nullptr, IsolationDeleter{RT});
      Iso.reset(RT->createManagedIsolation());
      if (!Iso) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        ZEN_LOG_ERROR("Failed to create isolation for module: %s",
                      ModName.c_str());
        return evmc::Result{EVMC_FAILURE, Msg.gas, 0, NewAddr};
      }

      auto InstRet = Iso->createEVMInstance(*Mod, Msg.gas);
      if (!InstRet) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        ZEN_LOG_ERROR("Failed to create EVM instance for module: %s",
                      ModName.c_str());
        return evmc::Result{EVMC_FAILURE, Msg.gas, 0, NewAddr};
      }

      EVMInstance *Inst = *InstRet;
      Inst->setRevision(Revision);
      // 3 Create new account status
      auto &NewAcc = accounts[NewAddr];
      NewAcc.nonce = Revision >= EVMC_SPURIOUS_DRAGON ? 1 : 0;
      if (IsNewAccount) {
        NewAcc.balance = evmc::bytes32{0};
      }
      applyPrewarmedStorageKeys(NewAddr, NewAcc);
      CreatedInTx.insert(NewAddr);

      // 4 Transfer the balance (from the sender to the new account)
      auto &SenderAcc = accounts[Msg.sender];
      const auto Value = intx::be::load<intx::uint256>(Msg.value);
      intx::uint256 SenderBalance =
          intx::be::load<intx::uint256>(SenderAcc.balance);
      if (SenderBalance < Value) {
        // Spec marks the create address warm only after the endowment /
        // nonce / depth checks succeed. Rolling the mark back here matches
        // that order: this path must not leave NewAddr warm.
        restoreHostState(StateSnapshot);
        const auto SenderBalanceStr = intx::to_string(SenderBalance);
        const auto ValueStr = intx::to_string(Value);
        ZEN_LOG_ERROR("Insufficient balance for CREATE: have %s, need %s",
                      SenderBalanceStr.c_str(), ValueStr.c_str());
        return evmc::Result{EVMC_INSUFFICIENT_BALANCE, Msg.gas, 0, NewAddr};
      }
      SenderBalance -= Value;
      intx::uint256 NewAccBalance =
          intx::be::load<intx::uint256>(NewAcc.balance);
      NewAccBalance += Value;
      SenderAcc.balance = intx::be::store<evmc::bytes32>(SenderBalance);
      NewAcc.balance = intx::be::store<evmc::bytes32>(NewAccBalance);

      evmc_message CallMsg = Msg;
      evmc::Result ExecResult{};
      try {
        executeVM(*Inst, CallMsg, ExecResult);
      } catch (const std::exception &E) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        ZEN_LOG_ERROR("Error in handleCreate execution: %s", E.what());
        return evmc::Result{EVMC_FAILURE, Msg.gas, 0, evmc::address{}};
      }

      if (ExecResult.output_data && ExecResult.output_size > 0) {
        ReturnData.assign(ExecResult.output_data,
                          ExecResult.output_data + ExecResult.output_size);
      } else {
        ReturnData.clear();
      }

      int64_t RemainingGas = ExecResult.gas_left;
      if (RemainingGas < 0) {
        RemainingGas = static_cast<int64_t>(Inst->getGas());
      }
      const int64_t GasRefund = static_cast<int64_t>(Inst->getGasRefund());

      // 6 Deploy the contract code (the output is the runtime code)
      // EVMC: gas_refund MUST be 0 unless status is SUCCESS. Cancun
      // incorporate_child_on_error merges gas_left only, so a failed CREATE
      // must not propagate the child's refund to the parent.
      if (ExecResult.status_code != EVMC_SUCCESS) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        auto SenderIt = accounts.find(Msg.sender);
        if (SenderIt != accounts.end() &&
            (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2)) {
          SenderIt->second.nonce++;
        }
        evmc::Result Failure(ExecResult.status_code, RemainingGas, 0);
        if (ExecResult.status_code == EVMC_REVERT && !ReturnData.empty()) {
          Failure.output_data = ReturnData.data();
          Failure.output_size = ReturnData.size();
        }
        Failure.create_address = NewAddr;
        return Failure;
      }
      auto NewAccIt = accounts.find(NewAddr);
      if (NewAccIt == accounts.end()) {
        restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
        evmc::Result Failure(EVMC_FAILURE, RemainingGas, 0);
        Failure.create_address = NewAddr;
        return Failure;
      }
      auto &NewAccPost = NewAccIt->second;

      if (!ReturnData.empty()) {
        if (ReturnData.size() > MAX_CODE_SIZE) {
          restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
          evmc::Result Failure(EVMC_FAILURE, RemainingGas, 0);
          Failure.create_address = NewAddr;
          return Failure;
        }
        constexpr uint64_t CODE_DEPOSIT_COST_PER_BYTE = 200;
        const uint64_t CodeDepositCost =
            CODE_DEPOSIT_COST_PER_BYTE * ReturnData.size();
        if (RemainingGas < static_cast<int64_t>(CodeDepositCost)) {
          restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
          auto SenderIt = accounts.find(Msg.sender);
          if (SenderIt != accounts.end() &&
              (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2)) {
            SenderIt->second.nonce++;
          }
          evmc::Result Failure(EVMC_OUT_OF_GAS, 0, 0);
          Failure.create_address = NewAddr;
          return Failure;
        }
        RemainingGas -= static_cast<int64_t>(CodeDepositCost);
        NewAccPost.code = evmc::bytes(ReturnData.data(), ReturnData.size());
        const std::vector<uint8_t> CodeHashVec =
            host::evm::crypto::keccak256(ReturnData);
        assert(CodeHashVec.size() == 32 && "Keccak256 hash must be 32 bytes");
        evmc::bytes32 CodeHash;
        std::memcpy(CodeHash.bytes, CodeHashVec.data(), 32);
        NewAccPost.codehash = CodeHash;
      } else {
        NewAccPost.codehash = EMPTY_CODE_HASH;
      }
      // 7 Update the sender's nonce (for CREATE, the nonce must be incremented)
      if (Msg.kind == EVMC_CREATE || Msg.kind == EVMC_CREATE2) {
        auto SenderIt = accounts.find(Msg.sender);
        if (SenderIt != accounts.end()) {
          SenderIt->second.nonce++;
        }
      }

      // evmone behavior: CREATE success returns empty output_data
      evmc::Result CreateResult(EVMC_SUCCESS, RemainingGas, GasRefund, nullptr,
                                0);
      CreateResult.create_address = NewAddr;
      return CreateResult;
    } catch (const std::exception &E) {
      ZEN_LOG_ERROR("Error in handleCreate: %s", E.what());
      restoreHostStateKeepingCreateAddressWarm(StateSnapshot, NewAddr);
      return evmc::Result{EVMC_FAILURE, Msg.gas, 0, evmc::address{}};
    }
  }

private:
  static uint64_t computeCodeFingerprint(const uint8_t *Data, size_t Size) {
    uint64_t Hash = 1469598103934665603ULL;
    for (size_t I = 0; I < Size; ++I) {
      Hash ^= static_cast<uint64_t>(Data[I]);
      Hash *= 1099511628211ULL;
    }
    return Hash;
  }

  EVMModule *getOrLoadInternalCallModule(
      const evmc::address &CodeAddr, const evmc::MockedAccount &Account,
      runtime::EVMMemorySpecializationProfile MemoryProfile = {}) {
    const auto &ContractCode = Account.code;
    InternalCallModuleCacheKey Key{
        CodeAddr,
        Account.codehash,
        computeCodeFingerprint(ContractCode.data(), ContractCode.size()),
        ContractCode.size(),
        Revision,
        runtime::getEVMMemorySpecializationCodegenKey(MemoryProfile),
    };
    auto Cached = InternalCallModuleCache.find(Key);
    if (Cached != InternalCallModuleCache.end()) {
      return Cached->second;
    }

    const uint64_t Counter = ModuleCounter++;
    const std::string ModName =
        "evm_model_" + evmc::hex(evmc::bytes_view(CodeAddr.bytes, 20)) + "_" +
        std::to_string(Counter);
    auto ModRet =
        RT->loadEVMModule(ModName, ContractCode.data(), ContractCode.size(),
                          Revision, MemoryProfile);
    if (!ModRet) {
      return nullptr;
    }
    EVMModule *Mod = *ModRet;
    InternalCallModuleCache.emplace(Key, Mod);
    return Mod;
  }

  struct HostStateSnapshot {
    decltype(accounts) Accounts;
    decltype(AccessedAccounts) AccessedAccountsSnapshot;
    decltype(recorded_logs) Logs;
    decltype(recorded_selfdestructs) Selfdestructs;
    std::unordered_set<evmc::address> CreatedAccounts;
    std::unordered_set<evmc::address> PendingSelfdestructsSnapshot;
    decltype(recorded_account_accesses) RecordedAccountAccesses;
  };

  HostStateSnapshot captureHostState() const {
    return HostStateSnapshot{accounts,
                             AccessedAccounts,
                             recorded_logs,
                             recorded_selfdestructs,
                             CreatedInTx,
                             PendingSelfdestructs,
                             recorded_account_accesses};
  }

  void restoreHostState(const HostStateSnapshot &Snapshot) {
    accounts = Snapshot.Accounts;
    AccessedAccounts = Snapshot.AccessedAccountsSnapshot;
    recorded_logs = Snapshot.Logs;
    recorded_selfdestructs = Snapshot.Selfdestructs;
    CreatedInTx = Snapshot.CreatedAccounts;
    PendingSelfdestructs = Snapshot.PendingSelfdestructsSnapshot;
    recorded_account_accesses = Snapshot.RecordedAccountAccesses;
  }

  // Cancun generic_create adds contract_address to the parent
  // accessed_addresses, then copies that set into the child. On child error
  // (REVERT or exceptional halt) incorporate_child_on_error restores gas only
  // and does not merge the child's extra access marks, but the parent's
  // contract_address mark must remain. The host snapshot is taken before that
  // parent mark, so re-apply it after rollback.
  void
  restoreHostStateKeepingCreateAddressWarm(const HostStateSnapshot &Snapshot,
                                           const evmc::address &NewAddr) {
    restoreHostState(Snapshot);
    if (Revision >= EVMC_BERLIN) {
      access_account(NewAddr);
    }
  }

  static bool shouldRevertState(evmc_status_code Status) {
    return Status != EVMC_SUCCESS;
  }

  static intx::uint256 toUint256Bytes(const evmc::bytes32 &Value) {
    return intx::be::load<intx::uint256>(Value);
  }

  static intx::uint256 toUint256BE(const evmc::uint256be &Value) {
    return intx::be::load<intx::uint256>(Value);
  }

  static evmc::bytes32 toBytes32(const intx::uint256 &Value) {
    return intx::be::store<evmc::bytes32>(Value);
  }

  void ensureAccountHasCodeHash(evmc::MockedAccount &Account) {
    if (Account.code.empty() &&
        std::memcmp(Account.codehash.bytes, EMPTY_CODE_HASH.bytes, 32) != 0) {
      Account.codehash = EMPTY_CODE_HASH;
    }
  }

  void applyPrewarmedStorageKeys(const evmc::address &Addr,
                                 evmc::MockedAccount &Account) {
    auto It = PrewarmStorageKeys.find(Addr);
    if (It == PrewarmStorageKeys.end()) {
      return;
    }
    for (const auto &Key : It->second) {
      auto &StorageSlot = Account.storage[Key];
      StorageSlot.access_status = EVMC_ACCESS_WARM;
    }
    PrewarmStorageKeys.erase(It);
  }

  bool applyPreExecutionState(const evmc_message &Msg,
                              TransactionExecutionResult &Result) {
    auto &SenderAccount = accounts[Msg.sender];
    ensureAccountHasCodeHash(SenderAccount);
    SenderAccount.nonce++;

    intx::uint256 TransferValue = toUint256BE(Msg.value);
    if (TransferValue == 0) {
      return true;
    }

    auto &RecipientAccount = accounts[Msg.recipient];
    ensureAccountHasCodeHash(RecipientAccount);
    applyPrewarmedStorageKeys(Msg.recipient, RecipientAccount);

    intx::uint256 SenderBalance = toUint256Bytes(SenderAccount.balance);
    intx::uint256 RecipientBalance = toUint256Bytes(RecipientAccount.balance);

    if (SenderBalance < TransferValue) {
      Result.Success = false;
      Result.ErrorMessage = "Insufficient balance for value transfer";
      return false;
    }

    SenderBalance -= TransferValue;
    RecipientBalance += TransferValue;

    SenderAccount.balance = toBytes32(SenderBalance);
    RecipientAccount.balance = toBytes32(RecipientBalance);
    return true;
  }

  bool applyCallValueTransfer(const evmc_message &Msg) {
    intx::uint256 TransferValue = toUint256BE(Msg.value);
    const bool SameAddress =
        std::memcmp(Msg.sender.bytes, Msg.recipient.bytes, 20) == 0;
    if (TransferValue == 0 || SameAddress) {
      return true;
    }

    auto &SenderAccount = accounts[Msg.sender];
    ensureAccountHasCodeHash(SenderAccount);
    auto &RecipientAccount = accounts[Msg.recipient];
    ensureAccountHasCodeHash(RecipientAccount);
    applyPrewarmedStorageKeys(Msg.recipient, RecipientAccount);

    intx::uint256 SenderBalance = toUint256Bytes(SenderAccount.balance);
    intx::uint256 RecipientBalance = toUint256Bytes(RecipientAccount.balance);
    if (SenderBalance < TransferValue) {
      return false;
    }

    SenderBalance -= TransferValue;
    RecipientBalance += TransferValue;
    SenderAccount.balance = toBytes32(SenderBalance);
    RecipientAccount.balance = toBytes32(RecipientBalance);
    return true;
  }

  bool prepayGasAndBlobFees(uint64_t GasLimit,
                            const TransactionExecutionConfig &Config,
                            const evmc_message &Msg,
                            TransactionExecutionResult &Result) {
    const auto Fees = zen::utils::computeEvmTransactionFees(
        tx_context.tx_gas_price, tx_context.block_base_fee,
        Config.MaxPriorityFeePerGas);
    const intx::uint256 EffectiveGasPrice = Fees.EffectiveGasPrice;

    intx::uint256 UpfrontGasCost = intx::uint256(GasLimit) * EffectiveGasPrice;
    intx::uint256 BlobFee = 0;
    if (Config.MaxFeePerBlobGas && tx_context.blob_hashes_count > 0) {
      constexpr uint64_t BlobGasPerBlob = 131072;
      intx::uint256 BlobBaseFee = toUint256BE(tx_context.blob_base_fee);
      intx::uint256 MaxFeePerBlobGas = toUint256BE(*Config.MaxFeePerBlobGas);
      intx::uint256 EffectiveBlobFee =
          BlobBaseFee <= MaxFeePerBlobGas ? BlobBaseFee : MaxFeePerBlobGas;
      intx::uint256 BlobGasUsed = intx::uint256(tx_context.blob_hashes_count) *
                                  intx::uint256(BlobGasPerBlob);
      BlobFee = BlobGasUsed * EffectiveBlobFee;
    }

    auto &SenderAccount = accounts[Msg.sender];
    ensureAccountHasCodeHash(SenderAccount);
    intx::uint256 SenderBalance = toUint256Bytes(SenderAccount.balance);
    const intx::uint256 TotalCost = UpfrontGasCost + BlobFee;
    if (SenderBalance < TotalCost) {
      Result.Success = false;
      Result.Status = EVMC_INSUFFICIENT_BALANCE;
      Result.ErrorMessage = "Sender balance insufficient for upfront gas";
      return false;
    }
    SenderBalance -= TotalCost;
    SenderAccount.balance = toBytes32(SenderBalance);
    return true;
  }

  void settleGasCharges(uint64_t GasCharged, uint64_t GasLimit,
                        const TransactionExecutionConfig &Config,
                        const evmc_message &Msg,
                        TransactionExecutionResult &Result, bool FeesPrepaid) {
    const auto Fees = zen::utils::computeEvmTransactionFees(
        tx_context.tx_gas_price, tx_context.block_base_fee,
        Config.MaxPriorityFeePerGas);
    const intx::uint256 EffectiveGasPrice = Fees.EffectiveGasPrice;
    const intx::uint256 PriorityFee = Fees.PriorityFee;

    intx::uint256 GasCharged256 = intx::uint256(GasCharged);
    intx::uint256 CoinbaseReward = GasCharged256 * PriorityFee;
    if (FeesPrepaid) {
      if (GasLimit > GasCharged) {
        intx::uint256 Refund =
            intx::uint256(GasLimit - GasCharged) * EffectiveGasPrice;
        auto &SenderAccount = accounts[Msg.sender];
        ensureAccountHasCodeHash(SenderAccount);
        intx::uint256 SenderBalance = toUint256Bytes(SenderAccount.balance);
        SenderBalance += Refund;
        SenderAccount.balance = toBytes32(SenderBalance);
      }
    } else {
      intx::uint256 TotalGasCost = GasCharged256 * EffectiveGasPrice;
      intx::uint256 BlobFee = 0;
      if (Config.MaxFeePerBlobGas && tx_context.blob_hashes_count > 0) {
        constexpr uint64_t BlobGasPerBlob = 131072;
        intx::uint256 BlobBaseFee = toUint256BE(tx_context.blob_base_fee);
        intx::uint256 MaxFeePerBlobGas = toUint256BE(*Config.MaxFeePerBlobGas);
        intx::uint256 EffectiveBlobFee =
            BlobBaseFee <= MaxFeePerBlobGas ? BlobBaseFee : MaxFeePerBlobGas;
        intx::uint256 BlobGasUsed =
            intx::uint256(tx_context.blob_hashes_count) *
            intx::uint256(BlobGasPerBlob);
        BlobFee = BlobGasUsed * EffectiveBlobFee;
      }

      auto &SenderAccount = accounts[Msg.sender];
      ensureAccountHasCodeHash(SenderAccount);
      intx::uint256 SenderBalance = toUint256Bytes(SenderAccount.balance);
      const intx::uint256 TotalCost = TotalGasCost + BlobFee;
      if (SenderBalance < TotalCost) {
        Result.Success = false;
        Result.ErrorMessage = "Sender balance insufficient for gas settlement";
        return;
      }
      SenderBalance -= TotalCost;
      SenderAccount.balance = toBytes32(SenderBalance);
    }

    if (Revision < EVMC_SPURIOUS_DRAGON || CoinbaseReward != 0 ||
        accounts.find(tx_context.block_coinbase) != accounts.end()) {
      auto &CoinbaseAccount = accounts[tx_context.block_coinbase];
      ensureAccountHasCodeHash(CoinbaseAccount);
      intx::uint256 CoinbaseBalance = toUint256Bytes(CoinbaseAccount.balance);
      CoinbaseBalance += CoinbaseReward;
      CoinbaseAccount.balance = toBytes32(CoinbaseBalance);
    }
  }

  void finalizeSelfdestructs() {
    if (PendingSelfdestructs.empty()) {
      return;
    }
    for (const auto &Addr : PendingSelfdestructs) {
      accounts.erase(Addr);
    }
    PendingSelfdestructs.clear();
  }
};

} // namespace zen::evm

#endif // ZEN_TESTS_EVM_TEST_HOST_HPP
