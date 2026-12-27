// Copyright (C) 2025 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "evm/evm.h"
#include "evm_test_fixtures.h"
#include "evm_test_helpers.h"
#include "evm_test_host.hpp"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <cstring>
#include <gtest/gtest.h>
#include <intx/intx.hpp>
#include <stdexcept>
#include <utility>

using namespace zen::evm;
using namespace zen::utils;
using namespace zen::evm_test_utils;

namespace {

struct TxIntrinsicCost {
  int64_t Intrinsic = 0;
  int64_t Min = 0;
};

int64_t countTxDataTokens(const evmc_revision Revision,
                          const std::vector<uint8_t> &Data) {
  const size_t ZeroBytes =
      static_cast<size_t>(std::count(Data.begin(), Data.end(), 0));
  const size_t NonZeroBytes = Data.size() - ZeroBytes;
  const int64_t NonZeroMultiplier = Revision >= EVMC_ISTANBUL ? 4 : 17;
  return static_cast<int64_t>(NonZeroBytes) * NonZeroMultiplier +
         static_cast<int64_t>(ZeroBytes);
}

TxIntrinsicCost computeTxIntrinsicCost(const evmc_revision Revision,
                                       const ParsedTransaction &PT) {
  static constexpr int64_t TxCreateCost = 32000;
  static constexpr int64_t DataTokenCost = 4;
  static constexpr int64_t AccessListAddressCost = 2400;
  static constexpr int64_t AccessListStorageKeyCost = 1900;
  static constexpr int64_t AuthorizationEmptyAccountCost = 25000;
  static constexpr int64_t InitcodeWordCost = 2;
  static constexpr int64_t TotalCostFloorPerToken = 10;

  const bool IsCreateTx =
      PT.Message->kind == EVMC_CREATE || PT.Message->kind == EVMC_CREATE2;
  const int64_t CreateCost =
      IsCreateTx && Revision >= EVMC_HOMESTEAD ? TxCreateCost : 0;

  const int64_t DataTokens = countTxDataTokens(Revision, PT.CallData);
  const int64_t DataCost = DataTokens * DataTokenCost;

  int64_t AccessListCost = 0;
  if (Revision >= EVMC_BERLIN) {
    for (const auto &Entry : PT.AccessList) {
      AccessListCost += AccessListAddressCost;
      AccessListCost += AccessListStorageKeyCost *
                        static_cast<int64_t>(Entry.StorageKeys.size());
    }
  }

  const int64_t AuthListCost =
      Revision >= EVMC_PRAGUE ? static_cast<int64_t>(PT.AuthorizationListSize) *
                                    AuthorizationEmptyAccountCost
                              : 0;

  int64_t InitcodeCost = 0;
  if (IsCreateTx && Revision >= EVMC_SHANGHAI) {
    const int64_t InitcodeWords =
        static_cast<int64_t>((PT.CallData.size() + 31) / 32);
    InitcodeCost = InitcodeWords * InitcodeWordCost;
  }

  const int64_t IntrinsicCost = zen::evm::BASIC_EXECUTION_COST + CreateCost +
                                DataCost + AccessListCost + AuthListCost +
                                InitcodeCost;

  const int64_t MinCost =
      Revision >= EVMC_PRAGUE
          ? zen::evm::BASIC_EXECUTION_COST + DataTokens * TotalCostFloorPerToken
          : 0;

  return {IntrinsicCost, MinCost};
}

evmc_revision parseStateTestRevision(const std::string &RevisionName) {
  if (RevisionName == "ALL") {
    return EVMC_MAX_REVISION;
  }
  return mapForkToRevision(RevisionName);
}

std::optional<evmc_revision>
minimumRevisionForTypedTransaction(const uint8_t TransactionType) {
  switch (TransactionType) {
  case 0x01:
    return EVMC_BERLIN;
  case 0x02:
    return EVMC_LONDON;
  case 0x03:
    return EVMC_CANCUN;
  case 0x04:
    return EVMC_PRAGUE;
  default:
    return std::nullopt;
  }
}

// Revision filter configuration
// Set to EVMC_MAX_REVISION to run all tests, or a specific revision to filter.
evmc_revision getTargetRevision() {

  const char *EnvRevision = std::getenv("DTVM_TEST_REVISION");
  if (EnvRevision != nullptr) {
    return parseStateTestRevision(EnvRevision);
  }
  return zen::evm::DEFAULT_REVISION;
}

RuntimeConfig buildRuntimeConfig() {
  RuntimeConfig Config;

  const char *Mode = std::getenv("DTVM_STATE_TEST_MODE");
  if (!Mode || std::strcmp(Mode, "interpreter") == 0) {
    Config.Mode = common::RunMode::InterpMode;
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  } else if (std::strcmp(Mode, "multipass") == 0) {
    Config.Mode = common::RunMode::MultipassMode;
    Config.DisableMultipassMultithread = true;
#endif
  } else {
    throw std::runtime_error(std::string("Unsupported state test mode: ") +
                             Mode);
  }

  Config.EnableEvmGasMetering = true;
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Config.DisableMultipassGreedyRA = true;
#endif

  return Config;
}

TEST(EVMStateTransactionRulesTest, RevisionFilterMapsAllMainnetForks) {
  const std::array<std::pair<const char *, evmc_revision>, 15> Revisions = {{
      {"Frontier", EVMC_FRONTIER},
      {"Homestead", EVMC_HOMESTEAD},
      {"TangerineWhistle", EVMC_TANGERINE_WHISTLE},
      {"SpuriousDragon", EVMC_SPURIOUS_DRAGON},
      {"Byzantium", EVMC_BYZANTIUM},
      {"Constantinople", EVMC_CONSTANTINOPLE},
      {"Petersburg", EVMC_PETERSBURG},
      {"Istanbul", EVMC_ISTANBUL},
      {"Berlin", EVMC_BERLIN},
      {"London", EVMC_LONDON},
      {"Paris", EVMC_PARIS},
      {"Shanghai", EVMC_SHANGHAI},
      {"Cancun", EVMC_CANCUN},
      {"Prague", EVMC_PRAGUE},
      {"Osaka", EVMC_OSAKA},
  }};
  for (const auto &[Name, Revision] : Revisions) {
    SCOPED_TRACE(Name);
    EXPECT_EQ(parseStateTestRevision(Name), Revision);
    EXPECT_EQ(mapForkToRevision(Name), Revision);
  }

  EXPECT_EQ(parseStateTestRevision("ConstantinopleFix"), EVMC_PETERSBURG);
  EXPECT_EQ(mapForkToRevision("ConstantinopleFix"), EVMC_PETERSBURG);
  EXPECT_THROW(parseStateTestRevision("UnknownFork"), std::runtime_error);
  EXPECT_THROW(mapForkToRevision("UnknownFork"), std::runtime_error);
}

TEST(EVMStateTransactionRulesTest, DefaultExecutionAcceptsOsakaClz) {
  RuntimeConfig RuntimeConfig;
  RuntimeConfig.Mode = common::RunMode::InterpMode;
  RuntimeConfig.EnableEvmGasMetering = true;

  auto Host = std::make_unique<ZenMockedEVMHost>();
  auto Runtime = Runtime::newEVMRuntime(RuntimeConfig, Host.get());
  ASSERT_TRUE(Runtime != nullptr);
  Host->setRuntime(Runtime.get());

  const std::array<uint8_t, 5> Bytecode = {
      0x60, 0x00, // PUSH1 0
      0x1e,       // CLZ (Osaka)
      0x50,       // POP
      0x00,       // STOP
  };
  evmc_message Message{};
  Message.kind = EVMC_CALL;
  Message.gas = 100000;
  Message.sender.bytes[19] = 0x01;
  Message.recipient.bytes[19] = 0x02;

  ZenMockedEVMHost::TransactionExecutionConfig ExecutionConfig;
  ExecutionConfig.ModuleName = "default_osaka_clz";
  ExecutionConfig.Bytecode = Bytecode.data();
  ExecutionConfig.BytecodeSize = Bytecode.size();
  ExecutionConfig.Message = Message;
  ExecutionConfig.GasLimit = static_cast<uint64_t>(Message.gas);

  const auto Result = Host->executeTransaction(ExecutionConfig);
  EXPECT_TRUE(Result.Success) << Result.ErrorMessage;
  EXPECT_EQ(Result.Status, EVMC_SUCCESS);
}

TEST(EVMStateTransactionRulesTest, TypedTransactionsRespectActivationForks) {
  EXPECT_EQ(minimumRevisionForTypedTransaction(0x01), EVMC_BERLIN);
  EXPECT_EQ(minimumRevisionForTypedTransaction(0x02), EVMC_LONDON);
  EXPECT_EQ(minimumRevisionForTypedTransaction(0x03), EVMC_CANCUN);
  EXPECT_EQ(minimumRevisionForTypedTransaction(0x04), EVMC_PRAGUE);
  EXPECT_FALSE(minimumRevisionForTypedTransaction(0x00).has_value());
  EXPECT_FALSE(minimumRevisionForTypedTransaction(0x7f).has_value());
}

TEST(EVMStateTransactionRulesTest, UsesRevisionAwareRefundCaps) {
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_FRONTIER, 100), 50);
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_BERLIN, 100), 50);
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_LONDON, 100), 20);
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_CANCUN, 100), 20);

  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_BERLIN, 1), 0);
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_LONDON, 4), 0);
  EXPECT_EQ(ZenMockedEVMHost::refundLimitForRevision(EVMC_LONDON, 5), 1);
}

TEST(EVMStateTransactionRulesTest, TopLevelExecutionUsesRequestedGasSchedule) {
  auto executeCall = [](const evmc_revision Revision) {
    RuntimeConfig RuntimeConfig;
    RuntimeConfig.Mode = common::RunMode::InterpMode;
    RuntimeConfig.EnableEvmGasMetering = true;

    auto Host = std::make_unique<ZenMockedEVMHost>();
    auto Runtime = Runtime::newEVMRuntime(RuntimeConfig, Host.get());
    EXPECT_TRUE(Runtime != nullptr);
    if (!Runtime) {
      return uint64_t{0};
    }
    Host->setRuntime(Runtime.get());

    const std::array<uint8_t, 17> Bytecode = {
        0x60, 0x00, // output size
        0x60, 0x00, // output offset
        0x60, 0x00, // input size
        0x60, 0x00, // input offset
        0x60, 0x00, // value
        0x60, 0xff, // callee (cold after Berlin)
        0x60, 0x00, // forwarded gas
        0xf1,       // CALL: revision-dependent static/base gas
        0x50,       // POP success flag
        0x00,       // STOP
    };
    evmc_message Message{};
    Message.kind = EVMC_CALL;
    Message.gas = 100000;
    Message.sender.bytes[19] = 0x01;
    Message.recipient.bytes[19] = 0x02;

    ZenMockedEVMHost::TransactionExecutionConfig ExecutionConfig;
    ExecutionConfig.ModuleName = "revision_gas_schedule";
    ExecutionConfig.Bytecode = Bytecode.data();
    ExecutionConfig.BytecodeSize = Bytecode.size();
    ExecutionConfig.Message = Message;
    ExecutionConfig.GasLimit = static_cast<uint64_t>(Message.gas);
    ExecutionConfig.Revision = Revision;

    const auto Result = Host->executeTransaction(ExecutionConfig);
    EXPECT_TRUE(Result.Success) << Result.ErrorMessage;
    EXPECT_EQ(Result.Status, EVMC_SUCCESS);
    return Result.GasUsed;
  };

  const uint64_t FrontierGas = executeCall(EVMC_FRONTIER);
  const uint64_t CancunGas = executeCall(EVMC_CANCUN);
  EXPECT_EQ(FrontierGas, 25063u);
  EXPECT_EQ(CancunGas, 2623u);
}

TEST(EVMStateTransactionRulesTest, ModExpUsesRevisionSpecificEIPGasFormula) {
  std::array<uint8_t, 96> EmptyLengths{};
  evmc_message Message{};
  Message.kind = EVMC_CALL;
  Message.gas = 1000;
  Message.input_data = EmptyLengths.data();
  Message.input_size = EmptyLengths.size();

  std::vector<uint8_t> ReturnData;
  const auto ByzantiumResult =
      precompile::executeModExp(Message, EVMC_BYZANTIUM, ReturnData);
  EXPECT_EQ(ByzantiumResult.status_code, EVMC_SUCCESS);
  EXPECT_EQ(ByzantiumResult.gas_left, 1000);

  const auto BerlinResult =
      precompile::executeModExp(Message, EVMC_BERLIN, ReturnData);
  EXPECT_EQ(BerlinResult.status_code, EVMC_SUCCESS);
  EXPECT_EQ(BerlinResult.gas_left, 800);
}

TEST(EVMStateTransactionRulesTest, ZeroPriceCoinbaseTouchFollowsForkRules) {
  auto coinbaseMaterialized = [](const evmc_revision Revision) {
    RuntimeConfig RuntimeConfig;
    RuntimeConfig.Mode = common::RunMode::InterpMode;
    RuntimeConfig.EnableEvmGasMetering = true;

    auto Host = std::make_unique<ZenMockedEVMHost>();
    Host->tx_context.block_coinbase.bytes[19] = 0x03;
    auto Runtime = Runtime::newEVMRuntime(RuntimeConfig, Host.get());
    EXPECT_TRUE(Runtime != nullptr);
    if (!Runtime) {
      return false;
    }
    Host->setRuntime(Runtime.get());

    const std::array<uint8_t, 4> Bytecode = {
        0x60, 0x00, // PUSH1 0
        0x50,       // POP
        0x00,       // STOP
    };
    evmc_message Message{};
    Message.kind = EVMC_CALL;
    Message.gas = 100000;
    Message.sender.bytes[19] = 0x01;
    Message.recipient.bytes[19] = 0x02;

    ZenMockedEVMHost::TransactionExecutionConfig ExecutionConfig;
    ExecutionConfig.ModuleName = "zero_price_coinbase_touch";
    ExecutionConfig.Bytecode = Bytecode.data();
    ExecutionConfig.BytecodeSize = Bytecode.size();
    ExecutionConfig.Message = Message;
    ExecutionConfig.GasLimit = static_cast<uint64_t>(Message.gas);
    ExecutionConfig.Revision = Revision;

    const auto Result = Host->executeTransaction(ExecutionConfig);
    EXPECT_TRUE(Result.Success) << Result.ErrorMessage;
    EXPECT_EQ(Result.Status, EVMC_SUCCESS);
    return Host->accounts.find(Host->tx_context.block_coinbase) !=
           Host->accounts.end();
  };

  EXPECT_TRUE(coinbaseMaterialized(EVMC_FRONTIER));
  EXPECT_TRUE(coinbaseMaterialized(EVMC_HOMESTEAD));
  EXPECT_FALSE(coinbaseMaterialized(EVMC_SPURIOUS_DRAGON));
  EXPECT_FALSE(coinbaseMaterialized(EVMC_CANCUN));
}

std::string getDefaultTestDir() {
  const char *EnvTestDir = std::getenv("DTVM_TEST_DIR");
  if (EnvTestDir != nullptr && std::strlen(EnvTestDir) > 0) {
    return std::string(EnvTestDir);
  }
  std::filesystem::path DirPath =
      std::filesystem::path(__FILE__).parent_path() /
      std::filesystem::path("../../tests/evm_spec_test/state_tests");
  return DirPath.string();
}

const std::string DEFAULT_TEST_DIR = getDefaultTestDir();

struct ExecutionResult {
  bool Passed = false;
  std::vector<std::string> ErrorMessages;
};

ExecutionResult executeStateTest(const StateTestFixture &Fixture,
                                 const std::string &Fork,
                                 const ForkPostResult &ExpectedResult) {
  auto MakeFailure = [&](const std::string &Msg) {
    ExecutionResult Result;
    Result.Passed = false;
    Result.ErrorMessages.push_back(Msg);
    return Result;
  };

  auto MaybeReturnInvalid = [&](const std::string &Reason) {
    if (!ExpectedResult.ExpectedException.empty()) {
      return ExecutionResult{true, {}};
    }
    return MakeFailure(Reason + " for " + Fixture.TestName + " (" + Fork + ")");
  };

  try {
    ParsedTransaction PT =
        createTransactionFromIndex(*Fixture.Transaction, ExpectedResult);
    const evmc_revision Revision = mapForkToRevision(Fork);

    const bool HasAuthorizationListField =
        Fixture.Transaction &&
        Fixture.Transaction->HasMember("authorizationList") &&
        (*Fixture.Transaction)["authorizationList"].IsArray();
    if (Revision < EVMC_PRAGUE && HasAuthorizationListField) {
      return MaybeReturnInvalid("Type 4 transaction pre-fork");
    }
    if (!ExpectedResult.ExpectedTxBytes.empty()) {
      const uint8_t TransactionType = ExpectedResult.ExpectedTxBytes[0];
      const auto MinimumRevision =
          minimumRevisionForTypedTransaction(TransactionType);
      if (MinimumRevision && Revision < *MinimumRevision) {
        return MaybeReturnInvalid("Typed transaction pre-fork");
      }
    }

    const TxIntrinsicCost IntrinsicCost = computeTxIntrinsicCost(Revision, PT);

    const bool IsCreateTx =
        PT.Message->kind == EVMC_CREATE || PT.Message->kind == EVMC_CREATE2;
    if (IsCreateTx && Revision >= EVMC_SHANGHAI &&
        PT.CallData.size() > zen::evm::MAX_SIZE_OF_INITCODE) {
      if (!ExpectedResult.ExpectedException.empty()) {
        return {true, {}};
      }
      return MakeFailure("Initcode size limit exceeded for " +
                         Fixture.TestName + " (" + Fork + ")");
    }

    const int64_t TxGasLimit = PT.Message->gas;
    const int64_t RequiredGasLimit =
        std::max(IntrinsicCost.Intrinsic, IntrinsicCost.Min);
    if (TxGasLimit < RequiredGasLimit) {
      if (!ExpectedResult.ExpectedException.empty()) {
        return {true, {}};
      }
      return MakeFailure("Intrinsic gas too low for " + Fixture.TestName +
                         " (" + Fork + ")");
    }

    // Validate EIP-1559/4844 transaction constraints before execution.
    std::optional<evmc::uint256be> MaxFeePerGas;
    std::optional<evmc::uint256be> MaxPriorityFeePerGas;
    if (Fixture.Transaction) {
      const auto &Tx = *Fixture.Transaction;
      if (Tx.HasMember("gasPrice") && Tx["gasPrice"].IsString()) {
        MaxFeePerGas = parseUint256(Tx["gasPrice"].GetString());
      } else if (Tx.HasMember("maxFeePerGas") &&
                 Tx["maxFeePerGas"].IsString()) {
        MaxFeePerGas = parseUint256(Tx["maxFeePerGas"].GetString());
      }
      if (Tx.HasMember("maxPriorityFeePerGas") &&
          Tx["maxPriorityFeePerGas"].IsString()) {
        MaxPriorityFeePerGas =
            parseUint256(Tx["maxPriorityFeePerGas"].GetString());
      }
    }

    const intx::uint256 BaseFee =
        intx::be::load<intx::uint256>(Fixture.Environment.block_base_fee);
    if (MaxFeePerGas) {
      const intx::uint256 MaxFee = intx::be::load<intx::uint256>(*MaxFeePerGas);
      if (MaxFee < BaseFee) {
        return MaybeReturnInvalid("Max fee per gas below base fee");
      }
      if (MaxPriorityFeePerGas) {
        const intx::uint256 MaxPriority =
            intx::be::load<intx::uint256>(*MaxPriorityFeePerGas);
        if (MaxPriority > MaxFee) {
          return MaybeReturnInvalid("Max priority fee exceeds max fee");
        }
      }
    }

    const bool HasBlobFields =
        Fixture.Transaction &&
        ((Fixture.Transaction->HasMember("maxFeePerBlobGas") &&
          (*Fixture.Transaction)["maxFeePerBlobGas"].IsString()) ||
         (Fixture.Transaction->HasMember("blobVersionedHashes") &&
          (*Fixture.Transaction)["blobVersionedHashes"].IsArray()));
    if (HasBlobFields) {
      const size_t BlobCount = PT.BlobHashes.size();
      if (BlobCount == 0) {
        return MaybeReturnInvalid("Blob transaction has zero blobs");
      }
      const size_t MaxBlobs = (Revision >= EVMC_PRAGUE)
                                  ? static_cast<size_t>(9)
                                  : static_cast<size_t>(6);
      if (BlobCount > MaxBlobs) {
        return MaybeReturnInvalid("Blob transaction has too many blobs");
      }
      for (const auto &Hash : PT.BlobHashes) {
        if (Hash.bytes[0] != 0x01) {
          return MaybeReturnInvalid("Invalid blob versioned hash");
        }
      }
      if (!PT.MaxFeePerBlobGas) {
        return MaybeReturnInvalid("Missing max fee per blob gas");
      }
      const intx::uint256 MaxBlobFee =
          intx::be::load<intx::uint256>(*PT.MaxFeePerBlobGas);
      const intx::uint256 BlobBaseFee =
          intx::be::load<intx::uint256>(Fixture.Environment.blob_base_fee);
      if (MaxBlobFee < BlobBaseFee) {
        return MaybeReturnInvalid("Max fee per blob gas below base fee");
      }
    }

    if (MaxFeePerGas) {
      intx::uint256 SenderBalance = 0;
      for (const auto &PA : Fixture.PreState) {
        if (std::memcmp(PA.Address.bytes, PT.Message->sender.bytes, 20) == 0) {
          SenderBalance = intx::be::load<intx::uint256>(PA.Account.balance);
          break;
        }
      }

      const intx::uint256 GasLimit = intx::uint256(TxGasLimit);
      const intx::uint256 MaxFee = intx::be::load<intx::uint256>(*MaxFeePerGas);
      const intx::uint256 Value =
          intx::be::load<intx::uint256>(PT.Message->value);
      intx::uint256 TotalCost = GasLimit * MaxFee + Value;

      if (HasBlobFields && PT.MaxFeePerBlobGas) {
        constexpr uint64_t BlobGasPerBlob = 131072;
        const intx::uint256 BlobGas =
            intx::uint256(PT.BlobHashes.size()) * intx::uint256(BlobGasPerBlob);
        const intx::uint256 MaxBlobFee =
            intx::be::load<intx::uint256>(*PT.MaxFeePerBlobGas);
        TotalCost += BlobGas * MaxBlobFee;
      }

      if (SenderBalance < TotalCost) {
        return MaybeReturnInvalid(
            "Sender balance insufficient for upfront cost");
      }
    }

    const int64_t ExecutionGasLimit = TxGasLimit - IntrinsicCost.Intrinsic;
    PT.Message->gas = ExecutionGasLimit;

    const evmc::address &PrecompileAddr =
        (PT.Message->kind == EVMC_CALLCODE ||
         PT.Message->kind == EVMC_DELEGATECALL)
            ? PT.Message->code_address
            : PT.Message->recipient;
    const bool IsPrecompile =
        precompile::isModExpPrecompile(PrecompileAddr) ||
        precompile::isBlake2bPrecompile(PrecompileAddr, Revision) ||
        precompile::isIdentityPrecompile(PrecompileAddr) ||
        precompile::isBnAddPrecompile(PrecompileAddr, Revision) ||
        precompile::isBnMulPrecompile(PrecompileAddr, Revision) ||
        precompile::isBnPairingPrecompile(PrecompileAddr, Revision);

    // Find the target account (contract to call) if present.
    const ParsedAccount *TargetAccount = nullptr;
    for (const auto &PA : Fixture.PreState) {
      if (std::memcmp(PA.Address.bytes, PT.Message->recipient.bytes, 20) == 0) {
        TargetAccount = &PA;
        break;
      }
    }

    RuntimeConfig Config = buildRuntimeConfig();

    auto HostPtr = std::make_unique<ZenMockedEVMHost>();

    std::vector<ZenMockedEVMHost::AccountInitEntry> InitialAccounts;
    InitialAccounts.reserve(Fixture.PreState.size());
    for (const auto &PA : Fixture.PreState) {
      ZenMockedEVMHost::AccountInitEntry Entry;
      Entry.Address = PA.Address;
      Entry.Account = PA.Account;
      InitialAccounts.push_back(Entry);
    }
    evmc_tx_context TxContext = Fixture.Environment;
    TxContext.tx_origin = PT.Message->sender;
    if (!PT.BlobHashes.empty()) {
      TxContext.blob_hashes = PT.BlobHashes.data();
      TxContext.blob_hashes_count = PT.BlobHashes.size();
    }
    HostPtr->loadInitialState(TxContext, InitialAccounts, true);

    auto RT = Runtime::newEVMRuntime(Config, HostPtr.get());
    if (!RT) {
      return MakeFailure("Failed to create EVM runtime for " +
                         Fixture.TestName + " (" + Fork + ")");
    }

    HostPtr->setRuntime(RT.get());
    ZenMockedEVMHost *MockedHost = HostPtr.get();

    ZenMockedEVMHost::TransactionExecutionConfig ExecConfig;
    ExecConfig.ModuleName = Fixture.TestName;
    if (IsCreateTx) {
      ExecConfig.Bytecode = PT.CallData.data();
      ExecConfig.BytecodeSize = PT.CallData.size();
    } else if (IsPrecompile) {
      ExecConfig.Bytecode = nullptr;
      ExecConfig.BytecodeSize = 0;
    } else if (TargetAccount) {
      ExecConfig.Bytecode = TargetAccount->Account.code.data();
      ExecConfig.BytecodeSize = TargetAccount->Account.code.size();
    } else {
      ExecConfig.Bytecode = nullptr;
      ExecConfig.BytecodeSize = 0;
    }
    ExecConfig.Message = *PT.Message;
    ExecConfig.Revision = Revision;
    ExecConfig.IntrinsicGas = static_cast<uint64_t>(IntrinsicCost.Intrinsic);

    // Convert AccessList from ParsedTransaction to TransactionExecutionConfig
    for (const auto &Entry : PT.AccessList) {
      ZenMockedEVMHost::AccessListEntry ALE;
      ALE.Address = Entry.Address;
      ALE.StorageKeys = Entry.StorageKeys;
      ExecConfig.AccessList.push_back(std::move(ALE));
    }

    ExecConfig.GasLimit = static_cast<uint64_t>(PT.Message->gas);

    if (Fixture.Transaction &&
        Fixture.Transaction->HasMember("maxPriorityFeePerGas") &&
        (*Fixture.Transaction)["maxPriorityFeePerGas"].IsString()) {
      ExecConfig.MaxPriorityFeePerGas = parseUint256(
          (*Fixture.Transaction)["maxPriorityFeePerGas"].GetString());
    }
    ExecConfig.MaxFeePerBlobGas = PT.MaxFeePerBlobGas;

    auto ExecResult = MockedHost->executeTransaction(ExecConfig);
    const auto &Output = MockedHost->getReturnData();
    testing::Test::RecordProperty("calls",
                                  std::to_string(MockedHost->getVMCalls()));
    testing::Test::RecordProperty("jit",
                                  std::to_string(MockedHost->getJITCalls()));
    testing::Test::RecordProperty("evmc", std::to_string(ExecResult.Status));
    testing::Test::RecordProperty("gas", std::to_string(ExecResult.GasUsed));
    testing::Test::RecordProperty("charged",
                                  std::to_string(ExecResult.GasCharged));
    testing::Test::RecordProperty(
        "output", zen::utils::toHex(Output.data(), Output.size()));

#ifndef NDEBUG
    std::cout << "ExecutionSucceeded: " << ExecResult.Success << std::endl;
    std::cout << "ExecutionGasUsed: " << ExecResult.GasUsed << std::endl;
    std::cout << "ExecutionGasCharged: " << ExecResult.GasCharged << std::endl;
    std::cout << "ExecutionStatus: " << ExecResult.Status << std::endl;
    if (!ExecResult.ErrorMessage.empty()) {
      std::cout << "ExecutionError: " << ExecResult.ErrorMessage << std::endl;
    }
#endif // NDEBUG

    if (!ExpectedResult.ExpectedException.empty()) {
      if (ExecResult.Status == EVMC_SUCCESS) {
        return MakeFailure("Expected exception '" +
                           ExpectedResult.ExpectedException + "' for " +
                           Fixture.TestName + " (" + Fork +
                           ") but execution succeeded");
      }
      return {true, {}};
    }

    if (!ExecResult.Success) {
      std::string ErrorMsg = "Execution infrastructure failure for " +
                             Fixture.TestName + " (" + Fork + ")";
      if (!ExecResult.ErrorMessage.empty()) {
        ErrorMsg += ": " + ExecResult.ErrorMessage;
      }
      return MakeFailure(ErrorMsg);
    }

    std::vector<std::string> AllErrors;

    std::string ActualStateRoot = calculateStateRootHash(*MockedHost);
    testing::Test::RecordProperty("root", ActualStateRoot);
    if (ActualStateRoot != ExpectedResult.ExpectedHash) {
      AllErrors.push_back("State root mismatch" +
                          std::string("\n  Expected: ") +
                          ExpectedResult.ExpectedHash +
                          std::string("\n  Actual:   ") + ActualStateRoot);
    }

    std::string ActualLogsHash =
        "0x" + calculateLogsHash(MockedHost->recorded_logs);
    testing::Test::RecordProperty("logs", ActualLogsHash);
    if (ActualLogsHash != ExpectedResult.ExpectedLogs) {
      AllErrors.push_back("Logs hash mismatch" + std::string("\n  Expected: ") +
                          ExpectedResult.ExpectedLogs +
                          std::string("\n  Actual:   ") + ActualLogsHash);
    }

    if (ExpectedResult.ExpectedState &&
        ExpectedResult.ExpectedState->IsObject()) {
      auto StateErrors = verifyPostState(
          *MockedHost, *ExpectedResult.ExpectedState, Fixture.TestName, Fork);
      AllErrors.insert(AllErrors.end(), StateErrors.begin(), StateErrors.end());
    }

    if (!AllErrors.empty()) {
      ExecutionResult Result;
      Result.Passed = false;
      Result.ErrorMessages = std::move(AllErrors);
      return Result;
    }

    return {true, {}};

  } catch (const std::exception &E) {
    return MakeFailure("Exception in executeStateTest for " + Fixture.TestName +
                       " (" + Fork + "): " + E.what());
  }
}

struct StateTestCaseParam {
  const StateTestFixture *Fixture = nullptr;
  std::string ForkName;
  ForkPostResult Expected;
  bool Valid = false;
  std::string LoadError;
  std::string CaseName;
};

const std::vector<StateTestFixture> &getStateFixtures() {
  static std::vector<StateTestFixture> Fixtures = [] {
    std::vector<StateTestFixture> Loaded;
    auto JsonFiles = findJsonFiles(DEFAULT_TEST_DIR);
#ifndef NDEBUG
    std::cout << "Found " << JsonFiles.size() << " JSON test files in "
              << DEFAULT_TEST_DIR << std::endl;
#endif // NDEBUG
    int LoadErrors = 0;
    for (const auto &FilePath : JsonFiles) {
      try {
        auto FixturesFromFile = parseStateTestFile(FilePath);
        for (auto &Fixture : FixturesFromFile) {
#ifndef NDEBUG
          std::cout << "Loaded fixture: " << Fixture.TestName << std::endl;
#endif // NDEBUG
          Loaded.push_back(std::move(Fixture));
        }
      } catch (const std::exception &E) {
        ++LoadErrors;
        std::cerr << "ERROR loading " << FilePath << ": " << E.what()
                  << std::endl;
      }
    }

    std::cout << "Total fixtures loaded: " << Loaded.size();
    if (LoadErrors > 0) {
      std::cout << " (" << LoadErrors << " files failed to load)";
    }
    std::cout << std::endl;

    return Loaded;
  }();

  return Fixtures;
}

const std::vector<StateTestCaseParam> &getStateTestParams() {
  static std::vector<StateTestCaseParam> Params = [] {
    std::vector<StateTestCaseParam> Cases;
    const auto &Fixtures = getStateFixtures();

    size_t CaseCounter = 0;
    evmc_revision TargetRevision = getTargetRevision();

    for (const auto &Fixture : Fixtures) {
      if (!Fixture.Post || !Fixture.Post->IsObject()) {
        StateTestCaseParam Param;
        Param.Fixture = &Fixture;
        Param.Valid = false;
        Param.LoadError = "Invalid test fixture: " + Fixture.TestName +
                          " - Post section missing or invalid";
        Param.CaseName =
            Fixture.TestName + "_InvalidPost_" + std::to_string(CaseCounter++);
        Cases.push_back(std::move(Param));
        continue;
      }

      for (const auto &Fork : Fixture.Post->GetObject()) {
        std::string ForkName = Fork.name.GetString();

        // Filter by revision if not running all tests
        if (TargetRevision != EVMC_MAX_REVISION) {
          evmc_revision ForkRevision = mapForkToRevision(ForkName);
          if (ForkRevision != TargetRevision) {
            continue;
          }
        }

        const rapidjson::Value &ForkResults = Fork.value;
        if (!ForkResults.IsArray()) {
          StateTestCaseParam Param;
          Param.Fixture = &Fixture;
          Param.Valid = false;
          Param.LoadError = "Invalid fork results format for: " + ForkName +
                            " in test: " + Fixture.TestName;
          Param.CaseName = Fixture.TestName + "_" + ForkName +
                           "_InvalidResults_" + std::to_string(CaseCounter++);
          Cases.push_back(std::move(Param));
          continue;
        }

        for (rapidjson::SizeType I = 0; I < ForkResults.Size(); ++I) {
          try {
            ForkPostResult ExpectedResult = parseForkPostResult(ForkResults[I]);

            StateTestCaseParam Param;
            Param.Fixture = &Fixture;
            Param.ForkName = ForkName;
            Param.Expected = std::move(ExpectedResult);
            Param.Valid = true;
            Param.CaseName =
                Fixture.TestName + "_" + ForkName + "_" + std::to_string(I);
            Cases.push_back(std::move(Param));
          } catch (const std::exception &E) {
            StateTestCaseParam Param;
            Param.Fixture = &Fixture;
            Param.Valid = false;
            Param.LoadError = "Failed to parse post result " +
                              std::to_string(I) + " for fork " + ForkName +
                              " in test " + Fixture.TestName + ": " + E.what();
            Param.CaseName = Fixture.TestName + "_" + ForkName +
                             "_ParseError_" + std::to_string(CaseCounter++);
            Cases.push_back(std::move(Param));
          }
        }
      }
    }

#ifndef NDEBUG
    std::cout << "Generated " << Cases.size() << " state test cases"
              << std::endl;
#endif // NDEBUG

    return Cases;
  }();

  return Params;
}

std::string sanitizeTestName(const std::string &Name) {
  std::string Result;
  Result.reserve(Name.size());
  for (char C : Name) {
    if (std::isalnum(static_cast<unsigned char>(C))) {
      Result.push_back(C);
    } else {
      Result.push_back('_');
    }
  }
  if (Result.empty()) {
    Result = "Case";
  }
  if (std::isdigit(static_cast<unsigned char>(Result.front()))) {
    Result.insert(Result.begin(), '_');
  }
  return Result;
}

class EVMStateTest : public testing::TestWithParam<StateTestCaseParam> {};

TEST_P(EVMStateTest, ExecutesStateTest) {
  const auto &Param = GetParam();

  if (!Param.Valid) {
    FAIL() << Param.LoadError;
    return;
  }

  ASSERT_NE(Param.Fixture, nullptr);

  RecordProperty("fork", Param.ForkName);
  ExecutionResult Result =
      executeStateTest(*Param.Fixture, Param.ForkName, Param.Expected);

  if (!Result.Passed) {
    std::string CombinedErrors = "\n";
    CombinedErrors += "=================================================\n";
    CombinedErrors +=
        "Post-execution state verification failed with " +
        std::to_string(Result.ErrorMessages.size()) +
        (Result.ErrorMessages.size() == 1 ? " error:" : " errors:") + "\n";
    CombinedErrors += "=================================================\n";
    for (size_t I = 0; I < Result.ErrorMessages.size(); ++I) {
      CombinedErrors += "\n[Error " + std::to_string(I + 1) + "]\n";
      CombinedErrors += Result.ErrorMessages[I];
      CombinedErrors += "\n";
    }
    CombinedErrors += "=================================================\n";
    EXPECT_TRUE(Result.Passed) << CombinedErrors;
  }
}

INSTANTIATE_TEST_SUITE_P(ExecuteAllStateTests, EVMStateTest,
                         ::testing::ValuesIn(getStateTestParams()),
                         [](const auto &Info) {
                           return sanitizeTestName(Info.param.CaseName) +
                                  "_Case_" + std::to_string(Info.index);
                         });

} // anonymous namespace
