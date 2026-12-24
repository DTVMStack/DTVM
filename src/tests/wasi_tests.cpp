// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "common/errors.h"
#include "host/wasi/wasi.h"
#include "runtime/instance.h"
#include "runtime/isolation.h"
#include "runtime/module.h"
#include "runtime/runtime.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

using zen::common::ErrorCode;
using zen::common::RunMode;
using zen::common::TypedValue;
using zen::common::WASMType;
using zen::runtime::Instance;
using zen::runtime::Isolation;
using zen::runtime::Module;
using zen::runtime::Runtime;
using zen::runtime::RuntimeConfig;

namespace {

// WASI Preview 1 constants matching wasmtime_ssp.h.
constexpr uint32_t kWasiESuccess = 0;
constexpr uint32_t kWasiEBadf = 8;
constexpr uint32_t kWasiEFault = 21;
constexpr uint32_t kWasiEInval = 28;
constexpr uint32_t kWasiENoSys = 52;
constexpr uint32_t kWasiENotSock = 57;
constexpr uint32_t kWasiENotCapable = 76;

constexpr uint32_t kWasiClockRealtime = 0;
constexpr uint32_t kWasiClockMonotonic = 1;
constexpr uint32_t kWasiClockProcessCpu = 2;
constexpr uint32_t kWasiClockThreadCpu = 3;

constexpr uint32_t kWasiPreopenTypeDir = 0;
constexpr uint32_t kWasiFileTypeRegular = 4;
constexpr uint32_t kWasiOCreat = 0x0001;
constexpr uint32_t kWasiOTrunc = 0x0008;
constexpr uint32_t kWasiWhenceSet = 0;
constexpr uint32_t kWasiWhenceCur = 1;

constexpr uint64_t kWasiRightFdRead = 1ULL << 1;
constexpr uint64_t kWasiRightFdSeek = 1ULL << 2;
constexpr uint64_t kWasiRightFdTell = 1ULL << 5;
constexpr uint64_t kWasiRightFdWrite = 1ULL << 6;
constexpr uint64_t kWasiRightFdReaddir = 1ULL << 14;
constexpr uint64_t kWasiRightFdFilestatGet = 1ULL << 21;
constexpr uint64_t kFileRights = kWasiRightFdRead | kWasiRightFdWrite |
                                 kWasiRightFdSeek | kWasiRightFdTell |
                                 kWasiRightFdFilestatGet;

constexpr uint32_t kMemPageSize = 65536;
constexpr uint32_t kWasiSubSize = 48;
constexpr uint32_t kWasiEventSize = 32;
constexpr uint32_t kWasiDirentHeaderSize = 24;

constexpr uint8_t kI32 = 0x7f;
constexpr uint8_t kI64 = 0x7e;
constexpr uint8_t kOpLocalGet = 0x20;
constexpr uint8_t kOpCall = 0x10;
constexpr uint8_t kOpEnd = 0x0b;

void appendULEB(std::vector<uint8_t> &Out, uint32_t V) {
  do {
    uint8_t B = static_cast<uint8_t>(V & 0x7fU);
    V >>= 7;
    if (V != 0) {
      B |= 0x80U;
    }
    Out.push_back(B);
  } while (V != 0);
}

void appendStr(std::vector<uint8_t> &Out, const std::string &S) {
  appendULEB(Out, static_cast<uint32_t>(S.size()));
  Out.insert(Out.end(), S.begin(), S.end());
}

void appendSection(std::vector<uint8_t> &Mod, uint8_t Id,
                   const std::vector<uint8_t> &Body) {
  Mod.push_back(Id);
  appendULEB(Mod, static_cast<uint32_t>(Body.size()));
  Mod.insert(Mod.end(), Body.begin(), Body.end());
}

struct FuncSig {
  std::vector<uint8_t> Params;
  std::vector<uint8_t> Results;
};

struct WasiImportSpec {
  std::string Name;
  FuncSig Sig;
};

// Minimal Wasm 1.0 module builder that imports selected wasi_snapshot_preview1
// functions and exports thin forwarding wrappers with the same names.
std::vector<uint8_t>
buildWasiHarnessModule(const std::vector<WasiImportSpec> &Imports,
                       bool WithMemory = true) {
  std::vector<uint8_t> Mod = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

  // Type section (1)
  std::vector<uint8_t> TypeSec;
  appendULEB(TypeSec, static_cast<uint32_t>(Imports.size()));
  for (const auto &Imp : Imports) {
    TypeSec.push_back(0x60);
    appendULEB(TypeSec, static_cast<uint32_t>(Imp.Sig.Params.size()));
    TypeSec.insert(TypeSec.end(), Imp.Sig.Params.begin(), Imp.Sig.Params.end());
    appendULEB(TypeSec, static_cast<uint32_t>(Imp.Sig.Results.size()));
    TypeSec.insert(TypeSec.end(), Imp.Sig.Results.begin(),
                   Imp.Sig.Results.end());
  }
  appendSection(Mod, 1, TypeSec);

  // Import section (2)
  std::vector<uint8_t> ImportSec;
  appendULEB(ImportSec, static_cast<uint32_t>(Imports.size()));
  for (uint32_t I = 0; I < Imports.size(); ++I) {
    appendStr(ImportSec, "wasi_snapshot_preview1");
    appendStr(ImportSec, Imports[I].Name);
    ImportSec.push_back(0x00); // func import
    appendULEB(ImportSec, I);
  }
  appendSection(Mod, 2, ImportSec);

  // Function section (3): one wrapper per import
  std::vector<uint8_t> FuncSec;
  appendULEB(FuncSec, static_cast<uint32_t>(Imports.size()));
  for (uint32_t I = 0; I < Imports.size(); ++I) {
    appendULEB(FuncSec, I);
  }
  appendSection(Mod, 3, FuncSec);

  // Memory section (5)
  if (WithMemory) {
    std::vector<uint8_t> MemSec = {0x01, 0x00, 0x01}; // min 1 page, no max
    appendSection(Mod, 5, MemSec);
  }

  // Export section (7)
  std::vector<uint8_t> ExportSec;
  uint32_t ExportCount =
      static_cast<uint32_t>(Imports.size()) + (WithMemory ? 1U : 0U);
  appendULEB(ExportSec, ExportCount);
  if (WithMemory) {
    appendStr(ExportSec, "memory");
    ExportSec.push_back(0x02);
    appendULEB(ExportSec, 0);
  }
  uint32_t NumImports = static_cast<uint32_t>(Imports.size());
  for (uint32_t I = 0; I < NumImports; ++I) {
    appendStr(ExportSec, Imports[I].Name);
    ExportSec.push_back(0x00);
    appendULEB(ExportSec, NumImports + I);
  }
  appendSection(Mod, 7, ExportSec);

  // Code section (10)
  std::vector<uint8_t> CodeSec;
  appendULEB(CodeSec, NumImports);
  for (uint32_t I = 0; I < NumImports; ++I) {
    std::vector<uint8_t> Body;
    Body.push_back(0x00); // 0 local decls
    for (uint32_t P = 0; P < Imports[I].Sig.Params.size(); ++P) {
      Body.push_back(kOpLocalGet);
      appendULEB(Body, P);
    }
    Body.push_back(kOpCall);
    appendULEB(Body, I);
    Body.push_back(kOpEnd);
    appendULEB(CodeSec, static_cast<uint32_t>(Body.size()));
    CodeSec.insert(CodeSec.end(), Body.begin(), Body.end());
  }
  appendSection(Mod, 10, CodeSec);

  return Mod;
}

const std::vector<WasiImportSpec> &allWasiImports() {
  static const std::vector<WasiImportSpec> Specs = {
      {"args_sizes_get", {{kI32, kI32}, {kI32}}},
      {"args_get", {{kI32, kI32}, {kI32}}},
      {"environ_sizes_get", {{kI32, kI32}, {kI32}}},
      {"environ_get", {{kI32, kI32}, {kI32}}},
      {"clock_res_get", {{kI32, kI32}, {kI32}}},
      {"clock_time_get", {{kI32, kI64, kI32}, {kI32}}},
      {"random_get", {{kI32, kI32}, {kI32}}},
      {"fd_prestat_get", {{kI32, kI32}, {kI32}}},
      {"fd_prestat_dir_name", {{kI32, kI32, kI32}, {kI32}}},
      {"fd_close", {{kI32}, {kI32}}},
      {"fd_write", {{kI32, kI32, kI32, kI32}, {kI32}}},
      {"fd_read", {{kI32, kI32, kI32, kI32}, {kI32}}},
      {"fd_pread", {{kI32, kI32, kI32, kI64, kI32}, {kI32}}},
      {"fd_pwrite", {{kI32, kI32, kI32, kI64, kI32}, {kI32}}},
      {"fd_seek", {{kI32, kI64, kI32, kI32}, {kI32}}},
      {"fd_tell", {{kI32, kI32}, {kI32}}},
      {"fd_filestat_get", {{kI32, kI32}, {kI32}}},
      {"fd_readdir", {{kI32, kI32, kI32, kI64, kI32}, {kI32}}},
      {"path_open",
       {{kI32, kI32, kI32, kI32, kI32, kI64, kI64, kI32, kI32}, {kI32}}},
      {"path_create_directory", {{kI32, kI32, kI32}, {kI32}}},
      {"path_link", {{kI32, kI32, kI32, kI32, kI32, kI32, kI32}, {kI32}}},
      {"path_readlink", {{kI32, kI32, kI32, kI32, kI32, kI32}, {kI32}}},
      {"path_symlink", {{kI32, kI32, kI32, kI32, kI32}, {kI32}}},
      {"path_unlink_file", {{kI32, kI32, kI32}, {kI32}}},
      {"path_remove_directory", {{kI32, kI32, kI32}, {kI32}}},
      {"poll_oneoff", {{kI32, kI32, kI32, kI32}, {kI32}}},
      {"proc_exit", {{kI32}, {}}},
      {"sock_accept", {{kI32, kI32, kI32}, {kI32}}},
      {"sock_recv", {{kI32, kI32, kI32, kI32, kI32, kI32}, {kI32}}},
      {"sock_send", {{kI32, kI32, kI32, kI32, kI32}, {kI32}}},
  };
  return Specs;
}

std::vector<RunMode> supportedModes() {
  std::vector<RunMode> Modes = {RunMode::InterpMode};
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
  Modes.push_back(RunMode::SinglepassMode);
#endif
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  Modes.push_back(RunMode::MultipassMode);
#endif
  return Modes;
}

std::string modeName(RunMode Mode) {
  switch (Mode) {
  case RunMode::InterpMode:
    return "interpreter";
  case RunMode::SinglepassMode:
    return "singlepass";
  case RunMode::MultipassMode:
    return "multipass";
  default:
    return "unknown";
  }
}

struct ScopedTempDir {
  std::filesystem::path Path;
  explicit ScopedTempDir(const std::string &Tag) {
    static uint64_t Counter = 0;
    Path = std::filesystem::temp_directory_path() /
           ("dtvm_wasi_test_" + Tag + "_" + std::to_string(::getpid()) + "_" +
            std::to_string(++Counter));
    std::filesystem::remove_all(Path);
    std::filesystem::create_directories(Path);
  }
  ~ScopedTempDir() {
    std::error_code EC;
    std::filesystem::remove_all(Path, EC);
  }
};

struct WasiHarness {
  std::unique_ptr<Runtime> RT;
  Module *Mod = nullptr;
  Isolation *Iso = nullptr;
  Instance *Inst = nullptr;

  bool init(RunMode Mode, const std::vector<std::string> &Args = {},
            const std::vector<std::string> &Envs = {},
            const std::vector<std::string> &Dirs = {},
            bool Deterministic = false,
            uint64_t BaseTimeNs = 1700000000000000000ULL,
            uint64_t RandomSeed = 0x5A454E5741534931ULL,
            bool WithMemory = true) {
    RuntimeConfig Cfg;
    Cfg.Mode = Mode;
    Cfg.DisableWASI = false;
    RT = Runtime::newRuntime(Cfg);
    if (!RT) {
      return false;
    }
    RT->setWASIArgs("test.wasm", Args);
    RT->setWASIEnvs(Envs);
    RT->setWASIDirs(Dirs);
    RT->setWASIDeterministic(Deterministic, BaseTimeNs, RandomSeed);
    if (!LOAD_HOST_MODULE(RT, zen::host, wasi_snapshot_preview1)) {
      return false;
    }
    auto Bytes = buildWasiHarnessModule(allWasiImports(), WithMemory);
    auto ModRet = RT->loadModule("wasi_harness", Bytes.data(), Bytes.size());
    if (!ModRet) {
      return false;
    }
    Mod = *ModRet;
    Iso = RT->createManagedIsolation();
    if (!Iso) {
      return false;
    }
    auto InstRet = Iso->createInstance(*Mod);
    if (!InstRet) {
      return false;
    }
    Inst = *InstRet;
    return true;
  }

  uint8_t *mem() const { return Inst->getDefaultMemoryInst().MemBase; }

  template <typename T> void writeMem(uint32_t Offset, T Val) {
    std::memcpy(mem() + Offset, &Val, sizeof(T));
  }

  template <typename T> T readMem(uint32_t Offset) const {
    T Val{};
    std::memcpy(&Val, mem() + Offset, sizeof(T));
    return Val;
  }

  void writeStr(uint32_t Offset, const std::string &S) {
    std::memcpy(mem() + Offset, S.data(), S.size());
  }

  std::string readStr(uint32_t Offset, uint32_t Len) const {
    return std::string(reinterpret_cast<const char *>(mem() + Offset), Len);
  }

  bool callByName(const std::string &Name, const std::vector<TypedValue> &Args,
                  std::vector<TypedValue> &Results) {
    uint32_t FuncIdx = 0;
    if (!Mod->getExportFunc(Name, FuncIdx)) {
      return false;
    }
    return RT->callWasmFunction(*Inst, FuncIdx, Args, Results);
  }

  bool callU32(const std::string &Name, const std::vector<TypedValue> &Args,
               uint32_t &Out) {
    Inst->clearError();
    std::vector<TypedValue> Results;
    bool Ok = callByName(Name, Args, Results);
    if (!Ok || Inst->hasError() || Results.size() != 1) {
      return false;
    }
    Out = static_cast<uint32_t>(Results[0].Value.I32);
    return true;
  }

  static TypedValue i32(uint32_t V) {
    TypedValue TV;
    TV.Type = WASMType::I32;
    TV.Value.I32 = static_cast<int32_t>(V);
    return TV;
  }

  static TypedValue i64(uint64_t V) {
    TypedValue TV;
    TV.Type = WASMType::I64;
    TV.Value.I64 = static_cast<int64_t>(V);
    return TV;
  }
};

} // namespace

class WASITest : public ::testing::TestWithParam<RunMode> {};

TEST_P(WASITest, ArgsAndEnviron) {
  RunMode Mode = GetParam();
  WasiHarness H;
  ASSERT_TRUE(H.init(Mode, {"alpha", "beta"}, {"K1=V1", "K2=V2"}))
      << modeName(Mode);

  uint32_t Err = 999;
  ASSERT_TRUE(H.callU32("args_sizes_get", {H.i32(0), H.i32(4)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t Argc = H.readMem<uint32_t>(0);
  uint32_t ArgBufSize = H.readMem<uint32_t>(4);
  EXPECT_EQ(Argc, 3u);
  EXPECT_EQ(ArgBufSize, std::strlen("test.wasm") + 1 + std::strlen("alpha") +
                            1 + std::strlen("beta") + 1);

  // Place argv offsets tightly at the exact end of linear memory (Argc * 4)
  // to confirm args_get does not over-validate (Argc + 1) * 4 bytes.
  uint32_t ArgvPtrs = kMemPageSize - Argc * 4;
  uint32_t ArgvBuf = 64;
  ASSERT_TRUE(H.callU32("args_get", {H.i32(ArgvPtrs), H.i32(ArgvBuf)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_STREQ(
      reinterpret_cast<char *>(H.mem() + H.readMem<uint32_t>(ArgvPtrs)),
      "test.wasm");
  EXPECT_STREQ(
      reinterpret_cast<char *>(H.mem() + H.readMem<uint32_t>(ArgvPtrs + 4)),
      "alpha");
  EXPECT_STREQ(
      reinterpret_cast<char *>(H.mem() + H.readMem<uint32_t>(ArgvPtrs + 8)),
      "beta");

  ASSERT_TRUE(H.callU32("environ_sizes_get", {H.i32(8), H.i32(12)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t EnvCount = H.readMem<uint32_t>(8);
  uint32_t EnvBufSize = H.readMem<uint32_t>(12);
  EXPECT_EQ(EnvCount, 2u);
  EXPECT_EQ(EnvBufSize, std::strlen("K1=V1") + 1 + std::strlen("K2=V2") + 1);

  uint32_t EnvPtrs = kMemPageSize - EnvCount * 4;
  uint32_t EnvBuf = 256;
  ASSERT_TRUE(H.callU32("environ_get", {H.i32(EnvPtrs), H.i32(EnvBuf)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_STREQ(reinterpret_cast<char *>(H.mem() + H.readMem<uint32_t>(EnvPtrs)),
               "K1=V1");
  EXPECT_STREQ(
      reinterpret_cast<char *>(H.mem() + H.readMem<uint32_t>(EnvPtrs + 4)),
      "K2=V2");

  // Also verify empty environ_get succeeds cleanly without SSP null memcpy.
  WasiHarness EmptyEnv;
  ASSERT_TRUE(EmptyEnv.init(Mode, {}, {}));
  ASSERT_TRUE(EmptyEnv.callU32("environ_sizes_get", {H.i32(0), H.i32(4)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(EmptyEnv.readMem<uint32_t>(0), 0u);
  EXPECT_EQ(EmptyEnv.readMem<uint32_t>(4), 0u);
  ASSERT_TRUE(EmptyEnv.callU32("environ_get", {H.i32(16), H.i32(32)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
}

TEST_P(WASITest, PrestatAndHostGuestMapping) {
  RunMode Mode = GetParam();
  ScopedTempDir DirA("plain");
  ScopedTempDir DirB("mapped");
  const std::string PlainPath = DirA.Path.string();
  const std::string GuestPath = "/sandbox_data";
  const std::string MappedSpec = DirB.Path.string() + "::" + GuestPath;

  WasiHarness H;
  ASSERT_TRUE(H.init(Mode, {}, {}, {PlainPath, MappedSpec})) << modeName(Mode);

  uint32_t Err = 999;
  // fd 3: plain path
  ASSERT_TRUE(H.callU32("fd_prestat_get", {H.i32(3), H.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(0), kWasiPreopenTypeDir);
  uint32_t PlainLen = H.readMem<uint32_t>(4);
  EXPECT_EQ(PlainLen, PlainPath.size());
  ASSERT_TRUE(H.callU32("fd_prestat_dir_name",
                        {H.i32(3), H.i32(64), H.i32(PlainLen)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readStr(64, PlainLen), PlainPath);

  // fd 4: host::guest virtual mapping hides the host path.
  ASSERT_TRUE(H.callU32("fd_prestat_get", {H.i32(4), H.i32(8)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(8), kWasiPreopenTypeDir);
  uint32_t GuestLen = H.readMem<uint32_t>(12);
  EXPECT_EQ(GuestLen, GuestPath.size());
  ASSERT_TRUE(H.callU32("fd_prestat_dir_name",
                        {H.i32(4), H.i32(512), H.i32(GuestLen)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readStr(512, GuestLen), GuestPath);

  // Wrong buffer length returns WASI __WASI_EINVAL (28), not host POSIX 22.
  ASSERT_TRUE(H.callU32("fd_prestat_dir_name",
                        {H.i32(4), H.i32(512), H.i32(GuestLen + 1)}, Err));
  EXPECT_EQ(Err, kWasiEInval);

  // Invalid fd returns __WASI_EBADF.
  ASSERT_TRUE(H.callU32("fd_prestat_get", {H.i32(5), H.i32(16)}, Err));
  EXPECT_EQ(Err, kWasiEBadf);

  // Verify file created via mapped guest dirfd 4 lands in host DirB.
  const std::string FileName = "mapped.txt";
  H.writeStr(1024, FileName);
  ASSERT_TRUE(H.callU32("path_open",
                        {H.i32(4), H.i32(0), H.i32(1024),
                         H.i32(static_cast<uint32_t>(FileName.size())),
                         H.i32(kWasiOCreat | kWasiOTrunc), H.i64(kFileRights),
                         H.i64(kFileRights), H.i32(0), H.i32(1100)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t Fd = H.readMem<uint32_t>(1100);
  EXPECT_TRUE(std::filesystem::exists(DirB.Path / FileName));
  ASSERT_TRUE(H.callU32("fd_close", {H.i32(Fd)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);

  // Invalid host::guest specs fail context initialization cleanly without
  // leaks.
  for (const std::string &Bad :
       {std::string("::/guest"), DirB.Path.string() + "::", std::string("::"),
        DirB.Path.string() + "::/a::/b",
        std::string("/nonexistent_dtvm_wasi_dir::/v")}) {
    WasiHarness BadH;
    ASSERT_TRUE(BadH.init(Mode, {}, {}, {Bad})) << Bad;
    EXPECT_EQ(BadH.Inst->getWASIContext(), nullptr) << Bad;
    ASSERT_TRUE(BadH.callU32("fd_prestat_get", {H.i32(3), H.i32(0)}, Err));
    EXPECT_EQ(Err, kWasiEFault) << Bad;
  }
}

TEST_P(WASITest, FileIOAndDirectoryLifecycle) {
  RunMode Mode = GetParam();
  ScopedTempDir Dir("fileio");
  const std::string Spec = Dir.Path.string() + "::/work";
  WasiHarness H;
  ASSERT_TRUE(H.init(Mode, {}, {}, {Spec})) << modeName(Mode);

  uint32_t Err = 999;
  const std::string SubDir = "sub";
  const std::string FilePath = "sub/data.txt";
  H.writeStr(100, SubDir);
  ASSERT_TRUE(H.callU32(
      "path_create_directory",
      {H.i32(3), H.i32(100), H.i32(static_cast<uint32_t>(SubDir.size()))},
      Err));
  EXPECT_EQ(Err, kWasiESuccess);

  H.writeStr(200, FilePath);
  ASSERT_TRUE(H.callU32("path_open",
                        {H.i32(3), H.i32(0), H.i32(200),
                         H.i32(static_cast<uint32_t>(FilePath.size())),
                         H.i32(kWasiOCreat | kWasiOTrunc), H.i64(kFileRights),
                         H.i64(kFileRights), H.i32(0), H.i32(260)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t Fd = H.readMem<uint32_t>(260);

  // Write "hello world" via fd_write.
  const std::string Payload = "hello world";
  H.writeStr(300, Payload);
  H.writeMem<uint32_t>(400, 300);
  H.writeMem<uint32_t>(404, static_cast<uint32_t>(Payload.size()));
  ASSERT_TRUE(H.callU32("fd_write",
                        {H.i32(Fd), H.i32(400), H.i32(1), H.i32(408)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(408), Payload.size());

  // Zero-length iovec fd_write and fd_read must not fail on runtime_malloc(0).
  ASSERT_TRUE(H.callU32("fd_write",
                        {H.i32(Fd), H.i32(400), H.i32(0), H.i32(408)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(408), 0u);
  ASSERT_TRUE(
      H.callU32("fd_read", {H.i32(Fd), H.i32(400), H.i32(0), H.i32(408)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(408), 0u);

  // fd_tell and fd_seek.
  ASSERT_TRUE(H.callU32("fd_tell", {H.i32(Fd), H.i32(416)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint64_t>(416), Payload.size());

  ASSERT_TRUE(
      H.callU32("fd_seek",
                {H.i32(Fd), H.i64(0), H.i32(kWasiWhenceSet), H.i32(424)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint64_t>(424), 0u);

  // fd_read.
  H.writeMem<uint32_t>(432, 500);
  H.writeMem<uint32_t>(436, 32);
  ASSERT_TRUE(
      H.callU32("fd_read", {H.i32(Fd), H.i32(432), H.i32(1), H.i32(440)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(440), Payload.size());
  EXPECT_EQ(H.readStr(500, static_cast<uint32_t>(Payload.size())), Payload);

  // fd_pwrite at offset 6 ("WORLD") and fd_pread back.
  const std::string Patch = "WORLD";
  H.writeStr(600, Patch);
  H.writeMem<uint32_t>(620, 600);
  H.writeMem<uint32_t>(624, static_cast<uint32_t>(Patch.size()));
  ASSERT_TRUE(H.callU32("fd_pwrite",
                        {H.i32(Fd), H.i32(620), H.i32(1), H.i64(6), H.i32(628)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(628), Patch.size());

  H.writeMem<uint32_t>(640, 700);
  H.writeMem<uint32_t>(644, 16);
  ASSERT_TRUE(H.callU32("fd_pread",
                        {H.i32(Fd), H.i32(640), H.i32(1), H.i64(0), H.i32(648)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(648), Payload.size());
  EXPECT_EQ(H.readStr(700, static_cast<uint32_t>(Payload.size())),
            "hello WORLD");

  // Zero-length iovec fd_pread/fd_pwrite returns __WASI_EINVAL (not -1).
  ASSERT_TRUE(H.callU32("fd_pread",
                        {H.i32(Fd), H.i32(640), H.i32(0), H.i64(0), H.i32(648)},
                        Err));
  EXPECT_EQ(Err, kWasiEInval);
  ASSERT_TRUE(H.callU32("fd_pwrite",
                        {H.i32(Fd), H.i32(620), H.i32(0), H.i64(0), H.i32(628)},
                        Err));
  EXPECT_EQ(Err, kWasiEInval);

  // Confirm fd_seek position remained at end after pread/pwrite.
  ASSERT_TRUE(
      H.callU32("fd_seek",
                {H.i32(Fd), H.i64(0), H.i32(kWasiWhenceCur), H.i32(424)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint64_t>(424), Payload.size());

  // fd_filestat_get.
  ASSERT_TRUE(H.callU32("fd_filestat_get", {H.i32(Fd), H.i32(800)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint8_t>(800 + 16), kWasiFileTypeRegular);
  EXPECT_EQ(H.readMem<uint64_t>(800 + 32), Payload.size());

  ASSERT_TRUE(H.callU32("fd_close", {H.i32(Fd)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);

  // Open subdir and check fd_readdir finds "data.txt".
  ASSERT_TRUE(
      H.callU32("path_open",
                {H.i32(3), H.i32(0), H.i32(100),
                 H.i32(static_cast<uint32_t>(SubDir.size())), H.i32(0),
                 H.i64(kWasiRightFdReaddir), H.i64(0), H.i32(0), H.i32(900)},
                Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t SubFd = H.readMem<uint32_t>(900);
  ASSERT_TRUE(H.callU32(
      "fd_readdir",
      {H.i32(SubFd), H.i32(1024), H.i32(512), H.i64(0), H.i32(904)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  uint32_t Used = H.readMem<uint32_t>(904);
  bool FoundData = false;
  uint32_t Off = 0;
  while (Off + kWasiDirentHeaderSize <= Used) {
    uint32_t NameLen = H.readMem<uint32_t>(1024 + Off + 16);
    Off += kWasiDirentHeaderSize;
    if (Off + NameLen > Used) {
      break;
    }
    if (H.readStr(1024 + Off, NameLen) == "data.txt") {
      FoundData = true;
    }
    Off += NameLen;
  }
  EXPECT_TRUE(FoundData);
  ASSERT_TRUE(H.callU32("fd_close", {H.i32(SubFd)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);

  // path_unlink_file and path_remove_directory.
  ASSERT_TRUE(H.callU32(
      "path_unlink_file",
      {H.i32(3), H.i32(200), H.i32(static_cast<uint32_t>(FilePath.size()))},
      Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_TRUE(H.callU32(
      "path_remove_directory",
      {H.i32(3), H.i32(100), H.i32(static_cast<uint32_t>(SubDir.size()))},
      Err));
  EXPECT_EQ(Err, kWasiESuccess);
}

TEST_P(WASITest, ProcExitAndSockAcceptAndZeroSockIov) {
  RunMode Mode = GetParam();
  WasiHarness H;
  ASSERT_TRUE(H.init(Mode)) << modeName(Mode);

  // sock_accept: invalid fd -> __WASI_EBADF, valid fd -> __WASI_ENOSYS.
  uint32_t Err = 999;
  ASSERT_TRUE(H.callU32("sock_accept", {H.i32(99), H.i32(0), H.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiEBadf);
  ASSERT_TRUE(H.callU32("sock_accept", {H.i32(1), H.i32(0), H.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiENoSys);

  // sock_recv / sock_send with zero iovs must not fail on runtime_malloc(0).
  // fd 1 (stdout) lacks FD_READ right -> __WASI_ENOTCAPABLE; fd 99 -> EBADF.
  ASSERT_TRUE(H.callU32(
      "sock_recv",
      {H.i32(1), H.i32(16), H.i32(0), H.i32(0), H.i32(0), H.i32(4)}, Err));
  EXPECT_EQ(Err, kWasiENotCapable);
  ASSERT_TRUE(H.callU32(
      "sock_recv",
      {H.i32(99), H.i32(16), H.i32(0), H.i32(0), H.i32(0), H.i32(4)}, Err));
  EXPECT_EQ(Err, kWasiEBadf);
  ASSERT_TRUE(H.callU32(
      "sock_send", {H.i32(1), H.i32(16), H.i32(0), H.i32(0), H.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiENotSock);

  // proc_exit records exit code and Runtime clears InstanceExit to return true.
  std::vector<TypedValue> Results;
  H.Inst->clearError();
  bool Ok = H.callByName("proc_exit", {H.i32(42)}, Results);
  EXPECT_TRUE(Ok);
  EXPECT_FALSE(H.Inst->hasError());
  EXPECT_EQ(H.Inst->getExitCode(), 42);
}

TEST_P(WASITest, PollOneoffRegressionAndOOBPointers) {
  RunMode Mode = GetParam();
  WasiHarness H;
  ASSERT_TRUE(H.init(Mode)) << modeName(Mode);

  uint32_t Err = 999;
  // nsubscriptions == 0 -> __WASI_EINVAL.
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(0), H.i32(128), H.i32(0), H.i32(256)}, Err));
  EXPECT_EQ(Err, kWasiEInval);

  // Valid single 0-ns relative clock subscription succeeds.
  std::memset(H.mem(), 0, 256);
  H.writeMem<uint64_t>(0, 0x12345678ULL); // userdata
  H.writeMem<uint8_t>(8, 0);              // __WASI_EVENTTYPE_CLOCK
  H.writeMem<uint32_t>(16, kWasiClockMonotonic);
  H.writeMem<uint64_t>(24, 0ULL); // timeout = 0 ns
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(0), H.i32(128), H.i32(1), H.i32(256)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(256), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(128), 0x12345678ULL);

  // Huge nsubscriptions causing 32-bit multiplication overflow -> __WASI_EFAULT
  // with no crash or ASan error.
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(0), H.i32(128), H.i32(0x10000000U), H.i32(256)},
                        Err));
  EXPECT_EQ(Err, kWasiEFault);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(0), H.i32(128), H.i32(0x08000000U), H.i32(256)},
                        Err));
  EXPECT_EQ(Err, kWasiEFault);

  // nsubscriptions * sizeof(sub/event) fits in uint32 but exceeds linear memory
  // -> must trap with OutOfBoundsMemory (via VALIDATE_APP_ADDR) and never read
  // out of bounds.
  auto ExpectOOB = [&](const std::string &Fn,
                       const std::vector<TypedValue> &Args) {
    H.Inst->clearError();
    std::vector<TypedValue> Results;
    bool Ok = H.callByName(Fn, Args, Results);
    EXPECT_FALSE(Ok) << Fn << " mode=" << modeName(Mode);
    EXPECT_EQ(H.Inst->getError().getCode(),
              zen::common::getError(ErrorCode::OutOfBoundsMemory).getCode())
        << Fn << " mode=" << modeName(Mode);
  };

  ExpectOOB("poll_oneoff", {H.i32(0), H.i32(128), H.i32(2000), H.i32(256)});
  ExpectOOB("poll_oneoff",
            {H.i32(kMemPageSize - kWasiSubSize),
             H.i32(kMemPageSize - kWasiEventSize), H.i32(2), H.i32(256)});
  ExpectOOB("args_sizes_get", {H.i32(kMemPageSize - 2), H.i32(0)});
  ExpectOOB("environ_sizes_get", {H.i32(0), H.i32(kMemPageSize - 1)});
  ExpectOOB("clock_res_get", {H.i32(0), H.i32(kMemPageSize - 4)});
  ExpectOOB("clock_time_get", {H.i32(0), H.i64(0), H.i32(kMemPageSize - 4)});
  ExpectOOB("random_get", {H.i32(kMemPageSize - 8), H.i32(16)});
  ExpectOOB("fd_prestat_get", {H.i32(3), H.i32(kMemPageSize - 2)});
  ExpectOOB("fd_prestat_dir_name",
            {H.i32(3), H.i32(kMemPageSize - 2), H.i32(8)});
  ExpectOOB("fd_write",
            {H.i32(1), H.i32(kMemPageSize - 4), H.i32(1), H.i32(0)});
  ExpectOOB("fd_read", {H.i32(0), H.i32(0), H.i32(1), H.i32(kMemPageSize - 1)});
  ExpectOOB("fd_filestat_get", {H.i32(1), H.i32(kMemPageSize - 32)});
  ExpectOOB("fd_readdir",
            {H.i32(3), H.i32(kMemPageSize - 4), H.i32(16), H.i64(0), H.i32(0)});
  ExpectOOB("path_open", {H.i32(3), H.i32(0), H.i32(kMemPageSize - 2), H.i32(8),
                          H.i32(0), H.i64(0), H.i64(0), H.i32(0), H.i32(0)});
  ExpectOOB("sock_accept", {H.i32(1), H.i32(0), H.i32(kMemPageSize - 2)});

  // Valid iovec entry pointing past end of linear memory must trap cleanly.
  H.writeMem<uint32_t>(300, kMemPageSize - 4);
  H.writeMem<uint32_t>(304, 16);
  ExpectOOB("fd_write", {H.i32(1), H.i32(300), H.i32(1), H.i32(320)});
  ExpectOOB("fd_read", {H.i32(0), H.i32(300), H.i32(1), H.i32(320)});
  ExpectOOB("fd_pread", {H.i32(0), H.i32(300), H.i32(1), H.i64(0), H.i32(320)});
  ExpectOOB("fd_pwrite",
            {H.i32(1), H.i32(300), H.i32(1), H.i64(0), H.i32(320)});
  ExpectOOB("sock_recv",
            {H.i32(1), H.i32(300), H.i32(1), H.i32(0), H.i32(320), H.i32(324)});
  ExpectOOB("sock_send",
            {H.i32(1), H.i32(300), H.i32(1), H.i32(0), H.i32(320)});

  // Module without linear memory returns __WASI_EFAULT cleanly.
  WasiHarness NoMem;
  ASSERT_TRUE(NoMem.init(Mode, {}, {}, {}, false, 0, 0, /*WithMemory=*/false));
  ASSERT_TRUE(NoMem.callU32("random_get", {H.i32(0), H.i32(4)}, Err));
  EXPECT_EQ(Err, kWasiEFault);
  ASSERT_TRUE(
      NoMem.callU32("sock_accept", {H.i32(1), H.i32(0), H.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiEFault);
}

TEST_P(WASITest, PathTraversalRejected) {
  RunMode Mode = GetParam();
  ScopedTempDir Root("sandbox_root");
  ScopedTempDir Outside("sandbox_outside");
  auto SecretPath = Outside.Path / "secret.txt";
  {
    std::ofstream OS(SecretPath);
    OS << "top-secret";
  }

  WasiHarness H;
  ASSERT_TRUE(H.init(Mode, {}, {}, {Root.Path.string() + "::/jail"}))
      << modeName(Mode);

  for (const std::string &Attempt :
       {std::string("../") + Outside.Path.filename().string() + "/secret.txt",
        SecretPath.string(), std::string("../../etc/passwd")}) {
    H.writeStr(100, Attempt);
    uint32_t Err = 0;
    ASSERT_TRUE(
        H.callU32("path_open",
                  {H.i32(3), H.i32(0), H.i32(100),
                   H.i32(static_cast<uint32_t>(Attempt.size())), H.i32(0),
                   H.i64(kWasiRightFdRead), H.i64(0), H.i32(0), H.i32(256)},
                  Err));
    EXPECT_EQ(Err, kWasiENotCapable) << Attempt;
    EXPECT_EQ(H.readMem<uint32_t>(256), UINT32_MAX);
  }
}

TEST_P(WASITest, DeterministicClockAndRandomBitExact) {
  RunMode Mode = GetParam();
  constexpr uint64_t kBaseTime = 1700000000000000000ULL;
  constexpr uint64_t kSeed = 0x5A454E5741534931ULL;

  WasiHarness H1, H2;
  ASSERT_TRUE(H1.init(Mode, {}, {}, {}, true, kBaseTime, kSeed));
  ASSERT_TRUE(H2.init(Mode, {}, {}, {}, true, kBaseTime, kSeed));

  for (uint32_t ClockId : {kWasiClockRealtime, kWasiClockMonotonic,
                           kWasiClockProcessCpu, kWasiClockThreadCpu}) {
    uint32_t Err1 = 999, Err2 = 999;
    ASSERT_TRUE(
        H1.callU32("clock_res_get", {H1.i32(ClockId), H1.i32(0)}, Err1));
    ASSERT_TRUE(
        H2.callU32("clock_res_get", {H2.i32(ClockId), H2.i32(0)}, Err2));
    EXPECT_EQ(Err1, kWasiESuccess);
    EXPECT_EQ(Err2, kWasiESuccess);
    EXPECT_EQ(H1.readMem<uint64_t>(0), 1000ULL);
    EXPECT_EQ(H2.readMem<uint64_t>(0), 1000ULL);
  }

  // Invalid clock ID returns __WASI_EINVAL in deterministic mode.
  uint32_t Err = 999;
  ASSERT_TRUE(H1.callU32("clock_res_get", {H1.i32(99), H1.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiEInval);
  ASSERT_TRUE(
      H1.callU32("clock_time_get", {H1.i32(99), H1.i64(0), H1.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiEInval);

  for (uint64_t Tick = 0; Tick < 5; ++Tick) {
    uint32_t Err1 = 999, Err2 = 999;
    ASSERT_TRUE(H1.callU32("clock_time_get",
                           {H1.i32(kWasiClockRealtime), H1.i64(1), H1.i32(8)},
                           Err1));
    ASSERT_TRUE(H2.callU32("clock_time_get",
                           {H2.i32(kWasiClockRealtime), H2.i64(1), H2.i32(8)},
                           Err2));
    EXPECT_EQ(Err1, kWasiESuccess);
    EXPECT_EQ(Err2, kWasiESuccess);
    EXPECT_EQ(H1.readMem<uint64_t>(8), kBaseTime + Tick * 1000ULL);
    EXPECT_EQ(H2.readMem<uint64_t>(8), kBaseTime + Tick * 1000ULL);
  }

  // Test random_get across odd and aligned lengths for bit-exact equality.
  std::vector<uint8_t> R1(37), R2(37);
  uint32_t Err1 = 999, Err2 = 999;
  ASSERT_TRUE(H1.callU32("random_get", {H1.i32(64), H1.i32(13)}, Err1));
  ASSERT_TRUE(H2.callU32("random_get", {H2.i32(64), H2.i32(13)}, Err2));
  EXPECT_EQ(Err1, kWasiESuccess);
  EXPECT_EQ(Err2, kWasiESuccess);
  ASSERT_TRUE(H1.callU32("random_get", {H1.i32(77), H1.i32(24)}, Err1));
  ASSERT_TRUE(H2.callU32("random_get", {H2.i32(77), H2.i32(24)}, Err2));
  EXPECT_EQ(Err1, kWasiESuccess);
  EXPECT_EQ(Err2, kWasiESuccess);
  std::memcpy(R1.data(), H1.mem() + 64, 37);
  std::memcpy(R2.data(), H2.mem() + 64, 37);
  EXPECT_EQ(R1, R2);

  // Confirm a different seed yields different bytes.
  WasiHarness H3;
  ASSERT_TRUE(H3.init(Mode, {}, {}, {}, true, kBaseTime, kSeed + 1));
  ASSERT_TRUE(H3.callU32("random_get", {H3.i32(64), H3.i32(37)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  std::vector<uint8_t> R3(37);
  std::memcpy(R3.data(), H3.mem() + 64, 37);
  EXPECT_NE(R1, R3);

  // Zero-length random_get succeeds without advancing RNG state.
  WasiHarness H4;
  ASSERT_TRUE(H4.init(Mode, {}, {}, {}, true, kBaseTime, kSeed));
  ASSERT_TRUE(H4.callU32("random_get", {H4.i32(64), H4.i32(0)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_TRUE(H4.callU32("random_get", {H4.i32(64), H4.i32(13)}, Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(std::memcmp(H4.mem() + 64, R1.data(), 13), 0);
}

namespace {

int countOpenFds() {
#if defined(__linux__)
  int Count = 0;
  std::error_code EC;
  for (const auto &Entry :
       std::filesystem::directory_iterator("/proc/self/fd", EC)) {
    (void)Entry;
    ++Count;
  }
  return EC ? -1 : Count;
#else
  return -1;
#endif
}

std::vector<uint8_t> buildManyArgsTrapModule() {
  constexpr uint32_t kNumArgs = 30;
  constexpr uint8_t kOpUnreachable = 0x00;
  constexpr uint8_t kOpI32Load = 0x28;
  constexpr uint8_t kOpI32Add = 0x6a;
  constexpr uint8_t kOpI32DivS = 0x6d;

  std::vector<uint8_t> Mod = {0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00};

  // Type section (1): (param i32 x 30) -> (result i32)
  std::vector<uint8_t> TypeSec;
  appendULEB(TypeSec, 1);
  TypeSec.push_back(0x60);
  appendULEB(TypeSec, kNumArgs);
  for (uint32_t I = 0; I < kNumArgs; ++I) {
    TypeSec.push_back(kI32);
  }
  appendULEB(TypeSec, 1);
  TypeSec.push_back(kI32);
  appendSection(Mod, 1, TypeSec);

  // Function section (3): 4 functions of type 0
  std::vector<uint8_t> FuncSec = {0x04, 0x00, 0x00, 0x00, 0x00};
  appendSection(Mod, 3, FuncSec);

  // Memory section (5): min 1 page
  std::vector<uint8_t> MemSec = {0x01, 0x00, 0x01};
  appendSection(Mod, 5, MemSec);

  // Export section (7)
  const std::vector<std::string> Names = {"sum30", "trap_unreachable30",
                                          "trap_div0_30", "trap_oob30"};
  std::vector<uint8_t> ExportSec;
  appendULEB(ExportSec, static_cast<uint32_t>(Names.size()));
  for (uint32_t I = 0; I < Names.size(); ++I) {
    appendStr(ExportSec, Names[I]);
    ExportSec.push_back(0x00);
    appendULEB(ExportSec, I);
  }
  appendSection(Mod, 7, ExportSec);

  // Code section (10)
  std::vector<uint8_t> CodeSec;
  appendULEB(CodeSec, 4);

  auto AppendBody = [&](const std::vector<uint8_t> &Body) {
    appendULEB(CodeSec, static_cast<uint32_t>(Body.size()));
    CodeSec.insert(CodeSec.end(), Body.begin(), Body.end());
  };

  // func 0: sum30
  {
    std::vector<uint8_t> Body = {0x00, kOpLocalGet, 0};
    for (uint32_t I = 1; I < kNumArgs; ++I) {
      Body.push_back(kOpLocalGet);
      appendULEB(Body, I);
      Body.push_back(kOpI32Add);
    }
    Body.push_back(kOpEnd);
    AppendBody(Body);
  }
  // func 1: trap_unreachable30
  AppendBody({0x00, kOpUnreachable, kOpEnd});
  // func 2: trap_div0_30 (local 0 / local 29)
  AppendBody({0x00, kOpLocalGet, 0, kOpLocalGet, 29, kOpI32DivS, kOpEnd});
  // func 3: trap_oob30 (i32.load from local 29)
  AppendBody({0x00, kOpLocalGet, 29, kOpI32Load, 0x02, 0x00, kOpEnd});

  appendSection(Mod, 10, CodeSec);
  return Mod;
}

} // namespace

TEST_P(WASITest, SiblingEscapeAndHostGuestLinksAndLeakRegression) {
  RunMode Mode = GetParam();
  ScopedTempDir Parent("link_parent");
  const auto Sandbox = Parent.Path / "sandbox";
  const auto Sibling = Parent.Path / "sandbox_sibling";
  std::filesystem::create_directories(Sandbox / "sub");
  std::filesystem::create_directories(Sibling);

  {
    std::ofstream OS(Sandbox / "inside.txt");
    OS << "inside-data";
  }
  {
    std::ofstream OS(Sibling / "secret.txt");
    OS << "sibling-secret";
  }
  std::filesystem::create_symlink(Sibling / "secret.txt", Sandbox / "evil_sib");
  std::filesystem::create_symlink(Sibling, Sandbox / "evil_dir");
  std::filesystem::create_symlink("/etc/passwd", Sandbox / "evil_etc");
  std::filesystem::create_symlink(Sibling / "nonexistent",
                                  Sandbox / "evil_dangling");

  auto CheckHarness = [&](const std::string &DirSpec, const std::string &Tag) {
    WasiHarness H;
    ASSERT_TRUE(H.init(Mode, {}, {}, {DirSpec}))
        << Tag << " " << modeName(Mode);

    auto CallPathOpen = [&](const std::string &Path, uint32_t Flags,
                            uint32_t &Err) {
      H.writeStr(100, Path);
      ASSERT_TRUE(
          H.callU32("path_open",
                    {H.i32(3), H.i32(Flags), H.i32(100),
                     H.i32(static_cast<uint32_t>(Path.size())), H.i32(0),
                     H.i64(kWasiRightFdRead), H.i64(0), H.i32(0), H.i32(512)},
                    Err));
    };
    auto CallPathLink = [&](uint32_t OldFlags, const std::string &OldPath,
                            const std::string &NewPath, uint32_t &Err) {
      H.writeStr(100, OldPath);
      H.writeStr(600, NewPath);
      ASSERT_TRUE(
          H.callU32("path_link",
                    {H.i32(3), H.i32(OldFlags), H.i32(100),
                     H.i32(static_cast<uint32_t>(OldPath.size())), H.i32(3),
                     H.i32(600), H.i32(static_cast<uint32_t>(NewPath.size()))},
                    Err));
    };
    auto CallPathSymlink = [&](const std::string &Target,
                               const std::string &LinkPath, uint32_t &Err) {
      H.writeStr(100, Target);
      H.writeStr(600, LinkPath);
      ASSERT_TRUE(H.callU32(
          "path_symlink",
          {H.i32(100), H.i32(static_cast<uint32_t>(Target.size())), H.i32(3),
           H.i32(600), H.i32(static_cast<uint32_t>(LinkPath.size()))},
          Err));
    };

    uint32_t Err = 999;

    // Sibling-directory escapes rejected by path_open.
    for (const std::string &Attempt :
         {std::string("../sandbox_sibling/secret.txt"),
          (Sibling / "secret.txt").string(), std::string("evil_sib")}) {
      CallPathOpen(Attempt, /*LOOKUP_SYMLINK_FOLLOW=*/1, Err);
      EXPECT_EQ(Err, kWasiENotCapable) << Tag << " " << Attempt;
    }

    // In-sandbox hardlink succeeds (verifies host::guest uses host_dir).
    std::string HardName = "hardlink_" + Tag + ".txt";
    CallPathLink(0, "inside.txt", HardName, Err);
    EXPECT_EQ(Err, kWasiESuccess) << Tag;
    EXPECT_TRUE(std::filesystem::exists(Sandbox / HardName)) << Tag;

    // Out-of-sandbox path_link attempts rejected.
    CallPathLink(0, "../sandbox_sibling/secret.txt", "bad_link1", Err);
    EXPECT_EQ(Err, kWasiENotCapable) << Tag;
    CallPathLink(0, "inside.txt", "../sandbox_sibling/pwn.txt", Err);
    EXPECT_EQ(Err, kWasiENotCapable) << Tag;
    CallPathLink(0, "evil_sib", "bad_link_sib", Err);
    EXPECT_EQ(Err, kWasiEBadf) << Tag;
    {
      std::error_code EC;
      EXPECT_EQ(
          std::filesystem::symlink_status(Sandbox / "bad_link_sib", EC).type(),
          std::filesystem::file_type::not_found);
    }
    CallPathLink(0, "evil_etc", "bad_link_etc", Err);
    EXPECT_EQ(Err, kWasiEBadf) << Tag;
    CallPathLink(0, "evil_dangling", "bad_link_dangling", Err);
    EXPECT_EQ(Err, kWasiEBadf) << Tag;
    CallPathLink(1, "evil_sib", "bad_link_follow", Err);
    EXPECT_EQ(Err, kWasiENotCapable) << Tag;

    // Legitimate in-sandbox symlinks (existing, nonexistent, nested, safe ..,
    // and absolute inside host_dir) succeed.
    const std::vector<std::pair<std::string, std::string>> AllowedSymlinks = {
        {"inside.txt", "sym_rel_" + Tag},
        {"future.txt", "sym_future_" + Tag},
        {"newdir/nested.txt", "sym_nested_" + Tag},
        {"../inside.txt", "sub/sym_up_" + Tag},
        {(Sandbox / "inside.txt").string(), "sym_abs_in_" + Tag},
    };
    for (const auto &[Target, Link] : AllowedSymlinks) {
      CallPathSymlink(Target, Link, Err);
      EXPECT_EQ(Err, kWasiESuccess) << Tag << " " << Target << " -> " << Link;
      std::error_code EC;
      EXPECT_TRUE(std::filesystem::is_symlink(
          std::filesystem::symlink_status(Sandbox / Link, EC)))
          << Tag << " " << Link;
    }

    // Verify path_readlink reads back the relative symlink target.
    const std::string RelLink = "sym_rel_" + Tag;
    H.writeStr(100, RelLink);
    ASSERT_TRUE(H.callU32("path_readlink",
                          {H.i32(3), H.i32(100),
                           H.i32(static_cast<uint32_t>(RelLink.size())),
                           H.i32(1200), H.i32(128), H.i32(1400)},
                          Err));
    EXPECT_EQ(Err, kWasiESuccess);
    uint32_t Used = H.readMem<uint32_t>(1400);
    EXPECT_EQ(H.readStr(1200, Used), "inside.txt");

    // Out-of-sandbox / sibling / escaping / nonexistent-escape / guest-path
    // symlinks are rejected and not created on disk.
    const std::vector<std::pair<std::string, std::string>> RejectedSymlinks = {
        {"../escape.txt", "sym_bad_rel_" + Tag},
        {"../sandbox_sibling/secret.txt", "sym_bad_sib_" + Tag},
        {"../../sandbox_sibling/secret.txt", "sub/sym_bad_sub_sib_" + Tag},
        {"newdir/../../escape.txt", "sym_bad_nonex_esc_" + Tag},
        {"/etc/passwd", "sym_bad_etc_" + Tag},
        {(Sibling / "secret.txt").string(), "sym_bad_sib_abs_" + Tag},
        {"/nonexistent_dtvm_outside/pwn", "sym_bad_abs_nonex_" + Tag},
        {"/jail/inside.txt", "sym_bad_guest_abs_" + Tag},
        {"evil_dir/secret.txt", "sym_bad_via_dir_" + Tag},
        {"evil_dangling/future.txt", "sym_bad_via_dangling_" + Tag},
        {(Sandbox / "../sandbox/inside.txt").string(), "sym_bad_bounce_" + Tag},
        {(Sandbox / "../sandbox_sibling/secret.txt").string(),
         "sym_bad_abs_bounce_" + Tag},
        {"future_dir/../evil_etc", "sym_bad_pop_sym_" + Tag},
    };
    for (const auto &[Target, Link] : RejectedSymlinks) {
      CallPathSymlink(Target, Link, Err);
      EXPECT_EQ(Err, kWasiEBadf) << Tag << " " << Target << " -> " << Link;
      std::error_code EC;
      auto Status = std::filesystem::symlink_status(Sandbox / Link, EC);
      EXPECT_EQ(Status.type(), std::filesystem::file_type::not_found)
          << Tag << " " << Link;
    }

    // path_put leak regression: repeated failing path_symlink and path_link
    // targeting a subdirectory must not leak kernel FDs or heap fd_objects.
    int FdsBefore = countOpenFds();
    for (int I = 0; I < 64; ++I) {
      CallPathSymlink("../../sandbox_sibling/secret.txt", "sub/leak_sym", Err);
      EXPECT_EQ(Err, kWasiEBadf);
      CallPathLink(0, "evil_sib", "sub/leak_link", Err);
      EXPECT_EQ(Err, kWasiEBadf);
      CallPathLink(0, "evil_etc", "sub/leak_link2", Err);
      EXPECT_EQ(Err, kWasiEBadf);
    }
    int FdsAfter = countOpenFds();
    if (FdsBefore >= 0 && FdsAfter >= 0) {
      EXPECT_EQ(FdsAfter, FdsBefore) << Tag;
    }
  };

  CheckHarness(Sandbox.string() + "::/jail", "mapped");
  CheckHarness(Sandbox.string(), "plain");
}

TEST_P(WASITest, ManyArgsTrapNoMemPoolLeak) {
  RunMode Mode = GetParam();
  RuntimeConfig Cfg;
  Cfg.Mode = Mode;
  Cfg.DisableWASI = true;
  auto RT = Runtime::newRuntime(Cfg);
  ASSERT_NE(RT, nullptr);

  auto Bytes = buildManyArgsTrapModule();
  auto ModRet = RT->loadModule("many_args_trap", Bytes.data(), Bytes.size());
  ASSERT_TRUE(ModRet) << modeName(Mode);
  Module *Mod = *ModRet;
  Isolation *Iso = RT->createManagedIsolation();
  ASSERT_NE(Iso, nullptr);
  auto InstRet = Iso->createInstance(*Mod);
  ASSERT_TRUE(InstRet) << modeName(Mode);
  Instance *Inst = *InstRet;

  std::vector<TypedValue> Args;
  Args.reserve(30);
  int32_t ExpectedSum = 0;
  for (int32_t I = 1; I <= 30; ++I) {
    Args.push_back(WasiHarness::i32(static_cast<uint32_t>(I)));
    ExpectedSum += I;
  }

  auto CallFn = [&](const std::string &Name,
                    const std::vector<TypedValue> &FnArgs,
                    std::vector<TypedValue> &Results) {
    uint32_t FuncIdx = 0;
    EXPECT_TRUE(Mod->getExportFunc(Name, FuncIdx)) << Name;
    Inst->clearError();
    return RT->callWasmFunction(*Inst, FuncIdx, FnArgs, Results);
  };

  std::vector<TypedValue> Results;
  ASSERT_TRUE(CallFn("sum30", Args, Results)) << modeName(Mode);
  ASSERT_EQ(Results.size(), 1u);
  EXPECT_EQ(Results[0].Value.I32, ExpectedSum) << modeName(Mode);

#ifndef NDEBUG
  size_t AllocsBefore = RT->getMemAllocator()->getNumAllocs();
#endif

  std::vector<TypedValue> DivZeroArgs = Args;
  DivZeroArgs[29] = WasiHarness::i32(0);
  std::vector<TypedValue> OobArgs = Args;
  OobArgs[29] = WasiHarness::i32(kMemPageSize);

  for (int Iter = 0; Iter < 16; ++Iter) {
    Results.clear();
    EXPECT_FALSE(CallFn("trap_unreachable30", Args, Results))
        << modeName(Mode) << " iter=" << Iter;
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::getError(ErrorCode::Unreachable).getCode())
        << modeName(Mode);

    Results.clear();
    EXPECT_FALSE(CallFn("trap_div0_30", DivZeroArgs, Results))
        << modeName(Mode) << " iter=" << Iter;
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::getError(ErrorCode::IntegerDivByZero).getCode())
        << modeName(Mode);

    Results.clear();
    EXPECT_FALSE(CallFn("trap_oob30", OobArgs, Results))
        << modeName(Mode) << " iter=" << Iter;
    EXPECT_EQ(Inst->getError().getCode(),
              zen::common::getError(ErrorCode::OutOfBoundsMemory).getCode())
        << modeName(Mode);
  }

#ifndef NDEBUG
  EXPECT_EQ(RT->getMemAllocator()->getNumAllocs(), AllocsBefore)
      << modeName(Mode);
#endif
}

TEST_P(WASITest, DeterministicPollOneoff) {
  RunMode Mode = GetParam();
  constexpr uint64_t kBaseTime = 1700000000000000000ULL;
  constexpr uint64_t kSeed = 0x5A454E5741534931ULL;
  constexpr uint32_t kEventTypeClock = 0;
  constexpr uint32_t kEventTypeFdRead = 1;
  constexpr uint32_t kEventTypeFdWrite = 2;
  constexpr uint16_t kSubClockAbstime = 1;

  auto WriteClockSub = [](WasiHarness &H, uint32_t Off, uint64_t Userdata,
                          uint32_t ClockId, uint64_t Timeout, uint16_t Flags) {
    std::memset(H.mem() + Off, 0, kWasiSubSize);
    H.writeMem<uint64_t>(Off + 0, Userdata);
    H.writeMem<uint8_t>(Off + 8, static_cast<uint8_t>(kEventTypeClock));
    H.writeMem<uint32_t>(Off + 16, ClockId);
    H.writeMem<uint64_t>(Off + 24, Timeout);
    H.writeMem<uint64_t>(Off + 32, 0ULL);
    H.writeMem<uint16_t>(Off + 40, Flags);
  };
  auto WriteFdSub = [](WasiHarness &H, uint32_t Off, uint64_t Userdata,
                       uint8_t Type, uint32_t Fd) {
    std::memset(H.mem() + Off, 0, kWasiSubSize);
    H.writeMem<uint64_t>(Off + 0, Userdata);
    H.writeMem<uint8_t>(Off + 8, Type);
    H.writeMem<uint32_t>(Off + 16, Fd);
  };
  auto ReadClockNow = [](WasiHarness &H, uint32_t Ptr, uint64_t &NowOut) {
    uint32_t Err = 999;
    ASSERT_TRUE(H.callU32("clock_time_get",
                          {H.i32(kWasiClockMonotonic), H.i64(0), H.i32(Ptr)},
                          Err));
    ASSERT_EQ(Err, kWasiESuccess);
    NowOut = H.readMem<uint64_t>(Ptr);
  };

  WasiHarness H;
  ASSERT_TRUE(H.init(Mode, {}, {}, {}, true, kBaseTime, kSeed))
      << modeName(Mode);

  uint32_t Err = 999;
  constexpr uint32_t kIn = 0;
  constexpr uint32_t kOut = 512;
  constexpr uint32_t kNEvents = 1024;
  constexpr uint32_t kTime = 1040;

  // nsubscriptions == 0 -> __WASI_EINVAL without advancing clock.
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(0), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiEInval);

  // Unknown subscription tag -> __WASI_EINVAL without advancing clock.
  std::memset(H.mem() + kIn, 0, kWasiSubSize);
  H.writeMem<uint8_t>(kIn + 8, 3);
  H.writeMem<uint32_t>(kNEvents, 0xdeadbeefU);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiEInval);
  EXPECT_EQ(H.readMem<uint32_t>(kNEvents), 0xdeadbeefU);

  // OOB pointers trap with OutOfBoundsMemory; overflow nsubscriptions returns
  // __WASI_EFAULT.
  ASSERT_TRUE(H.callU32(
      "poll_oneoff",
      {H.i32(kIn), H.i32(kOut), H.i32(0x10000000U), H.i32(kNEvents)}, Err));
  EXPECT_EQ(Err, kWasiEFault);
  {
    H.Inst->clearError();
    std::vector<TypedValue> Results;
    EXPECT_FALSE(H.callByName(
        "poll_oneoff",
        {H.i32(kMemPageSize - 16), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
        Results));
    EXPECT_EQ(H.Inst->getError().getCode(),
              zen::common::getError(ErrorCode::OutOfBoundsMemory).getCode());
  }

  // Relative 60-second clock sleep advances virtual clock instantaneously and
  // zeroes all event union/padding bytes.
  WriteClockSub(H, kIn, 0x1111ULL, kWasiClockMonotonic, 60000000000ULL, 0);
  std::memset(H.mem() + kOut, 0xaa, kWasiEventSize);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0), 0x1111ULL);
  EXPECT_EQ(H.readMem<uint16_t>(kOut + 8),
            static_cast<uint16_t>(kWasiESuccess));
  EXPECT_EQ(H.readMem<uint8_t>(kOut + 10),
            static_cast<uint8_t>(kEventTypeClock));
  for (uint32_t B = 11; B < kWasiEventSize; ++B) {
    EXPECT_EQ(H.readMem<uint8_t>(kOut + B), 0u) << "padding byte " << B;
  }
  uint64_t Now = 0;
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, kBaseTime + 60000000000ULL);
  // clock_time_get above advanced tick by 1 us -> current time is Now + 1000.

  // Unaligned relative timeout (1234 ns) rounds up to 2 ticks (2000 ns).
  WriteClockSub(H, kIn, 0x2222ULL, kWasiClockRealtime, 1234ULL, 0);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, kBaseTime + 60000000000ULL + 3000ULL);

  // Past absolute deadline fires immediately without advancing virtual clock.
  // Current virtual time is kBaseTime + 60000000000 + 4000.
  WriteClockSub(H, kIn, 0x3333ULL, kWasiClockMonotonic, kBaseTime + 1000ULL,
                kSubClockAbstime);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0), 0x3333ULL);
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, kBaseTime + 60000000000ULL + 4000ULL);

  // Multiple clock subscriptions select the earliest deadline and preserve
  // input order for ties. Current virtual time is kBaseTime + 60000000000 +
  // 5000.
  const uint64_t BaseBeforeMulti = kBaseTime + 60000000000ULL + 5000ULL;
  WriteClockSub(H, kIn + 0 * kWasiSubSize, 100ULL, kWasiClockMonotonic, 9000ULL,
                0);
  WriteClockSub(H, kIn + 1 * kWasiSubSize, 200ULL, kWasiClockRealtime, 2000ULL,
                0);
  WriteClockSub(H, kIn + 2 * kWasiSubSize, 300ULL, kWasiClockMonotonic,
                BaseBeforeMulti + 2000ULL, kSubClockAbstime);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(3), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_EQ(H.readMem<uint32_t>(kNEvents), 2u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0 * kWasiEventSize), 200ULL);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 1 * kWasiEventSize), 300ULL);
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, BaseBeforeMulti + 2000ULL);

  // Invalid clock ID emits __WASI_EINVAL event immediately without advancing
  // virtual time, even when paired with a long valid clock subscription.
  const uint64_t BaseBeforeInvalid = BaseBeforeMulti + 3000ULL;
  WriteClockSub(H, kIn + 0 * kWasiSubSize, 400ULL, kWasiClockMonotonic,
                60000000000ULL, 0);
  WriteClockSub(H, kIn + 1 * kWasiSubSize, 500ULL, 99u, 0ULL, 0);
  std::memset(H.mem() + kOut, 0xbb, kWasiEventSize);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(2), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0), 500ULL);
  EXPECT_EQ(H.readMem<uint16_t>(kOut + 8), static_cast<uint16_t>(kWasiEInval));
  EXPECT_EQ(H.readMem<uint8_t>(kOut + 10),
            static_cast<uint8_t>(kEventTypeClock));
  for (uint32_t B = 11; B < kWasiEventSize; ++B) {
    EXPECT_EQ(H.readMem<uint8_t>(kOut + B), 0u) << "invalid padding " << B;
  }
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, BaseBeforeInvalid);

  // Mixed FD + clock: invalid fd returns EBADF immediately without advancing
  // virtual time or blocking.
  const uint64_t BaseBeforeFd = BaseBeforeInvalid + 1000ULL;
  WriteFdSub(H, kIn + 0 * kWasiSubSize, 600ULL,
             static_cast<uint8_t>(kEventTypeFdRead), 99u);
  WriteClockSub(H, kIn + 1 * kWasiSubSize, 700ULL, kWasiClockMonotonic,
                60000000000ULL, 0);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(2), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0), 600ULL);
  EXPECT_EQ(H.readMem<uint16_t>(kOut + 8), static_cast<uint16_t>(kWasiEBadf));
  EXPECT_EQ(H.readMem<uint8_t>(kOut + 10),
            static_cast<uint8_t>(kEventTypeFdRead));
  ReadClockNow(H, kTime, Now);
  EXPECT_EQ(Now, BaseBeforeFd);

  // FD-only invalid fd returns EBADF immediately; valid stdout FD_WRITE returns
  // ready event without blocking.
  WriteFdSub(H, kIn, 800ULL, static_cast<uint8_t>(kEventTypeFdWrite), 1u);
  ASSERT_TRUE(H.callU32("poll_oneoff",
                        {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                        Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_EQ(H.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(H.readMem<uint64_t>(kOut + 0), 800ULL);
  EXPECT_EQ(H.readMem<uint8_t>(kOut + 10),
            static_cast<uint8_t>(kEventTypeFdWrite));

  // Overlapping input and output ranges snapshot inputs cleanly.
  WriteClockSub(H, 2048 + 0 * kWasiSubSize, 901ULL, kWasiClockMonotonic,
                1000ULL, 0);
  WriteClockSub(H, 2048 + 1 * kWasiSubSize, 902ULL, kWasiClockMonotonic,
                1000ULL, 0);
  ASSERT_TRUE(H.callU32(
      "poll_oneoff", {H.i32(2048), H.i32(2048 + 16), H.i32(2), H.i32(kNEvents)},
      Err));
  EXPECT_EQ(Err, kWasiESuccess);
  ASSERT_EQ(H.readMem<uint32_t>(kNEvents), 2u);
  EXPECT_EQ(H.readMem<uint64_t>(2048 + 16 + 0 * kWasiEventSize), 901ULL);
  EXPECT_EQ(H.readMem<uint64_t>(2048 + 16 + 1 * kWasiEventSize), 902ULL);

  // Overflow timeout saturation with non-1000-aligned base time does not wrap
  // uint64_t; subsequent clock_time_get saturates cleanly at UINT64_MAX.
  WasiHarness HSat;
  ASSERT_TRUE(HSat.init(Mode, {}, {}, {}, true, 123ULL, kSeed));
  WriteClockSub(HSat, kIn, 0xaaaaULL, kWasiClockMonotonic, UINT64_MAX, 0);
  ASSERT_TRUE(HSat.callU32("poll_oneoff",
                           {H.i32(kIn), H.i32(kOut), H.i32(1), H.i32(kNEvents)},
                           Err));
  EXPECT_EQ(Err, kWasiESuccess);
  EXPECT_EQ(HSat.readMem<uint32_t>(kNEvents), 1u);
  EXPECT_EQ(HSat.readMem<uint64_t>(kOut + 0), 0xaaaaULL);
  ReadClockNow(HSat, kTime, Now);
  EXPECT_EQ(Now, UINT64_MAX);
  ReadClockNow(HSat, kTime, Now);
  EXPECT_EQ(Now, UINT64_MAX);
}

INSTANTIATE_TEST_SUITE_P(AllEngines, WASITest,
                         ::testing::ValuesIn(supportedModes()),
                         [](const ::testing::TestParamInfo<RunMode> &Info) {
                           return modeName(Info.param);
                         });
