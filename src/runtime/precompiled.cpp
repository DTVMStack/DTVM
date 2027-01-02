// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "platform/map.h"
#include "runtime/code_cache.h"
#include "runtime/codeholder.h"
#include "runtime/runtime.h"
#include "runtime/symbol_wrapper.h"
#include "singlepass/singlepass.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <unistd.h>

namespace zen::runtime {
using namespace common;

namespace {
using Bytes = std::vector<uint8_t>;
constexpr size_t MaxArtifactSize = 512 * 1024 * 1024;
constexpr uint32_t Version = 1;
constexpr uint32_t Magic = 0x4d565444; // DTVM, little endian

void require(bool Valid, const char *Message) {
  if (!Valid) {
    throw getErrorWithExtraMessage(ErrorCode::InvalidRawData, Message);
  }
}

void append(Bytes &Out, uint32_t Value) {
  for (unsigned I = 0; I < 4; ++I) {
    Out.push_back(Value >> (I * 8));
  }
}

uint32_t readWord(const uint8_t *P) {
  uint32_t Value;
  std::memcpy(&Value, P, sizeof(Value));
  return Value;
}

constexpr uint32_t wasmFeatureBits(const WasmFeatures &F) {
  return F.SignExt | F.NonTrappingFloatToInt << 1 | F.BulkMemory << 2 |
         F.MutableGlobals << 3 | F.ExtendedConst << 4 | F.TypedSelect << 5 |
         F.MultiValue << 6 | F.Memory64 << 10 | F.GcI31 << 12 |
         F.GcStruct << 16;
}

static_assert(
    [] {
      auto Features = WasmFeatures::communityDefault();
      Features.Memory64 = false;
      const auto Without = wasmFeatureBits(Features);
      Features.Memory64 = true;
      return (Without ^ wasmFeatureBits(Features)) == (1u << 10);
    }(),
    "memory64 must have a distinct precompiled compatibility bit");

static_assert(
    [] {
      auto Features = WasmFeatures::communityDefault();
      Features.GcI31 = false;
      const auto Without = wasmFeatureBits(Features);
      Features.GcI31 = true;
      return (Without ^ wasmFeatureBits(Features)) == (1u << 12);
    }(),
    "GC i31 must have a distinct precompiled compatibility bit");

static_assert(
    [] {
      auto Features = WasmFeatures::communityDefault();
      Features.GcStruct = false;
      const auto Without = wasmFeatureBits(Features);
      Features.GcStruct = true;
      return (Without ^ wasmFeatureBits(Features)) == (1u << 16);
    }(),
    "GC structs must have a distinct precompiled compatibility bit");

Bytes compatibility(const Module &Mod, const RuntimeConfig &Config) {
  auto Key = ModuleCodeCache::buildConfigKey(Mod, Config);
  Bytes Out;
  append(Out, Key.TargetArch);
#ifdef ZEN_BUILD_TARGET_AARCH64
#ifdef ZEN_BUILD_PLATFORM_DARWIN
  append(Out, 2);
#else
  append(Out, 1);
#endif
  singlepass::NativeImage::appendCPUFeatures(Out);
#endif
  append(Out, Key.BuildFlags);
  append(Out, Key.HostCPUFeatureDigest);
  append(Out, Key.HostCPUFeatureDigest >> 32);
  append(Out, Key.GasFuncIdx);
  append(Out, Key.Mode);
  append(Out, Key.UseSoftLinearMemoryCheck);
  append(Out, Key.HasCheckedArithmeticImports);
  append(Out, wasmFeatureBits(Config.Features));
  append(Out, sizeof(Instance));
  append(Out, sizeof(Module));
  constexpr char ABI[] = ZEN_IMAGE_ABI;
  Out.insert(Out.end(), ABI, ABI + sizeof(ABI) - 1);
  return Out;
}

void checkConfig(const RuntimeConfig &Config) {
  require(Config.Format == InputFormat::WASM &&
              Config.Mode == RunMode::SinglepassMode,
          "precompiled modules require Wasm SinglePass");
  require(!Config.WasmFuel && !Config.WasmInterrupt,
          "precompiled modules do not support Wasm execution controls");
}

Bytes encode(Module &Mod, const RuntimeConfig &Config) {
  require(Mod.getNumInternalFunctions() != 0, "no functions to compile");
  auto Image = singlepass::JITCompiler::precompile(&Mod);
  Bytes Key = compatibility(Mod, Config);
  Bytes Out;
  append(Out, Magic);
  append(Out, Version);
  append(Out, Mod.getBinarySize());
  append(Out, Image.Code.size());
  append(Out, Image.Entries.size());
  append(Out, Image.Fixups.size());
  const size_t Total = Out.size() + Mod.getBinarySize() + Key.size() +
                       4 * (Image.Entries.size() + Image.Fixups.size()) +
                       Image.Code.size() + sizeof(CodeCacheDigest);
  require(Total <= MaxArtifactSize, "artifact too large");
  Out.reserve(Total);
  Out.insert(Out.end(), Mod.getWASMBytecode(),
             Mod.getWASMBytecode() + Mod.getBinarySize());
  Out.insert(Out.end(), Key.begin(), Key.end());
  for (auto Entry : Image.Entries) {
    append(Out, Entry);
  }
  for (auto Offset : Image.Fixups) {
    append(Out, Offset);
  }
  Out.insert(Out.end(), Image.Code.begin(), Image.Code.end());
  auto Digest = ModuleCodeCache::computeDigest256(Out.data(), Out.size());
  Out.insert(Out.end(), Digest.begin(), Digest.end());
  return Out;
}

Bytes readArtifact(const std::string &Path) {
  std::ifstream File(Path, std::ios::binary | std::ios::ate);
  const std::streamoff Size = File.tellg();
  if (Size < 0) {
    throw getError(ErrorCode::FileAccessFailed);
  }
  require(size_t(Size) >= 24 + sizeof(CodeCacheDigest) &&
              size_t(Size) <= MaxArtifactSize,
          "invalid artifact length");
  Bytes Data(Size);
  if (!File.seekg(0).read(reinterpret_cast<char *>(Data.data()), Size)) {
    throw getError(ErrorCode::FileAccessFailed);
  }
  const size_t Payload = Data.size() - sizeof(CodeCacheDigest);
  auto Digest = ModuleCodeCache::computeDigest256(Data.data(), Payload);
  require(std::equal(Digest.begin(), Digest.end(), Data.data() + Payload),
          "artifact checksum mismatch");
  Data.resize(Payload);
  require(readWord(Data.data()) == Magic &&
              readWord(Data.data() + 4) == Version,
          "unknown artifact format or version");
  return Data;
}

void install(Module &Mod, const Bytes &Data, const RuntimeConfig &Config) {
  const size_t CodeSize = readWord(Data.data() + 12);
  const size_t Count = readWord(Data.data() + 16);
  const size_t Fixups = readWord(Data.data() + 20);
  const auto Key = compatibility(Mod, Config);
  const size_t Start = 24 + Mod.getBinarySize();
  require(Count && Count == Mod.getNumInternalFunctions() && CodeSize &&
              CodeSize <= CodeMemPool::MaxCodeSize &&
              Start + Key.size() + 4 * (Count + Fixups) + CodeSize ==
                  Data.size(),
          "inconsistent artifact sections");
  require(std::equal(Key.begin(), Key.end(), Data.data() + Start),
          "incompatible target, build or Wasm configuration");
#ifdef ZEN_BUILD_TARGET_AARCH64
  require(CodeSize % 4 == 0, "unaligned ARM64 code size");
#endif
  const auto *Entries = Data.data() + Start + Key.size();
  const auto *Slots = Entries + 4 * Count;
  const auto *Code = Slots + 4 * Fixups;
  auto Artifact = std::make_shared<CachedJITArtifact>();
  Artifact->Mode = Config.Mode;
  Artifact->JITCodeSize = CodeSize;
  for (size_t I = 0; I < Count; ++I) {
    auto Offset = readWord(Entries + I * 4);
#ifdef ZEN_BUILD_TARGET_AARCH64
    require(Offset % 4 == 0, "unaligned ARM64 function offset");
#endif
    require(Offset < CodeSize &&
                (I ? Offset > Artifact->FuncEntryOffsets.back() : Offset == 0),
            "invalid function offset");
    Artifact->FuncEntryOffsets.push_back(Offset);
  }
  auto *Base =
      static_cast<uint8_t *>(Mod.getJITCodeMemPool().allocate(CodeSize));
  if (!Base) {
    throw getError(ErrorCode::MmapFailed);
  }
  std::memcpy(Base, Code, CodeSize);
  size_t Next = 0;
  for (size_t I = 0; I < Fixups; ++I) {
    const size_t Offset = readWord(Slots + I * 4);
    require(Offset >= Next && Offset + sizeof(uint64_t) <= CodeSize,
            "invalid relocation offset");
#ifdef ZEN_BUILD_TARGET_AARCH64
    require(Offset % 4 == 0, "unaligned ARM64 relocation offset");
#endif
    uint64_t Word;
    std::memcpy(&Word, Base + Offset, sizeof(Word));
    auto Address =
        singlepass::NativeImage::resolve(Mod, Word, uintptr_t(Base), CodeSize);
    require(Address != 0, "unresolved relocation");
    std::memcpy(Base + Offset, &Address, sizeof(Address));
    Next = Offset + sizeof(Address);
  }
#ifdef ZEN_BUILD_TARGET_AARCH64
  __builtin___clear_cache(reinterpret_cast<char *>(Base),
                          reinterpret_cast<char *>(Base + CodeSize));
#endif
  platform::mprotect(Base, CodeSize, PROT_READ | PROT_EXEC);
  Artifact->CodePool = Mod.getJITCodeMemPoolPtr();
  Artifact->RetainedCodeBytes = Artifact->CodePool->getMemPageEnd() - Base;
  Mod.applyCachedJITArtifact(std::move(Artifact));
}
} // namespace

Error Runtime::precompileModule(const std::string &Filename, Bytes &Artifact) {
  Artifact.clear();
  try {
    checkConfig(Config);
    require(!Filename.empty(), "missing Wasm file");
    auto Mod = Module::parseModule(
        *this, CodeHolder::newFileCodeHolder(*this, Filename), "");
    Artifact = encode(*Mod, Config);
    return getError(ErrorCode::NoError);
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    return Err;
  }
}

Error Runtime::savePrecompiledModule(const std::string &Filename,
                                     const Bytes &Artifact) {
  if (Filename.empty() || Artifact.empty() ||
      Artifact.size() > MaxArtifactSize) {
    return getError(ErrorCode::InvalidArgument);
  }
  std::string Temp = Filename + ".XXXXXX";
  int FD = mkstemp(Temp.data());
  if (FD == -1) {
    return getError(ErrorCode::FileAccessFailed);
  }
  FILE *File = fdopen(FD, "wb");
  if (File) {
    const size_t Written = fwrite(Artifact.data(), 1, Artifact.size(), File);
    if (fclose(File) == 0 && Written == Artifact.size() &&
        rename(Temp.c_str(), Filename.c_str()) == 0) {
      return getError(ErrorCode::NoError);
    }
  } else {
    close(FD);
  }
  unlink(Temp.c_str());
  return getError(ErrorCode::FileAccessFailed);
}

MayBe<Module *>
Runtime::loadPrecompiledModule(const std::string &Filename,
                               const std::string &ExpectedWasm) {
  try {
    checkConfig(Config);
    require(!Filename.empty(), "missing artifact file");
    auto Name = SymbolWrapper::newSymbol(*this, Filename);
    require(Name && !ModulePool.count(Name->get()),
            "module name already loaded");
    auto Data = readArtifact(Filename);
    const size_t WasmSize = readWord(Data.data() + 8);
    require(WasmSize && WasmSize <= Data.size() - 24, "invalid Wasm length");
    const auto *Wasm = Data.data() + 24;
    if (!ExpectedWasm.empty()) {
      auto Source = CodeHolder::newFileCodeHolder(*this, ExpectedWasm);
      require(Source->getSize() == WasmSize &&
                  !std::memcmp(Source->getData(), Wasm, WasmSize),
              "stale Wasm artifact");
    }
    auto Mod = Module::parseModule(
        *this, CodeHolder::newRawDataCodeHolder(*this, Wasm, WasmSize), "");
    install(*Mod, Data, Config);
    Mod->getMemoryAllocator();
    Mod->setName(Name->release());
    auto *Result = Mod.get();
    ModulePool.emplace(Result->getName(), std::move(Mod));
    return Result;
  } catch (const Error &Err) {
    Stats.clearAllTimers();
    return Err;
  }
}
} // namespace zen::runtime
