// Copyright (C) 2021-2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "runtime/code_cache.h"
#include "runtime/module.h"

#include <algorithm>
#include <cstring>

#if defined(ZEN_BUILD_TARGET_X86_64) && (defined(__x86_64__) || defined(_M_X64))
#include <cpuid.h>
#include <immintrin.h>
#endif

namespace zen::runtime {

namespace {

// RFC 7693 BLAKE2b-256 incremental hasher (unkeyed, 32-byte digest).
class Blake2b256 {
public:
  Blake2b256() { reset(); }

  void reset() {
    H = kIV;
    H[0] ^= 0x01010020ULL; // fanout=1, depth=1, digest_len=32
    T[0] = 0;
    T[1] = 0;
    BufLen = 0;
  }

  void update(const void *Data, size_t Len) {
    if (Len == 0) {
      return;
    }
    const auto *Src = static_cast<const uint8_t *>(Data);
    while (Len > 0) {
      if (BufLen == kBlockBytes) {
        addCounter(kBlockBytes);
        compress(Buf, false);
        BufLen = 0;
      }
      const size_t Take = std::min(Len, kBlockBytes - BufLen);
      std::memcpy(Buf + BufLen, Src, Take);
      BufLen += Take;
      Src += Take;
      Len -= Take;
    }
  }

  void updateU8(uint8_t Val) { update(&Val, sizeof(Val)); }

  void updateU32(uint32_t Val) {
    uint8_t Bytes[4] = {
        static_cast<uint8_t>(Val & 0xffu),
        static_cast<uint8_t>((Val >> 8) & 0xffu),
        static_cast<uint8_t>((Val >> 16) & 0xffu),
        static_cast<uint8_t>((Val >> 24) & 0xffu),
    };
    update(Bytes, sizeof(Bytes));
  }

  void updateU64(uint64_t Val) {
    uint8_t Bytes[8] = {
        static_cast<uint8_t>(Val & 0xffu),
        static_cast<uint8_t>((Val >> 8) & 0xffu),
        static_cast<uint8_t>((Val >> 16) & 0xffu),
        static_cast<uint8_t>((Val >> 24) & 0xffu),
        static_cast<uint8_t>((Val >> 32) & 0xffu),
        static_cast<uint8_t>((Val >> 40) & 0xffu),
        static_cast<uint8_t>((Val >> 48) & 0xffu),
        static_cast<uint8_t>((Val >> 56) & 0xffu),
    };
    update(Bytes, sizeof(Bytes));
  }

  CodeCacheDigest finalize() {
    addCounter(BufLen);
    if (BufLen < kBlockBytes) {
      std::memset(Buf + BufLen, 0, kBlockBytes - BufLen);
    }
    compress(Buf, true);

    CodeCacheDigest Out{};
    for (size_t I = 0; I < 4; ++I) {
      const uint64_t W = H[I];
      Out[I * 8 + 0] = static_cast<uint8_t>(W & 0xffu);
      Out[I * 8 + 1] = static_cast<uint8_t>((W >> 8) & 0xffu);
      Out[I * 8 + 2] = static_cast<uint8_t>((W >> 16) & 0xffu);
      Out[I * 8 + 3] = static_cast<uint8_t>((W >> 24) & 0xffu);
      Out[I * 8 + 4] = static_cast<uint8_t>((W >> 32) & 0xffu);
      Out[I * 8 + 5] = static_cast<uint8_t>((W >> 40) & 0xffu);
      Out[I * 8 + 6] = static_cast<uint8_t>((W >> 48) & 0xffu);
      Out[I * 8 + 7] = static_cast<uint8_t>((W >> 56) & 0xffu);
    }
    return Out;
  }

private:
  static constexpr size_t kBlockBytes = 128;

  static constexpr std::array<uint64_t, 8> kIV = {
      0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
      0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
      0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
  };

  static constexpr uint8_t kSigma[12][16] = {
      {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
      {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
      {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
      {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
      {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
      {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
      {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
      {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
      {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
      {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
      {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
      {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
  };

  static inline uint64_t rotr64(uint64_t X, unsigned N) {
    return (X >> N) | (X << (64 - N));
  }

  static inline uint64_t loadU64LE(const uint8_t *P) {
    return uint64_t(P[0]) | (uint64_t(P[1]) << 8) | (uint64_t(P[2]) << 16) |
           (uint64_t(P[3]) << 24) | (uint64_t(P[4]) << 32) |
           (uint64_t(P[5]) << 40) | (uint64_t(P[6]) << 48) |
           (uint64_t(P[7]) << 56);
  }

  void addCounter(uint64_t Inc) {
    T[0] += Inc;
    if (T[0] < Inc) {
      ++T[1];
    }
  }

  void compress(const uint8_t Block[kBlockBytes], bool IsLast) {
    uint64_t M[16];
    for (size_t I = 0; I < 16; ++I) {
      M[I] = loadU64LE(Block + I * 8);
    }

    uint64_t V[16];
    for (size_t I = 0; I < 8; ++I) {
      V[I] = H[I];
      V[I + 8] = kIV[I];
    }
    V[12] ^= T[0];
    V[13] ^= T[1];
    if (IsLast) {
      V[14] = ~V[14];
    }

    auto G = [&](size_t R, size_t I, size_t A, size_t B, size_t C, size_t D) {
      V[A] = V[A] + V[B] + M[kSigma[R][2 * I]];
      V[D] = rotr64(V[D] ^ V[A], 32);
      V[C] = V[C] + V[D];
      V[B] = rotr64(V[B] ^ V[C], 24);
      V[A] = V[A] + V[B] + M[kSigma[R][2 * I + 1]];
      V[D] = rotr64(V[D] ^ V[A], 16);
      V[C] = V[C] + V[D];
      V[B] = rotr64(V[B] ^ V[C], 63);
    };

    for (size_t R = 0; R < 12; ++R) {
      G(R, 0, 0, 4, 8, 12);
      G(R, 1, 1, 5, 9, 13);
      G(R, 2, 2, 6, 10, 14);
      G(R, 3, 3, 7, 11, 15);
      G(R, 4, 0, 5, 10, 15);
      G(R, 5, 1, 6, 11, 12);
      G(R, 6, 2, 7, 8, 13);
      G(R, 7, 3, 4, 9, 14);
    }

    for (size_t I = 0; I < 8; ++I) {
      H[I] ^= V[I] ^ V[I + 8];
    }
  }

  std::array<uint64_t, 8> H{};
  uint64_t T[2] = {0, 0};
  uint8_t Buf[kBlockBytes]{};
  size_t BufLen = 0;
};

uint32_t getCompileBuildFlags() {
  uint32_t Flags = 0;
#ifdef ZEN_ENABLE_DWASM
  Flags |= 1u << 0;
#endif
#ifdef ZEN_ENABLE_CPU_EXCEPTION
  Flags |= 1u << 1;
#endif
#ifdef ZEN_ENABLE_STACK_CHECK_CPU
  Flags |= 1u << 2;
#endif
#ifdef ZEN_ENABLE_VIRTUAL_STACK
  Flags |= 1u << 3;
#endif
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
  Flags |= 1u << 4;
#endif
#ifdef ZEN_ENABLE_LINUX_PERF
  Flags |= 1u << 5;
#endif
#ifdef ZEN_ENABLE_DUMP_CALL_STACK
  Flags |= 1u << 6;
#endif
#ifdef ZEN_ENABLE_SGX
  Flags |= 1u << 7;
#endif
#ifdef ZEN_ENABLE_BUILTIN_WASI
  Flags |= 1u << 8;
#endif
#ifdef ZEN_ENABLE_WASM_SIMD
  Flags |= 1u << 9;
#endif
  return Flags;
}

uint32_t getTargetArchId() {
#ifdef ZEN_BUILD_TARGET_X86_64
  return 1;
#elif defined(ZEN_BUILD_TARGET_AARCH64)
  return 2;
#else
  return 0;
#endif
}

uint64_t computeHostCPUFeatureDigest() {
  Blake2b256 Hasher;
  static constexpr char Domain[] = "DTVM-HOST-CPU-V1";
  Hasher.update(Domain, sizeof(Domain) - 1);
  Hasher.updateU32(getTargetArchId());

#if defined(ZEN_BUILD_TARGET_X86_64) && (defined(__x86_64__) || defined(_M_X64))
  unsigned Eax = 0, Ebx = 0, Ecx = 0, Edx = 0;
  const unsigned MaxBasic = __get_cpuid_max(0, nullptr);
  if (MaxBasic >= 1 && __get_cpuid(1, &Eax, &Ebx, &Ecx, &Edx)) {
    Hasher.updateU32(Ecx);
    Hasher.updateU32(Edx);
  } else {
    Hasher.updateU32(0);
    Hasher.updateU32(0);
  }
  if (MaxBasic >= 7 && __get_cpuid_count(7, 0, &Eax, &Ebx, &Ecx, &Edx)) {
    Hasher.updateU32(Ebx);
    Hasher.updateU32(Ecx);
    Hasher.updateU32(Edx);
  } else {
    Hasher.updateU32(0);
    Hasher.updateU32(0);
    Hasher.updateU32(0);
  }
  const unsigned MaxExt = __get_cpuid_max(0x80000000u, nullptr);
  if (MaxExt >= 0x80000001u &&
      __get_cpuid(0x80000001u, &Eax, &Ebx, &Ecx, &Edx)) {
    Hasher.updateU32(Ecx);
    Hasher.updateU32(Edx);
  } else {
    Hasher.updateU32(0);
    Hasher.updateU32(0);
  }
#endif

  const CodeCacheDigest Digest = Hasher.finalize();
  uint64_t Out = 0;
  std::memcpy(&Out, Digest.data(), sizeof(Out));
  return Out;
}

uint64_t getHostCPUFeatureDigest() {
  static const uint64_t Cached = computeHostCPUFeatureDigest();
  return Cached;
}

constexpr uint32_t kBlake3IV[8] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

constexpr uint8_t kBlake3Sigma[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

inline uint32_t rotr32(uint32_t X, unsigned N) {
  return (X >> N) | (X << (32 - N));
}

void stripedHash512Scalar(const uint8_t *Data, size_t FullStripesBytes,
                          uint32_t Out[8][8]) {
  uint32_t H[8][8];
  for (int I = 0; I < 8; ++I) {
    for (int Lane = 0; Lane < 8; ++Lane) {
      H[I][Lane] = kBlake3IV[I];
    }
  }
  for (int Lane = 0; Lane < 8; ++Lane) {
    H[1][Lane] ^= static_cast<uint32_t>(Lane);
  }

  uint32_t T = 0;
  for (size_t Off = 0; Off < FullStripesBytes; Off += 512) {
    T += 64;
    uint32_t M[16][8];
    std::memcpy(M, Data + Off, 512);
    for (int Lane = 0; Lane < 8; ++Lane) {
      uint32_t V[16];
      for (int I = 0; I < 8; ++I) {
        V[I] = H[I][Lane];
        V[I + 8] = kBlake3IV[I];
      }
      V[12] ^= T;
      auto GS = [&](int A, int B, int C, int D, uint32_t M0, uint32_t M1) {
        V[A] = V[A] + V[B] + M0;
        V[D] = rotr32(V[D] ^ V[A], 16);
        V[C] = V[C] + V[D];
        V[B] = rotr32(V[B] ^ V[C], 12);
        V[A] = V[A] + V[B] + M1;
        V[D] = rotr32(V[D] ^ V[A], 8);
        V[C] = V[C] + V[D];
        V[B] = rotr32(V[B] ^ V[C], 7);
      };
      for (int R = 0; R < 7; ++R) {
        GS(0, 4, 8, 12, M[kBlake3Sigma[R][0]][Lane],
           M[kBlake3Sigma[R][1]][Lane]);
        GS(1, 5, 9, 13, M[kBlake3Sigma[R][2]][Lane],
           M[kBlake3Sigma[R][3]][Lane]);
        GS(2, 6, 10, 14, M[kBlake3Sigma[R][4]][Lane],
           M[kBlake3Sigma[R][5]][Lane]);
        GS(3, 7, 11, 15, M[kBlake3Sigma[R][6]][Lane],
           M[kBlake3Sigma[R][7]][Lane]);
        GS(0, 5, 10, 15, M[kBlake3Sigma[R][8]][Lane],
           M[kBlake3Sigma[R][9]][Lane]);
        GS(1, 6, 11, 12, M[kBlake3Sigma[R][10]][Lane],
           M[kBlake3Sigma[R][11]][Lane]);
        GS(2, 7, 8, 13, M[kBlake3Sigma[R][12]][Lane],
           M[kBlake3Sigma[R][13]][Lane]);
        GS(3, 4, 9, 14, M[kBlake3Sigma[R][14]][Lane],
           M[kBlake3Sigma[R][15]][Lane]);
      }
      for (int I = 0; I < 8; ++I) {
        H[I][Lane] ^= V[I] ^ V[I + 8];
      }
    }
  }
  std::memcpy(Out, H, sizeof(H));
}

#if defined(ZEN_BUILD_TARGET_X86_64) && (defined(__x86_64__) || defined(_M_X64))
__attribute__((target("avx2"))) void stripedHash512AVX2(const uint8_t *Data,
                                                        size_t FullStripesBytes,
                                                        uint32_t Out[8][8]) {
  __m256i H[8];
  for (int I = 0; I < 8; ++I) {
    H[I] = _mm256_set1_epi32(static_cast<int>(kBlake3IV[I]));
  }
  H[1] = _mm256_xor_si256(H[1], _mm256_set_epi32(7, 6, 5, 4, 3, 2, 1, 0));
  const __m256i R16 =
      _mm256_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13,
                      12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
  const __m256i R8 =
      _mm256_set_epi8(12, 15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3, 2, 1, 12,
                      15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3, 2, 1);
  uint32_t T = 0;
  for (size_t Off = 0; Off < FullStripesBytes; Off += 512) {
    T += 64;
    const __m256i *P = reinterpret_cast<const __m256i *>(Data + Off);
    __m256i M[16];
    for (int I = 0; I < 16; ++I) {
      M[I] = _mm256_loadu_si256(P + I);
    }
    __m256i V[16];
    for (int I = 0; I < 8; ++I) {
      V[I] = H[I];
      V[I + 8] = _mm256_set1_epi32(static_cast<int>(kBlake3IV[I]));
    }
    V[12] = _mm256_xor_si256(V[12], _mm256_set1_epi32(static_cast<int>(T)));

#define ZEN_B3_GS(A, B, C, D, M0, M1)                                          \
  V[A] = _mm256_add_epi32(V[A], _mm256_add_epi32(V[B], M0));                   \
  V[D] = _mm256_shuffle_epi8(_mm256_xor_si256(V[D], V[A]), R16);               \
  V[C] = _mm256_add_epi32(V[C], V[D]);                                         \
  V[B] = _mm256_xor_si256(V[B], V[C]);                                         \
  V[B] = _mm256_or_si256(_mm256_srli_epi32(V[B], 12),                          \
                         _mm256_slli_epi32(V[B], 20));                         \
  V[A] = _mm256_add_epi32(V[A], _mm256_add_epi32(V[B], M1));                   \
  V[D] = _mm256_shuffle_epi8(_mm256_xor_si256(V[D], V[A]), R8);                \
  V[C] = _mm256_add_epi32(V[C], V[D]);                                         \
  V[B] = _mm256_xor_si256(V[B], V[C]);                                         \
  V[B] = _mm256_or_si256(_mm256_srli_epi32(V[B], 7),                           \
                         _mm256_slli_epi32(V[B], 25));

    for (int R = 0; R < 7; ++R) {
      ZEN_B3_GS(0, 4, 8, 12, M[kBlake3Sigma[R][0]], M[kBlake3Sigma[R][1]]);
      ZEN_B3_GS(1, 5, 9, 13, M[kBlake3Sigma[R][2]], M[kBlake3Sigma[R][3]]);
      ZEN_B3_GS(2, 6, 10, 14, M[kBlake3Sigma[R][4]], M[kBlake3Sigma[R][5]]);
      ZEN_B3_GS(3, 7, 11, 15, M[kBlake3Sigma[R][6]], M[kBlake3Sigma[R][7]]);
      ZEN_B3_GS(0, 5, 10, 15, M[kBlake3Sigma[R][8]], M[kBlake3Sigma[R][9]]);
      ZEN_B3_GS(1, 6, 11, 12, M[kBlake3Sigma[R][10]], M[kBlake3Sigma[R][11]]);
      ZEN_B3_GS(2, 7, 8, 13, M[kBlake3Sigma[R][12]], M[kBlake3Sigma[R][13]]);
      ZEN_B3_GS(3, 4, 9, 14, M[kBlake3Sigma[R][14]], M[kBlake3Sigma[R][15]]);
    }
#undef ZEN_B3_GS

    for (int I = 0; I < 8; ++I) {
      H[I] = _mm256_xor_si256(H[I], _mm256_xor_si256(V[I], V[I + 8]));
    }
  }
  for (int I = 0; I < 8; ++I) {
    _mm256_storeu_si256(reinterpret_cast<__m256i *>(Out[I]), H[I]);
  }
}

bool hostHasAVX2() {
  static const bool HasAVX2 = __builtin_cpu_supports("avx2");
  return HasAVX2;
}
#endif

void hashBytecodeInto(Blake2b256 &Hasher, const uint8_t *Data, size_t Size) {
  if (Size == 0 || Data == nullptr) {
    return;
  }
  const size_t FullStripes = (Size / 512) * 512;
  if (FullStripes >= 512) {
    uint32_t LaneState[8][8];
#if defined(ZEN_BUILD_TARGET_X86_64) && (defined(__x86_64__) || defined(_M_X64))
    if (hostHasAVX2()) {
      stripedHash512AVX2(Data, FullStripes, LaneState);
    } else {
      stripedHash512Scalar(Data, FullStripes, LaneState);
    }
#else
    stripedHash512Scalar(Data, FullStripes, LaneState);
#endif
    Hasher.update(LaneState, sizeof(LaneState));
    const size_t Tail = Size - FullStripes;
    if (Tail > 0) {
      Hasher.update(Data + FullStripes, Tail);
    }
  } else {
    Hasher.update(Data, Size);
  }
}

} // namespace

bool CodeCacheConfigKey::operator==(const CodeCacheConfigKey &Other) const {
  return FormatVersion == Other.FormatVersion &&
         TargetArch == Other.TargetArch && BuildFlags == Other.BuildFlags &&
         Mode == Other.Mode &&
         UseSoftLinearMemoryCheck == Other.UseSoftLinearMemoryCheck &&
         DisableMultipassGreedyRA == Other.DisableMultipassGreedyRA &&
         DisableMultipassMultithread == Other.DisableMultipassMultithread &&
         EnableGreedyScalarAVX == Other.EnableGreedyScalarAVX &&
         DisableAutoGreedyScalarAVX == Other.DisableAutoGreedyScalarAVX &&
         HasCheckedArithmeticImports == Other.HasCheckedArithmeticImports &&
         Reserved == Other.Reserved && GasFuncIdx == Other.GasFuncIdx &&
         HostCPUFeatureDigest == Other.HostCPUFeatureDigest &&
         TableElemsSize == Other.TableElemsSize;
}

ModuleCodeCache::ModuleCodeCache(size_t MaxEntries, size_t MaxCodeBytes)
    : MaxEntries(MaxEntries), MaxCodeBytes(MaxCodeBytes) {}

ModuleCodeCache &ModuleCodeCache::global() {
  static ModuleCodeCache GlobalCache;
  return GlobalCache;
}

bool ModuleCodeCache::isEligible(const Module &Mod,
                                 const RuntimeConfig &Config) {
  // Cached artifacts do not distinguish instrumented code from unchecked code.
  if (!Config.EnableModuleCodeCache || Mod.hasJITExecutionControls()) {
    return false;
  }
#ifdef ZEN_ENABLE_SGX
  return false;
#endif
#ifdef ZEN_ENABLE_DEBUG_GREEDY_RA
  return false;
#endif
  if (Mod.getNumInternalFunctions() == 0 || Mod.getBinarySize() == 0 ||
      Mod.getWASMBytecode() == nullptr) {
    return false;
  }
  switch (Config.Mode) {
  case common::RunMode::SinglepassMode:
#ifdef ZEN_ENABLE_SINGLEPASS_JIT
    return true;
#else
    return false;
#endif
  case common::RunMode::MultipassMode:
#ifdef ZEN_ENABLE_MULTIPASS_JIT
    // Exclude lazy multipass (mutable stubs / background tiering state).
    return !Config.EnableMultipassLazy;
#else
    return false;
#endif
  default:
    return false;
  }
}

CodeCacheConfigKey
ModuleCodeCache::buildConfigKey(const Module &Mod,
                                const RuntimeConfig &Config) {
  CodeCacheConfigKey Key;
  Key.FormatVersion = 1;
  // The host table size shifts subsequent fields accessed by generated code.
  Key.TableElemsSize = Mod.getLayout().TableElemsSize;
  Key.TargetArch = getTargetArchId();
  Key.BuildFlags = getCompileBuildFlags();
  Key.Mode = static_cast<uint8_t>(Config.Mode);
  Key.UseSoftLinearMemoryCheck = Mod.checkUseSoftLinearMemoryCheck() ? 1 : 0;
#ifdef ZEN_ENABLE_MULTIPASS_JIT
  if (Config.Mode == common::RunMode::MultipassMode) {
    Key.DisableMultipassGreedyRA = Config.DisableMultipassGreedyRA ? 1 : 0;
    Key.DisableMultipassMultithread =
        Config.DisableMultipassMultithread ? 1 : 0;
    Key.EnableGreedyScalarAVX = Config.EnableGreedyScalarAVX ? 1 : 0;
    Key.DisableAutoGreedyScalarAVX = Config.DisableAutoGreedyScalarAVX ? 1 : 0;
  }
#endif
#ifdef ZEN_ENABLE_CHECKED_ARITHMETIC
  Key.HasCheckedArithmeticImports = Mod.hasCheckedArithmeticImports() ? 1 : 0;
#endif
  Key.GasFuncIdx = Mod.getGasFuncIdx();
  Key.HostCPUFeatureDigest = getHostCPUFeatureDigest();
  return Key;
}

CodeCacheDigest ModuleCodeCache::computeDigest256(const void *Data,
                                                  size_t Size) {
  Blake2b256 Hasher;
  if (Size > 0 && Data != nullptr) {
    Hasher.update(Data, Size);
  }
  return Hasher.finalize();
}

CodeCacheLookupKey
ModuleCodeCache::buildLookupKey(const Module &Mod,
                                const RuntimeConfig &Config) {
  CodeCacheLookupKey Key;
  Key.ConfigKey = buildConfigKey(Mod, Config);
  Key.Bytecode = Mod.getWASMBytecode();
  Key.BytecodeSize = Mod.getBinarySize();

  const uint32_t NumImports = Mod.getNumImportFunctions();
  Key.ImportFuncPtrs.reserve(NumImports);
  for (uint32_t I = 0; I < NumImports; ++I) {
    Key.ImportFuncPtrs.push_back(
        reinterpret_cast<uintptr_t>(Mod.getImportFunction(I).FuncPtr));
  }

  Blake2b256 Hasher;
  static constexpr char Domain[] = "DTVM-MOD-CACHE-V1";
  Hasher.update(Domain, sizeof(Domain) - 1);
  Hasher.updateU32(Key.ConfigKey.FormatVersion);
  Hasher.updateU32(Key.ConfigKey.TargetArch);
  Hasher.updateU32(Key.ConfigKey.BuildFlags);
  Hasher.updateU8(Key.ConfigKey.Mode);
  Hasher.updateU8(Key.ConfigKey.UseSoftLinearMemoryCheck);
  Hasher.updateU8(Key.ConfigKey.DisableMultipassGreedyRA);
  Hasher.updateU8(Key.ConfigKey.DisableMultipassMultithread);
  Hasher.updateU8(Key.ConfigKey.EnableGreedyScalarAVX);
  Hasher.updateU8(Key.ConfigKey.DisableAutoGreedyScalarAVX);
  Hasher.updateU8(Key.ConfigKey.HasCheckedArithmeticImports);
  Hasher.updateU8(Key.ConfigKey.Reserved);
  Hasher.updateU32(Key.ConfigKey.GasFuncIdx);
  Hasher.updateU64(Key.ConfigKey.HostCPUFeatureDigest);
  Hasher.updateU64(static_cast<uint64_t>(Key.BytecodeSize));
  hashBytecodeInto(Hasher, Key.Bytecode, Key.BytecodeSize);
  Hasher.updateU64(Key.ConfigKey.TableElemsSize);
  Hasher.updateU32(NumImports);
  for (uintptr_t Ptr : Key.ImportFuncPtrs) {
    Hasher.updateU64(static_cast<uint64_t>(Ptr));
  }
  Key.Digest = Hasher.finalize();
  return Key;
}

uint64_t ModuleCodeCache::digestBucketKey(const CodeCacheDigest &Digest) {
  uint64_t Key = 0;
  std::memcpy(&Key, Digest.data(), sizeof(Key));
  return Key;
}

bool ModuleCodeCache::matchesEntry(const CacheEntry &Entry,
                                   const CodeCacheLookupKey &Key) {
  if (Entry.Digest != Key.Digest) {
    return false;
  }
  if (Entry.ConfigKey != Key.ConfigKey) {
    return false;
  }
  if (Entry.ImportFuncPtrs != Key.ImportFuncPtrs) {
    return false;
  }
  if (Entry.WasmBytes.size() != Key.BytecodeSize) {
    return false;
  }
  if (Key.BytecodeSize > 0 && std::memcmp(Entry.WasmBytes.data(), Key.Bytecode,
                                          Key.BytecodeSize) != 0) {
    return false;
  }
  return true;
}

ModuleCodeCache::EntryIter
ModuleCodeCache::findLocked(const CodeCacheLookupKey &Key) {
  const uint64_t Bucket = digestBucketKey(Key.Digest);
  auto Range = Index.equal_range(Bucket);
  for (auto It = Range.first; It != Range.second; ++It) {
    if (matchesEntry(*It->second, Key)) {
      return It->second;
    }
  }
  return Entries.end();
}

void ModuleCodeCache::eraseEntryLocked(EntryIter It) {
  const uint64_t Bucket = digestBucketKey(It->Digest);
  auto Range = Index.equal_range(Bucket);
  for (auto MapIt = Range.first; MapIt != Range.second; ++MapIt) {
    if (MapIt->second == It) {
      Index.erase(MapIt);
      break;
    }
  }
  if (It->Artifact) {
    ZEN_ASSERT(CurrentCodeBytes >= It->Artifact->RetainedCodeBytes);
    CurrentCodeBytes -= It->Artifact->RetainedCodeBytes;
  }
  Entries.erase(It);
  ++Evictions;
}

void ModuleCodeCache::evictIfNeededLocked(size_t IncomingBytes) {
  while (
      !Entries.empty() &&
      ((MaxEntries > 0 && Entries.size() >= MaxEntries) ||
       (MaxCodeBytes > 0 && CurrentCodeBytes + IncomingBytes > MaxCodeBytes))) {
    auto LastIt = std::prev(Entries.end());
    eraseEntryLocked(LastIt);
  }
}

std::shared_ptr<const CachedJITArtifact>
ModuleCodeCache::lookup(const CodeCacheLookupKey &Key) {
  common::LockGuard<common::Mutex> Lock(Mtx);
  if (MaxEntries == 0) {
    ++Misses;
    return nullptr;
  }
  EntryIter It = findLocked(Key);
  if (It == Entries.end()) {
    ++Misses;
    return nullptr;
  }
  Entries.splice(Entries.begin(), Entries, It);
  ++Hits;
  return It->Artifact;
}

std::shared_ptr<const CachedJITArtifact>
ModuleCodeCache::insert(const CodeCacheLookupKey &Key,
                        std::shared_ptr<const CachedJITArtifact> Artifact) {
  if (!Artifact || !Artifact->CodePool || !Key.Bytecode ||
      Key.BytecodeSize == 0) {
    return nullptr;
  }

  common::LockGuard<common::Mutex> Lock(Mtx);
  if (MaxEntries == 0) {
    return nullptr;
  }
  if (MaxCodeBytes > 0 && Artifact->RetainedCodeBytes > MaxCodeBytes) {
    return nullptr;
  }

  EntryIter Existing = findLocked(Key);
  if (Existing != Entries.end()) {
    Entries.splice(Entries.begin(), Entries, Existing);
    return Existing->Artifact;
  }

  evictIfNeededLocked(Artifact->RetainedCodeBytes);

  CacheEntry Entry;
  Entry.Digest = Key.Digest;
  Entry.ConfigKey = Key.ConfigKey;
  Entry.WasmBytes.assign(Key.Bytecode, Key.Bytecode + Key.BytecodeSize);
  Entry.ImportFuncPtrs = Key.ImportFuncPtrs;
  Entry.Artifact = Artifact;

  Entries.push_front(std::move(Entry));
  EntryIter Inserted = Entries.begin();
  Index.emplace(digestBucketKey(Inserted->Digest), Inserted);
  CurrentCodeBytes += Artifact->RetainedCodeBytes;
  return Artifact;
}

void ModuleCodeCache::clear() {
  common::LockGuard<common::Mutex> Lock(Mtx);
  Index.clear();
  Entries.clear();
  CurrentCodeBytes = 0;
}

void ModuleCodeCache::setLimits(size_t NewMaxEntries, size_t NewMaxCodeBytes) {
  common::LockGuard<common::Mutex> Lock(Mtx);
  MaxEntries = NewMaxEntries;
  MaxCodeBytes = NewMaxCodeBytes;
  if (MaxEntries == 0) {
    Index.clear();
    Entries.clear();
    CurrentCodeBytes = 0;
    return;
  }
  while (!Entries.empty() &&
         ((Entries.size() > MaxEntries) ||
          (MaxCodeBytes > 0 && CurrentCodeBytes > MaxCodeBytes))) {
    eraseEntryLocked(std::prev(Entries.end()));
  }
}

CodeCacheStats ModuleCodeCache::getStats() const {
  common::LockGuard<common::Mutex> Lock(Mtx);
  CodeCacheStats Stats;
  Stats.Hits = Hits;
  Stats.Misses = Misses;
  Stats.Evictions = Evictions;
  Stats.CurrentEntries = Entries.size();
  Stats.CurrentCodeBytes = CurrentCodeBytes;
  return Stats;
}

} // namespace zen::runtime
