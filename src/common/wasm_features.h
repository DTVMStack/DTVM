// Copyright (C) 2026 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_COMMON_WASM_FEATURES_H
#define ZEN_COMMON_WASM_FEATURES_H

#include "common/defines.h"

namespace zen::common {

enum class WasmProfile : uint8_t {
  // Strict deterministic Wasm 1.0 profile for dWasm contract execution.
  DWasmStrict = 0,
  // WebAssembly 1.0 MVP (+ sign-extension already enabled in DTVM).
  Wasm1_0 = 1,
  // Community default enabling implemented Wasm 2.0 core proposals.
  CommunityDefault = 2,
};

// Centralized Wasm feature profile and gating flags, modeled after Wasmtime's
// `wasmparser::WasmFeatures` and `wasmtime::Config` feature configuration,
// covering the WebAssembly mutable-globals, extended-const (Wasm 3.0), and
// Wasm 2.0 core proposals (typed select 0x1c and multi-value block types).
struct WasmFeatures {
  bool SignExt = true;
  bool NonTrappingFloatToInt = false;
  bool BulkMemory = false;
  bool MutableGlobals = false;
  bool ExtendedConst = false;
  bool TypedSelect = false;
  // Multi-value block types and function signatures.
  bool MultiValue = false;

#ifdef ZEN_ENABLE_WASM_SIMD
  bool SIMD = false;

#endif
  bool Memory64 = false;
  // Preserve the preset even when callers override individual feature flags.
  bool StrictPreset = false;
  // Enabling this changes the validation of MVP reserved bytes.
  bool MultiMemory = false;

  constexpr bool supportsMultiMemory() const {
#ifdef ZEN_ENABLE_DWASM
    return false;
#else
    return MultiMemory && !StrictPreset;
#endif
  }

  static constexpr WasmFeatures dwasmStrict() {
    WasmFeatures Features;
    Features.StrictPreset = true;
    return Features;
  }

  static constexpr WasmFeatures wasm1_0() { return dwasmStrict(); }

  static constexpr WasmFeatures communityDefault() {
    WasmFeatures Features{true, true, true, true, true, true, true};
#ifdef ZEN_ENABLE_WASM_SIMD
    Features.SIMD = true;
#endif
    Features.Memory64 = true;
    Features.MultiMemory = true;
    return Features;
  }

  static constexpr WasmFeatures defaultForBuild() {
#ifdef ZEN_ENABLE_DWASM
    return dwasmStrict();
#else
    return communityDefault();
#endif
  }

  static constexpr WasmFeatures fromProfile(WasmProfile Profile) {
    switch (Profile) {
    case WasmProfile::DWasmStrict:
      return dwasmStrict();
    case WasmProfile::Wasm1_0:
      return wasm1_0();
    case WasmProfile::CommunityDefault:
      return communityDefault();
    }
    return defaultForBuild();
  }

  constexpr bool operator==(const WasmFeatures &Other) const {
#ifdef ZEN_ENABLE_WASM_SIMD
    if (SIMD != Other.SIMD)
      return false;
#endif
    return Memory64 == Other.Memory64 && SignExt == Other.SignExt &&
           NonTrappingFloatToInt == Other.NonTrappingFloatToInt &&
           BulkMemory == Other.BulkMemory &&
           MutableGlobals == Other.MutableGlobals &&
           ExtendedConst == Other.ExtendedConst &&
           TypedSelect == Other.TypedSelect && MultiValue == Other.MultiValue &&
           MultiMemory == Other.MultiMemory &&
           StrictPreset == Other.StrictPreset;
  }

  constexpr bool operator!=(const WasmFeatures &Other) const {
    return !(*this == Other);
  }
};

} // namespace zen::common

#endif // ZEN_COMMON_WASM_FEATURES_H
