// Copyright (C) 2021-2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_CLI_WASM_CORE_H
#define ZEN_CLI_WASM_CORE_H

#include <string>

namespace zen::runtime {
class Instance;
struct WasmTrapTrace;
} // namespace zen::runtime

namespace zen::cli {
bool writeWasmCore(const std::string &Path, const std::string &ModuleName,
                   const runtime::Instance &Inst,
                   const runtime::WasmTrapTrace &Trace) noexcept;
}

#endif
