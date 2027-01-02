// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_COMMON_ENUMS_H
#define ZEN_COMMON_ENUMS_H

#include "common/defines.h"

namespace zen::common {

enum ExportKind {
#define DEFINE_EXPORT_KIND(NAME, ID, TEXT) EXPORT_##NAME = ID,
#include "common/wasm_defs/export.def"
#undef DEFINE_EXPORT_KIND
}; // enum ImportKind

enum ImportKind {
#define DEFINE_IMPORT_KIND(NAME, ID, TEXT) IMPORT_##NAME = ID,
#include "common/wasm_defs/import.def"
#undef DEFINE_IMPORT_KIND
}; // enum ImportKind

enum NameSectionType : uint8_t {
#define DEFINE_NAME_SUBSECTION_TYPE(NAME, ID) NAMESEC_##NAME = ID,
#include "common/wasm_defs/sectype.def"
#undef DEFINE_NAME_SUBSECTION_TYPE
  NAMESEC_LAST = NAMESEC_TAG
};

enum SectionType : uint8_t {
#define DEFINE_SECTION_TYPE(NAME, ID, TEXT) SEC_##NAME = ID,
#include "common/wasm_defs/sectype.def"
#undef DEFINE_SECTION_TYPE
  SEC_LAST = SEC_DATACOUNT,
};

enum SectionOrder : uint8_t {
#define DEFINE_SECTION_TYPE(NAME, ID, TEXT) SEC_ORDER_##NAME,
#include "common/wasm_defs/sectype.def"
#undef DEFINE_SECTION_TYPE
};

enum Opcode {
#define DEFINE_WASM_OPCODE(NAME, OPCODE, TEXT) NAME = OPCODE,
#include "common/wasm_defs/opcode.def"
#undef DEFINE_WASM_OPCODE
#ifdef ZEN_ENABLE_WASM_SIMD
  SIMD_PREFIX = 0xfd,
#endif
  PREFIX_FB = 0xfb,
  PREFIX_FC = 0xfc,
}; // Opcode

enum class WasmGCOpcode : uint32_t {
  STRUCT_NEW = 0x00,
  STRUCT_GET = 0x02,
  REF_I31 = 0x1c,
  I31_GET_S = 0x1d,
  I31_GET_U = 0x1e,
};

enum class WasmFCOpcode : uint32_t {
#define DEFINE_WASM_FC_OPCODE(NAME, OPCODE, TEXT) NAME = OPCODE,
#include "common/wasm_defs/opcode.def"
#undef DEFINE_WASM_FC_OPCODE
}; // WasmFCOpcode

enum LabelType {
  LABEL_BLOCK,
  LABEL_LOOP,
  LABEL_IF,
  LABEL_FUNCTION,
};

enum class InputFormat {
  WASM = 0,
  EVM,
};

enum class RunMode {
  InterpMode = 0,
  SinglepassMode = 1,
  MultipassMode = 2,
  UnknownMode = 3,
};

} // namespace zen::common

#endif // ZEN_COMMON_ENUMS_H
