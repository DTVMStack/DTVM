# Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

add_executable(dtvm dtvm.cpp)
target_link_libraries(dtvm PRIVATE dtvmcore CLI11::CLI11)

if(ZEN_ENABLE_BUILTIN_WASI AND NOT ZEN_ENABLE_DWASM AND NOT ZEN_ENABLE_EVM)
  add_executable(componentProbe EXCLUDE_FROM_ALL
                 ../../tools/wasm_conformance/component_probe.cpp)
  target_link_libraries(componentProbe PRIVATE dtvmcore)
endif()

if(ZEN_ENABLE_EVM)
  target_link_libraries(dtvm PUBLIC evmc::evmc evmc::instructions)
endif()

if(ZEN_ENABLE_PROFILER)
  target_link_libraries(dtvm PRIVATE profiler)
endif()
