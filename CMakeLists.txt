# Copyright (C) 2021-2025 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.16)

project(ZetaEngine LANGUAGES C CXX ASM)

# Honor FETCHCONTENT_BASE_DIR from environment when not set on cmd line. Enables
# a shared FetchContent cache across worktrees, CI jobs, and local builds. CI
# workflows export this env to `/github/home/.fetchcontent` (paired with
# actions/cache); local developers can export `~/.cache/cmake-fetchcontent` per
# `docs/start.md` "Build dependency cache".
if(DEFINED ENV{FETCHCONTENT_BASE_DIR} AND NOT DEFINED
                                          CACHE{FETCHCONTENT_BASE_DIR}
)
  set(FETCHCONTENT_BASE_DIR
      "$ENV{FETCHCONTENT_BASE_DIR}"
      CACHE PATH "Shared FetchContent cache (from env)"
  )
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_THREAD_PREFER_PTHREAD TRUE)
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

set(EXECUTABLE_OUTPUT_PATH ${CMAKE_BINARY_DIR})

# Component options
option(ZEN_ENABLE_EVM "Enable EVM support" OFF)
option(ZEN_ENABLE_SINGLEPASS_JIT "Enable singlepass JIT" ON)
option(ZEN_ENABLE_MULTIPASS_JIT "Enable multipass JIT" OFF)
option(ZEN_ENABLE_MAP_JIT "Use Apple's hardened MAP_JIT for ARM64 MultiPass"
       OFF
)
option(ZEN_ENABLE_CLI "Enable command line interface" ON)
option(ZEN_ENABLE_BUILTIN_WASI "Enable builtin wasi" ON)
option(ZEN_ENABLE_BUILTIN_LIBC "Enable builtin libc (partial)" ON)
option(ZEN_ENABLE_LIBEVM "Enable evmc library build" OFF)

# Feature options
option(
  ZEN_ENABLE_JIT_PRECOMPILE_FALLBACK
  "Enable interpreter fallback before JIT compilation for bytecode estimated to be too expensive"
  OFF
)
option(ZEN_ENABLE_CPU_EXCEPTION "Enable cpu trap to implement wasm trap" ON)
option(ZEN_ENABLE_VIRTUAL_STACK "Enable virtual stack(no system stack)" OFF)
option(ZEN_ENABLE_DUMP_CALL_STACK "Enable exception call stack dump" OFF)
option(
  ZEN_ENABLE_EVM_GAS_REGISTER
  "Enable gas register optimization for x86_64 and ARM64 multipass JIT" OFF
)
option(ZEN_ENABLE_EVM_STACK_SSA_LIFT
       "Enable conservative EVM stack lifting in multipass frontend" OFF
)
option(ZEN_ENABLE_EVM_MEM_LARGE_STATIC_WORKSPACE_LOWERING
       "Enable experimental EVM large static workspace memory lowering" OFF
)
option(ZEN_ENABLE_EVM_MEMORY_PLAN_FRAMEWORK
       "Enable EVM memory expansion plan framework in multipass frontend" ON
)

# Blockchain options
option(ZEN_ENABLE_CHECKED_ARITHMETIC "Enable checked arithmetic" OFF)
option(ZEN_ENABLE_DWASM "Enable DWasm spec" OFF)
option(ZEN_ENABLE_WASM_SIMD "Enable fixed-width Wasm SIMD (interpreter only)" OFF)
if(ZEN_ENABLE_WASM_SIMD)
  if(ZEN_ENABLE_DWASM OR ZEN_ENABLE_SINGLEPASS_JIT OR ZEN_ENABLE_MULTIPASS_JIT)
    message(FATAL_ERROR "Wasm SIMD requires an interpreter build without dWasm or JIT")
  endif()
  add_compile_definitions(ZEN_ENABLE_WASM_SIMD)
endif()

# Library options
option(ZEN_ENABLE_SGX "Enable SGX" OFF)

# Debug options
option(ZEN_ENABLE_ASAN "Enable Asan" OFF)
option(ZEN_ENABLE_DEBUG_INTERP "Enable debug interpreter" OFF)
option(ZEN_ENABLE_JIT_LOGGING "Enable logging in JIT" OFF)
option(ZEN_ENABLE_DEBUG_GREEDY_RA "Enable debug greedy ra" OFF)

# Profiling options
option(ZEN_ENABLE_PROFILER "Enable profiler" OFF)
option(ZEN_ENABLE_LINUX_PERF "Enable linux perf" OFF)
option(
  ZEN_EVM_CACHE_PROFILE
  "Enable per-phase wall-clock instrumentation in EVM bytecode-cache build (stderr CSV)"
  OFF
)

# Test options
option(ZEN_ENABLE_SPEC_TEST "Enable spec test" OFF)
option(ZEN_ENABLE_ASSEMBLYSCRIPT_TEST "Enable AssemblyScript test" OFF)
option(ZEN_ENABLE_MOCK_CHAIN_TEST "Enable mock chain hostapis for test" OFF)
option(ZEN_ENABLE_EVMABI_TEST "Enable evmabi test" OFF)
option(ZEN_ENABLE_COVERAGE "Enable coverage test" OFF)
option(ZEN_ENABLE_JIT_FALLBACK_TEST
       "Enable JIT fallback testing with undefined opcodes" OFF
)

if(CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  set(ZEN_BUILD_TARGET_X86_64 ON)
elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "arm64" OR CMAKE_SYSTEM_PROCESSOR
                                                  STREQUAL "aarch64"
)
  set(ZEN_BUILD_TARGET_AARCH64 ON)
else()
  message(FATAL_ERROR "Unsupported CPU Architecture: ${CMAKE_SYSTEM_PROCESSOR}")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  set(ZEN_BUILD_PLATFORM_LINUX ON)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
  set(ZEN_BUILD_PLATFORM_DARWIN ON)
else()
  message(FATAL_ERROR "Unsupported OS: ${CMAKE_SYSTEM_NAME}")
endif()

if(ZEN_ENABLE_SGX)
  set(ZEN_DISABLE_CXX17_STL ON)
  message(STATUS "Disable C++17 STL for SGX")
  set(ZEN_ENABLE_SPDLOG OFF)
  message(STATUS "Disable spdlog for SGX")
else()
  set(ZEN_DISABLE_CXX17_STL OFF)
  set(ZEN_ENABLE_SPDLOG ON)
  message(STATUS "Enable spdlog")
endif()

if(ZEN_ENABLE_ASAN)
  # VIRTUAL_STACK uses custom stacks incompatible with ASan. Test binaries in
  # src/tests/CMakeLists.txt must follow the same skip (ZEN_TEST_ENABLE_ASAN).
  if(NOT ZEN_ENABLE_VIRTUAL_STACK)
    add_compile_options(-fsanitize=address)
    if(ZEN_BUILD_PLATFORM_DARWIN)
      add_link_options(-fsanitize=address)
    else()
      add_link_options(-fsanitize=address -static-libasan)
    endif()
  endif()
endif()

if(ZEN_ENABLE_MOCK_CHAIN_TEST)
  if(ZEN_ENABLE_BUILTIN_LIBC)
    set(ZEN_ENABLE_BUILTIN_LIBC OFF)
    message(WARNING "Disable builtin libc for mock chain test")
  endif()
  if(ZEN_ENABLE_ASSEMBLYSCRIPT_TEST)
    set(ZEN_ENABLE_ASSEMBLYSCRIPT_TEST OFF)
    message(WARNING "Disable AssemblyScript test for mock chain test")
  endif()
endif()

if(ZEN_ENABLE_BUILTIN_LIBC
   OR ZEN_ENABLE_MOCK_CHAIN_TEST
   OR ZEN_ENABLE_ASSEMBLYSCRIPT_TEST
)
  set(ZEN_ENABLE_BUILTIN_ENV ON)
endif()

if(ZEN_ENABLE_EVMABI_TEST)
  set(ZEN_ENABLE_EVMABI_TEST ON)
endif()

if(ZEN_ENABLE_EVM AND ZEN_ENABLE_SINGLEPASS_JIT)
  message(FATAL_ERROR "EVM does not support singlepass JIT mode.")
endif()

if(ZEN_ENABLE_JIT_PRECOMPILE_FALLBACK AND NOT ZEN_ENABLE_MULTIPASS_JIT)
  message(
    WARNING
      "ZEN_ENABLE_JIT_PRECOMPILE_FALLBACK requires ZEN_ENABLE_MULTIPASS_JIT=ON. "
      "Automatically disabling ZEN_ENABLE_JIT_PRECOMPILE_FALLBACK."
  )
  set(ZEN_ENABLE_JIT_PRECOMPILE_FALLBACK
      OFF
      CACHE
        BOOL
        "Enable interpreter fallback before JIT compilation for bytecode estimated to be too expensive"
        FORCE
  )
endif()

if(ZEN_ENABLE_LIBEVM)
  set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()

list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}/third_party")

include(AddDeps)

add_compile_options(
  -Wall -Wextra -Wno-unused-parameter $<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>
  $<$<COMPILE_LANGUAGE:CXX>:-Wno-invalid-offsetof>
)

if(ZEN_ENABLE_COVERAGE)
  add_compile_options(--coverage)
  add_link_options(--coverage)
endif()

if(ZEN_ENABLE_SPEC_TEST)
  enable_testing()
endif()

include_directories(src)
if(ZEN_ENABLE_EVM)
  include_directories(${PROJECT_SOURCE_DIR}/evmc/include)
endif()

add_subdirectory(src)
if(ZEN_ENABLE_EVM)
  add_subdirectory(evmc)
endif()
