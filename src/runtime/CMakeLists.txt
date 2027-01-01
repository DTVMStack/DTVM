# Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

set(RUNTIME_SRCS
    vnmi.cpp
    wni.cpp
    runtime.cpp
    isolation.cpp
    module.cpp
    instance.cpp
    codeholder.cpp
    code_cache.cpp
    destroyer.cpp
    memory.cpp
)

if(ZEN_ENABLE_EVM)
  list(APPEND RUNTIME_SRCS evm_module.cpp evm_instance.cpp)
endif()

if(ZEN_ENABLE_SINGLEPASS_JIT
   AND ZEN_BUILD_TARGET_X86_64
   AND ZEN_BUILD_PLATFORM_LINUX
   AND NOT ZEN_ENABLE_SGX
)
  list(APPEND RUNTIME_SRCS precompiled.cpp)
  # Invalidate persistent code when the compiler or runtime ABI changes.
  file(
    GLOB_RECURSE
    IMAGE_INPUTS
    CONFIGURE_DEPENDS
    ../singlepass/*.h
    ../singlepass/*.cpp
    ../common/*.h
    ../runtime/*.h
    ../runtime/*.cpp
    ../action/*.h
    ../action/*.cpp
  )
  set_property(
    DIRECTORY
    APPEND
    PROPERTY CMAKE_CONFIGURE_DEPENDS ${IMAGE_INPUTS}
  )
  set(IMAGE_ABI
      "${CMAKE_CXX_COMPILER_ID}:${CMAKE_CXX_COMPILER_VERSION}:${CMAKE_BUILD_TYPE}"
  )
  foreach(INPUT IN LISTS IMAGE_INPUTS)
    file(SHA256 "${INPUT}" INPUT_HASH)
    string(APPEND IMAGE_ABI "${INPUT_HASH}")
  endforeach()
  string(SHA256 IMAGE_ABI "${IMAGE_ABI}")
  set_source_files_properties(
    precompiled.cpp PROPERTIES COMPILE_DEFINITIONS
                               "ZEN_IMAGE_ABI=\"${IMAGE_ABI}\""
  )
endif()

add_library(runtime OBJECT ${RUNTIME_SRCS})
