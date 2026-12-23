// Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_HOST_WASI_WASI_H
#define ZEN_HOST_WASI_WASI_H

#include <cstdint>
#include <string>
#include <vector>

#include "wni/helper.h"

struct fd_table;
struct fd_prestats;
struct argv_environ_values;

namespace zen::host {

#undef EXPORT_MODULE_NAME
#define EXPORT_MODULE_NAME wasi_snapshot_preview1

AUTO_GENERATED_FUNCS_DECL

struct WASIContext {
  struct ::fd_table *curfds;
  struct ::fd_prestats *prestats;
  struct ::argv_environ_values *argv_environ;
  char *argv_buf;
  char **argv_list;
  char *env_buf;
  char **env_list;
  VNMIEnv *vnmi_env; // temporally, will be moved into wni
  // Deterministic WASI virtual clock and SplitMix64 PRNG state
  // (Steele, Lea, and Flood, OOPSLA 2014).
  bool deterministic;
  uint64_t det_base_time_ns;
  uint64_t det_clock_tick;
  uint64_t det_rng_state;
};

} // namespace zen::host

#endif // ZEN_HOST_WASI_WASI_H
