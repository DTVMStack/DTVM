// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_loader.h"
#include "runtime/runtime.h"
#include <fstream>
#include <iostream>
#include <iterator>

// Exercise the embedding API without adding a component mode to the CLI.
int main(int Argc, char **Argv) {
  if (Argc < 3) {
    return 2;
  }
  const std::string Mode = Argv[1];
  std::ifstream File(Argv[2], std::ios::binary);
  if (!File || (Mode != "command" && Mode != "scalar")) {
    return 2;
  }
  std::vector<uint8_t> Data(std::istreambuf_iterator<char>(File), {});
  zen::runtime::RuntimeConfig Config;
  Config.Mode = zen::common::RunMode::InterpMode;
  Config.DisableWASI = true;
  auto RT = zen::runtime::Runtime::newRuntime(Config);
  if (!RT) {
    return 2;
  }
  zen::host::p2::Config Wasi;
  Wasi.Arguments.assign(Argv + 2, Argv + Argc);
  Wasi.Stdin.assign(std::istreambuf_iterator<char>(std::cin), {});
  const char *Stage = "load";
  try {
    auto Instance = zen::action::ComponentInstance::load(
        *RT, Data.data(), Data.size(), 0, Mode == "command" ? &Wasi : nullptr);
    Stage = "invoke";
    if (Mode == "scalar") {
      std::cout << std::get<uint32_t>(Instance->call("run", {})) << '\n';
      return 0;
    }
    auto Status = Instance->runCommand();
    auto *Output = Instance->wasiOutput();
    std::cout << Output->Stdout;
    std::cerr << Output->Stderr;
    return Status == 0 ? 0 : 1;
  } catch (const zen::common::Error &Err) {
    std::cerr << Stage << ": " << Err.getFormattedMessage(false) << '\n';
    return 2;
  }
}
