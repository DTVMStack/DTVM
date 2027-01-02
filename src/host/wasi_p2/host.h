// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_HOST_WASI_P2_HOST_H
#define ZEN_HOST_WASI_P2_HOST_H

#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace zen::runtime {
struct TypeEntry;
class Instance;
} // namespace zen::runtime

namespace zen::host::p2 {
using IPv4 = std::array<uint8_t, 4>;
using Endpoint = std::pair<IPv4, uint16_t>;
struct Config {
  std::vector<std::string> Arguments;
  std::vector<std::pair<std::string, std::string>> Environment;
  std::optional<std::string> InitialCwd;
  std::string Stdin;
  size_t OutputLimit = 65536;
  std::map<std::string, IPv4> DNS;
  std::map<Endpoint, std::string> TCP;
  // Exact (authority, path-with-query) -> HTTPS GET status.
  std::map<std::pair<std::string, std::string>, uint16_t> HTTPS;
  bool StdinIsTerminal = false;
  bool StdoutIsTerminal = false;
  bool StderrIsTerminal = false;
  std::array<uint64_t, 2> InsecureSeed{};
  // Must supply exactly the requested number of fresh, cryptographically
  // secure bytes. Leave unset in deterministic environments.
  std::function<std::vector<uint8_t>(size_t)> SecureRandom;
};

struct Output {
  std::optional<uint32_t> ExitStatus;
  std::string Stdout, Stderr;
  std::map<Endpoint, std::string> TCP;
};

struct Context;
std::shared_ptr<Context> create(Config Options);
void checkInterface(const Context &Ctx, std::string_view Interface);
void setAllocator(Context &Ctx, runtime::Instance &Inst, uint32_t Index);
const Output &output(const Context &Ctx);

enum class CanonicalOptions { None, Memory, Realloc };
struct Binding {
  const char *Signature;
  CanonicalOptions Options;
  const void *Target;
  bool (*Matches)(const runtime::TypeEntry &);
};

const Binding &lookup(std::string_view Interface, std::string_view Name);
const Binding &drop(std::string_view Resource);
bool exportsResource(std::string_view Interface, std::string_view Resource);
} // namespace zen::host::p2
#endif
