// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "host/wasi_p2/host.h"
#include "runtime/instance.h"
#include "runtime/runtime.h"
#include "utils/unicode.h"
#include <algorithm>
#include <cstring>
#include <type_traits>

namespace zen::host::p2 {
namespace {
using U = uint32_t;
using Wide = uint64_t;
using common::ErrorCode;
using common::WASMType;
using runtime::Instance;
using runtime::TypeEntry;
constexpr size_t MaxFiles = 64, MaxNameBytes = 255, MaxFileBytes = 65536;
constexpr U FileRead = 1, FileWrite = 2;
enum class Kind {
  Descriptor,
  Input,
  Output,
  TerminalInput,
  TerminalOutput,
  Pollable,
  Error,
  Network,
  Addresses,
  Socket,
  Fields,
  Request,
  Options,
  Future,
  Response
};
struct Resource {
  Kind Type;
  U Parent = 0, Children = 0;
  std::string_view Input;
  std::string *Sink = nullptr;
  Endpoint Peer{};
  enum { Fresh, Connecting, Connected, Consumed } State = Fresh;
  std::string Authority, Path;
  U Status = 0;
  size_t Permit = 0;
  Wide RemainingNs = 0;
  bool Directory = false;
  // Map nodes survive insertions; the string's buffer may move on write.
  std::string *File = nullptr;
  U Rights = 0;
  explicit Resource(Kind Type) : Type(Type) {}
};

void require(bool Valid) {
  if (!Valid) {
    throw ErrorCode::ComponentTrap;
  }
}

struct Memory {
  Instance &Inst;
  uint8_t *range(U Ptr, U Size, U Align = 1) {
    require(Inst.hasMemory());
    auto &Mem = Inst.getDefaultMemoryInst();
    if (Ptr % Align || Ptr > Mem.MemSize || Size > Mem.MemSize - Ptr ||
        !Mem.MemBase) {
      throw ErrorCode::OutOfBoundsMemory;
    }
    return Mem.MemBase + Ptr;
  }
  std::string_view bytes(U Ptr, U Size) {
    return {reinterpret_cast<char *>(range(Ptr, Size)), Size};
  }
  std::string string(U Ptr, U Size) {
    auto *Data = range(Ptr, Size);
    require(utils::validateUTF8String(Data, Size));
    return {reinterpret_cast<char *>(Data), Size};
  }
};

void store(uint8_t *Ptr, Wide Value, unsigned Size = 4) {
  for (unsigned I = 0; I < Size; ++I) {
    Ptr[I] = uint8_t(Value >> (8 * I));
  }
}
} // namespace

struct Context {
  explicit Context(Config Options)
      : Options(std::move(Options)), Stdin(this->Options.Stdin) {}
  Instance *Allocator = nullptr;
  U Realloc = 0;
  Config Options;
  std::string_view Stdin;
  Output Captured;
  size_t Written = 0;
  U Next = 1;
  std::map<U, Resource> Handles;

  U add(Kind Type, U Parent = 0) {
    require(Handles.size() < 1024 && Next != 0);
    auto Id = Next++;
    auto &R = Handles.emplace(Id, Resource(Type)).first->second;
    R.Parent = Parent;
    if (Parent) {
      ++Handles.at(Parent).Children;
    }
    return Id;
  }
  Resource &get(U Id, Kind Type) {
    auto It = Handles.find(Id);
    require(It != Handles.end() && It->second.Type == Type);
    return It->second;
  }
  void remove(U Id, Kind Type) {
    auto &R = get(Id, Type);
    require(!R.Children);
    if (R.Parent) {
      --Handles.at(R.Parent).Children;
    }
    Handles.erase(Id);
  }
};

static bool leafName(std::string_view Name) {
  return !Name.empty() && Name != "." && Name != ".." &&
         Name.find_first_of("/\\:\0", 0, 4) == std::string_view::npos;
}

std::shared_ptr<Context> create(Config Options) {
  auto Validate = [](const std::string &S) {
    if (S.size() > 65536 ||
        !utils::validateUTF8String(reinterpret_cast<const uint8_t *>(S.data()),
                                   S.size())) {
      throw common::getError(ErrorCode::InvalidArgument);
    }
  };
  for (auto &Arg : Options.Arguments) {
    Validate(Arg);
  }
  for (auto &[Name, Value] : Options.Environment) {
    Validate(Name);
    Validate(Value);
  }
  if (Options.InitialCwd) {
    Validate(*Options.InitialCwd);
  }
  if (Options.WritablePreopen &&
      (!Options.PreopenedFiles || Options.PreopenedFiles->size() > MaxFiles)) {
    throw common::getError(ErrorCode::InvalidArgument);
  }
  if (Options.PreopenedFiles) {
    size_t Remaining = MaxFileBytes;
    for (const auto &[Name, Data] : *Options.PreopenedFiles) {
      Validate(Name);
      if (Options.WritablePreopen) {
        if (Name.size() > MaxNameBytes || Data.size() > Remaining) {
          throw common::getError(ErrorCode::InvalidArgument);
        }
        Remaining -= Data.size();
      }
      if (!leafName(Name)) {
        throw common::getError(ErrorCode::InvalidArgument);
      }
    }
  }
  for (const auto &Entry : Options.HTTPS) {
    if (Entry.second < 100 || Entry.second > 599) {
      throw common::getError(ErrorCode::InvalidArgument);
    }
  }
  return std::make_shared<Context>(std::move(Options));
}
void setAllocator(Context &Ctx, Instance &Inst, U Index) {
  Ctx.Allocator = &Inst;
  Ctx.Realloc = Index;
}
const Output &output(const Context &Ctx) { return Ctx.Captured; }

namespace {
template <Kind K> void release(Context &C, Memory, U Id) { C.remove(Id, K); }
template <Kind K> U make(Context &C, Memory) { return C.add(K); }
template <Kind K> U subscribe(Context &C, Memory, U Id) {
  C.get(Id, K);
  return C.add(Kind::Pollable, Id);
}
U subscribeDuration(Context &C, Memory, Wide When) {
  auto Id = C.add(Kind::Pollable);
  C.get(Id, Kind::Pollable).RemainingNs = When;
  return Id;
}
// Relative countdowns avoid overflow even for a full u64 duration.
void advanceTimers(Context &C, Wide Elapsed) {
  if (Elapsed) {
    for (auto &Entry : C.Handles) {
      auto &Remaining = Entry.second.RemainingNs;
      Remaining -= std::min(Remaining, Elapsed);
    }
  }
}
U ready(Context &C, Memory, U Id) {
  return C.get(Id, Kind::Pollable).RemainingNs == 0;
}
void block(Context &C, Memory, U Id) {
  advanceTimers(C, C.get(Id, Kind::Pollable).RemainingNs);
}
template <Kind K, bool Config::*Enabled>
void terminal(Context &C, Memory M, U Result) {
  auto *Ret = M.range(Result, 8, 4);
  Ret[0] = C.Options.*Enabled;
  if (Ret[0]) {
    store(Ret + 4, C.add(K));
  }
}
template <bool Stderr> U getOutput(Context &C, Memory) {
  auto Id = C.add(Kind::Output);
  C.get(Id, Kind::Output).Sink =
      Stderr ? &C.Captured.Stderr : &C.Captured.Stdout;
  return Id;
}

// result<_, stream-error>: tag, padding, stream-error discriminant and payload.
void streamResult(uint8_t *Ret, bool Closed) {
  Ret[0] = Closed;
  if (Closed) {
    Ret[4] = 1;
  }
}
void write(Context &C, Memory M, U Id, U Ptr, U Size, U Result) {
  auto &R = C.get(Id, Kind::Output);
  R.Permit = 0;
  auto &Out = *R.Sink;
  auto Data = M.bytes(Ptr, Size);
  auto *Ret = M.range(Result, 12, 4);
  bool Closed = Size > C.Options.OutputLimit - C.Written;
  if (!Closed) {
    Out.append(Data);
    C.Written += Size;
  }
  streamResult(Ret, Closed);
}
// The allocator is a separate, import-free module without linear memory.
// Only the caller's page is writable. Check every returned pointer before use.
U allocate(Context &C, Memory M, U Size, U Align) {
  if (!Size) {
    return 0;
  }
  require(C.Allocator && Size <= M.Inst.getDefaultMemoryInst().MemSize);
  std::vector<common::TypedValue> Args, Results;
  for (auto Value : {0u, 0u, Align, Size}) {
    Args.emplace_back(int32_t(Value), WASMType::I32);
  }
  C.Allocator->setGas(M.Inst.getGas());
  auto Ok = M.Inst.getRuntime()->callWasmFunction(*C.Allocator, C.Realloc, Args,
                                                  Results);
  M.Inst.setGas(C.Allocator->getGas());
  if (!Ok) {
    if (C.Allocator->getError().getCode() == ErrorCode::GasLimitExceeded) {
      throw ErrorCode::GasLimitExceeded;
    }
    throw ErrorCode::ComponentTrap;
  }
  U Ptr = Results.front().Value.I32;
  M.range(Ptr, Size, Align);
  return Ptr;
}
void lowerBytes(Context &C, Memory M, uint8_t *Ret, std::string_view Data) {
  require(Data.size() <= 65536);
  U Ptr = allocate(C, M, Data.size(), 1);
  if (!Data.empty()) {
    std::memcpy(M.range(Ptr, Data.size()), Data.data(), Data.size());
  }
  store(Ret, Ptr);
  store(Ret + 4, Data.size());
}
template <bool Environment> void strings(Context &C, Memory M, U Result) {
  auto *Ret = M.range(Result, 8, 4);
  auto Count =
      Environment ? C.Options.Environment.size() : C.Options.Arguments.size();
  constexpr U Stride = Environment ? 16 : 8;
  require(Count <= 65536 / Stride);
  U Ptr = allocate(C, M, Count * Stride, 4);
  auto *Item = M.range(Ptr, Count * Stride, 4);
  if constexpr (Environment) {
    for (auto &[Name, Value] : C.Options.Environment) {
      lowerBytes(C, M, Item, Name);
      lowerBytes(C, M, Item + 8, Value);
      Item += Stride;
    }
  } else {
    for (auto &Arg : C.Options.Arguments) {
      lowerBytes(C, M, Item, Arg);
      Item += Stride;
    }
  }
  store(Ret, Ptr);
  store(Ret + 4, Count);
}
void directories(Context &C, Memory M, U Result) {
  auto *Ret = M.range(Result, 8, 4);
  U Ptr = 0;
  if (C.Options.PreopenedFiles) {
    Ptr = allocate(C, M, 12, 4);
    auto *Item = M.range(Ptr, 12, 4);
    lowerBytes(C, M, Item + 4, ".");
    U Id = C.add(Kind::Descriptor);
    C.get(Id, Kind::Descriptor).Directory = true;
    store(Item, Id);
  }
  store(Ret, Ptr);
  store(Ret + 4, C.Options.PreopenedFiles.has_value());
}

enum class FileError : uint8_t {
  BadDescriptor = 3,
  Quota = 6,
  Exist = 7,
  FileTooLarge = 8,
  Invalid = 12,
  NameTooLong = 18,
  NoEntry = 20,
  NotDirectory = 24,
  NotPermitted = 31,
  ReadOnly = 33
};
void fileError(uint8_t *Ret, FileError Error, unsigned Payload = 4) {
  Ret[0] = 1;
  Ret[Payload] = static_cast<uint8_t>(Error);
}
void openAt(Context &C, Memory M, U Id, U PathFlags, U Ptr, U Size, U OpenFlags,
            U Flags, U Result) {
  auto &Base = C.get(Id, Kind::Descriptor);
  auto Path = M.string(Ptr, Size);
  auto *Ret = M.range(Result, 8, 4);
  if (!Base.Directory) {
    return fileError(Ret, FileError::NotDirectory);
  }
  if (PathFlags > 1 || OpenFlags > 15 || Flags > 63) {
    return fileError(Ret, FileError::Invalid);
  }
  constexpr U MutateDirectory = 32;
  constexpr U Create = 1, Directory = 2, Exclusive = 4, Truncate = 8;
  const bool Mutating = OpenFlags & (Create | Truncate);
  if (!C.Options.WritablePreopen &&
      ((Flags & (FileWrite | MutateDirectory)) || Mutating)) {
    return fileError(Ret, FileError::ReadOnly);
  }
  if (!leafName(Path) || !Flags || (Flags & ~(FileRead | FileWrite)) ||
      (Mutating && !(Flags & FileWrite)) ||
      ((OpenFlags & Exclusive) && !(OpenFlags & Create))) {
    return fileError(Ret, FileError::NotPermitted);
  }
  if (C.Options.WritablePreopen && Path.size() > MaxNameBytes) {
    return fileError(Ret, FileError::NameTooLong);
  }
  if ((OpenFlags & Directory) && Mutating) {
    return fileError(Ret, FileError::Invalid);
  }
  auto &Files = *C.Options.PreopenedFiles;
  auto It = Files.find(Path);
  if (It == Files.end()) {
    if (!(OpenFlags & Create)) {
      return fileError(Ret, FileError::NoEntry);
    }
    if (Files.size() >= MaxFiles) {
      return fileError(Ret, FileError::Quota);
    }
  } else if (OpenFlags & Exclusive) {
    return fileError(Ret, FileError::Exist);
  }
  if (OpenFlags & Directory) {
    return fileError(Ret, FileError::NotDirectory);
  }
  U File = C.add(Kind::Descriptor);
  if (It == Files.end()) {
    It = Files.try_emplace(std::move(Path)).first;
  }
  if (OpenFlags & Truncate) {
    std::string().swap(It->second);
  }
  auto &Handle = C.get(File, Kind::Descriptor);
  Handle.File = &It->second;
  Handle.Rights = Flags;
  Ret[0] = 0;
  store(Ret + 4, File);
}
void descriptorType(Context &C, Memory M, U Id, U Result) {
  auto *Ret = M.range(Result, 2);
  Ret[0] = 0;
  Ret[1] = C.get(Id, Kind::Descriptor).Directory ? 3 : 6;
}
void fileRead(Context &C, Memory M, U Id, Wide Length, Wide Offset, U Result) {
  auto &File = C.get(Id, Kind::Descriptor);
  auto *Ret = M.range(Result, 16, 4);
  if (!(File.Rights & FileRead)) {
    return fileError(Ret, FileError::BadDescriptor);
  }
  std::string_view Contents = *File.File;
  auto Data = Contents.substr(std::min<Wide>(Offset, Contents.size()),
                              std::min<Wide>(Length, 16384));
  Ret[0] = 0;
  lowerBytes(C, M, Ret + 4, Data);
  Ret[12] = Data.empty();
}
void fileWrite(Context &C, Memory M, U Id, U Ptr, U Size, Wide Offset,
               U Result) {
  auto &Handle = C.get(Id, Kind::Descriptor);
  auto Data = M.bytes(Ptr, Size);
  auto *Ret = M.range(Result, 16, 8);
  if (!(Handle.Rights & FileWrite)) {
    return fileError(Ret, FileError::BadDescriptor, 8);
  }
  if (Size) {
    if (Offset > MaxFileBytes || Size > MaxFileBytes - Offset) {
      return fileError(Ret, FileError::FileTooLarge, 8);
    }
    auto &File = *Handle.File;
    size_t End = Offset + Size;
    if (End > File.size()) {
      size_t Remaining = MaxFileBytes;
      for (const auto &Entry : *C.Options.PreopenedFiles) {
        Remaining -= Entry.second.size();
      }
      if (End - File.size() > Remaining) {
        return fileError(Ret, FileError::Quota, 8);
      }
      File.resize(End);
    }
    std::memcpy(File.data() + Offset, Data.data(), Size);
  }
  Ret[0] = 0;
  store(Ret + 8, Size, 8);
}

void cwd(Context &C, Memory M, U Result) {
  auto *Ret = M.range(Result, 12, 4);
  Ret[0] = C.Options.InitialCwd.has_value();
  if (Ret[0]) {
    lowerBytes(C, M, Ret + 4, *C.Options.InitialCwd);
  }
}
void exitComponent(Context &C, Memory, U Status) {
  require(Status <= 1);
  C.Captured.ExitStatus = Status;
  throw ErrorCode::ComponentTrap;
}
void read(Context &C, Memory M, U Id, Wide Len, U Result) {
  auto &In = C.get(Id, Kind::Input);
  auto &Data = In.Parent ? In.Input : C.Stdin;
  auto *Ret = M.range(Result, 12, 4);
  if (Data.empty()) {
    return streamResult(Ret, true);
  }
  auto Chunk = Data.substr(0, std::min<Wide>(Len, 4096));
  lowerBytes(C, M, Ret + 4, Chunk);
  Ret[0] = 0;
  Data.remove_prefix(Chunk.size());
}
void poll(Context &C, Memory M, U Ptr, U Count, U Result) {
  require(Count && Count <= 65536 / 4);
  auto *Ret = M.range(Result, 8, 4);
  auto *List = M.range(Ptr, Count * 4, 4);
  Wide Wait = UINT64_MAX;
  std::vector<U> Indices;
  for (U I = 0; I < Count; ++I) {
    U Id = 0;
    for (U J = 0; J < 4; ++J) {
      Id |= U(List[I * 4 + J]) << (8 * J);
    }
    auto Remaining = C.get(Id, Kind::Pollable).RemainingNs;
    if (Remaining < Wait) {
      Wait = Remaining;
      Indices.clear();
    }
    if (Remaining == Wait) {
      Indices.push_back(I);
    }
  }
  advanceTimers(C, Wait);
  Count = static_cast<U>(Indices.size());
  auto Out = allocate(C, M, Count * 4, 4);
  auto *Items = M.range(Out, Count * 4, 4);
  for (U I = 0; I < Count; ++I) {
    store(Items + 4 * I, Indices[I]);
  }
  store(Ret, Out);
  store(Ret + 4, Count);
}
void checkWrite(Context &C, Memory M, U Id, U Result) {
  auto &R = C.get(Id, Kind::Output);
  auto *Ret = M.range(Result, 16, 8);
  R.Permit = C.Options.OutputLimit - C.Written;
  Ret[0] = !R.Permit;
  if (R.Permit) {
    store(Ret + 8, R.Permit, 8);
  } else {
    Ret[8] = 1;
  }
}
void permittedWrite(Context &C, Memory M, U Id, U Ptr, U Size, U Result) {
  auto &R = C.get(Id, Kind::Output);
  require(R.Permit && Size <= R.Permit);
  write(C, M, Id, Ptr, Size, Result);
}
void flush(Context &C, Memory M, U Id, U Result) {
  C.get(Id, Kind::Output).Permit = 0;
  streamResult(M.range(Result, 12, 4), false);
}

template <bool Splice>
void consume(Context &C, Memory M, U Destination, U Source, Wide Len,
             U Result) {
  auto &In = C.get(Source, Kind::Input);
  auto &Data = In.Parent ? In.Input : C.Stdin;
  auto *Ret = M.range(Result, 16, 8);
  Wide Count = std::min<Wide>(Len, Data.size());
  bool Closed = Data.empty();
  if constexpr (Splice) {
    auto &Out = *C.get(Destination, Kind::Output).Sink;
    Count = std::min<Wide>(Count, C.Options.OutputLimit - C.Written);
    Closed |= C.Written == C.Options.OutputLimit;
    if (!Closed) {
      Out.append(Data.substr(0, Count));
      C.Written += Count;
    }
  }
  Ret[0] = Closed;
  if (Closed) {
    Ret[8] = 1;
  } else {
    Data.remove_prefix(Count);
    store(Ret + 8, Count, 8);
  }
}
void skip(Context &C, Memory M, U Source, Wide Len, U Result) {
  consume<false>(C, M, 0, Source, Len, Result);
}

// Network error-code ordinals in wasi:sockets/network@0.2.0.
enum NetworkError : uint8_t {
  AccessDenied = 1,
  NotSupported = 2,
  NotInProgress = 7,
  InvalidState = 9
};
void networkResult(uint8_t *Ret, U Value, uint8_t Error = 0) {
  Ret[0] = Error != 0;
  if (Error) {
    Ret[4] = Error;
  } else {
    store(Ret + 4, Value);
  }
}
void resolve(Context &C, Memory M, U Network, U Ptr, U Size, U Result) {
  C.get(Network, Kind::Network);
  auto Name = M.string(Ptr, Size);
  auto *Ret = M.range(Result, 8, 4);
  auto It = C.Options.DNS.find(Name);
  if (It == C.Options.DNS.end()) {
    return networkResult(Ret, 0, AccessDenied);
  }
  U Id = C.add(Kind::Addresses);
  C.get(Id, Kind::Addresses).Peer.first = It->second;
  networkResult(Ret, Id);
}
void nextAddress(Context &C, Memory M, U Id, U Result) {
  auto &R = C.get(Id, Kind::Addresses);
  auto *Ret = M.range(Result, 22, 2);
  Ret[0] = 0;
  Ret[2] = R.State == Resource::Fresh;
  if (Ret[2]) {
    Ret[4] = 0;
    std::copy(R.Peer.first.begin(), R.Peer.first.end(), Ret + 6);
    R.State = Resource::Consumed;
  }
}
void socket(Context &C, Memory M, U Family, U Result) {
  require(Family < 2);
  auto *Ret = M.range(Result, 8, 4);
  if (Family) {
    return networkResult(Ret, 0, NotSupported);
  }
  networkResult(Ret, C.add(Kind::Socket));
}
// Flattened ip-socket-address joins IPv4 with the longer IPv6 record.
void connect(Context &C, Memory M, U Id, U Net, U Family, U Port, U A, U B,
             U Third, U Fourth, U, U, U, U, U, U, U Result) {
  C.get(Net, Kind::Network);
  auto &R = C.get(Id, Kind::Socket);
  require(Family < 2);
  auto *Ret = M.range(Result, 2);
  Endpoint Peer{{uint8_t(A), uint8_t(B), uint8_t(Third), uint8_t(Fourth)},
                uint16_t(Port)};
  Ret[0] = 1;
  if (R.State != Resource::Fresh) {
    Ret[1] = InvalidState;
  } else if (Family) {
    Ret[1] = NotSupported;
  } else if (!C.Options.TCP.count(Peer)) {
    Ret[1] = AccessDenied;
  } else {
    R.Peer = Peer;
    R.State = Resource::Connecting;
    Ret[0] = 0;
  }
}
void finish(Context &C, Memory M, U Id, U Result) {
  auto &R = C.get(Id, Kind::Socket);
  auto *Ret = M.range(Result, 12, 4);
  if (R.State != Resource::Connecting) {
    return networkResult(Ret, 0, NotInProgress);
  }
  require(C.Handles.size() <= 1022 && C.Next != UINT32_MAX);
  U In = C.add(Kind::Input, Id), Out = C.add(Kind::Output, Id);
  C.get(In, Kind::Input).Input = C.Options.TCP.at(R.Peer);
  C.get(Out, Kind::Output).Sink = &C.Captured.TCP[R.Peer];
  R.State = Resource::Connected;
  networkResult(Ret, In);
  store(Ret + 8, Out);
}

U request(Context &C, Memory, U Headers) {
  C.remove(Headers, Kind::Fields);
  return C.add(Kind::Request);
}
template <bool Path>
U setPart(Context &C, Memory M, U Id, U Some, U Ptr, U Size) {
  auto &R = C.get(Id, Kind::Request);
  require(Some < 2);
  auto Value = Some ? M.string(Ptr, Size) : std::string{};
  if (Some && (Value.empty() || (Path && Value.front() != '/') ||
               Value.find_first_of(" \r\n\t#") != std::string::npos ||
               (!Path && Value.find_first_of("/?@") != std::string::npos))) {
    return 1;
  }
  (Path ? R.Path : R.Authority) = std::move(Value);
  return 0;
}
void handle(Context &C, Memory M, U Id, U Some, U Options, U Result) {
  auto &R = C.get(Id, Kind::Request);
  require(Some < 2);
  auto *Ret = M.range(Result, 40, 8);
  if (Some) {
    C.remove(Options, Kind::Options);
  }
  auto It = C.Options.HTTPS.find({R.Authority, R.Path.empty() ? "/" : R.Path});
  bool Denied = R.Authority.empty() || It == C.Options.HTTPS.end();
  C.remove(Id, Kind::Request);
  Ret[0] = Denied;
  if (Denied) {
    Ret[8] = 15; // HTTP-request-denied
    return;
  }
  U Future = C.add(Kind::Future);
  C.get(Future, Kind::Future).Status = It->second;
  store(Ret + 8, Future);
}
void response(Context &C, Memory M, U Id, U Result) {
  auto &R = C.get(Id, Kind::Future);
  auto *Ret = M.range(Result, 56, 8);
  Ret[0] = 1; // some
  Ret[8] = R.State == Resource::Consumed;
  if (!Ret[8]) {
    U Response = C.add(Kind::Response);
    C.get(Response, Kind::Response).Status = R.Status;
    R.State = Resource::Consumed;
    Ret[16] = 0;
    store(Ret + 24, Response);
  }
}
U status(Context &C, Memory, U Id) { return C.get(Id, Kind::Response).Status; }

// Keep the native entry point and the exact core type check in one place.
template <auto Fn> struct Entry;
template <typename R, typename... Args, R (*Fn)(Context &, Memory, Args...)>
struct Entry<Fn> {
  static R call(Instance *Inst, Args... Values) {
    auto Code = ErrorCode::ComponentTrap;
    try {
      return Fn(*static_cast<Context *>(Inst->getCustomData()), Memory{*Inst},
                Values...);
    } catch (ErrorCode E) {
      Code = E;
    } catch (...) {
      // Never unwind an allocation failure through a native/JIT frame.
    }
    Inst->setExceptionByHostapi(common::getError(Code));
    return R();
  }
  static bool matches(const TypeEntry &Type) {
    constexpr std::array<WASMType, sizeof...(Args)> Params{
        (sizeof(Args) == 8 ? WASMType::I64 : WASMType::I32)...};
    return Type.NumParams == Params.size() &&
           Type.NumReturns == !std::is_void_v<R> &&
           (!Type.NumReturns || Type.getReturnTypes()[0] == WASMType::I32) &&
           std::equal(Params.begin(), Params.end(), Type.getParamTypes());
  }
};
template <auto Fn>
Binding bind(const char *Sig,
             CanonicalOptions Options = CanonicalOptions::None) {
  return {Sig, Options, reinterpret_cast<const void *>(&Entry<Fn>::call),
          Entry<Fn>::matches};
}

constexpr auto Streams = "wasi:io/streams@0.2.0";
constexpr auto Filesystem = "wasi:filesystem/types@0.2.0";
constexpr auto Poll = "wasi:io/poll@0.2.0";
constexpr auto Lookup = "wasi:sockets/ip-name-lookup@0.2.0";
constexpr auto TCP = "wasi:sockets/tcp@0.2.0";
constexpr auto HTTP = "wasi:http/types@0.2.0";
struct ResourceExport {
  std::string_view Interface, Name;
  Binding Drop;
};
const ResourceExport Resources[] = {
    {Filesystem, "descriptor", bind<release<Kind::Descriptor>>("")},
    {"wasi:cli/terminal-input@0.2.0", "terminal-input",
     bind<release<Kind::TerminalInput>>("")},
    {"wasi:cli/terminal-output@0.2.0", "terminal-output",
     bind<release<Kind::TerminalOutput>>("")},
    {"wasi:io/error@0.2.0", "error", bind<release<Kind::Error>>("")},
    {Streams, "output-stream", bind<release<Kind::Output>>("")},
    {Streams, "input-stream", bind<release<Kind::Input>>("")},
    {Poll, "pollable", bind<release<Kind::Pollable>>("")},
    {"wasi:sockets/network@0.2.0", "network", bind<release<Kind::Network>>("")},
    {Lookup, "resolve-address-stream", bind<release<Kind::Addresses>>("")},
    {TCP, "tcp-socket", bind<release<Kind::Socket>>("")},
    {HTTP, "fields", bind<release<Kind::Fields>>("")},
    {HTTP, "outgoing-request", bind<release<Kind::Request>>("")},
    {HTTP, "request-options", bind<release<Kind::Options>>("")},
    {HTTP, "future-incoming-response", bind<release<Kind::Future>>("")},
    {HTTP, "incoming-response", bind<release<Kind::Response>>("")},
};

struct FunctionExport {
  std::string_view Interface, Name;
  Binding Function;
};
const FunctionExport Functions[] = {
    {"wasi:filesystem/preopens@0.2.0", "get-directories",
     bind<directories>("()->list<tuple<+descriptor,string>>",
                       CanonicalOptions::Realloc)},
    {Filesystem, "[method]descriptor.open-at",
     bind<openAt>("(self:&descriptor,path-flags:fs-path-flags,path:string,open-"
                  "flags:fs-open-flags,flags:fs-descriptor-flags)->result<+"
                  "descriptor,fs-error-code>",
                  CanonicalOptions::Memory)},
    {Filesystem, "[method]descriptor.get-type",
     bind<descriptorType>(
         "(self:&descriptor)->result<fs-descriptor-type,fs-error-code>",
         CanonicalOptions::Memory)},
    {Filesystem, "[method]descriptor.read",
     bind<fileRead>("(self:&descriptor,length:u64,offset:u64)->result<tuple<"
                    "list<u8>,bool>,fs-error-code>",
                    CanonicalOptions::Realloc)},
    {Filesystem, "[method]descriptor.write",
     bind<fileWrite>("(self:&descriptor,buffer:list<u8>,offset:u64)->result<"
                     "u64,fs-error-code>",
                     CanonicalOptions::Memory)},
    {"wasi:clocks/monotonic-clock@0.2.0", "subscribe-duration",
     bind<subscribeDuration>("(when:u64)->+pollable")},
    {"wasi:cli/terminal-stdin@0.2.0", "get-terminal-stdin",
     bind<terminal<Kind::TerminalInput, &Config::StdinIsTerminal>>(
         "()->option<+terminal-input>", CanonicalOptions::Memory)},
    {"wasi:cli/terminal-stdout@0.2.0", "get-terminal-stdout",
     bind<terminal<Kind::TerminalOutput, &Config::StdoutIsTerminal>>(
         "()->option<+terminal-output>", CanonicalOptions::Memory)},
    {"wasi:cli/terminal-stderr@0.2.0", "get-terminal-stderr",
     bind<terminal<Kind::TerminalOutput, &Config::StderrIsTerminal>>(
         "()->option<+terminal-output>", CanonicalOptions::Memory)},
    {"wasi:cli/environment@0.2.0", "get-arguments",
     bind<strings<false>>("()->list<string>", CanonicalOptions::Realloc)},
    {"wasi:cli/environment@0.2.0", "get-environment",
     bind<strings<true>>("()->list<tuple<string,string>>",
                         CanonicalOptions::Realloc)},
    {"wasi:cli/environment@0.2.0", "initial-cwd",
     bind<cwd>("()->option<string>", CanonicalOptions::Realloc)},
    {"wasi:cli/exit@0.2.0", "exit",
     bind<exitComponent>("(status:result<_,_>)->_")},
    {Poll, "poll",
     bind<poll>("(in:list<&pollable>)->list<u32>", CanonicalOptions::Realloc)},
    {Streams, "[method]input-stream.read",
     bind<read>("(self:&input-stream,len:u64)->result<list<u8>,stream-error>",
                CanonicalOptions::Realloc)},
    {Streams, "[method]input-stream.blocking-read",
     bind<read>("(self:&input-stream,len:u64)->result<list<u8>,stream-error>",
                CanonicalOptions::Realloc)},
    {Streams, "[method]input-stream.skip",
     bind<skip>("(self:&input-stream,len:u64)->result<u64,stream-error>",
                CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.check-write",
     bind<checkWrite>("(self:&output-stream)->result<u64,stream-error>",
                      CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.write",
     bind<permittedWrite>(
         "(self:&output-stream,contents:list<u8>)->result<_,stream-error>",
         CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.flush",
     bind<flush>("(self:&output-stream)->result<_,stream-error>",
                 CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.blocking-flush",
     bind<flush>("(self:&output-stream)->result<_,stream-error>",
                 CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.splice",
     bind<consume<true>>("(self:&output-stream,src:&input-stream,len:u64)->"
                         "result<u64,stream-error>",
                         CanonicalOptions::Memory)},

    {"wasi:cli/stdin@0.2.0", "get-stdin",
     bind<make<Kind::Input>>("()->+input-stream")},
    {"wasi:cli/stdout@0.2.0", "get-stdout",
     bind<getOutput<false>>("()->+output-stream")},
    {"wasi:cli/stderr@0.2.0", "get-stderr",
     bind<getOutput<true>>("()->+output-stream")},
    {Streams, "[method]output-stream.blocking-write-and-flush",
     bind<write>(
         "(self:&output-stream,contents:list<u8>)->result<_,stream-error>",
         CanonicalOptions::Memory)},
    {Streams, "[method]output-stream.blocking-splice",
     bind<consume<true>>("(self:&output-stream,src:&input-stream,len:u64)->"
                         "result<u64,stream-error>",
                         CanonicalOptions::Memory)},
    {Streams, "[method]input-stream.blocking-skip",
     bind<skip>("(self:&input-stream,len:u64)->result<u64,stream-error>",
                CanonicalOptions::Memory)},
    {Streams, "[method]input-stream.subscribe",
     bind<subscribe<Kind::Input>>("(self:&input-stream)->+pollable")},
    {Streams, "[method]output-stream.subscribe",
     bind<subscribe<Kind::Output>>("(self:&output-stream)->+pollable")},
    {Poll, "[method]pollable.ready", bind<ready>("(self:&pollable)->bool")},
    {Poll, "[method]pollable.block", bind<block>("(self:&pollable)->_")},
    {"wasi:sockets/instance-network@0.2.0", "instance-network",
     bind<make<Kind::Network>>("()->+network")},
    {Lookup, "resolve-addresses",
     bind<resolve>("(network:&network,name:string)->result<+resolve-address-"
                   "stream,error-code>",
                   CanonicalOptions::Memory)},
    {Lookup, "[method]resolve-address-stream.resolve-next-address",
     bind<nextAddress>("(self:&resolve-address-stream)->result<option<ip-"
                       "address>,error-code>",
                       CanonicalOptions::Memory)},
    {Lookup, "[method]resolve-address-stream.subscribe",
     bind<subscribe<Kind::Addresses>>(
         "(self:&resolve-address-stream)->+pollable")},
    {"wasi:sockets/tcp-create-socket@0.2.0", "create-tcp-socket",
     bind<socket>(
         "(address-family:ip-address-family)->result<+tcp-socket,error-code>",
         CanonicalOptions::Memory)},
    {TCP, "[method]tcp-socket.start-connect",
     bind<connect>("(self:&tcp-socket,network:&network,remote-address:ip-"
                   "socket-address)->result<_,error-code>",
                   CanonicalOptions::Memory)},
    {TCP, "[method]tcp-socket.finish-connect",
     bind<finish>("(self:&tcp-socket)->result<tuple<+input-stream,+output-"
                  "stream>,error-code>",
                  CanonicalOptions::Memory)},
    {TCP, "[method]tcp-socket.subscribe",
     bind<subscribe<Kind::Socket>>("(self:&tcp-socket)->+pollable")},
    {HTTP, "[constructor]fields", bind<make<Kind::Fields>>("()->+fields")},
    {HTTP, "[constructor]outgoing-request",
     bind<request>("(headers:+fields)->+outgoing-request")},
    {HTTP, "[method]outgoing-request.set-authority",
     bind<setPart<false>>(
         "(self:&outgoing-request,authority:option<string>)->result<_,_>",
         CanonicalOptions::Memory)},
    {HTTP, "[method]outgoing-request.set-path-with-query",
     bind<setPart<true>>(
         "(self:&outgoing-request,path-with-query:option<string>)->result<_,_>",
         CanonicalOptions::Memory)},
    {HTTP, "[method]future-incoming-response.subscribe",
     bind<subscribe<Kind::Future>>(
         "(self:&future-incoming-response)->+pollable")},
    {HTTP, "[method]future-incoming-response.get",
     bind<response>("(self:&future-incoming-response)->option<result<result<+"
                    "incoming-response,http-error-code>,_>>",
                    CanonicalOptions::Realloc)},
    {HTTP, "[method]incoming-response.status",
     bind<status>("(self:&incoming-response)->u16")},
    {"wasi:http/outgoing-handler@0.2.0", "handle",
     bind<handle>("(request:+outgoing-request,options:option<+request-options>)"
                  "->result<+future-incoming-response,http-error-code>",
                  CanonicalOptions::Realloc)},
};
} // namespace

const Binding &lookup(std::string_view Interface, std::string_view Name) {
  for (auto &F : Functions) {
    if (F.Interface == Interface && F.Name == Name) {
      return F.Function;
    }
  }
  throw common::getError(ErrorCode::UnknownImport);
}
const Binding &drop(std::string_view Resource) {
  for (auto &R : Resources) {
    if (R.Name == Resource) {
      return R.Drop;
    }
  }
  throw common::getError(ErrorCode::UnknownImport);
}
bool exportsResource(std::string_view Interface, std::string_view Resource) {
  for (auto &R : Resources) {
    if (R.Interface == Interface && R.Name == Resource) {
      return true;
    }
  }
  return false;
}
} // namespace zen::host::p2
