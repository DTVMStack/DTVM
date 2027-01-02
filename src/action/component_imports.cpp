// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#include "action/component_imports.h"

namespace zen::action::component {
namespace {
void check(bool Ok) {
  if (!Ok) {
    throw getError(ErrorCode::TypeMismatch);
  }
}

// Normalize only the supported WIT types. Labels cannot contain punctuation,
// so structural signatures are unambiguous. Cap expansion of repeated types.
using Type = InterfaceType;
constexpr size_t MaxShape = 2048;

std::string named(std::string_view Name, const std::string &Shape) {
  static const std::map<std::string_view, std::string_view> Filesystem = {
      {"descriptor-type", "enum<unknown,block-device,character-device,"
                          "directory,fifo,symbolic-link,regular-file,socket>"},
      {"path-flags", "flags<symlink-follow>"},
      {"open-flags", "flags<create,directory,exclusive,truncate>"},
      {"descriptor-flags",
       "flags<read,write,file-integrity-sync,data-integrity-sync,requested-"
       "write-sync,mutate-directory>"},
      {"error-code",
       "enum<access,would-block,already,bad-descriptor,busy,deadlock,quota,"
       "exist,file-too-large,illegal-byte-sequence,in-progress,interrupted,"
       "invalid,io,is-directory,loop,too-many-links,message-size,name-too-long,"
       "no-device,no-entry,no-lock,insufficient-memory,insufficient-space,not-"
       "directory,not-empty,not-recoverable,unsupported,no-tty,no-such-device,"
       "overflow,not-permitted,pipe,read-only,invalid-seek,text-file-busy,"
       "cross-device>"}};
  auto File = Filesystem.find(Name);
  if (File != Filesystem.end() && File->second == Shape) {
    return "fs-" + std::string(Name);
  }
  static const std::map<std::string_view, std::string_view> Shapes = {
      {"stream-error", "variant<last-operation-failed:+error,closed:_>"},
      {"ip-address-family", "enum<ipv4,ipv6>"},
      {"ipv4-address", "tuple<u8,u8,u8,u8>"},
      {"ipv6-address", "tuple<u16,u16,u16,u16,u16,u16,u16,u16>"},
      {"ip-address", "variant<ipv4:ipv4-address,ipv6:ipv6-address>"},
      {"ipv4-socket-address", "record<port:u16,address:ipv4-address>"},
      {"ipv6-socket-address",
       "record<port:u16,flow-info:u32,address:ipv6-address,scope-id:u32>"},
      {"ip-socket-address",
       "variant<ipv4:ipv4-socket-address,ipv6:ipv6-socket-address>"},
      {"error-code", "enum<unknown,access-denied,not-supported,invalid-"
                     "argument,out-of-memory,timeout,"
                     "concurrency-conflict,not-in-progress,would-block,invalid-"
                     "state,new-socket-limit,address-not-bindable,"
                     "address-in-use,remote-unreachable,connection-refused,"
                     "connection-reset,connection-aborted,"
                     "datagram-too-large,name-unresolvable,temporary-resolver-"
                     "failure,permanent-resolver-failure>"},
      {"DNS-error-payload",
       "record<rcode:option<string>,info-code:option<u16>>"},
      {"TLS-alert-received-payload",
       "record<alert-id:option<u8>,alert-message:option<string>>"},
      {"field-size-payload",
       "record<field-name:option<string>,field-size:option<u32>>"},
      {"http-error-code", "variant<DNS-timeout:_,DNS-error:DNS-error-payload,"
                          "destination-not-found:_,"
                          "destination-unavailable:_,destination-IP-prohibited:"
                          "_,destination-IP-unroutable:_,"
                          "connection-refused:_,connection-terminated:_,"
                          "connection-timeout:_,connection-read-timeout:_,"
                          "connection-write-timeout:_,connection-limit-reached:"
                          "_,TLS-protocol-error:_,TLS-certificate-error:_,"
                          "TLS-alert-received:TLS-alert-received-payload,HTTP-"
                          "request-denied:_,HTTP-request-length-required:_,"
                          "HTTP-request-body-size:option<u64>,HTTP-request-"
                          "method-invalid:_,HTTP-request-URI-invalid:_,"
                          "HTTP-request-URI-too-long:_,HTTP-request-header-"
                          "section-size:option<u32>,"
                          "HTTP-request-header-size:option<field-size-payload>,"
                          "HTTP-request-trailer-section-size:option<u32>,"
                          "HTTP-request-trailer-size:field-size-payload,HTTP-"
                          "response-incomplete:_,"
                          "HTTP-response-header-section-size:option<u32>,HTTP-"
                          "response-header-size:field-size-payload,"
                          "HTTP-response-body-size:option<u64>,HTTP-response-"
                          "trailer-section-size:option<u32>,"
                          "HTTP-response-trailer-size:field-size-payload,HTTP-"
                          "response-transfer-coding:option<string>,"
                          "HTTP-response-content-coding:option<string>,HTTP-"
                          "response-timeout:_,HTTP-upgrade-failed:_,"
                          "HTTP-protocol-error:_,loop-detected:_,configuration-"
                          "error:_,internal-error:option<string>>"}};
  if (Name == "error-code" && Shape == Shapes.at("http-error-code")) {
    return "http-error-code";
  }
  auto It = Shapes.find(Name);
  check(It != Shapes.end() && It->second == Shape && Name != "http-error-code");
  return std::string(Name);
}

struct Decoder {
  Reader &R;
  std::vector<Type> Types;
  const Type &at(uint32_t Index) const {
    check(Index < Types.size());
    return Types[Index];
  }
  std::string ref(Type::Category Kind) {
    auto &T = at(R.u32());
    check(T.Kind == Kind);
    return T.Shape;
  }
  std::string value() {
    switch (R.peek()) {
    case 0x7f:
      R.byte();
      return "bool";
    case 0x7d:
      R.byte();
      return "u8";
    case 0x7b:
      R.byte();
      return "u16";
    case 0x79:
      R.byte();
      return "u32";
    case 0x77:
      R.byte();
      return "u64";
    case 0x73:
      R.byte();
      return "string";
    default:
      // Only one-byte positive s33 type references.
      check(R.peek() < 64);
      return ref(Type::Value);
    }
  }
  std::string optional() {
    auto Tag = R.byte();
    check(Tag < 2);
    return Tag ? value() : "_";
  }
  std::string fields(uint8_t Tag) {
    bool LabelsOnly = Tag == 0x6d || Tag == 0x6e;
    std::string Shape;
    uint32_t Count = R.u32();
    check(Count <= 64);
    for (uint32_t I = 0; I < Count; ++I) {
      if (I) {
        Shape += ',';
      }
      if (Tag != 0x6f) {
        auto Label = R.name();
        check(!Label.empty() &&
              Label.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmn"
                                      "opqrstuvwxyz0123456789-") ==
                  std::string_view::npos);
        Shape += Label;
        if (!LabelsOnly) {
          Shape += ':';
        }
      }
      if (Tag == 0x71) {
        Shape += optional();
        R.expect(0);
      } else if (!LabelsOnly) {
        Shape += value();
      }
      check(Shape.size() <= MaxShape);
    }
    return Shape;
  }
  Type definition() {
    auto Tag = R.byte();
    switch (Tag) {
    case 0x40: {
      auto Params = fields(Tag);
      auto Form = R.byte();
      check(Form < 2);
      if (Form) {
        R.expect(0);
      }
      return {Type::Function, "(" + Params + ")->" + (Form ? "_" : value())};
    }
    case 0x72:
      return {Type::Value, "record<" + fields(Tag) + ">"};
    case 0x71:
      return {Type::Value, "variant<" + fields(Tag) + ">"};
    case 0x70:
      return {Type::Value, "list<" + value() + ">"};
    case 0x6f:
      return {Type::Value, "tuple<" + fields(Tag) + ">"};
    case 0x6e:
      return {Type::Value, "flags<" + fields(Tag) + ">"};
    case 0x6d:
      return {Type::Value, "enum<" + fields(Tag) + ">"};
    case 0x6b:
      return {Type::Value, "option<" + value() + ">"};
    case 0x6a: {
      auto Ok = optional();
      return {Type::Value, "result<" + Ok + "," + optional() + ">"};
    }
    case 0x69:
      return {Type::Value, "+" + ref(Type::Resource)};
    case 0x68:
      return {Type::Value, "&" + ref(Type::Resource)};
    default:
      unsupported("interface type");
    }
  }
};
} // namespace

void Interfaces::define(Reader &R, uint32_t Index) {
  check(Definitions.size() < 32);
  auto &Def = Definitions[Index];
  Decoder D{R, {}};
  R.expect(0x42);
  auto Count = R.u32();
  check(Count > 0 && Count <= 128);
  for (uint32_t I = 0; I < Count; ++I) {
    auto Tag = R.byte();
    if (Tag == 1) {
      auto T = D.definition();
      check(T.Shape.size() <= MaxShape);
      D.Types.push_back(std::move(T));
    } else if (Tag == 2) {
      R.expect(3);
      R.expect(2);
      R.expect(1);
      auto It = Aliases.find(R.u32());
      check(It != Aliases.end());
      D.Types.push_back(It->second);
    } else if (Tag == 4) {
      R.expect(0);
      auto Name = R.name();
      check(!Def.Types.count(Name) && !Def.Functions.count(Name));
      auto Kind = R.byte();
      if (Kind == 1) {
        Def.Functions.emplace(Name, D.ref(Type::Function));
        continue;
      }
      check(Kind == 3);
      auto Bound = R.byte();
      if (Bound == 1) {
        check(!Name.empty() && Name.size() <= 64);
        Def.Resources.insert(Name);
        D.Types.push_back({Type::Resource, std::string(Name)});
      } else {
        check(Bound == 0);
        auto T = D.at(R.u32());
        if (T.Kind == Type::Resource) {
          check(T.Shape == Name);
        } else {
          check(T.Kind == Type::Value);
          T.Shape = named(Name, T.Shape);
        }
        D.Types.push_back(std::move(T));
      }
      Def.Types.emplace(Name, D.Types.back());
    } else {
      unsupported("interface declaration");
    }
  }
}

void Interfaces::importInstance(Reader &R) {
  R.expect(0);
  auto Name = R.name();
  R.expect(5);
  auto It = Definitions.find(R.u32());
  check(It != Definitions.end() && Names.insert(Name).second);
  const auto &Def = It->second;
  check(!Def.Functions.empty() || !Def.Resources.empty());
  for (auto &[Field, T] : Def.Types) {
    if (T.Kind == Type::Value) {
      if (T.Shape.rfind("fs-", 0) == 0) {
        check(Name == "wasi:filesystem/types@0.2.0");
        continue;
      }
      auto Owner = T.Shape == "stream-error" ? "wasi:io/streams@0.2.0"
                   : (T.Shape == "http-error-code" ||
                      Field.find("-payload") != std::string_view::npos)
                       ? "wasi:http/types@0.2.0"
                       : "wasi:sockets/network@0.2.0";
      check(Name == Owner);
    }
  }
  for (auto Resource : Def.Resources) {
    check(host::p2::exportsResource(Name, Resource));
  }
  for (auto &[Field, Sig] : Def.Functions) {
    check(host::p2::lookup(Name, Field).Signature == Sig);
  }
  Imports.emplace_back(Name, &Def);
}
void Interfaces::aliasType(Reader &R, uint32_t Index) {
  auto Instance = R.u32();
  check(Instance < Imports.size());
  auto &Types = Imports[Instance].second->Types;
  auto It = Types.find(R.name());
  check(It != Types.end());
  Aliases.emplace(Index, It->second);
}
const Binding &Interfaces::aliasFunction(Reader &R) {
  auto Instance = R.u32();
  check(Instance < Imports.size());
  auto &[InterfaceName, Def] = Imports[Instance];
  auto Name = R.name();
  check(Def->Functions.count(Name));
  return host::p2::lookup(InterfaceName, Name);
}
const Binding &Interfaces::drop(uint32_t Index) {
  auto It = Aliases.find(Index);
  check(It != Aliases.end() && It->second.Kind == Type::Resource);
  return host::p2::drop(It->second.Shape);
}
} // namespace zen::action::component
