// Copyright (C) 2027 the DTVM authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef ZEN_ACTION_COMPONENT_READER_H
#define ZEN_ACTION_COMPONENT_READER_H
#include "common/errors.h"
#include "utils/unicode.h"
#include <string_view>
namespace zen::action::component {
using common::ErrorCode;
using common::getError;
[[noreturn]] inline void unsupported(const char *Feature) {
  throw common::getErrorWithExtraMessage(ErrorCode::UnsupportedComponentFeature,
                                         Feature);
}

class Reader {
  std::string_view Bytes;

public:
  explicit Reader(std::string_view Data) : Bytes(Data) {}

  bool empty() const { return Bytes.empty(); }

  std::string_view take(size_t N) {
    if (N > Bytes.size()) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    auto Result = Bytes.substr(0, N);
    Bytes.remove_prefix(N);
    return Result;
  }

  void expect(uint8_t B) {
    if (byte() != B) {
      unsupported("unexpected component encoding");
    }
  }

  uint8_t peek() const {
    if (empty()) {
      throw getError(ErrorCode::UnexpectedEnd);
    }
    return static_cast<uint8_t>(Bytes.front());
  }

  uint8_t byte() { return static_cast<uint8_t>(take(1).front()); }

  uint32_t u32() { return readIndex(byte(), false); }

  uint32_t readIndex(uint8_t First, bool Signed) {
    uint32_t Value = 0;
    for (unsigned Shift = 0; Shift < 35; Shift += 7) {
      uint8_t B = Shift ? byte() : First;
      if (Shift == 28 && (B & 0x70)) {
        throw getError(ErrorCode::LEBIntTooLarge);
      }
      Value |= uint32_t(B & 0x7f) << Shift;
      if (!(B & 0x80)) {
        if (Signed && (B & 0x40)) {
          throw getError(ErrorCode::InvalidType);
        }
        return Value;
      }
    }
    throw getError(ErrorCode::LEBIntTooLong);
  }

  std::string_view name() {
    auto Name = take(u32());
    if (Name.size() > common::PresetMaxNameLength) {
      throw getError(ErrorCode::SectionSizeTooLarge);
    }
    if (!utils::validateUTF8String(
            reinterpret_cast<const uint8_t *>(Name.data()), Name.size())) {
      throw getError(ErrorCode::InvalidUTF8Encoding);
    }
    return Name;
  }

  // Accept only the lowercase kebab-case subset of component labels.
  std::string_view label() { return label(name()); }
  // A plain label or namespace:package/interface[@major.minor.patch].
  static void interfaceName(std::string_view Name) {
    if (Name.find(':') == Name.npos) {
      label(Name);
      return;
    }
    auto Part = [&](char Separator) {
      auto End = Name.find(Separator);
      if (End == Name.npos) {
        unsupported("qualified interface name");
      }
      auto Value = Name.substr(0, End);
      Name.remove_prefix(End + 1);
      return Value;
    };
    label(Part(':'));
    label(Part('/'));
    if (Name.find('@') == Name.npos) {
      label(Name);
      return;
    }
    label(Part('@'));
    for (int I = 0; I < 3; ++I) {
      auto Number = I == 2 ? Name : Part('.');
      if (Number.empty() || (Number.size() > 1 && Number.front() == '0') ||
          Number.find_first_not_of("0123456789") != Number.npos) {
        unsupported("interface version");
      }
    }
  }

  static std::string_view label(std::string_view Name) {
    bool NeedLetter = true;
    for (char C : Name) {
      if (C >= 'a' && C <= 'z') {
        NeedLetter = false;
      } else if (!NeedLetter && C == '-') {
        NeedLetter = true;
      } else if (NeedLetter || C < '0' || C > '9') {
        unsupported("label");
      }
    }
    if (NeedLetter) {
      unsupported("label");
    }
    return Name;
  }
};
} // namespace zen::action::component
#endif
