// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#include "antidetect_config.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <utility>
#include <vector>

#include "antidetect_prng.h"

namespace antidetect {
namespace {

constexpr int kMaxJsonDepth = 64;

// Minimal zero-dependency RFC 8259 JSON DOM value.
struct JsonValue {
  using Object = std::map<std::string, JsonValue>;
  using Array = std::vector<JsonValue>;

  enum class Type { kNull, kBool, kInt, kDouble, kString, kArray, kObject };

  Type type = Type::kNull;
  bool bool_val = false;
  int64_t int_val = 0;
  double double_val = 0.0;
  std::string str_val;
  Array array_val;
  Object object_val;

  bool IsNull() const noexcept { return type == Type::kNull; }
  bool IsBool() const noexcept { return type == Type::kBool; }
  bool IsInt() const noexcept { return type == Type::kInt; }
  bool IsNumber() const noexcept {
    return type == Type::kInt || type == Type::kDouble;
  }
  bool IsString() const noexcept { return type == Type::kString; }
  bool IsArray() const noexcept { return type == Type::kArray; }
  bool IsObject() const noexcept { return type == Type::kObject; }

  double AsDouble() const noexcept {
    if (type == Type::kInt) {
      return static_cast<double>(int_val);
    }
    return double_val;
  }

  bool AsInt(int* out) const noexcept {
    if (type == Type::kInt) {
      if (int_val < std::numeric_limits<int>::min() ||
          int_val > std::numeric_limits<int>::max()) {
        return false;
      }
      *out = static_cast<int>(int_val);
      return true;
    }
    if (type == Type::kDouble && std::isfinite(double_val)) {
      const double rounded = std::trunc(double_val);
      if (rounded == double_val &&
          rounded >= static_cast<double>(std::numeric_limits<int>::min()) &&
          rounded <= static_cast<double>(std::numeric_limits<int>::max())) {
        *out = static_cast<int>(rounded);
        return true;
      }
    }
    return false;
  }

  bool AsUint32(uint32_t* out) const noexcept {
    if (type == Type::kInt) {
      if (int_val < 0 ||
          int_val > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        return false;
      }
      *out = static_cast<uint32_t>(int_val);
      return true;
    }
    if (type == Type::kDouble && std::isfinite(double_val)) {
      const double rounded = std::trunc(double_val);
      if (rounded == double_val && rounded >= 0.0 &&
          rounded <= static_cast<double>(std::numeric_limits<uint32_t>::max())) {
        *out = static_cast<uint32_t>(rounded);
        return true;
      }
    }
    return false;
  }
};

void AppendUtf8(std::string* out, uint32_t cp) {
  if (cp <= 0x7FU) {
    out->push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFU) {
    out->push_back(static_cast<char>(0xC0U | ((cp >> 6) & 0x1FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0xFFFFU) {
    out->push_back(static_cast<char>(0xE0U | ((cp >> 12) & 0x0FU)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp <= 0x10FFFFU) {
    out->push_back(static_cast<char>(0xF0U | ((cp >> 18) & 0x07U)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out->push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

class JsonParser {
 public:
  explicit JsonParser(std::string_view input) : input_(input) {
    // Strip optional UTF-8 BOM.
    if (input_.size() >= 3 &&
        static_cast<unsigned char>(input_[0]) == 0xEF &&
        static_cast<unsigned char>(input_[1]) == 0xBB &&
        static_cast<unsigned char>(input_[2]) == 0xBF) {
      pos_ = 3;
    }
  }

  bool Parse(JsonValue* out, std::string* error_out) {
    SkipWhitespace();
    if (!ParseValue(out, 0)) {
      if (error_out) {
        *error_out = error_;
      }
      return false;
    }
    SkipWhitespace();
    if (pos_ != input_.size()) {
      SetError("Unexpected trailing characters after JSON value");
      if (error_out) {
        *error_out = error_;
      }
      return false;
    }
    return true;
  }

 private:
  void SetError(const std::string& msg) {
    if (error_.empty()) {
      std::ostringstream oss;
      oss << "JSON parse error at offset " << pos_ << ": " << msg;
      error_ = oss.str();
    }
  }

  bool Eof() const noexcept { return pos_ >= input_.size(); }

  char Peek() const noexcept { return Eof() ? '\0' : input_[pos_]; }

  void SkipWhitespace() noexcept {
    while (!Eof()) {
      const char c = input_[pos_];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        ++pos_;
      } else {
        break;
      }
    }
  }

  bool Consume(char expected) {
    if (Eof() || input_[pos_] != expected) {
      return false;
    }
    ++pos_;
    return true;
  }

  bool ParseValue(JsonValue* out, int depth) {
    if (depth > kMaxJsonDepth) {
      SetError("Maximum JSON nesting depth exceeded");
      return false;
    }
    SkipWhitespace();
    if (Eof()) {
      SetError("Unexpected end of input");
      return false;
    }
    const char c = Peek();
    if (c == '{') {
      return ParseObject(out, depth + 1);
    }
    if (c == '[') {
      return ParseArray(out, depth + 1);
    }
    if (c == '"') {
      out->type = JsonValue::Type::kString;
      return ParseString(&out->str_val);
    }
    if (c == 't') {
      if (input_.substr(pos_, 4) == "true") {
        pos_ += 4;
        out->type = JsonValue::Type::kBool;
        out->bool_val = true;
        return true;
      }
      SetError("Invalid literal");
      return false;
    }
    if (c == 'f') {
      if (input_.substr(pos_, 5) == "false") {
        pos_ += 5;
        out->type = JsonValue::Type::kBool;
        out->bool_val = false;
        return true;
      }
      SetError("Invalid literal");
      return false;
    }
    if (c == 'n') {
      if (input_.substr(pos_, 4) == "null") {
        pos_ += 4;
        out->type = JsonValue::Type::kNull;
        return true;
      }
      SetError("Invalid literal");
      return false;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      return ParseNumber(out);
    }
    SetError("Unexpected token");
    return false;
  }

  bool ParseObject(JsonValue* out, int depth) {
    if (!Consume('{')) {
      SetError("Expected '{'");
      return false;
    }
    out->type = JsonValue::Type::kObject;
    out->object_val.clear();

    SkipWhitespace();
    if (Consume('}')) {
      return true;
    }

    while (true) {
      SkipWhitespace();
      std::string key;
      if (!ParseString(&key)) {
        return false;
      }
      SkipWhitespace();
      if (!Consume(':')) {
        SetError("Expected ':' after object key");
        return false;
      }
      JsonValue value;
      if (!ParseValue(&value, depth)) {
        return false;
      }
      out->object_val[std::move(key)] = std::move(value);

      SkipWhitespace();
      if (Consume(',')) {
        continue;
      }
      if (Consume('}')) {
        return true;
      }
      SetError("Expected ',' or '}' in object");
      return false;
    }
  }

  bool ParseArray(JsonValue* out, int depth) {
    if (!Consume('[')) {
      SetError("Expected '['");
      return false;
    }
    out->type = JsonValue::Type::kArray;
    out->array_val.clear();

    SkipWhitespace();
    if (Consume(']')) {
      return true;
    }

    while (true) {
      JsonValue elem;
      if (!ParseValue(&elem, depth)) {
        return false;
      }
      out->array_val.push_back(std::move(elem));

      SkipWhitespace();
      if (Consume(',')) {
        continue;
      }
      if (Consume(']')) {
        return true;
      }
      SetError("Expected ',' or ']' in array");
      return false;
    }
  }

  bool ParseHex4(uint32_t* out) {
    if (pos_ + 4 > input_.size()) {
      SetError("Truncated \\uXXXX escape");
      return false;
    }
    uint32_t val = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = input_[pos_++];
      val <<= 4;
      if (c >= '0' && c <= '9') {
        val |= static_cast<uint32_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        val |= static_cast<uint32_t>(10 + (c - 'a'));
      } else if (c >= 'A' && c <= 'F') {
        val |= static_cast<uint32_t>(10 + (c - 'A'));
      } else {
        SetError("Invalid hex digit in \\uXXXX escape");
        return false;
      }
    }
    *out = val;
    return true;
  }

  bool ParseString(std::string* out) {
    if (!Consume('"')) {
      SetError("Expected '\"'");
      return false;
    }
    out->clear();
    while (!Eof()) {
      const char c = input_[pos_++];
      if (c == '"') {
        return true;
      }
      if (static_cast<unsigned char>(c) < 0x20U) {
        SetError("Unescaped control character in string");
        return false;
      }
      if (c == '\\') {
        if (Eof()) {
          SetError("Truncated escape sequence");
          return false;
        }
        const char esc = input_[pos_++];
        switch (esc) {
          case '"':
            out->push_back('"');
            break;
          case '\\':
            out->push_back('\\');
            break;
          case '/':
            out->push_back('/');
            break;
          case 'b':
            out->push_back('\b');
            break;
          case 'f':
            out->push_back('\f');
            break;
          case 'n':
            out->push_back('\n');
            break;
          case 'r':
            out->push_back('\r');
            break;
          case 't':
            out->push_back('\t');
            break;
          case 'u': {
            uint32_t cp = 0;
            if (!ParseHex4(&cp)) {
              return false;
            }
            // Handle UTF-16 surrogate pairs.
            if (cp >= 0xD800U && cp <= 0xDBFFU) {
              if (pos_ + 2 <= input_.size() && input_[pos_] == '\\' &&
                  input_[pos_ + 1] == 'u') {
                pos_ += 2;
                uint32_t low = 0;
                if (!ParseHex4(&low)) {
                  return false;
                }
                if (low < 0xDC00U || low > 0xDFFFU) {
                  SetError("Invalid UTF-16 low surrogate");
                  return false;
                }
                cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
              } else {
                SetError("Unpaired UTF-16 high surrogate");
                return false;
              }
            } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
              SetError("Unpaired UTF-16 low surrogate");
              return false;
            }
            AppendUtf8(out, cp);
            break;
          }
          default:
            SetError("Invalid escape character");
            return false;
        }
      } else {
        out->push_back(c);
      }
    }
    SetError("Unterminated string literal");
    return false;
  }

  bool ParseNumber(JsonValue* out) {
    const size_t start = pos_;
    if (Peek() == '-') {
      ++pos_;
    }
    if (Eof()) {
      SetError("Invalid number");
      return false;
    }
    if (Peek() == '0') {
      ++pos_;
    } else if (Peek() >= '1' && Peek() <= '9') {
      while (!Eof() && Peek() >= '0' && Peek() <= '9') {
        ++pos_;
      }
    } else {
      SetError("Invalid number");
      return false;
    }

    bool is_float = false;
    if (!Eof() && Peek() == '.') {
      is_float = true;
      ++pos_;
      if (Eof() || Peek() < '0' || Peek() > '9') {
        SetError("Invalid fractional number");
        return false;
      }
      while (!Eof() && Peek() >= '0' && Peek() <= '9') {
        ++pos_;
      }
    }

    if (!Eof() && (Peek() == 'e' || Peek() == 'E')) {
      is_float = true;
      ++pos_;
      if (!Eof() && (Peek() == '+' || Peek() == '-')) {
        ++pos_;
      }
      if (Eof() || Peek() < '0' || Peek() > '9') {
        SetError("Invalid exponent in number");
        return false;
      }
      while (!Eof() && Peek() >= '0' && Peek() <= '9') {
        ++pos_;
      }
    }

    const std::string token(input_.substr(start, pos_ - start));
    if (!is_float) {
      char* endptr = nullptr;
      errno = 0;
      const long long parsed = std::strtoll(token.c_str(), &endptr, 10);
      if (errno == 0 && endptr == token.c_str() + token.size()) {
        out->type = JsonValue::Type::kInt;
        out->int_val = static_cast<int64_t>(parsed);
        out->double_val = static_cast<double>(parsed);
        return true;
      }
    }

    char* endptr = nullptr;
    errno = 0;
    const double parsed = std::strtod(token.c_str(), &endptr);
    if (errno != 0 || endptr != token.c_str() + token.size() ||
        !std::isfinite(parsed)) {
      SetError("Number out of range");
      return false;
    }
    out->type = JsonValue::Type::kDouble;
    out->double_val = parsed;
    return true;
  }

  std::string_view input_;
  size_t pos_ = 0;
  std::string error_;
};

std::string ToLowerAscii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (char c : sv) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

std::string TrimAscii(std::string_view sv) {
  size_t begin = 0;
  while (begin < sv.size() &&
         std::isspace(static_cast<unsigned char>(sv[begin]))) {
    ++begin;
  }
  size_t end = sv.size();
  while (end > begin &&
         std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
    --end;
  }
  return std::string(sv.substr(begin, end - begin));
}

uint32_t DeriveNonZeroU32(uint64_t base_seed,
                          uint64_t domain_salt,
                          std::string_view label) noexcept {
  uint64_t derived = DeriveSubSeed(base_seed, domain_salt, label);
  uint32_t val = static_cast<uint32_t>(derived >> 32);
  if (val == 0) {
    val = static_cast<uint32_t>(derived & 0xFFFFFFFFULL);
  }
  return val == 0 ? 1U : val;
}

const JsonValue* FindKey(const JsonValue::Object& obj, const std::string& key) {
  auto it = obj.find(key);
  return (it == obj.end()) ? nullptr : &it->second;
}

bool ParseDisabledModules(const JsonValue& val,
                          std::vector<std::string>* out,
                          std::string* error_out) {
  out->clear();
  if (val.IsArray()) {
    for (const auto& elem : val.array_val) {
      if (!elem.IsString()) {
        if (error_out) {
          *error_out = "disabled_modules array elements must be strings";
        }
        return false;
      }
      const std::string item = TrimAscii(elem.str_val);
      if (!item.empty()) {
        out->push_back(item);
      }
    }
    return true;
  }
  if (val.IsString()) {
    std::string_view sv(val.str_val);
    size_t start = 0;
    while (start <= sv.size()) {
      size_t comma = sv.find(',', start);
      std::string_view part = (comma == std::string_view::npos)
                                  ? sv.substr(start)
                                  : sv.substr(start, comma - start);
      const std::string item = TrimAscii(part);
      if (!item.empty()) {
        out->push_back(item);
      }
      if (comma == std::string_view::npos) {
        break;
      }
      start = comma + 1;
    }
    return true;
  }
  if (error_out) {
    *error_out = "disabled_modules must be an array of strings or CSV string";
  }
  return false;
}

// Lock-free singleton storage: heap-allocated function-local statics avoid
// exit-time destructors (-Wexit-time-destructors). Writes take ConfigMutex()
// and append immutable snapshots into ProfileArena() so active pointers remain
// valid forever.
std::mutex& ConfigMutex() noexcept {
  static std::mutex* mutex = new std::mutex();
  return *mutex;
}
std::atomic<const AntidetectProfile*> g_active_profile{nullptr};
std::vector<std::unique_ptr<AntidetectProfile>>& ProfileArena() noexcept {
  static auto* arena = new std::vector<std::unique_ptr<AntidetectProfile>>();
  return *arena;
}

const AntidetectProfile& DefaultProfile() noexcept {
  static const AntidetectProfile kDefault = []() {
    AntidetectProfile p;
    p.schema_version = 2;
    p.profile_id = "default";
    p.os = "macos";
    p.brand = "Chrome";
    p.platform_version = "15.8.0";
    p.seed = 0;
    p.audio_seed = 0;
    p.client_rects_seed = 0;
    p.hardware_concurrency = 8;
    p.device_memory = 8;
    p.window_width = 1440;
    p.window_height = 900;
    p.screen_width = 1728;
    p.screen_height = 1117;
    p.avail_width = 1728;
    p.avail_height = 1057;
    p.dpr = 2.0;
    p.chrome_webgl_vendor = "Google Inc. (Apple)";
    p.chrome_webgl_renderer =
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)";
    p.webgl_vendor = "Apple";
    p.webgl_renderer = "Apple M1, or similar";
    p.timezone = "UTC";
    return p;
  }();
  return kDefault;
}

}  // namespace

bool AntidetectProfile::ValidateCoherence(std::string* error_out) const {
  return antidetect::ValidateCoherence(*this, error_out);
}

bool ValidateCoherence(const AntidetectProfile& profile,
                       std::string* error_out) {
  auto fail = [error_out](const std::string& msg) -> bool {
    if (error_out) {
      *error_out = msg;
    }
    return false;
  };

  if (profile.window_width <= 0 || profile.window_height <= 0 ||
      profile.avail_width <= 0 || profile.avail_height <= 0 ||
      profile.screen_width <= 0 || profile.screen_height <= 0) {
    return fail("Window, avail, and screen dimensions must all be positive");
  }

  if (profile.window_width > profile.avail_width ||
      profile.avail_width > profile.screen_width) {
    std::ostringstream oss;
    oss << "Horizontal geometry coherence violated: window_width("
        << profile.window_width << ") <= avail_width(" << profile.avail_width
        << ") <= screen_width(" << profile.screen_width << ") required";
    return fail(oss.str());
  }

  if (profile.window_height > profile.avail_height ||
      profile.avail_height > profile.screen_height) {
    std::ostringstream oss;
    oss << "Vertical geometry coherence violated: window_height("
        << profile.window_height << ") <= avail_height(" << profile.avail_height
        << ") <= screen_height(" << profile.screen_height << ") required";
    return fail(oss.str());
  }

  if (profile.hardware_concurrency <= 0) {
    return fail("hardware_concurrency must be > 0");
  }

  switch (profile.device_memory) {
    case 2:
    case 4:
    case 8:
    case 16:
    case 32:
      break;
    default: {
      std::ostringstream oss;
      oss << "device_memory(" << profile.device_memory
          << ") must be one of {2, 4, 8, 16, 32}";
      return fail(oss.str());
    }
  }

  if (!std::isfinite(profile.dpr) || profile.dpr <= 0.0) {
    return fail("dpr must be a finite positive number");
  }

  const std::string os_lower = ToLowerAscii(profile.os);
  if (os_lower == "macos" || os_lower == "mac") {
    const std::string combined = ToLowerAscii(profile.ActiveWebGLVendor()) +
                                 " " +
                                 ToLowerAscii(profile.ActiveWebGLRenderer());
    if (combined.find("direct3d11") != std::string::npos ||
        combined.find("d3d11") != std::string::npos ||
        combined.find("direct3d") != std::string::npos) {
      return fail(
          "macOS profile must not contain Direct3D11/D3D11 in active WebGL "
          "vendor/renderer");
    }
  }

  return true;
}

bool ParseProfileJson(std::string_view json_text,
                      AntidetectProfile* out_profile,
                      std::string* error_out) {
  if (!out_profile) {
    if (error_out) {
      *error_out = "out_profile must not be null";
    }
    return false;
  }

  JsonValue root;
  JsonParser parser(json_text);
  if (!parser.Parse(&root, error_out)) {
    return false;
  }
  if (!root.IsObject()) {
    if (error_out) {
      *error_out = "Profile JSON root must be an object";
    }
    return false;
  }

  const auto& obj = root.object_val;
  AntidetectProfile p;

  auto get_string = [&](const JsonValue::Object& m, const std::string& key,
                        std::string* dst) -> bool {
    const JsonValue* v = FindKey(m, key);
    if (!v || v->IsNull()) {
      return true;
    }
    if (!v->IsString()) {
      if (error_out) {
        *error_out = "Expected string for field '" + key + "'";
      }
      return false;
    }
    *dst = v->str_val;
    return true;
  };

  auto get_int = [&](const JsonValue::Object& m, const std::string& key,
                     int* dst, bool* found) -> bool {
    const JsonValue* v = FindKey(m, key);
    if (!v || v->IsNull()) {
      return true;
    }
    int parsed = 0;
    if (!v->AsInt(&parsed)) {
      if (error_out) {
        *error_out = "Expected integer for field '" + key + "'";
      }
      return false;
    }
    *dst = parsed;
    if (found) {
      *found = true;
    }
    return true;
  };

  auto get_u32 = [&](const JsonValue::Object& m, const std::string& key,
                     uint32_t* dst, bool* found) -> bool {
    const JsonValue* v = FindKey(m, key);
    if (!v || v->IsNull()) {
      return true;
    }
    uint32_t parsed = 0;
    if (!v->AsUint32(&parsed)) {
      if (error_out) {
        *error_out = "Expected uint32 for field '" + key + "'";
      }
      return false;
    }
    *dst = parsed;
    if (found) {
      *found = true;
    }
    return true;
  };

  auto get_double = [&](const JsonValue::Object& m, const std::string& key,
                        double* dst, bool* found) -> bool {
    const JsonValue* v = FindKey(m, key);
    if (!v || v->IsNull()) {
      return true;
    }
    if (!v->IsNumber()) {
      if (error_out) {
        *error_out = "Expected number for field '" + key + "'";
      }
      return false;
    }
    *dst = v->AsDouble();
    if (found) {
      *found = true;
    }
    return true;
  };

  bool has_schema_version = false;
  bool has_seed = false;
  bool has_audio_seed = false;
  bool has_rects_seed = false;
  bool has_hc = false;
  bool has_mem = false;
  bool has_win_w = false;
  bool has_win_h = false;
  bool has_scr_w = false;
  bool has_scr_h = false;
  bool has_avail_w = false;
  bool has_avail_h = false;
  bool has_dpr = false;

  if (!get_int(obj, "schema_version", &p.schema_version, &has_schema_version) ||
      !get_string(obj, "profile_id", &p.profile_id) ||
      !get_string(obj, "os", &p.os) ||
      !get_string(obj, "brand", &p.brand) ||
      !get_string(obj, "platform_version", &p.platform_version) ||
      !get_u32(obj, "seed", &p.seed, &has_seed) ||
      !get_u32(obj, "audio_seed", &p.audio_seed, &has_audio_seed) ||
      !get_u32(obj, "client_rects_seed", &p.client_rects_seed, &has_rects_seed) ||
      !get_int(obj, "hardware_concurrency", &p.hardware_concurrency, &has_hc) ||
      !get_int(obj, "device_memory", &p.device_memory, &has_mem) ||
      !get_int(obj, "window_width", &p.window_width, &has_win_w) ||
      !get_int(obj, "window_height", &p.window_height, &has_win_h) ||
      !get_int(obj, "screen_width", &p.screen_width, &has_scr_w) ||
      !get_int(obj, "screen_height", &p.screen_height, &has_scr_h) ||
      !get_int(obj, "avail_width", &p.avail_width, &has_avail_w) ||
      !get_int(obj, "avail_height", &p.avail_height, &has_avail_h) ||
      !get_double(obj, "dpr", &p.dpr, &has_dpr) ||
      !get_string(obj, "chrome_webgl_vendor", &p.chrome_webgl_vendor) ||
      !get_string(obj, "chrome_webgl_renderer", &p.chrome_webgl_renderer) ||
      !get_string(obj, "webgl_vendor", &p.webgl_vendor) ||
      !get_string(obj, "webgl_renderer", &p.webgl_renderer) ||
      !get_string(obj, "timezone", &p.timezone)) {
    return false;
  }

  // Parse top-level `"window": [width, height]`.
  if (const JsonValue* win = FindKey(obj, "window"); win && !win->IsNull()) {
    if (!win->IsArray() || win->array_val.size() != 2) {
      if (error_out) {
        *error_out = "Field 'window' must be a 2-element integer array";
      }
      return false;
    }
    int w = 0;
    int h = 0;
    if (!win->array_val[0].AsInt(&w) || !win->array_val[1].AsInt(&h)) {
      if (error_out) {
        *error_out = "Field 'window' elements must be integers";
      }
      return false;
    }
    if (!has_win_w) {
      p.window_width = w;
      has_win_w = true;
    }
    if (!has_win_h) {
      p.window_height = h;
      has_win_h = true;
    }
  }

  // Parse top-level `disabled_modules`.
  if (const JsonValue* dm = FindKey(obj, "disabled_modules");
      dm && !dm->IsNull()) {
    if (!ParseDisabledModules(*dm, &p.disabled_modules, error_out)) {
      return false;
    }
  }

  // Extract dotted keys from nested `camoufox_config` when top-level keys are
  // absent (Schema v1 and hybrid Schema v2 compatibility).
  if (const JsonValue* ccfg = FindKey(obj, "camoufox_config");
      ccfg && !ccfg->IsNull()) {
    if (!ccfg->IsObject()) {
      if (error_out) {
        *error_out = "Field 'camoufox_config' must be an object";
      }
      return false;
    }
    const auto& cm = ccfg->object_val;
    if (!has_hc &&
        !get_int(cm, "navigator.hardwareConcurrency", &p.hardware_concurrency,
                 &has_hc)) {
      return false;
    }
    if (!has_mem &&
        !get_int(cm, "navigator.deviceMemory", &p.device_memory, &has_mem)) {
      return false;
    }
    if (!has_win_w &&
        !get_int(cm, "window.outerWidth", &p.window_width, &has_win_w)) {
      return false;
    }
    if (!has_win_h &&
        !get_int(cm, "window.outerHeight", &p.window_height, &has_win_h)) {
      return false;
    }
    if (!has_scr_w &&
        !get_int(cm, "screen.width", &p.screen_width, &has_scr_w)) {
      return false;
    }
    if (!has_scr_h &&
        !get_int(cm, "screen.height", &p.screen_height, &has_scr_h)) {
      return false;
    }
    if (!has_avail_w &&
        !get_int(cm, "screen.availWidth", &p.avail_width, &has_avail_w)) {
      return false;
    }
    if (!has_avail_h &&
        !get_int(cm, "screen.availHeight", &p.avail_height, &has_avail_h)) {
      return false;
    }
    if (!has_dpr &&
        !get_double(cm, "window.devicePixelRatio", &p.dpr, &has_dpr)) {
      return false;
    }
    if (!has_dpr &&
        !get_double(cm, "screen.devicePixelRatio", &p.dpr, &has_dpr)) {
      return false;
    }
    if (p.timezone.empty() && !get_string(cm, "timezone", &p.timezone)) {
      return false;
    }
  }

  // Deterministic Schema v1 -> v2 fallback derivation for omitted fields.
  if (p.profile_id.empty()) {
    p.profile_id = "default";
  }
  if (p.brand.empty()) {
    p.brand = "Chrome";
  }
  if (p.platform_version.empty()) {
    const std::string os_lower = ToLowerAscii(p.os);
    if (os_lower == "macos" || os_lower == "mac") {
      p.platform_version = "15.8.0";
    } else if (os_lower == "windows" || os_lower == "win") {
      p.platform_version = "15.0.0";
    } else {
      p.platform_version = "6.6.0";
    }
  }

  // If `seed` was omitted (Schema v1), derive stably from `profile_id`.
  if (!has_seed) {
    p.seed = DeriveNonZeroU32(0ULL, kDomainSaltProfile, p.profile_id);
  }
  if (!has_audio_seed) {
    p.audio_seed = DeriveNonZeroU32(p.seed, kDomainSaltAudio, p.profile_id);
  }
  if (!has_rects_seed) {
    p.client_rects_seed =
        DeriveNonZeroU32(p.seed, kDomainSaltClientRects, p.profile_id);
  }

  // When screen/avail fields are omitted in a minimal profile, keep coherent
  // defaults relative to explicit window dimensions while never overriding
  // explicitly provided (potentially invalid) fields.
  if (!has_scr_w && has_win_w && p.screen_width < p.window_width) {
    p.screen_width = std::max(p.window_width + 128, 1728);
  }
  if (!has_scr_h && has_win_h && p.screen_height < p.window_height) {
    p.screen_height = std::max(p.window_height + 140, 1117);
  }
  if (!has_avail_w) {
    p.avail_width = p.screen_width;
  }
  if (!has_avail_h) {
    p.avail_height = std::max(p.window_height, p.screen_height - 60);
  }

  *out_profile = std::move(p);
  return true;
}

bool LoadProfileFromFile(const std::string& path,
                         AntidetectProfile* out_profile,
                         std::string* error_out) {
  std::ifstream ifs(path, std::ios::in | std::ios::binary);
  if (!ifs.is_open()) {
    if (error_out) {
      *error_out = "Failed to open profile file: " + path;
    }
    return false;
  }
  std::ostringstream buffer;
  buffer << ifs.rdbuf();
  if (ifs.bad()) {
    if (error_out) {
      *error_out = "Failed to read profile file: " + path;
    }
    return false;
  }
  return ParseProfileJson(buffer.str(), out_profile, error_out);
}

AntidetectProfile MakeProfileFromSeed(uint32_t seed) {
  struct WindowSpec {
    int win_w;
    int win_h;
    int scr_w;
    int scr_h;
    int avail_w;
    int avail_h;
  };
  static constexpr WindowSpec kMacWindows[] = {
      {1280, 820, 1728, 1117, 1728, 1057},
      {1344, 840, 1728, 1117, 1728, 1057},
      {1366, 854, 1920, 1080, 1920, 1020},
      {1408, 880, 1920, 1200, 1920, 1140},
      {1440, 900, 2560, 1440, 2560, 1380},
      {1472, 920, 2560, 1440, 2560, 1380},
      {1512, 940, 2560, 1600, 2560, 1540},
  };
  static constexpr int kConcurrencyPool[] = {6, 8, 10, 12, 16};
  static constexpr int kMemoryPool[] = {8, 16};
  struct GpuSpec {
    const char* chrome_vendor;
    const char* chrome_renderer;
    const char* native_vendor;
    const char* native_renderer;
  };
  static constexpr GpuSpec kMacGpus[] = {
      {"Google Inc. (Apple)",
       "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
       "Apple", "Apple M1, or similar"},
      {"Google Inc. (Apple)",
       "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
       "Apple", "Apple M2, or similar"},
      {"Google Inc. (Apple)",
       "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)",
       "Apple", "Apple M3, or similar"},
      {"Google Inc. (Intel)",
       "ANGLE (Intel, ANGLE Metal Renderer: Intel(R) UHD Graphics 630, "
       "Unspecified Version)",
       "Intel Inc.", "Intel(R) UHD Graphics 630, or similar"},
  };

  SplitMix64 prng(DeriveSubSeed(seed, kDomainSaltProfile, "seed_profile"));
  const WindowSpec& ws = kMacWindows[prng.NextU64() % (sizeof(kMacWindows) /
                                                      sizeof(kMacWindows[0]))];
  const int hc =
      kConcurrencyPool[prng.NextU64() %
                       (sizeof(kConcurrencyPool) / sizeof(kConcurrencyPool[0]))];
  const int mem =
      kMemoryPool[prng.NextU64() %
                  (sizeof(kMemoryPool) / sizeof(kMemoryPool[0]))];
  const GpuSpec& gpu =
      kMacGpus[prng.NextU64() % (sizeof(kMacGpus) / sizeof(kMacGpus[0]))];

  AntidetectProfile p;
  p.schema_version = 2;
  p.profile_id = "seed_" + std::to_string(seed);
  p.os = "macos";
  p.brand = "Chrome";
  p.platform_version = "15.8.0";
  p.seed = seed;
  p.audio_seed = DeriveNonZeroU32(seed, kDomainSaltAudio, p.profile_id);
  p.client_rects_seed =
      DeriveNonZeroU32(seed, kDomainSaltClientRects, p.profile_id);
  p.hardware_concurrency = hc;
  p.device_memory = mem;
  p.window_width = ws.win_w;
  p.window_height = ws.win_h;
  p.screen_width = ws.scr_w;
  p.screen_height = ws.scr_h;
  p.avail_width = ws.avail_w;
  p.avail_height = ws.avail_h;
  p.dpr = 2.0;
  p.chrome_webgl_vendor = gpu.chrome_vendor;
  p.chrome_webgl_renderer = gpu.chrome_renderer;
  p.webgl_vendor = gpu.native_vendor;
  p.webgl_renderer = gpu.native_renderer;
  p.timezone = "UTC";
  return p;
}

bool AntidetectConfig::PublishProfile(AntidetectProfile profile,
                                      std::string* error_out) {
  if (!ValidateCoherence(profile, error_out)) {
    return false;
  }
  std::lock_guard<std::mutex> lock(ConfigMutex());
  auto owned = std::make_unique<AntidetectProfile>(std::move(profile));
  const AntidetectProfile* ptr = owned.get();
  ProfileArena().push_back(std::move(owned));
  g_active_profile.store(ptr, std::memory_order_release);
  return true;
}

bool AntidetectConfig::InitializeFromFile(const std::string& path,
                                          std::string* error_out) {
  AntidetectProfile profile;
  if (!LoadProfileFromFile(path, &profile, error_out)) {
    return false;
  }
  return PublishProfile(std::move(profile), error_out);
}

bool AntidetectConfig::InitializeFromJson(std::string_view json_text,
                                          std::string* error_out) {
  AntidetectProfile profile;
  if (!ParseProfileJson(json_text, &profile, error_out)) {
    return false;
  }
  return PublishProfile(std::move(profile), error_out);
}

bool AntidetectConfig::InitializeFromSeed(uint32_t seed,
                                          std::string* error_out) {
  return PublishProfile(MakeProfileFromSeed(seed), error_out);
}

const AntidetectProfile& AntidetectConfig::Get() noexcept {
  const AntidetectProfile* ptr =
      g_active_profile.load(std::memory_order_acquire);
  return ptr ? *ptr : DefaultProfile();
}

bool AntidetectConfig::IsInitialized() noexcept {
  return g_active_profile.load(std::memory_order_acquire) != nullptr;
}

bool AntidetectConfig::IsModuleEnabled(std::string_view module_name) noexcept {
  const AntidetectProfile& profile = Get();
  if (profile.disabled_modules.empty()) {
    return true;
  }
  for (const std::string& disabled : profile.disabled_modules) {
    if (disabled.size() != module_name.size()) {
      continue;
    }
    bool equal = true;
    for (size_t i = 0; i < disabled.size(); ++i) {
      const unsigned char a = static_cast<unsigned char>(disabled[i]);
      const unsigned char b = static_cast<unsigned char>(module_name[i]);
      if (std::tolower(a) != std::tolower(b)) {
        equal = false;
        break;
      }
    }
    if (equal) {
      return false;
    }
  }
  return true;
}

void AntidetectConfig::ResetForTesting() {
  std::lock_guard<std::mutex> lock(ConfigMutex());
  g_active_profile.store(nullptr, std::memory_order_release);
}

}  // namespace antidetect
