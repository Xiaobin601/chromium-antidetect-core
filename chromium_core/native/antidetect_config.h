// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#ifndef CHROMIUM_CORE_NATIVE_ANTIDETECT_CONFIG_H_
#define CHROMIUM_CORE_NATIVE_ANTIDETECT_CONFIG_H_

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace antidetect {

// Persistent hardware & browser fingerprint profile matching Schema v2
// (and backward-compatible with Schema v1) `fingerprint_profile.json`.
struct AntidetectProfile {
  int schema_version = 2;
  std::string profile_id;
  std::string os = "macos";
  std::string brand = "Chrome";
  std::string platform_version = "15.8.0";

  uint32_t seed = 0;
  uint32_t audio_seed = 0;
  uint32_t client_rects_seed = 0;

  int hardware_concurrency = 8;
  int device_memory = 8;

  int window_width = 1440;
  int window_height = 900;
  int screen_width = 1728;
  int screen_height = 1117;
  int avail_width = 1728;
  int avail_height = 1057;
  double dpr = 2.0;

  std::string chrome_webgl_vendor;
  std::string chrome_webgl_renderer;
  std::string webgl_vendor;
  std::string webgl_renderer;

  std::string timezone;
  std::vector<std::string> disabled_modules;

  // Returns the active WebGL vendor/renderer for Chromium (prefers Chrome ANGLE
  // strings when present, falling back to generic webgl_* fields for Schema v1).
  const std::string& ActiveWebGLVendor() const noexcept {
    if (!chrome_webgl_vendor.empty() || !chrome_webgl_renderer.empty()) {
      return chrome_webgl_vendor;
    }
    return webgl_vendor;
  }

  const std::string& ActiveWebGLRenderer() const noexcept {
    if (!chrome_webgl_vendor.empty() || !chrome_webgl_renderer.empty()) {
      return chrome_webgl_renderer;
    }
    return webgl_renderer;
  }

  bool ValidateCoherence(std::string* error_out = nullptr) const;
};

// Validates cross-field physical and OS coherence invariants.
bool ValidateCoherence(const AntidetectProfile& profile,
                       std::string* error_out = nullptr);

// Parses Schema v1 or Schema v2 JSON text into `out_profile`.
// Does NOT enforce ValidateCoherence so callers can inspect parsed values or
// invoke ValidateCoherence explicitly.
bool ParseProfileJson(std::string_view json_text,
                      AntidetectProfile* out_profile,
                      std::string* error_out = nullptr);

// Loads and parses a profile JSON file from disk.
bool LoadProfileFromFile(const std::string& path,
                         AntidetectProfile* out_profile,
                         std::string* error_out = nullptr);

// Deterministically synthesizes a coherent Schema v2 profile from a uint32 seed.
AntidetectProfile MakeProfileFromSeed(uint32_t seed);

// Process-wide, lock-free-readable configuration singleton.
class AntidetectConfig {
 public:
  // Loads, parses, validates, and publishes the profile from a JSON file.
  static bool InitializeFromFile(const std::string& path,
                                 std::string* error_out = nullptr);

  // Parses, validates, and publishes the profile from a JSON string.
  static bool InitializeFromJson(std::string_view json_text,
                                 std::string* error_out = nullptr);

  // Synthesizes, validates, and publishes a deterministic profile from `seed`.
  static bool InitializeFromSeed(uint32_t seed,
                                 std::string* error_out = nullptr);

  // Lock-free read access to the active immutable profile snapshot.
  // Returns a safe default profile if not yet initialized.
  static const AntidetectProfile& Get() noexcept;

  static bool IsInitialized() noexcept;

  // Returns true unless `module_name` appears in `disabled_modules`
  // (case-insensitive comparison).
  static bool IsModuleEnabled(std::string_view module_name) noexcept;

  // Resets initialized state back to default (for unit tests).
  static void ResetForTesting();

 private:
  static bool PublishProfile(AntidetectProfile profile,
                             std::string* error_out);
};

}  // namespace antidetect

#endif  // CHROMIUM_CORE_NATIVE_ANTIDETECT_CONFIG_H_
