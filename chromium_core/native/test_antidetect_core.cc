// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#include <unistd.h>

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "antidetect_config.h"
#include "antidetect_noise.h"
#include "antidetect_prng.h"

namespace {

int g_tests_run = 0;
int g_tests_failed = 0;
int g_assertions = 0;

#define EXPECT_TRUE(cond)                                                     \
  do {                                                                        \
    ++g_assertions;                                                           \
    if (!(cond)) {                                                            \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                   \
                << " EXPECT_TRUE(" #cond ") failed\n";                        \
      return false;                                                           \
    }                                                                         \
  } while (0)

#define EXPECT_FALSE(cond) EXPECT_TRUE(!(cond))

#define EXPECT_EQ(a, b)                                                       \
  do {                                                                        \
    ++g_assertions;                                                           \
    const auto _va = (a);                                                     \
    const auto _vb = (b);                                                     \
    if (!(_va == _vb)) {                                                      \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                   \
                << " EXPECT_EQ(" #a ", " #b ") failed (" << _va               \
                << " != " << _vb << ")\n";                                    \
      return false;                                                           \
    }                                                                         \
  } while (0)

#define EXPECT_NE(a, b)                                                       \
  do {                                                                        \
    ++g_assertions;                                                           \
    const auto _va = (a);                                                     \
    const auto _vb = (b);                                                     \
    if (_va == _vb) {                                                         \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__                   \
                << " EXPECT_NE(" #a ", " #b ") failed (both == " << _va       \
                << ")\n";                                                     \
      return false;                                                           \
    }                                                                         \
  } while (0)

void RunTest(const char* name, bool (*fn)()) {
  ++g_tests_run;
  if (fn()) {
    std::cout << "[PASS] " << name << "\n";
  } else {
    ++g_tests_failed;
    std::cerr << "[FAIL] " << name << "\n";
  }
}

// ---------------------------------------------------------------------------
// 1. PRNG & FNV-1a Tests
// ---------------------------------------------------------------------------

bool TestFNV1a64Vectors() {
  EXPECT_EQ(antidetect::FNV1a64(""), 0xcbf29ce484222325ULL);
  EXPECT_EQ(antidetect::FNV1a64("a"), 0xaf63dc4c8601ec8cULL);
  EXPECT_EQ(antidetect::FNV1a64("foobar"), 0x85944171f73967e8ULL);
  EXPECT_NE(antidetect::FNV1a64("example.com"),
            antidetect::FNV1a64("example.org"));
  return true;
}

bool TestSplitMix64DeterminismAndRanges() {
  antidetect::SplitMix64 a(0x123456789ABCDEF0ULL);
  antidetect::SplitMix64 b(0x123456789ABCDEF0ULL);
  antidetect::SplitMix64 c(0x123456789ABCDEF1ULL);

  int diverged_u64 = 0;
  for (int i = 0; i < 64; ++i) {
    const uint64_t va = a.NextU64();
    const uint64_t vb = b.NextU64();
    const uint64_t vc = c.NextU64();
    EXPECT_EQ(va, vb);
    if (va != vc) {
      ++diverged_u64;
    }
  }
  EXPECT_EQ(diverged_u64, 64);

  // Verify NextU32 determinism and range distributions.
  antidetect::SplitMix64 u32_a(42);
  antidetect::SplitMix64 u32_b(42);
  for (int i = 0; i < 32; ++i) {
    EXPECT_EQ(u32_a.NextU32(), u32_b.NextU32());
  }

  antidetect::SplitMix64 dist(987654321ULL);
  double uniform_sum = 0.0;
  double signed_sum = 0.0;
  int neg_count = 0;
  int pos_count = 0;
  constexpr int kSamples = 10000;
  for (int i = 0; i < kSamples; ++i) {
    const double u = dist.NextUniformDouble();
    EXPECT_TRUE(u >= 0.0 && u < 1.0);
    uniform_sum += u;

    const double s = dist.NextSignedUnit();
    EXPECT_TRUE(s >= -1.0 && s <= 1.0);
    signed_sum += s;
    if (s < 0.0) {
      ++neg_count;
    } else if (s > 0.0) {
      ++pos_count;
    }
  }
  const double uniform_mean = uniform_sum / kSamples;
  const double signed_mean = signed_sum / kSamples;
  EXPECT_TRUE(uniform_mean > 0.45 && uniform_mean < 0.55);
  EXPECT_TRUE(signed_mean > -0.05 && signed_mean < 0.05);
  EXPECT_TRUE(neg_count > 4000 && pos_count > 4000);
  return true;
}

bool TestDeriveSubSeed() {
  const uint64_t s1 = antidetect::DeriveSubSeed(
      1001ULL, antidetect::kDomainSaltCanvas, "live.com");
  const uint64_t s2 = antidetect::DeriveSubSeed(
      1001ULL, antidetect::kDomainSaltCanvas, "live.com");
  const uint64_t diff_profile = antidetect::DeriveSubSeed(
      1002ULL, antidetect::kDomainSaltCanvas, "live.com");
  const uint64_t diff_domain = antidetect::DeriveSubSeed(
      1001ULL, antidetect::kDomainSaltAudio, "live.com");
  const uint64_t diff_origin = antidetect::DeriveSubSeed(
      1001ULL, antidetect::kDomainSaltCanvas, "google.com");

  EXPECT_EQ(s1, s2);
  EXPECT_NE(s1, diff_profile);
  EXPECT_NE(s1, diff_domain);
  EXPECT_NE(s1, diff_origin);
  return true;
}

// ---------------------------------------------------------------------------
// 2. Config JSON Parser (v1 & v2), Singleton & Coherence Tests
// ---------------------------------------------------------------------------

bool TestParseSchemaV1WithNestedCamoufoxConfig() {
  const char* kV1Json = R"JSON({
    "schema_version": 1,
    "profile_id": "profile_a1",
    "created_at": "2026-12-29T04:14:36+00:00",
    "os": "macos",
    "window": [1344, 840],
    "webgl_vendor": "Apple",
    "webgl_renderer": "Apple M1, or similar",
    "canvas_aa_offset": 29,
    "fonts_spacing_seed": 949794680,
    "history_length": 2,
    "camoufox_config": {
      "screen.availHeight": 1410,
      "screen.availWidth": 3440,
      "screen.availTop": 30,
      "screen.height": 1440,
      "screen.width": 3440,
      "window.outerHeight": 840,
      "window.outerWidth": 1344,
      "window.devicePixelRatio": 2.0,
      "navigator.userAgent": "Mozilla/5.0 (Macintosh; \"Intel\" Mac OS X 10.15) \u0041",
      "navigator.hardwareConcurrency": 12,
      "navigator.globalPrivacyControl": true,
      "headers.Accept-Encoding": "gzip, deflate, br, zstd"
    }
  })JSON";

  antidetect::AntidetectProfile p1;
  antidetect::AntidetectProfile p2;
  std::string err;
  EXPECT_TRUE(antidetect::ParseProfileJson(kV1Json, &p1, &err));
  EXPECT_TRUE(antidetect::ParseProfileJson(kV1Json, &p2, &err));

  EXPECT_EQ(p1.schema_version, 1);
  EXPECT_EQ(p1.profile_id, "profile_a1");
  EXPECT_EQ(p1.os, "macos");
  EXPECT_EQ(p1.brand, "Chrome");
  EXPECT_EQ(p1.platform_version, "15.8.0");
  EXPECT_EQ(p1.window_width, 1344);
  EXPECT_EQ(p1.window_height, 840);
  EXPECT_EQ(p1.screen_width, 3440);
  EXPECT_EQ(p1.screen_height, 1440);
  EXPECT_EQ(p1.avail_width, 3440);
  EXPECT_EQ(p1.avail_height, 1410);
  EXPECT_EQ(p1.hardware_concurrency, 12);
  EXPECT_EQ(p1.device_memory, 8);
  EXPECT_EQ(p1.dpr, 2.0);
  EXPECT_EQ(p1.webgl_vendor, "Apple");
  EXPECT_EQ(p1.webgl_renderer, "Apple M1, or similar");
  EXPECT_EQ(p1.ActiveWebGLVendor(), "Apple");
  EXPECT_EQ(p1.ActiveWebGLRenderer(), "Apple M1, or similar");

  // Deterministic fallback seeds derived from profile_id.
  EXPECT_TRUE(p1.seed != 0U);
  EXPECT_TRUE(p1.audio_seed != 0U);
  EXPECT_TRUE(p1.client_rects_seed != 0U);
  EXPECT_EQ(p1.seed, p2.seed);
  EXPECT_EQ(p1.audio_seed, p2.audio_seed);
  EXPECT_EQ(p1.client_rects_seed, p2.client_rects_seed);

  EXPECT_TRUE(p1.ValidateCoherence(&err));

  // Cross-profile Schema v1 seed divergence regression check:
  // distinct profile_ids MUST NOT collapse to the same derived seed.
  const std::vector<std::string> kProfileIds = {
      "profile_a1", "profile_a2", "profile_a3", "profile_a4", "profile_b1", "profile_b2"};
  std::vector<uint32_t> seeds;
  std::vector<uint32_t> audio_seeds;
  std::vector<uint32_t> rect_seeds;
  for (const std::string& pid : kProfileIds) {
    const std::string v1_json =
        std::string(R"JSON({"schema_version":1,"profile_id":")JSON") + pid +
        R"JSON(","os":"macos","window":[1344,840],"webgl_vendor":"Apple","webgl_renderer":"Apple M1, or similar","camoufox_config":{"screen.width":3440,"screen.height":1440,"screen.availWidth":3440,"screen.availHeight":1410,"navigator.hardwareConcurrency":12}})JSON";
    antidetect::AntidetectProfile a;
    antidetect::AntidetectProfile b;
    EXPECT_TRUE(antidetect::ParseProfileJson(v1_json, &a, &err));
    EXPECT_TRUE(antidetect::ParseProfileJson(v1_json, &b, &err));
    EXPECT_TRUE(a.ValidateCoherence(&err));
    EXPECT_EQ(a.seed, b.seed);
    EXPECT_EQ(a.audio_seed, b.audio_seed);
    EXPECT_EQ(a.client_rects_seed, b.client_rects_seed);
    EXPECT_TRUE(a.seed != 0U && a.audio_seed != 0U && a.client_rects_seed != 0U);
    for (size_t j = 0; j < seeds.size(); ++j) {
      EXPECT_NE(a.seed, seeds[j]);
      EXPECT_NE(a.audio_seed, audio_seeds[j]);
      EXPECT_NE(a.client_rects_seed, rect_seeds[j]);
    }
    seeds.push_back(a.seed);
    audio_seeds.push_back(a.audio_seed);
    rect_seeds.push_back(a.client_rects_seed);
  }
  return true;
}

bool TestParseSchemaV2Complete() {
  const char* kV2Json = R"JSON({
    "schema_version": 2,
    "profile_id": "profile_b2",
    "os": "macos",
    "brand": "Chrome",
    "platform_version": "15.8.0",
    "seed": 3141592653,
    "audio_seed": 2718281828,
    "client_rects_seed": 1618033988,
    "hardware_concurrency": 10,
    "device_memory": 16,
    "window": [1440, 900],
    "screen_width": 2560,
    "screen_height": 1440,
    "avail_width": 2560,
    "avail_height": 1380,
    "dpr": 2.0,
    "chrome_webgl_vendor": "Google Inc. (Apple)",
    "chrome_webgl_renderer": "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
    "webgl_vendor": "Apple",
    "webgl_renderer": "Apple M2, or similar",
    "timezone": "America/New_York",
    "disabled_modules": ["audio", "Fonts"]
  })JSON";

  antidetect::AntidetectConfig::ResetForTesting();
  std::string err;
  EXPECT_TRUE(antidetect::AntidetectConfig::InitializeFromJson(kV2Json, &err));
  EXPECT_TRUE(antidetect::AntidetectConfig::IsInitialized());

  const auto& p = antidetect::AntidetectConfig::Get();
  EXPECT_EQ(p.schema_version, 2);
  EXPECT_EQ(p.profile_id, "profile_b2");
  EXPECT_EQ(p.os, "macos");
  EXPECT_EQ(p.brand, "Chrome");
  EXPECT_EQ(p.platform_version, "15.8.0");
  EXPECT_EQ(p.seed, 3141592653U);
  EXPECT_EQ(p.audio_seed, 2718281828U);
  EXPECT_EQ(p.client_rects_seed, 1618033988U);
  EXPECT_EQ(p.hardware_concurrency, 10);
  EXPECT_EQ(p.device_memory, 16);
  EXPECT_EQ(p.window_width, 1440);
  EXPECT_EQ(p.window_height, 900);
  EXPECT_EQ(p.screen_width, 2560);
  EXPECT_EQ(p.screen_height, 1440);
  EXPECT_EQ(p.avail_width, 2560);
  EXPECT_EQ(p.avail_height, 1380);
  EXPECT_EQ(p.dpr, 2.0);
  EXPECT_EQ(p.chrome_webgl_vendor, "Google Inc. (Apple)");
  EXPECT_EQ(p.ActiveWebGLVendor(), "Google Inc. (Apple)");
  EXPECT_EQ(p.timezone, "America/New_York");
  EXPECT_EQ(p.disabled_modules.size(), static_cast<size_t>(2));

  // Case-insensitive module enablement checks.
  EXPECT_FALSE(antidetect::AntidetectConfig::IsModuleEnabled("audio"));
  EXPECT_FALSE(antidetect::AntidetectConfig::IsModuleEnabled("AUDIO"));
  EXPECT_FALSE(antidetect::AntidetectConfig::IsModuleEnabled("fonts"));
  EXPECT_TRUE(antidetect::AntidetectConfig::IsModuleEnabled("canvas"));
  EXPECT_TRUE(antidetect::AntidetectConfig::IsModuleEnabled("webgl"));
  return true;
}

bool TestInitializeFromFileAndSeedAndInvalidJson() {
  const std::string tmp_path = "/tmp/test_antidetect_core_profile_" +
                               std::to_string(static_cast<long>(getpid())) +
                               ".json";
  struct FileCleanup {
    std::string path;
    ~FileCleanup() { std::remove(path.c_str()); }
  } cleanup{tmp_path};
  {
    std::ofstream ofs(tmp_path, std::ios::out | std::ios::trunc);
    EXPECT_TRUE(ofs.is_open());
    ofs << R"JSON({
      "schema_version": 2,
      "profile_id": "file_test_01",
      "os": "macos",
      "seed": 4294967295,
      "window_width": 1280,
      "window_height": 820,
      "screen_width": 1728,
      "screen_height": 1117,
      "avail_width": 1728,
      "avail_height": 1057,
      "hardware_concurrency": 8,
      "device_memory": 8,
      "dpr": 1.5e0,
      "chrome_webgl_vendor": "Google Inc. (Intel)",
      "chrome_webgl_renderer": "ANGLE (Intel, ANGLE Metal Renderer: Intel(R) UHD Graphics 630, Unspecified Version)",
      "disabled_modules": "webrtc,canvas"
    })JSON";
  }

  std::string err;
  const bool loaded =
      antidetect::AntidetectConfig::InitializeFromFile(tmp_path, &err);
  EXPECT_TRUE(loaded);
  EXPECT_EQ(antidetect::AntidetectConfig::Get().profile_id, "file_test_01");
  EXPECT_EQ(antidetect::AntidetectConfig::Get().seed, 4294967295U);
  EXPECT_EQ(antidetect::AntidetectConfig::Get().dpr, 1.5);
  EXPECT_FALSE(antidetect::AntidetectConfig::IsModuleEnabled("webrtc"));
  EXPECT_FALSE(antidetect::AntidetectConfig::IsModuleEnabled("canvas"));
  EXPECT_TRUE(antidetect::AntidetectConfig::IsModuleEnabled("audio"));

  // Non-existent file fails cleanly.
  err.clear();
  EXPECT_FALSE(antidetect::AntidetectConfig::InitializeFromFile(
      "/tmp/does_not_exist_antidetect_999999.json", &err));
  EXPECT_FALSE(err.empty());

  // Malformed JSON fails cleanly.
  antidetect::AntidetectProfile bad;
  err.clear();
  EXPECT_FALSE(antidetect::ParseProfileJson("{invalid json", &bad, &err));
  EXPECT_FALSE(err.empty());

  err.clear();
  EXPECT_FALSE(antidetect::ParseProfileJson("{\"seed\": 1} trailing", &bad, &err));
  EXPECT_FALSE(err.empty());

  // InitializeFromSeed determinism and coherence.
  EXPECT_TRUE(antidetect::AntidetectConfig::InitializeFromSeed(777777U, &err));
  const auto p_seed_a = antidetect::AntidetectConfig::Get();
  EXPECT_EQ(p_seed_a.seed, 777777U);
  EXPECT_TRUE(p_seed_a.ValidateCoherence(&err));

  const auto p_seed_b = antidetect::MakeProfileFromSeed(777777U);
  EXPECT_EQ(p_seed_a.audio_seed, p_seed_b.audio_seed);
  EXPECT_EQ(p_seed_a.client_rects_seed, p_seed_b.client_rects_seed);
  EXPECT_EQ(p_seed_a.window_width, p_seed_b.window_width);

  const auto p_seed_other = antidetect::MakeProfileFromSeed(888888U);
  EXPECT_NE(p_seed_a.audio_seed, p_seed_other.audio_seed);
  EXPECT_NE(p_seed_a.client_rects_seed, p_seed_other.client_rects_seed);
  return true;
}

bool TestCoherenceValidatorPassAndFailCases() {
  std::string err;

  // 1. Valid macOS profile passes across all allowed device_memory values.
  antidetect::AntidetectProfile base = antidetect::MakeProfileFromSeed(12345U);
  for (int mem : {2, 4, 8, 16, 32}) {
    base.device_memory = mem;
    EXPECT_TRUE(antidetect::ValidateCoherence(base, &err));
  }

  // 2. Invalid device_memory rejected.
  for (int bad_mem : {0, 1, 3, 6, 12, 64}) {
    auto p = base;
    p.device_memory = bad_mem;
    err.clear();
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
    EXPECT_FALSE(err.empty());
  }

  // 3. hardware_concurrency <= 0 rejected.
  {
    auto p = base;
    p.hardware_concurrency = 0;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
    p.hardware_concurrency = -4;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }

  // 4. Geometry violations rejected.
  {
    auto p = base;
    p.window_width = p.avail_width + 1;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }
  {
    auto p = base;
    p.avail_width = p.screen_width + 1;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }
  {
    auto p = base;
    p.window_height = p.avail_height + 1;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }
  {
    auto p = base;
    p.avail_height = p.screen_height + 1;
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }

  // 5. macOS Direct3D11 / D3D11 rejected in active WebGL strings.
  {
    auto p = base;
    p.os = "macos";
    p.chrome_webgl_vendor = "Google Inc. (NVIDIA)";
    p.chrome_webgl_renderer =
        "ANGLE (NVIDIA, NVIDIA GeForce GTX 1080 Direct3D11 vs_5_0 ps_5_0)";
    err.clear();
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
    EXPECT_FALSE(err.empty());
  }
  {
    auto p = base;
    p.os = "macos";
    p.chrome_webgl_vendor.clear();
    p.chrome_webgl_renderer.clear();
    p.webgl_vendor = "Google Inc.";
    p.webgl_renderer = "ANGLE D3D11 Renderer";
    EXPECT_FALSE(antidetect::ValidateCoherence(p, &err));
  }

  // 6. Windows Direct3D11 is valid.
  {
    auto p = base;
    p.os = "windows";
    p.chrome_webgl_vendor = "Google Inc. (NVIDIA)";
    p.chrome_webgl_renderer =
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)";
    EXPECT_TRUE(antidetect::ValidateCoherence(p, &err));
  }

  // 7. InitializeFromJson rejects incoherent JSON without clobbering prior good config.
  EXPECT_TRUE(antidetect::AntidetectConfig::InitializeFromSeed(555U, &err));
  EXPECT_FALSE(antidetect::AntidetectConfig::InitializeFromJson(
      R"JSON({"os": "macos", "chrome_webgl_renderer": "Direct3D11"})JSON", &err));
  EXPECT_EQ(antidetect::AntidetectConfig::Get().seed, 555U);
  return true;
}

// ---------------------------------------------------------------------------
// 3. Canvas 2D RGBA Noise Tests
// ---------------------------------------------------------------------------

bool TestCanvasNoiseInvariants() {
  constexpr int kWidth = 48;
  constexpr int kHeight = 48;
  constexpr size_t kBytes = static_cast<size_t>(kWidth * kHeight * 4);

  // Build synthetic image with:
  // - Flat solid opaque background (100, 150, 200, 255)
  // - Textured/gradient opaque square in [16..31] x [16..31] including 0 & 255 edges
  // - Semi-transparent textured strip in [2..10] x [2..10] (alpha = 128 or 0)
  std::vector<uint8_t> src(kBytes, 0);
  for (int y = 0; y < kHeight; ++y) {
    for (int x = 0; x < kWidth; ++x) {
      const size_t idx = (static_cast<size_t>(y) * kWidth + x) * 4U;
      src[idx + 0] = 100;
      src[idx + 1] = 150;
      src[idx + 2] = 200;
      src[idx + 3] = 255;

      if (x >= 16 && x < 32 && y >= 16 && y < 32) {
        if ((x + y) % 5 == 0) {
          // Extreme 0 / 255 boundary values to verify clamp safety.
          src[idx + 0] = 0;
          src[idx + 1] = 255;
          src[idx + 2] = 0;
        } else {
          src[idx + 0] = static_cast<uint8_t>((x * 13 + y * 7) & 0xFF);
          src[idx + 1] = static_cast<uint8_t>((x * 5 + y * 17) & 0xFF);
          src[idx + 2] = static_cast<uint8_t>((x * 11 + y * 3) & 0xFF);
        }
        src[idx + 3] = 255;
      } else if (x >= 2 && x < 10 && y >= 2 && y < 10) {
        src[idx + 0] = static_cast<uint8_t>((x * 29) & 0xFF);
        src[idx + 1] = static_cast<uint8_t>((y * 31) & 0xFF);
        src[idx + 2] = static_cast<uint8_t>(((x + y) * 19) & 0xFF);
        src[idx + 3] = (x % 2 == 0) ? 128 : 0;
      }
    }
  }
  const std::vector<uint8_t> src_snapshot = src;

  std::vector<uint8_t> dst1(kBytes, 0xAA);
  std::vector<uint8_t> dst2(kBytes, 0x55);
  std::vector<uint8_t> dst_other_seed(kBytes, 0);
  std::vector<uint8_t> dst_other_origin(kBytes, 0);

  antidetect::ApplyCanvasNoiseRGBA(src.data(), dst1.data(), kWidth, kHeight,
                                   10001ULL, "signup.live.com");
  antidetect::ApplyCanvasNoiseRGBA(src.data(), dst2.data(), kWidth, kHeight,
                                   10001ULL, "signup.live.com");
  antidetect::ApplyCanvasNoiseRGBA(src.data(), dst_other_seed.data(), kWidth,
                                   kHeight, 20002ULL, "signup.live.com");
  antidetect::ApplyCanvasNoiseRGBA(src.data(), dst_other_origin.data(), kWidth,
                                   kHeight, 10001ULL, "accounts.google.com");

  // 1. Source buffer strictly unmutated.
  EXPECT_TRUE(std::memcmp(src.data(), src_snapshot.data(), kBytes) == 0);

  // 2. 100% idempotent across repeated invocations.
  EXPECT_TRUE(std::memcmp(dst1.data(), dst2.data(), kBytes) == 0);

  // 3. Cross-seed and cross-origin divergence.
  EXPECT_TRUE(std::memcmp(dst1.data(), dst_other_seed.data(), kBytes) != 0);
  EXPECT_TRUE(std::memcmp(dst1.data(), dst_other_origin.data(), kBytes) != 0);

  // 4. Per-pixel invariants: alpha unchanged, non-opaque untouched, solid
  // interior untouched, <= 1 LSB bound everywhere, sampled subset modified.
  int modified_pixels = 0;
  int eligible_opaque_interior = 0;
  for (int y = 0; y < kHeight; ++y) {
    for (int x = 0; x < kWidth; ++x) {
      const size_t idx = (static_cast<size_t>(y) * kWidth + x) * 4U;

      // Alpha never changes.
      EXPECT_EQ(dst1[idx + 3], src[idx + 3]);

      // Non-opaque pixels never change.
      if (src[idx + 3] != 255) {
        EXPECT_EQ(dst1[idx + 0], src[idx + 0]);
        EXPECT_EQ(dst1[idx + 1], src[idx + 1]);
        EXPECT_EQ(dst1[idx + 2], src[idx + 2]);
        continue;
      }

      // Flat solid background interior (e.g. bottom-right quadrant x>=35, y>=35)
      // must remain 100% untouched.
      if (x >= 35 && y >= 35) {
        EXPECT_EQ(dst1[idx + 0], src[idx + 0]);
        EXPECT_EQ(dst1[idx + 1], src[idx + 1]);
        EXPECT_EQ(dst1[idx + 2], src[idx + 2]);
      }

      bool changed = false;
      for (int c = 0; c < 3; ++c) {
        const int diff = std::abs(static_cast<int>(dst1[idx + c]) -
                                  static_cast<int>(src[idx + c]));
        EXPECT_TRUE(diff <= antidetect::kMaxCanvasLsbDelta);
        if (diff != 0) {
          changed = true;
        }
      }
      if (changed) {
        ++modified_pixels;
      }
      if (x >= 17 && x < 31 && y >= 17 && y < 31) {
        ++eligible_opaque_interior;
      }
    }
  }
  // Verify deterministic sampled subset (non-empty and strictly fewer than total
  // textured pixels because ~50% sampling gate skips half).
  EXPECT_TRUE(modified_pixels > 20);
  EXPECT_TRUE(modified_pixels < eligible_opaque_interior + 80);

  // 5. Completely flat solid image must have zero modified bytes.
  std::vector<uint8_t> solid_src(kBytes);
  for (size_t i = 0; i < kBytes; i += 4) {
    solid_src[i + 0] = 255;
    solid_src[i + 1] = 255;
    solid_src[i + 2] = 255;
    solid_src[i + 3] = 255;
  }
  std::vector<uint8_t> solid_dst(kBytes, 0);
  antidetect::ApplyCanvasNoiseRGBA(solid_src.data(), solid_dst.data(), kWidth,
                                   kHeight, 10001ULL, "signup.live.com");
  EXPECT_TRUE(std::memcmp(solid_src.data(), solid_dst.data(), kBytes) == 0);

  // 6. Nullptr / degenerate dimension safety (must not crash or modify 1x1).
  antidetect::ApplyCanvasNoiseRGBA(nullptr, nullptr, 0, 0, 1ULL, "x.com");
  uint8_t single_src[4] = {10, 20, 30, 255};
  uint8_t single_dst[4] = {0, 0, 0, 0};
  antidetect::ApplyCanvasNoiseRGBA(single_src, single_dst, 1, 1, 1ULL, "x.com");
  EXPECT_TRUE(std::memcmp(single_src, single_dst, 4) == 0);
  return true;
}

// ---------------------------------------------------------------------------
// 4. WebAudio Noise Tests
// ---------------------------------------------------------------------------

bool TestAudioNoiseInvariants() {
  std::vector<float> orig = {
      0.0f,    -0.0f,    0.0f,    1.0e-5f,  0.001f,   0.125f,
      0.25f,   0.5f,     0.75f,   0.9999f,  1.0f,     -1.0f,
      -0.5f,   -0.25f,   -0.01f,  0.0f,     0.314159f, 0.271828f};
  // Append 200 sine-wave samples plus periodic silence.
  for (int i = 0; i < 200; ++i) {
    if (i % 20 == 0) {
      orig.push_back(0.0f);
    } else {
      orig.push_back(static_cast<float>(0.8 * std::sin(i * 0.13)));
    }
  }

  std::vector<float> run1 = orig;
  std::vector<float> run2 = orig;
  std::vector<float> diff_seed = orig;
  std::vector<float> diff_origin = orig;

  antidetect::ApplyAudioNoise(run1.data(), run1.size(), 50505ULL, "live.com");
  antidetect::ApplyAudioNoise(run2.data(), run2.size(), 50505ULL, "live.com");
  antidetect::ApplyAudioNoise(diff_seed.data(), diff_seed.size(), 60606ULL,
                              "live.com");
  antidetect::ApplyAudioNoise(diff_origin.data(), diff_origin.size(), 50505ULL,
                              "google.com");

  int modified = 0;
  int seed_diverged = 0;
  int origin_diverged = 0;
  for (size_t i = 0; i < orig.size(); ++i) {
    // Idempotency.
    EXPECT_EQ(run1[i], run2[i]);

    // Exact silence preservation.
    if (orig[i] == 0.0f) {
      EXPECT_EQ(run1[i], 0.0f);
      EXPECT_EQ(diff_seed[i], 0.0f);
      EXPECT_EQ(diff_origin[i], 0.0f);
      continue;
    }

    const float delta = std::fabs(run1[i] - orig[i]);
    EXPECT_TRUE(delta <= antidetect::kMaxAudioNoiseEpsilon);
    if (delta > 0.0f) {
      ++modified;
    }
    if (run1[i] != diff_seed[i]) {
      ++seed_diverged;
    }
    if (run1[i] != diff_origin[i]) {
      ++origin_diverged;
    }
  }

  EXPECT_TRUE(modified > 100);
  EXPECT_TRUE(seed_diverged > 100);
  EXPECT_TRUE(origin_diverged > 100);

  // Degenerate call safety.
  antidetect::ApplyAudioNoise(nullptr, 0, 1ULL, "live.com");
  return true;
}

// ---------------------------------------------------------------------------
// 5. ClientRects Noise Tests
// ---------------------------------------------------------------------------

bool TestClientRectNoiseInvariants() {
  const double ox = 123.5;
  const double oy = 456.25;
  const double ow = 320.0;
  const double oh = 48.0;

  double x1 = ox, y1 = oy, w1 = ow, h1 = oh;
  double x2 = ox, y2 = oy, w2 = ow, h2 = oh;
  double xs = ox, ys = oy, ws = ow, hs = oh;
  double xo = ox, yo = oy, wo = ow, ho = oh;
  double xe = ox, ye = oy, we = ow, he = oh;

  antidetect::ApplyClientRectNoise(x1, y1, w1, h1, 9001ULL, "live.com", 0x111U);
  antidetect::ApplyClientRectNoise(x2, y2, w2, h2, 9001ULL, "live.com", 0x111U);
  antidetect::ApplyClientRectNoise(xs, ys, ws, hs, 9002ULL, "live.com", 0x111U);
  antidetect::ApplyClientRectNoise(xo, yo, wo, ho, 9001ULL, "example.com", 0x111U);
  antidetect::ApplyClientRectNoise(xe, ye, we, he, 9001ULL, "live.com", 0x222U);

  // Idempotency.
  EXPECT_EQ(x1, x2);
  EXPECT_EQ(y1, y2);
  EXPECT_EQ(w1, w2);
  EXPECT_EQ(h1, h2);

  // Strict <= 1e-4 px bound and non-zero perturbation.
  EXPECT_TRUE(std::fabs(x1 - ox) <= antidetect::kMaxClientRectNoisePx);
  EXPECT_TRUE(std::fabs(y1 - oy) <= antidetect::kMaxClientRectNoisePx);
  EXPECT_TRUE(std::fabs(w1 - ow) <= antidetect::kMaxClientRectNoisePx);
  EXPECT_TRUE(std::fabs(h1 - oh) <= antidetect::kMaxClientRectNoisePx);
  EXPECT_TRUE(x1 != ox || y1 != oy || w1 != ow || h1 != oh);

  // Divergence across seed, origin, and element_hash.
  EXPECT_TRUE(x1 != xs || y1 != ys || w1 != ws || h1 != hs);
  EXPECT_TRUE(x1 != xo || y1 != yo || w1 != wo || h1 != ho);
  EXPECT_TRUE(x1 != xe || y1 != ye || w1 != we || h1 != he);

  // Zero-sized rect dimensions never become negative.
  double zx = 10.0, zy = 20.0, zw = 0.0, zh = 0.0;
  antidetect::ApplyClientRectNoise(zx, zy, zw, zh, 9001ULL, "live.com", 0x333U);
  EXPECT_EQ(zw, 0.0);
  EXPECT_EQ(zh, 0.0);
  EXPECT_TRUE(std::fabs(zx - 10.0) <= antidetect::kMaxClientRectNoisePx);
  EXPECT_TRUE(std::fabs(zy - 20.0) <= antidetect::kMaxClientRectNoisePx);
  return true;
}

}  // namespace

int main() {
  RunTest("FNV1a64Vectors", TestFNV1a64Vectors);
  RunTest("SplitMix64DeterminismAndRanges", TestSplitMix64DeterminismAndRanges);
  RunTest("DeriveSubSeed", TestDeriveSubSeed);
  RunTest("ParseSchemaV1WithNestedCamoufoxConfig",
          TestParseSchemaV1WithNestedCamoufoxConfig);
  RunTest("ParseSchemaV2Complete", TestParseSchemaV2Complete);
  RunTest("InitializeFromFileAndSeedAndInvalidJson",
          TestInitializeFromFileAndSeedAndInvalidJson);
  RunTest("CoherenceValidatorPassAndFailCases",
          TestCoherenceValidatorPassAndFailCases);
  RunTest("CanvasNoiseInvariants", TestCanvasNoiseInvariants);
  RunTest("AudioNoiseInvariants", TestAudioNoiseInvariants);
  RunTest("ClientRectNoiseInvariants", TestClientRectNoiseInvariants);

  std::cout << "Summary: " << (g_tests_run - g_tests_failed) << "/"
            << g_tests_run << " test suites passed (" << g_assertions
            << " assertions)\n";
  return g_tests_failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
