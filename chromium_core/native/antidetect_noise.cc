// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#include "antidetect_noise.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "antidetect_prng.h"

namespace antidetect {
namespace {

inline bool PixelsDiffer(const uint8_t* a, const uint8_t* b) noexcept {
  return a[0] != b[0] || a[1] != b[1] || a[2] != b[2] || a[3] != b[3];
}

// Returns true iff pixel (x, y) has at least one in-bounds 4-neighbor with
// a different RGBA tuple, identifying non-solid-background / edge / textured
// regions while leaving uniform solid backgrounds intact.
inline bool HasDifferingFourNeighbor(const uint8_t* src,
                                     int width,
                                     int height,
                                     int x,
                                     int y) noexcept {
  const size_t w = static_cast<size_t>(width);
  const size_t idx = (static_cast<size_t>(y) * w + static_cast<size_t>(x)) * 4U;
  const uint8_t* cur = src + idx;

  if (x > 0 && PixelsDiffer(cur, cur - 4U)) {
    return true;
  }
  if (x + 1 < width && PixelsDiffer(cur, cur + 4U)) {
    return true;
  }
  if (y > 0 && PixelsDiffer(cur, cur - w * 4U)) {
    return true;
  }
  if (y + 1 < height && PixelsDiffer(cur, cur + w * 4U)) {
    return true;
  }
  return false;
}

}  // namespace

void ApplyCanvasNoiseRGBA(const uint8_t* src,
                          uint8_t* dst,
                          int width,
                          int height,
                          uint64_t seed,
                          std::string_view origin) {
  if (!src || !dst || width <= 0 || height <= 0) {
    return;
  }

  const size_t w = static_cast<size_t>(width);
  const size_t h = static_cast<size_t>(height);
  const size_t total_bytes = w * h * 4U;
  if (dst != src) {
    std::memcpy(dst, src, total_bytes);
  }

  const uint64_t base_seed = DeriveSubSeed(seed, kDomainSaltCanvas, origin);

  for (int y = 0; y < height; ++y) {
    for (int x = 0; x < width; ++x) {
      const size_t idx =
          (static_cast<size_t>(y) * w + static_cast<size_t>(x)) * 4U;

      // Modify ONLY opaque pixels (alpha == 255).
      if (src[idx + 3U] != 255U) {
        continue;
      }

      // Skip flat/solid-background pixels whose 4-neighbors are identical.
      if (!HasDifferingFourNeighbor(src, width, height, x, y)) {
        continue;
      }

      // Deterministic coordinate-keyed PRNG ensures 100% idempotency.
      const uint64_t coord =
          (static_cast<uint64_t>(static_cast<uint32_t>(x)) << 32) |
          static_cast<uint64_t>(static_cast<uint32_t>(y));
      SplitMix64 prng(base_seed ^ (coord * 0x9e3779b97f4a7c15ULL));

      // Deterministic 50% sampled subset of eligible pixels.
      const uint64_t gate = prng.NextU64();
      if ((gate & 1ULL) == 0ULL) {
        continue;
      }

      const uint64_t bits = prng.NextU64();
      const int primary_channel = static_cast<int>(bits % 3ULL);
      const int primary_sign = ((bits >> 8) & 1ULL) ? 1 : -1;

      for (int c = 0; c < 3; ++c) {
        int delta = 0;
        if (c == primary_channel) {
          delta = primary_sign;
        } else {
          const uint64_t sub = (bits >> (16 + c * 4)) & 0x3ULL;
          if (sub == 0ULL) {
            delta = -1;
          } else if (sub == 1ULL) {
            delta = 1;
          }
        }
        const int orig = static_cast<int>(src[idx + static_cast<size_t>(c)]);
        const int perturbed = std::clamp(orig + delta, 0, 255);
        dst[idx + static_cast<size_t>(c)] = static_cast<uint8_t>(perturbed);
      }
      // Explicitly preserve alpha unchanged.
      dst[idx + 3U] = src[idx + 3U];
    }
  }
}

void ApplyAudioNoise(float* samples,
                     size_t count,
                     uint64_t audio_seed,
                     std::string_view origin) {
  if (!samples || count == 0) {
    return;
  }

  // Use 6e-8 scale so rounding on typical [-1, 1] float32 samples stays well
  // within the strict <= 1e-7f bound.
  constexpr double kAudioNoiseScale = 6.0e-8;
  const uint64_t sub_seed = DeriveSubSeed(audio_seed, kDomainSaltAudio, origin);
  SplitMix64 prng(sub_seed);

  for (size_t i = 0; i < count; ++i) {
    const float orig = samples[i];
    // Preserve exact silence (both +0.0f and -0.0f) and non-finite values.
    if (orig == 0.0f || !std::isfinite(orig)) {
      continue;
    }

    const double delta = prng.NextSignedUnit() * kAudioNoiseScale;
    const float candidate =
        static_cast<float>(static_cast<double>(orig) + delta);
    if (std::isfinite(candidate) &&
        std::fabs(candidate - orig) <= kMaxAudioNoiseEpsilon &&
        std::fabs(static_cast<double>(candidate) - static_cast<double>(orig)) <=
            1.0e-7) {
      samples[i] = candidate;
    } else {
      // If float32 rounding crossed a ULP boundary > 1e-7f (e.g. at +1.0f),
      // step toward zero where the ULP is half as wide.
      const float alt = static_cast<float>(static_cast<double>(orig) - delta);
      if (std::isfinite(alt) &&
          std::fabs(alt - orig) <= kMaxAudioNoiseEpsilon &&
          std::fabs(static_cast<double>(alt) - static_cast<double>(orig)) <=
              1.0e-7) {
        samples[i] = alt;
      }
    }
  }
}

void ApplyClientRectNoise(double& x,
                          double& y,
                          double& width,
                          double& height,
                          uint64_t rects_seed,
                          std::string_view origin,
                          uint32_t element_hash) {
  constexpr double kRectNoiseScale = 9.0e-5;
  const uint64_t base_seed =
      DeriveSubSeed(rects_seed, kDomainSaltClientRects, origin);
  SplitMix64 prng(base_seed ^
                  (static_cast<uint64_t>(element_hash) * 0x9e3779b97f4a7c15ULL));

  const double dx = prng.NextSignedUnit() * kRectNoiseScale;
  const double dy = prng.NextSignedUnit() * kRectNoiseScale;
  const double dw = prng.NextSignedUnit() * kRectNoiseScale;
  const double dh = prng.NextSignedUnit() * kRectNoiseScale;

  if (std::isfinite(x)) {
    x += dx;
  }
  if (std::isfinite(y)) {
    y += dy;
  }
  if (std::isfinite(width) && width > 0.0) {
    const double nw = width + dw;
    width = (nw > 0.0) ? nw : (width + std::fabs(dw));
  }
  if (std::isfinite(height) && height > 0.0) {
    const double nh = height + dh;
    height = (nh > 0.0) ? nh : (height + std::fabs(dh));
  }
}

}  // namespace antidetect
