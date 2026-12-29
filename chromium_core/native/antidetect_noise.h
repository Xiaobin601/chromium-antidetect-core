// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#ifndef CHROMIUM_CORE_NATIVE_ANTIDETECT_NOISE_H_
#define CHROMIUM_CORE_NATIVE_ANTIDETECT_NOISE_H_

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace antidetect {

// Maximum allowed per-channel Canvas perturbation in LSB units.
inline constexpr int kMaxCanvasLsbDelta = 1;

// Maximum allowed per-sample WebAudio perturbation amplitude.
inline constexpr float kMaxAudioNoiseEpsilon = 1e-7f;

// Maximum allowed ClientRects sub-pixel perturbation in CSS pixels.
inline constexpr double kMaxClientRectNoisePx = 1e-4;

// Applies deterministic, idempotent Canvas 2D RGBA noise into `dst` without
// mutating `src`.
//
// Invariants:
// - `src` is never written to.
// - Only opaque pixels (alpha == 255) that have at least one differing
//   4-neighbor (preserving flat solid backgrounds untouched) are eligible.
// - A deterministic sampled subset of eligible pixels receives at most +/-1 LSB
//   perturbation on R/G/B clamped to [0, 255]; alpha is never modified.
// - Identical (src, width, height, seed, origin) always yields identical `dst`.
void ApplyCanvasNoiseRGBA(const uint8_t* src,
                          uint8_t* dst,
                          int width,
                          int height,
                          uint64_t seed,
                          std::string_view origin);

// Applies deterministic WebAudio float sample perturbation of magnitude
// <= 1e-7f to finite non-zero samples while leaving exact 0.0f silence
// untouched.
void ApplyAudioNoise(float* samples,
                     size_t count,
                     uint64_t audio_seed,
                     std::string_view origin);

// Applies deterministic ClientRects sub-pixel perturbation of magnitude
// <= 1e-4 px keyed by (rects_seed, origin, element_hash).
void ApplyClientRectNoise(double& x,
                          double& y,
                          double& width,
                          double& height,
                          uint64_t rects_seed,
                          std::string_view origin,
                          uint32_t element_hash);

}  // namespace antidetect

#endif  // CHROMIUM_CORE_NATIVE_ANTIDETECT_NOISE_H_
