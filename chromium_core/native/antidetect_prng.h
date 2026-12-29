// Copyright (c) 2026 Antidetect Chromium Contributors.
// Use of this source code is governed by a BSD-3-Clause license that can be
// found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause.

#ifndef CHROMIUM_CORE_NATIVE_ANTIDETECT_PRNG_H_
#define CHROMIUM_CORE_NATIVE_ANTIDETECT_PRNG_H_

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace antidetect {

// Domain separation salts for independent deterministic noise streams.
inline constexpr uint64_t kDomainSaltCanvas = 0x43414e5641535f31ULL;
inline constexpr uint64_t kDomainSaltAudio = 0x415544494f5f3031ULL;
inline constexpr uint64_t kDomainSaltClientRects = 0x52454354535f3031ULL;
inline constexpr uint64_t kDomainSaltFonts = 0x464f4e54535f3031ULL;
inline constexpr uint64_t kDomainSaltProfile = 0x50524f46494c4531ULL;

// Computes the standard 64-bit FNV-1a hash over `input`.
constexpr uint64_t FNV1a64(std::string_view input) noexcept {
  constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
  constexpr uint64_t kFnvPrime = 1099511628211ULL;

  uint64_t hash = kFnvOffsetBasis;
  for (char ch : input) {
    hash ^= static_cast<uint64_t>(static_cast<unsigned char>(ch));
    hash *= kFnvPrime;
  }
  return hash;
}

// Fast, high-quality deterministic SplitMix64 PRNG (Sebastiano Vigna).
class SplitMix64 {
 public:
  explicit constexpr SplitMix64(uint64_t seed) noexcept : state_(seed) {}

  constexpr uint64_t NextU64() noexcept {
    uint64_t z = (state_ += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
  }

  constexpr uint32_t NextU32() noexcept {
    return static_cast<uint32_t>(NextU64() >> 32);
  }

  // Returns a uniform IEEE-754 double in the half-open interval [0.0, 1.0).
  double NextUniformDouble() noexcept {
    // 2^53 = 9007199254740992.0 (exact in IEEE-754 double).
    constexpr double kInvTwoPow53 = 1.0 / 9007199254740992.0;
    return static_cast<double>(NextU64() >> 11) * kInvTwoPow53;
  }

  // Returns a symmetric double in the closed interval [-1.0, 1.0].
  double NextSignedUnit() noexcept {
    // 2^53 - 1 = 9007199254740991.0 (exact in IEEE-754 double).
    constexpr double kInvMax53 = 1.0 / 9007199254740991.0;
    const double u = static_cast<double>(NextU64() >> 11) * kInvMax53;
    return u * 2.0 - 1.0;
  }

  constexpr uint64_t state() const noexcept { return state_; }

 private:
  uint64_t state_;
};

// Derives a per-(profile, domain, eTLD+1 origin) 64-bit sub-seed:
//   sub_seed = SplitMix64(profile_seed ^ domain_salt ^ FNV1a64(etld_plus_one)).NextU64()
// Guarantees 100% idempotency for identical inputs and avalanche divergence
// across different profiles, domains, or origins.
constexpr uint64_t DeriveSubSeed(uint64_t profile_seed,
                                 uint64_t domain_salt,
                                 std::string_view etld_plus_one) noexcept {
  const uint64_t mixed = profile_seed ^ domain_salt ^ FNV1a64(etld_plus_one);
  SplitMix64 prng(mixed);
  return prng.NextU64();
}

}  // namespace antidetect

#endif  // CHROMIUM_CORE_NATIVE_ANTIDETECT_PRNG_H_
