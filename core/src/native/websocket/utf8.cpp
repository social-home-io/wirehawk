// UTF-8 validation: 16 bytes at a time where the processor can, otherwise byte by byte.
#include "websocket/utf8.hpp"

#include <cstdint>
#include <cstring>

#if defined(__x86_64__)
#include <immintrin.h>
#define WH_UTF8_SIMD 1
#define WH_SIMD_TARGET __attribute__((target("ssse3")))
#elif defined(__aarch64__)
#include <arm_neon.h>
#define WH_UTF8_SIMD 1
#define WH_SIMD_TARGET
#endif

namespace wh::ws {

// UTF-8 validation per RFC 3629 (well-formed byte sequences, Table 3-7 of
// the Unicode standard), with an 8-byte ASCII fast path.
bool valid_utf8_bytewise(std::string_view s) noexcept {
  const auto* p = reinterpret_cast<const uint8_t*>(s.data());
  const size_t n = s.size();
  size_t i = 0;
  auto cont = [&](size_t k, uint8_t lo = 0x80, uint8_t hi = 0xBF) { return p[k] >= lo && p[k] <= hi; };
  while (i < n) {
    while (i + 8 <= n) {
      uint64_t w;
      std::memcpy(&w, p + i, 8);
      if (w & 0x8080808080808080ull) break;
      i += 8;
    }
    if (i >= n) break;
    const uint8_t c = p[i];
    if (c < 0x80) {
      ++i;
    } else if (c >= 0xC2 && c <= 0xDF) {
      if (i + 1 >= n || !cont(i + 1)) return false;
      i += 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
      if (i + 2 >= n) return false;
      const uint8_t lo = c == 0xE0 ? 0xA0 : 0x80;  // no overlongs
      const uint8_t hi = c == 0xED ? 0x9F : 0xBF;  // no surrogates
      if (!cont(i + 1, lo, hi) || !cont(i + 2)) return false;
      i += 3;
    } else if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= n) return false;
      const uint8_t lo = c == 0xF0 ? 0x90 : 0x80;  // no overlongs
      const uint8_t hi = c == 0xF4 ? 0x8F : 0xBF;  // <= U+10FFFF
      if (!cont(i + 1, lo, hi) || !cont(i + 2) || !cont(i + 3)) return false;
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

#ifdef WH_UTF8_SIMD
namespace {
namespace simd {
// What is wrong with a byte and the one before it: a bit of these survives the AND of three table lookups.
// John Keiser and Daniel Lemire, "Validating UTF-8 In Less Than One Instruction Per Byte" (2021).
constexpr uint8_t kShort = 1, kLong = 2, kOver3 = 4, kLarge = 8, kSurrogate = 16, kOver2 = 32, kLarge1000 = 64,
                  kOver4 = 64, kTwoConts = 128, kCarry = kShort | kLong | kTwoConts;
constexpr uint8_t kLarger = kCarry | kLarge | kLarge1000;
alignas(16) constexpr uint8_t kByte1High[16] = {kLong,
                                                kLong,
                                                kLong,
                                                kLong,
                                                kLong,
                                                kLong,
                                                kLong,
                                                kLong,
                                                kTwoConts,
                                                kTwoConts,
                                                kTwoConts,
                                                kTwoConts,
                                                kShort | kOver2,
                                                kShort,
                                                kShort | kOver3 | kSurrogate,
                                                kShort | kLarge | kLarge1000 | kOver4};
alignas(16) constexpr uint8_t kByte1Low[16] = {kCarry | kOver3 | kOver2 | kOver4,
                                               kCarry | kOver2,
                                               kCarry,
                                               kCarry,
                                               kCarry | kLarge,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger,
                                               kLarger | kSurrogate,
                                               kLarger,
                                               kLarger};
constexpr uint8_t kCont = kLong | kOver2 | kTwoConts;
alignas(16) constexpr uint8_t kByte2High[16] = {kShort,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kCont | kOver3 | kLarge1000 | kOver4,
                                                kCont | kOver3 | kLarge,
                                                kCont | kSurrogate | kLarge,
                                                kCont | kSurrogate | kLarge,
                                                kShort,
                                                kShort,
                                                kShort,
                                                kShort};

#if defined(__x86_64__)
using V = __m128i;
WH_SIMD_TARGET inline V load(const uint8_t* p) { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(p)); }
WH_SIMD_TARGET inline V both(V a, V b) { return _mm_and_si128(a, b); }
WH_SIMD_TARGET inline V either(V a, V b) { return _mm_or_si128(a, b); }
WH_SIMD_TARGET inline V differ(V a, V b) { return _mm_xor_si128(a, b); }
WH_SIMD_TARGET inline V fill(uint8_t b) { return _mm_set1_epi8(static_cast<char>(b)); }
WH_SIMD_TARGET inline V less(V a, uint8_t b) { return _mm_subs_epu8(a, fill(b)); }  // not below 0
WH_SIMD_TARGET inline V look(const uint8_t* table, V i) { return _mm_shuffle_epi8(load(table), i); }
WH_SIMD_TARGET inline V high(V a) { return both(_mm_srli_epi16(a, 4), fill(15)); }
template <int N>
WH_SIMD_TARGET inline V before(V a, V prev) {
  return _mm_alignr_epi8(a, prev, 16 - N);
}
WH_SIMD_TARGET inline bool ascii(V a) { return _mm_movemask_epi8(a) == 0; }
WH_SIMD_TARGET inline bool any(V a) { return _mm_movemask_epi8(_mm_cmpeq_epi8(a, _mm_setzero_si128())) != 0xffff; }
#else
using V = uint8x16_t;
WH_SIMD_TARGET inline V load(const uint8_t* p) { return vld1q_u8(p); }
WH_SIMD_TARGET inline V both(V a, V b) { return vandq_u8(a, b); }
WH_SIMD_TARGET inline V either(V a, V b) { return vorrq_u8(a, b); }
WH_SIMD_TARGET inline V differ(V a, V b) { return veorq_u8(a, b); }
WH_SIMD_TARGET inline V fill(uint8_t b) { return vdupq_n_u8(b); }
WH_SIMD_TARGET inline V less(V a, uint8_t b) { return vqsubq_u8(a, fill(b)); }
WH_SIMD_TARGET inline V look(const uint8_t* table, V i) { return vqtbl1q_u8(load(table), i); }
WH_SIMD_TARGET inline V high(V a) { return vshrq_n_u8(a, 4); }
template <int N>
WH_SIMD_TARGET inline V before(V a, V prev) {
  return vextq_u8(prev, a, 16 - N);
}
WH_SIMD_TARGET inline bool ascii(V a) { return vmaxvq_u8(a) < 0x80; }
WH_SIMD_TARGET inline bool any(V a) { return vmaxvq_u8(a) != 0; }
#endif
WH_SIMD_TARGET inline V wrong(V a, V prev) {
  const V p1 = before<1>(a, prev);
  const V special =
      both(both(look(kByte1High, high(p1)), look(kByte1Low, both(p1, fill(15)))), look(kByte2High, high(a)));
  // The third byte of three or four, and the fourth: there, and only there, two continuation bytes in a row are right.
  const V third = less(before<2>(a, prev), 0xE0 - 0x80), fourth = less(before<3>(a, prev), 0xF0 - 0x80);
  return differ(both(either(third, fourth), fill(0x80)), special);
}
WH_SIMD_TARGET bool valid(const uint8_t* p, size_t n) {
  V prev = fill(0), error = fill(0);
  size_t i = 0;
  while (n - i >= 64) {
    const V a = load(p + i), b = load(p + i + 16), c = load(p + i + 32), d = load(p + i + 48);
    if (ascii(either(either(a, b), either(c, d)))) {
      error = either(error, wrong(a, prev));  // a character that the last block left open
    } else {
      error = either(error, either(either(wrong(a, prev), wrong(b, a)), either(wrong(c, b), wrong(d, c))));
    }
    prev = d;
    i += 64;
  }
  for (; n - i >= 16; i += 16) {
    const V a = load(p + i);
    error = either(error, wrong(a, prev));
    prev = a;
  }
  uint8_t rest[16] = {};  // the zeros end a character that is cut off
  if (n > i) std::memcpy(rest, p + i, n - i);
  return !any(either(error, wrong(load(rest), prev)));
}
#if defined(__x86_64__)
const bool usable = __builtin_cpu_supports("ssse3");
#else
constexpr bool usable = true;
#endif
}  // namespace simd
}  // namespace
#endif

bool valid_utf8(std::string_view s) noexcept {
#ifdef WH_UTF8_SIMD
  // Short ones are faster byte by byte.
  if (s.size() >= 64 && simd::usable) return simd::valid(reinterpret_cast<const uint8_t*>(s.data()), s.size());
#endif
  return valid_utf8_bytewise(s);
}

}  // namespace wh::ws
