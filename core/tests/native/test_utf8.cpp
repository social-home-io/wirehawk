// UTF-8 validation 16 bytes at a time says the same as byte by byte: for every short sequence, across the
// borders of its blocks and cut off at the end, and for random texts with a mistake in them.
#include <array>
#include <cstdint>
#include <random>
#include <string>
#include <string_view>

#include "test_h2_common.hpp"
#include "websocket/utf8.hpp"

using wh::ws::valid_utf8;
using wh::ws::valid_utf8_bytewise;

namespace {

long compared = 0, valid = 0, differ = 0;

void compare(std::string_view s) {
  const bool expected = valid_utf8_bytewise(s);
  ++compared;
  valid += expected;
  differ += valid_utf8(s) != expected;
}

// `bytes` at each place where something begins or ends: blocks of 16 and steps of 64.
void everywhere(std::string_view bytes) {
  for (size_t at : {61, 62, 63, 64, 77, 125, 126, 127}) {
    for (size_t after : {0, 1, 40}) {
      std::string s(at, 'a');
      s += bytes;
      s.append(after, 'z');
      compare(s);
    }
  }
}

void test_what_is_right_and_wrong() {
  const std::string pad(70, 'a');
  for (std::string_view good : {"", "\x7f", "\xc2\x80", "\xdf\xbf", "\xe0\xa0\x80", "\xed\x9f\xbf", "\xee\x80\x80",
                                "\xef\xbf\xbf", "\xf0\x90\x80\x80", "\xf4\x8f\xbf\xbf"}) {
    CHECK(valid_utf8(good));
    CHECK(valid_utf8(pad + std::string(good)));
    CHECK(valid_utf8(pad + std::string(good) + pad));
  }
  for (std::string_view bad :
       {"\x80", "\xc0\x80", "\xc1\xbf", "\xc2", "\xc2\x41", "\xe0\x9f\xbf", "\xe2\x82", "\xed\xa0\x80",
        "\xf0\x8f\xbf\xbf", "\xf0\x9f\x98", "\xf4\x90\x80\x80", "\xf5\x80\x80\x80", "\xff", "\xc2\x80\x80",
        "\xe2\x82\xac\x80", "\xf0\x9f\x98\x80\x80"}) {
    CHECK(!valid_utf8(bad));
    CHECK(!valid_utf8(pad + std::string(bad)));
    CHECK(!valid_utf8(pad + std::string(bad) + pad));
  }
}

void test_every_short_sequence() {
  for (int a = 0; a < 256; ++a) {
    for (int b = 0; b < 256; ++b) everywhere(std::string{static_cast<char>(a), static_cast<char>(b)});
  }
  // The first and the last byte of every range that the standard tells apart.
  constexpr std::array<int, 25> kEdges{0x00, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf,
                                       0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff};
  for (int a : kEdges) {
    for (int b : kEdges) {
      for (int c : kEdges) {
        const std::string three{static_cast<char>(a), static_cast<char>(b), static_cast<char>(c)};
        everywhere(three);
        if (a >= 0xf0) {
          for (int d : kEdges) everywhere(three + static_cast<char>(d));
        }
      }
    }
  }
}

void test_random_texts() {
  constexpr std::array<std::string_view, 7> kChars{
      "a", "\n", "\xc3\xa9", "\xd0\xaf", "\xe2\x82\xac", "\xe8\xaa\x9e", "\xf0\x9f\x98\x80"};
  std::mt19937 random(7);  // NOLINT(bugprone-random-generator-seed): the same texts each time
  for (int i = 0; i < 100'000; ++i) {
    std::string s;
    for (auto n = random() % 120; n > 0; --n) s += kChars[random() % kChars.size()];
    compare(s);
    if (s.empty()) continue;
    compare(std::string_view(s).substr(0, random() % s.size()));
    s[random() % s.size()] = static_cast<char>(random());
    compare(s);
  }
}

}  // namespace

int main() {
  test_what_is_right_and_wrong();
  test_every_short_sequence();
  test_random_texts();
  CHECK_EQ(differ, 0);
  CHECK(valid > 100'000 && compared - valid > 100'000);
  return wh::test::finish_tests("test_utf8");
}
