// WebSocket helpers: permessage-deflate inflation and the UTF-8 validator
// (checked against a straightforward reference decoder).
#include <cstdint>
#include <string>

#include "websocket/deflate.hpp"
#include "websocket/websocket.hpp"

namespace {

bool reference_utf8(const uint8_t* s, size_t n) {
  size_t i = 0;
  while (i < n) {
    uint8_t c = s[i];
    if (c < 0x80) {
      ++i;
      continue;
    }
    int len;
    uint32_t cp;
    if ((c & 0xE0) == 0xC0) {
      len = 2;
      cp = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
      len = 3;
      cp = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
      len = 4;
      cp = c & 0x07;
    } else
      return false;
    if (i + len > n) return false;
    for (int k = 1; k < len; ++k) {
      if ((s[i + k] & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (s[i + k] & 0x3F);
    }
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000)) return false;
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    i += len;
  }
  return true;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::string_view all(reinterpret_cast<const char*>(data), size);
  if (wh::ws::valid_utf8(all) != reference_utf8(data, size)) __builtin_trap();
  if (size < 1) return 0;

  int bits = 8 + (data[0] & 7);
  bool no_takeover = data[0] & 8;
  wh::ws::Inflater inf(bits, no_takeover);
  constexpr uint64_t kLimit = 1 << 20;
  // Two messages so context takeover state is exercised.
  std::string_view in = all.substr(1);
  size_t half = in.size() / 2;
  for (auto part : {in.substr(0, half), in.substr(half)}) {
    std::string out;
    (void)inf.decompress(part, out, kLimit);
    if (out.size() > kLimit) __builtin_trap();
  }
  return 0;
}
