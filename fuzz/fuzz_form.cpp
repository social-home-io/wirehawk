// Form field boundaries, the field cap and byte-level quoting (before UTF-8 decoding).
#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>

#include "codec/form.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (!size) return 0;
  const std::string_view input(reinterpret_cast<const char*>(data), size);
  const size_t limit = data[0];
  std::string scratch, encoded, decoded;
  size_t pairs = 0;
  const bool ok = wh::form::parse(input, limit, [&](std::string_view key, std::string_view value) {
    if (++pairs > limit) __builtin_trap();
    for (const auto part : {key, value}) {
      const auto bytes = wh::form::unquote(part, scratch);
      if (bytes.size() > part.size()) __builtin_trap();
      encoded.clear();
      wh::form::quote_into(encoded, bytes);
      if (wh::form::unquote(encoded, decoded) != bytes) __builtin_trap();
    }
  });
  const auto fields = 1 + std::count(input.begin(), input.end(), '&');
  if (ok != (static_cast<size_t>(fields) <= limit)) __builtin_trap();
  return 0;
}
