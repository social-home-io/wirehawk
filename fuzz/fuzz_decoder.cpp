// Content-Encoding decoders: single and chained codings, bomb limits.
#include <cstdint>
#include <string>

#include "codec/decoder.hpp"

namespace {
const char* kCodings[] = {"gzip",     "deflate",    "br",     "zstd",     "gzip, br",        "deflate, gzip",
                          "br, zstd", "zstd, gzip", "x-gzip", "identity", "gzip, gzip, gzip"};
constexpr uint64_t kLimit = 1 << 20;
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 2) return 0;
  const char* coding = kCodings[data[0] % (sizeof(kCodings) / sizeof(*kCodings))];
  size_t split = data[1];
  std::string_view in(reinterpret_cast<const char*>(data + 2), size - 2);
  split = std::min(split, in.size());

  wh::Error err;
  auto dec = wh::ContentDecoder::create(coding, kLimit, err);
  if (dec) {
    std::string out;
    if (!dec->feed(in.substr(0, split), out) && !dec->feed(in.substr(split), out)) (void)dec->finish(out);
    if (out.size() > kLimit) __builtin_trap();  // limit must hold
  }
  std::string out;
  (void)wh::codec::decode(coding, in, out, kLimit);
  if (out.size() > kLimit) __builtin_trap();
  return 0;
}
