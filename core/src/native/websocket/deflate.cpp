#include "websocket/deflate.hpp"

#include <algorithm>
#include <cstring>

namespace wh::ws {

namespace {
int clamp_bits(int b) { return std::clamp(b, 9, 15); }
}  // namespace

Deflater::Deflater(int window_bits, bool no_context_takeover, int level) : reset_(no_context_takeover) {
  ok_ = zng_deflateInit2(&s_, level, Z_DEFLATED, -clamp_bits(window_bits), 8, Z_DEFAULT_STRATEGY) == Z_OK;
}

Deflater::~Deflater() {
  if (ok_) zng_deflateEnd(&s_);
}

bool Deflater::compress(std::string_view in, std::string& out) {
  if (!ok_) return false;
  out.clear();
  s_.next_in = reinterpret_cast<const uint8_t*>(in.data());
  s_.avail_in = static_cast<uint32_t>(in.size());
  size_t cap = zng_deflateBound(&s_, in.size()) + 16;
  out.resize(cap);
  s_.next_out = reinterpret_cast<uint8_t*>(out.data());
  s_.avail_out = static_cast<uint32_t>(cap);
  for (;;) {
    int rc = zng_deflate(&s_, Z_SYNC_FLUSH);
    if (rc != Z_OK && rc != Z_BUF_ERROR) return false;
    if (s_.avail_out > 0 && s_.avail_in == 0) break;
    size_t used = out.size() - s_.avail_out;
    out.resize(out.size() * 2);
    s_.next_out = reinterpret_cast<uint8_t*>(out.data()) + used;
    s_.avail_out = static_cast<uint32_t>(out.size() - used);
  }
  // Shrinking only: erase() (unlike resize()) has no growth path for the
  // compiler to warn about.
  out.erase(out.size() - s_.avail_out);
  if (out.size() >= 4 && std::memcmp(out.data() + out.size() - 4, "\x00\x00\xff\xff", 4) == 0)
    out.erase(out.size() - 4);
  if (reset_) zng_deflateReset(&s_);
  return true;
}

Inflater::Inflater(int window_bits, bool no_context_takeover) : reset_(no_context_takeover) {
  ok_ = zng_inflateInit2(&s_, -clamp_bits(window_bits)) == Z_OK;
}

Inflater::~Inflater() {
  if (ok_) zng_inflateEnd(&s_);
}

Error Inflater::decompress(std::string_view in, std::string& out, uint64_t limit) {
  if (!ok_) return Error::make(ErrorKind::internal, "inflater not initialised");
  static const uint8_t kTail[4] = {0x00, 0x00, 0xff, 0xff};
  out.clear();
  char buf[16384];
  for (int part = 0; part < 2; ++part) {
    if (part == 0) {
      s_.next_in = reinterpret_cast<const uint8_t*>(in.data());
      s_.avail_in = static_cast<uint32_t>(in.size());
    } else {
      s_.next_in = kTail;
      s_.avail_in = 4;
    }
    // Keep inflating while input remains or the last call filled the
    // output buffer (more output may be pending inside the stream).
    for (;;) {
      s_.next_out = reinterpret_cast<uint8_t*>(buf);
      s_.avail_out = sizeof(buf);
      int rc = zng_inflate(&s_, Z_SYNC_FLUSH);
      if (rc != Z_OK && rc != Z_BUF_ERROR && rc != Z_STREAM_END)
        return Error::make(ErrorKind::protocol, "invalid compressed data");
      size_t produced = sizeof(buf) - s_.avail_out;
      if (limit && out.size() + produced > limit)
        return Error::make(ErrorKind::too_large, "decompressed message too large");
      out.append(buf, produced);
      if (rc == Z_STREAM_END) break;
      if (produced == 0) break;
      if (s_.avail_in == 0 && s_.avail_out > 0) break;
    }
  }
  if (reset_) zng_inflateReset(&s_);
  return {};
}

}  // namespace wh::ws
