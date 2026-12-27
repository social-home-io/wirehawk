// wirehawk core: raw-deflate streams for permessage-deflate (zlib-ng).
#pragma once

#include <string>
#include <string_view>

#include "base/common.hpp"
#include "codec/zlib.hpp"

namespace wh::ws {

class Deflater {
 public:
  Deflater(int window_bits, bool no_context_takeover, int level = 6);
  ~Deflater();
  // Compress one message; output has the trailing 00 00 FF FF removed.
  bool compress(std::string_view in, std::string& out);

 private:
  zng_stream s_{};
  bool ok_ = false;
  bool reset_ = false;
};

class Inflater {
 public:
  Inflater(int window_bits, bool no_context_takeover);
  ~Inflater();
  // Decompress one message, failing when output would exceed `limit`.
  Error decompress(std::string_view in, std::string& out, uint64_t limit);

 private:
  zng_stream s_{};
  bool ok_ = false;
  bool reset_ = false;
};

}  // namespace wh::ws
