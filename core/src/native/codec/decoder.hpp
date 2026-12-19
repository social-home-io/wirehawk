// wirehawk core: HTTP content codings (gzip, deflate, br, zstd).
#pragma once

#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "base/common.hpp"

namespace wh {

// Streaming decoder for a Content-Encoding header value. Codings listed as
// "gzip, br" are undone in reverse order.
class ContentDecoder {
 public:
  virtual ~ContentDecoder() = default;
  // Append decoded output for `in` to `out`. `limit` caps total output.
  virtual Error feed(std::string_view in, std::string& out) = 0;
  virtual Error finish(std::string& out) = 0;

  // Returns nullptr for identity; sets err for unsupported codings.
  static std::unique_ptr<ContentDecoder> create(std::string_view content_encoding, uint64_t limit,
                                                Error& err);
};

// One-shot encoders, used by the server compression helpers.
namespace codec {
// encoding: "gzip" | "deflate" | "br" | "zstd". level < 0 = default.
Error encode(std::string_view encoding, std::string_view in, std::string& out, int level = -1);
Error decode(std::string_view encoding, std::string_view in, std::string& out, uint64_t limit);
}  // namespace codec

}  // namespace wh
