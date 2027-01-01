// UTF-8 validation (RFC 3629, rejects overlongs and surrogates).
#pragma once

#include <string_view>

namespace wh::ws {

bool valid_utf8(std::string_view s) noexcept;
// The same without SIMD: for short texts, and for processors that can't.
bool valid_utf8_bytewise(std::string_view s) noexcept;

}  // namespace wh::ws
