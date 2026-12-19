#include "http2/h2_util.hpp"

namespace wh::h2 {

bool is_connection_specific(std::string_view n) noexcept {
  return n == "connection" || n == "keep-alive" || n == "proxy-connection" ||
         n == "transfer-encoding" || n == "upgrade" || n == "te";
}

bool normalize_field(std::string& name, std::string_view value) noexcept {
  if (name.empty() || name[0] == ':') return false;
  to_lower_inplace(name);
  if (!is_token(name)) return false;
  return is_valid_field_value(value);
}

std::string error_string(int lib_error) { return nghttp2_strerror(lib_error); }

}  // namespace wh::h2
