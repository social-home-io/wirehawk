#include "server/response_head.hpp"

namespace wh {

bool header_has_token(std::string_view value, std::string_view token) noexcept {
  size_t i = 0;
  while (i < value.size()) {
    while (i < value.size() && (value[i] == ' ' || value[i] == '\t' || value[i] == ',')) ++i;
    size_t j = i;
    while (j < value.size() && value[j] != ',') ++j;
    size_t k = j;
    while (k > i && (value[k - 1] == ' ' || value[k - 1] == '\t')) --k;
    if (iequals(value.substr(i, k - i), token)) return true;
    i = j;
  }
  return false;
}

std::string_view response_reason(int status, const Headers& hs) noexcept {
  std::string_view reason = reason_phrase(status);
  for (const auto& [k, v] : hs)
    if (k == kReasonField) reason = v;  // validated by build_response_head: no CR/LF/NUL
  return reason;
}

}  // namespace wh
