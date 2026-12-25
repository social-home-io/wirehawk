// application/x-www-form-urlencoded, at the byte level. Python handles character encodings.
#pragma once

#include <algorithm>
#include <string>
#include <string_view>

namespace wh::form {

inline void quote_into(std::string& out, std::string_view input) {
  constexpr char hex[] = "0123456789ABCDEF";
  for (unsigned char c : input) {
    if (('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') ||
        c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else if (c == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(hex[c >> 4]);
      out.push_back(hex[c & 15]);
    }
  }
}

inline int hex_digit(char c) {
  if ('0' <= c && c <= '9') return c - '0';
  if ('a' <= c && c <= 'f') return c - 'a' + 10;
  if ('A' <= c && c <= 'F') return c - 'A' + 10;
  return -1;
}

// Borrow the input when possible. Otherwise the result lives until scratch is reused.
inline std::string_view unquote(std::string_view input, std::string& scratch) {
  if (input.find('+') == input.npos && input.find('%') == input.npos) return input;
  scratch.clear();
  for (size_t i = 0; i < input.size(); ++i) {
    const char c = input[i];
    if (c == '%' && input.size() - i >= 3) {
      const int hi = hex_digit(input[i + 1]), lo = hex_digit(input[i + 2]);
      if (hi >= 0 && lo >= 0) {
        scratch.push_back(static_cast<char>(16 * hi + lo));
        i += 2;
        continue;
      }
    }
    scratch.push_back(c == '+' ? ' ' : c);
  }
  return scratch;
}

// As in parse_qsl(keep_blank_values=True), even empty segments count towards
// the limit, including a trailing one. Only non-empty segments produce pairs.
// Counted first: a form with too many fields costs no decoding.
template <class Emit>
bool parse(std::string_view input, size_t max_fields, Emit emit) {
  if (input.empty()) return true;
  if (static_cast<size_t>(std::count(input.begin(), input.end(), '&')) >= max_fields) return false;
  for (;;) {
    const size_t end = input.find('&');
    const auto field = input.substr(0, end);
    if (!field.empty()) {
      const size_t eq = field.find('=');
      emit(field.substr(0, eq), field.substr(eq == field.npos ? field.size() : eq + 1));
    }
    if (end == input.npos) return true;
    input.remove_prefix(end + 1);
  }
}

}  // namespace wh::form
