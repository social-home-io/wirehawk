// wirehawk core: shared types.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wh {

using Header = std::pair<std::string, std::string>;
using Headers = std::vector<Header>;

// Case-insensitive presence check for a response/request header name.
inline bool has_header(const Headers& hs, std::string_view name) noexcept {
  for (const auto& h : hs) {
    if (h.first.size() != name.size()) continue;
    bool eq = true;
    for (size_t i = 0; i < name.size() && eq; ++i) {
      char a = h.first[i], b = name[i];
      if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
      if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
      eq = a == b;
    }
    if (eq) return true;
  }
  return false;
}

// Pseudo field carrying a custom HTTP/1 reason phrase from the application;
// never sent as a header (HTTP/2 and HTTP/3 have no reason phrase).
inline constexpr std::string_view kReasonField = ":reason";

// A bodiless HEAD response may advertise the length of the GET body
// (RFC 9110 9.3.2): the handler's Content-Length is kept, not replaced by 0.
inline bool head_keeps_length(bool is_head, size_t body_size, const Headers& hs) noexcept {
  return is_head && body_size == 0 && has_header(hs, "content-length");
}
using Clock = std::chrono::steady_clock;

// Error categories surfaced to Python (mapped to exception classes there).
enum class ErrorKind : int {
  none = 0,
  connect = 1,      // DNS / TCP connect failures
  timeout = 2,      // any deadline expiry
  tls = 3,          // handshake / verification failures
  protocol = 4,     // malformed peer data, smuggling attempts, h2/h3 errors
  closed = 5,       // peer closed the connection unexpectedly
  too_large = 6,    // configured size limits exceeded
  cancelled = 7,    // operation cancelled locally
  invalid = 8,      // invalid argument supplied by the caller
  proxy = 9,        // proxy negotiation failure
  internal = 10,
};

// Finer classification where Python maps one kind onto several exception
// types (ConnectTimeout / PoolTimeout / ReadTimeout / WriteTimeout,
// DecodingError). Never inferred from the message text.
enum class ErrorDetail : int {
  none = 0,
  connect_timeout = 1,
  pool_timeout = 2,
  read_timeout = 3,
  write_timeout = 4,
  decoding = 5,
};

struct Error {
  ErrorKind kind = ErrorKind::none;
  std::string message;
  ErrorDetail detail = ErrorDetail::none;
  explicit operator bool() const noexcept { return kind != ErrorKind::none; }
  static Error make(ErrorKind k, std::string m, ErrorDetail d = ErrorDetail::none) {
    return Error{k, std::move(m), d};
  }
};

// An immutable byte payload with shared ownership. `owner` keeps whatever
// backs `data` alive (a std::string, a Python bytes object, ...).
struct Payload {
  std::shared_ptr<const void> owner;
  const char* data = nullptr;
  size_t size = 0;

  Payload() = default;
  static Payload from_string(std::string s) {
    auto p = std::make_shared<const std::string>(std::move(s));
    Payload out;
    out.data = p->data();
    out.size = p->size();
    out.owner = std::move(p);
    return out;
  }
  std::string_view view() const noexcept { return {data, size}; }
  bool empty() const noexcept { return size == 0; }
};

// Host / :authority syntax (RFC 3986 authority without userinfo): reg-name
// or IP literal plus optional port. Rejects '/', '?', '#', '@', whitespace
// and controls so the value cannot reshape a URL built from it.
inline bool valid_authority(std::string_view v) noexcept {
  for (char ch : v) {
    unsigned char c = static_cast<unsigned char>(ch);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) continue;
    switch (c) {
      case '-': case '.': case '_': case '~': case '%': case ':': case '[': case ']':
      case '!': case '$': case '&': case '\'': case '(': case ')': case '*': case '+': case ',': case ';': case '=':
        continue;
      default:
        return false;
    }
  }
  return true;
}

// Case-insensitive ASCII comparison helpers (header names are ASCII).
inline char ascii_lower(char c) noexcept {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}
inline bool iequals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) return false;
  for (size_t i = 0; i < a.size(); ++i)
    if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
  return true;
}
inline void to_lower_inplace(std::string& s) noexcept {
  for (auto& c : s) c = ascii_lower(c);
}

// RFC 9110 token characters (header names, methods).
bool is_token(std::string_view s) noexcept;
// Field values must not contain CR, LF or NUL (response splitting).
bool is_valid_field_value(std::string_view s) noexcept;

// Cached IMF-fixdate for the Date header, refreshed at most once per second.
std::string_view http_date_now();

const char* reason_phrase(int status) noexcept;

}  // namespace wh
