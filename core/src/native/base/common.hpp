// wirehawk core: shared types.
#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace wh {

using Header = std::pair<std::string, std::string>;
using Headers = std::vector<Header>;

// Pseudo field carrying a custom HTTP/1 reason phrase from the application;
// never sent as a header (HTTP/2 and HTTP/3 have no reason phrase).
inline constexpr std::string_view kReasonField = ":reason";

using Clock = std::chrono::steady_clock;

// The longest duration given to a timer: ten years.
inline constexpr double kMaxTimerSeconds = 10.0 * 365 * 24 * 3600;

// Seconds (a configured timeout) as a timer duration. Clamped to [0, 10
// years]: casting a larger double to the clock's nanosecond count overflows
// (a deadline in the past, so an instant timeout), and NaN is undefined.
inline Clock::duration timer_duration(double seconds) noexcept {
  if (!(seconds > 0)) return Clock::duration::zero();
  if (seconds > kMaxTimerSeconds) seconds = kMaxTimerSeconds;
  return std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(seconds));
}

// Error categories surfaced to Python (mapped to exception classes there).
enum class ErrorKind : int {
  none = 0,
  connect = 1,    // DNS / TCP connect failures
  timeout = 2,    // any deadline expiry
  tls = 3,        // handshake / verification failures
  protocol = 4,   // malformed peer data, smuggling attempts, h2/h3 errors
  closed = 5,     // peer closed the connection unexpectedly
  too_large = 6,  // configured size limits exceeded
  cancelled = 7,  // operation cancelled locally
  invalid = 8,    // invalid argument supplied by the caller
  proxy = 9,      // proxy negotiation failure
  internal = 10,
  bind = 11,  // a listening socket could not be opened (os_errno is set)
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
  total_timeout = 6,
  // ErrorKind::connect: the name was not resolved, so nothing was dialled.
  // For native callers; Python has no type of its own for it and maps the kind.
  resolve = 7,
  // ErrorKind::internal: the client has as many WebSockets open as it may (PoolOptions::websocket_limit).
  websocket_limit = 8,
};

struct Error {
  ErrorKind kind = ErrorKind::none;
  std::string message;
  ErrorDetail detail = ErrorDetail::none;
  // The failed system call's errno, for ErrorKind::bind and for a connect that failed
  // (ErrorKind::connect, of the last address tried; not with ErrorDetail::resolve). 0 otherwise.
  int os_errno = 0;
  bool fatal = false;  // ErrorKind::bind only: whatever os_errno is, don't go on with another address or port
  explicit operator bool() const noexcept { return kind != ErrorKind::none; }
  static Error make(ErrorKind k, std::string m, ErrorDetail d = ErrorDetail::none) { return Error{k, std::move(m), d}; }
  // For a text that is a literal: without memory for it, that is what the text says.
  static Error make(ErrorKind k, const char* m, ErrorDetail d = ErrorDetail::none) noexcept {
    try {
      return Error{k, std::string(m), d};
    } catch (const std::bad_alloc&) {
      return Error{k, kNoMemory, d};
    }
  }
  Error copy() const noexcept {
    try {
      return *this;
    } catch (const std::bad_alloc&) {
      return Error{kind, kNoMemory, detail, os_errno, fatal};
    }
  }
  // Short enough for the string itself, so that making it allocates nothing.
  static constexpr const char* kNoMemory = "out of memory";
  // A failed socket(), bind() or listen(): the error code's value is the errno.
  static Error make_bind(const std::string& what, const std::error_code& ec) {
    return Error{ErrorKind::bind, what + ": " + ec.message(), ErrorDetail::none, ec.value()};
  }
};

inline Error no_memory_error() noexcept { return Error::make(ErrorKind::internal, Error::kNoMemory); }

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
      case '-':
      case '.':
      case '_':
      case '~':
      case '%':
      case ':':
      case '[':
      case ']':
      case '!':
      case '$':
      case '&':
      case '\'':
      case '(':
      case ')':
      case '*':
      case '+':
      case ',':
      case ';':
      case '=': continue;
      default: return false;
    }
  }
  return true;
}

// Case-insensitive ASCII comparison helpers (header names are ASCII).
inline char ascii_lower(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c; }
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
// Peer (or caller) bytes quoted in an error message: printable ASCII is
// kept, every other byte (and the backslash) becomes \xNN, and the result is
// cut at `max` input bytes ("..." marks the cut). The output is always ASCII,
// so error messages stay valid UTF-8 whatever the peer sent.
std::string printable(std::string_view s, size_t max = 128);

// Cached IMF-fixdate for the Date header, refreshed at most once per second.
std::string_view http_date_now();
// fork() child: the Date cache lock may have been held by a parent thread.
void reset_date_cache_after_fork() noexcept;

const char* reason_phrase(int status) noexcept;

}  // namespace wh
