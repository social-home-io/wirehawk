#include "base/common.hpp"

#include <array>
#include <atomic>
#include <ctime>
#include <mutex>
#include <new>

namespace wh {

namespace {
constexpr std::array<bool, 256> make_token_table() {
  std::array<bool, 256> t{};
  for (int c = '0'; c <= '9'; ++c) t[c] = true;
  for (int c = 'a'; c <= 'z'; ++c) t[c] = true;
  for (int c = 'A'; c <= 'Z'; ++c) t[c] = true;
  for (char c : std::string_view("!#$%&'*+-.^_`|~")) t[static_cast<unsigned char>(c)] = true;
  return t;
}
constexpr auto kToken = make_token_table();
}  // namespace

bool is_token(std::string_view s) noexcept {
  if (s.empty()) return false;
  for (unsigned char c : s)
    if (!kToken[c]) return false;
  return true;
}

bool is_valid_field_value(std::string_view s) noexcept {
  for (unsigned char c : s) {
    if (c == '\r' || c == '\n' || c == 0) return false;
  }
  return true;
}

std::string printable(std::string_view s, size_t max) {
  static constexpr char kHex[] = "0123456789abcdef";
  const bool cut = s.size() > max;
  if (cut) s = s.substr(0, max);
  std::string out;
  out.reserve(s.size() + 3);
  for (unsigned char c : s) {
    if (c >= 0x20 && c < 0x7f && c != '\\') {
      out += static_cast<char>(c);
    } else {
      out += "\\x";
      out += kHex[c >> 4];
      out += kHex[c & 15];
    }
  }
  if (cut) out += "...";
  return out;
}

namespace {
struct DateCache {
  // Replaced, not written to, in a fork() child (reset_date_cache_after_fork()).
  std::atomic<std::mutex*> mu{new std::mutex};
  std::atomic<std::time_t> stamp{0};
  char buf[2][32] = {};
  std::atomic<int> current{0};
};
DateCache g_date;
}  // namespace

void reset_date_cache_after_fork() noexcept {
  g_date.mu.store(new std::mutex);  // the old one may be locked: leaked, never destroyed
}

std::string_view http_date_now() {
  std::time_t now = std::time(nullptr);
  if (g_date.stamp.load(std::memory_order_acquire) != now) {
    std::lock_guard lk(*g_date.mu.load());
    if (g_date.stamp.load(std::memory_order_relaxed) != now) {
      int next = 1 - g_date.current.load(std::memory_order_relaxed);
      std::tm tm{};
#if defined(_WIN32)
      gmtime_s(&tm, &now);
#else
      gmtime_r(&now, &tm);
#endif
      std::strftime(g_date.buf[next], sizeof(g_date.buf[next]), "%a, %d %b %Y %H:%M:%S GMT", &tm);
      g_date.current.store(next, std::memory_order_release);
      g_date.stamp.store(now, std::memory_order_release);
    }
  }
  return g_date.buf[g_date.current.load(std::memory_order_acquire)];
}

const char* reason_phrase(int s) noexcept {
  switch (s) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 203: return "Non-Authoritative Information";
    case 204: return "No Content";
    case 205: return "Reset Content";
    case 206: return "Partial Content";
    case 300: return "Multiple Choices";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 407: return "Proxy Authentication Required";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 416: return "Range Not Satisfiable";
    case 417: return "Expectation Failed";
    case 421: return "Misdirected Request";
    case 422: return "Unprocessable Content";
    case 425: return "Too Early";
    case 426: return "Upgrade Required";
    case 428: return "Precondition Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 451: return "Unavailable For Legal Reasons";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    default: return "Unknown";
  }
}

}  // namespace wh
