// wirehawk core: addresses in X-Forwarded-For, and the networks of trusted proxies.
#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

#include "base/common.hpp"

namespace wh::forwarded {

// A header field that only a trusted proxy may send.
inline bool is_forwarding(std::string_view name) noexcept {
  constexpr std::string_view prefix = "x-forwarded-";
  return iequals(name.substr(0, prefix.size()), prefix) || iequals(name, "forwarded") || iequals(name, "x-real-ip");
}

// One address without its zone; an IPv4-mapped IPv6 address is IPv4.
struct Address {
  bool v4 = false;
  std::array<uint8_t, 16> bytes{};  // IPv4: the first four, the rest 0
};

// The grammar below is that of Python's ipaddress module, not inet_pton():
// zones are any text without "/" and "%", and platforms differ in details
// such as leading zeros. tests/test_forwarded_scan.py compares the two.

inline bool parse_v4(std::string_view s, uint8_t* out) noexcept {
  size_t i = 0;
  for (int octet = 0; octet < 4; ++octet) {
    if (octet && (i == s.size() || s[i++] != '.')) return false;
    const size_t start = i;
    unsigned value = 0;
    while (i < s.size() && i - start < 3 && s[i] >= '0' && s[i] <= '9') value = value * 10 + unsigned(s[i++] - '0');
    if (i == start || value > 255 || (s[start] == '0' && i - start > 1)) return false;
    out[octet] = static_cast<uint8_t>(value);
  }
  return i == s.size();
}

inline int hex_digit(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

// An IPv6 address without a zone.
inline bool parse_v6(std::string_view s, std::array<uint8_t, 16>& out) noexcept {
  std::array<uint8_t, 16> got{};
  size_t n = 0;     // bytes in `got`
  size_t gap = 17;  // where "::" stands; 17: nowhere
  size_t i = 0;
  if (s.starts_with("::")) {
    gap = 0;
    i = 2;
  }
  while (i < s.size()) {
    const size_t end = std::min(s.find(':', i), s.size());
    const std::string_view part = s.substr(i, end - i);
    if (end == s.size() && part.find('.') != part.npos) {
      if (n > 12 || !parse_v4(part, &got[n])) return false;
      n += 4;
      break;
    }
    if (part.empty() || part.size() > 4 || n == 16) return false;
    unsigned value = 0;
    for (char c : part) {
      const int digit = hex_digit(c);
      if (digit < 0) return false;
      value = value << 4 | static_cast<unsigned>(digit);
    }
    got[n++] = static_cast<uint8_t>(value >> 8);
    got[n++] = static_cast<uint8_t>(value & 0xff);
    if (end == s.size()) break;
    i = end + 1;
    if (i == s.size()) return false;  // one ":" at the end
    if (s[i] == ':') {
      if (gap != 17) return false;
      gap = n;
      ++i;
    }
  }
  if (gap == 17) {
    if (n != 16) return false;
    out = got;
    return true;
  }
  if (n > 14) return false;  // "::" is at least one group
  out = {};
  std::copy_n(got.begin(), gap, out.begin());
  std::copy_n(got.begin() + static_cast<std::ptrdiff_t>(gap), n - gap,
              out.end() - static_cast<std::ptrdiff_t>(n - gap));
  return true;
}

inline std::optional<Address> parse_address(std::string_view s) noexcept {
  Address a;
  if (parse_v4(s, a.bytes.data())) {
    a.v4 = true;
    return a;
  }
  a = {};
  if (const auto percent = s.find('%'); percent != s.npos) {
    const auto zone = s.substr(percent + 1);
    if (zone.empty() || zone.find_first_of("%/") != zone.npos) return std::nullopt;
    s = s.substr(0, percent);
  }
  if (!parse_v6(s, a.bytes)) return std::nullopt;
  static constexpr std::array<uint8_t, 12> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  if (std::equal(mapped.begin(), mapped.end(), a.bytes.begin())) {
    Address v4;
    v4.v4 = true;
    std::copy_n(a.bytes.begin() + 12, 4, v4.bytes.begin());
    return v4;
  }
  return a;
}

// An entry of the header: an address, or as some proxies write it
// "IPv4:port" or "[IPv6]:port".
inline std::optional<Address> parse_entry(std::string_view s) noexcept {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  std::string_view port = "0";
  if (s.starts_with('[')) {
    const auto bracket = s.find(']');
    if (bracket == s.npos) return std::nullopt;
    const auto rest = s.substr(bracket + 1);
    s = s.substr(1, bracket - 1);
    if (s.find(':') == s.npos || (!rest.empty() && rest.front() != ':')) return std::nullopt;
    if (!rest.empty()) port = rest.substr(1);
  } else if (const auto colon = s.find(':'); colon != s.npos && s.find(':', colon + 1) == s.npos) {
    port = s.substr(colon + 1);
    s = s.substr(0, colon);
  }
  if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != port.npos) return std::nullopt;
  return parse_address(s);
}

// Networks packed for a call: per network the IP version, the prefix length
// and 16 address bytes (IPv4: the first four).
class Networks {
 public:
  static constexpr size_t kSize = 18;

  static std::optional<Networks> of(std::string_view packed) noexcept {
    if (packed.size() % kSize) return std::nullopt;
    for (size_t i = 0; i < packed.size(); i += kSize) {
      const auto version = static_cast<uint8_t>(packed[i]), bits = static_cast<uint8_t>(packed[i + 1]);
      if ((version != 4 && version != 6) || bits > (version == 4 ? 32 : 128)) return std::nullopt;
    }
    return Networks(packed);
  }

  bool contain(const Address& a) const noexcept {
    for (size_t i = 0; i < packed_.size(); i += kSize)
      if ((packed_[i] == 4) == a.v4 && matches(packed_.substr(i + 2, 16), static_cast<uint8_t>(packed_[i + 1]), a))
        return true;
    return false;
  }

 private:
  explicit Networks(std::string_view packed) noexcept : packed_(packed) {}

  static bool matches(std::string_view net, unsigned bits, const Address& a) noexcept {
    for (size_t i = 0; bits; ++i) {
      const unsigned n = std::min(bits, 8u);
      if (((static_cast<uint8_t>(net[i]) ^ a.bytes[i]) & (0xff00u >> n) & 0xffu) != 0) return false;
      bits -= n;
    }
    return true;
  }

  std::string_view packed_;
};

}  // namespace wh::forwarded
