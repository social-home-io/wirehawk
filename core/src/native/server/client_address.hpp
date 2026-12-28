// wirehawk core: client addresses and networks as the limits and counters compare them.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "base/io.hpp"

namespace wh {

// An IPv4 or IPv6 address or, once masked, its network. IPv4-mapped IPv6 is IPv4.
struct ClientAddress {
  bool v4 = false;
  std::array<uint8_t, 16> bytes{};  // IPv4: the first four

  static ClientAddress of(const asio::ip::address& given) {
    const asio::ip::address a = unmapped(given);
    ClientAddress c;
    c.v4 = a.is_v4();
    if (c.v4) {
      auto b = a.to_v4().to_bytes();
      std::copy(b.begin(), b.end(), c.bytes.begin());
    } else {
      auto b = a.to_v6().to_bytes();
      std::copy(b.begin(), b.end(), c.bytes.begin());
    }
    return c;
  }

  // The client that `a` belongs to: one IPv4 address, or one IPv6 network of `v6_bits` bits.
  static ClientAddress client(const asio::ip::address& a, unsigned v6_bits) {
    ClientAddress c = of(a);
    if (!c.v4) c.mask(v6_bits);
    return c;
  }

  void mask(unsigned bits) {
    for (unsigned i = 0; i < bytes.size(); ++i) {
      const unsigned keep = bits > i * 8 ? std::min(bits - i * 8, 8u) : 0;
      bytes[i] = static_cast<uint8_t>(bytes[i] & (0xff00u >> keep));
    }
  }

  bool operator==(const ClientAddress& o) const { return v4 == o.v4 && bytes == o.bytes; }
  bool operator<(const ClientAddress& o) const { return v4 != o.v4 ? v4 < o.v4 : bytes < o.bytes; }
};

// Networks written as "10.0.0.0/8".
class NetworkSet {
 public:
  // Throws std::invalid_argument for a malformed network; `name` is the setting it is from.
  NetworkSet(const std::vector<std::string>& networks, const char* name) {
    for (const auto& s : networks) networks_.push_back(parse(s, name));
  }

  bool contains(const asio::ip::address& a) const {
    if (networks_.empty()) return false;
    const ClientAddress c = ClientAddress::of(a);
    for (const auto& [net, bits] : networks_) {
      ClientAddress m = c;
      m.mask(bits);
      if (m == net) return true;
    }
    return false;
  }

 private:
  static std::pair<ClientAddress, unsigned> parse(const std::string& s, const char* name) {
    const auto slash = s.find('/');
    asio::error_code ec;
    auto a = asio::ip::make_address(s.substr(0, slash), ec);
    unsigned long bits = 0;
    size_t used = 0;
    try {
      if (!ec && slash != std::string::npos) bits = std::stoul(s.substr(slash + 1), &used);
    } catch (const std::exception&) {
      used = 0;
    }
    if (used == 0 || slash + 1 + used != s.size() || bits > (a.is_v4() ? 32u : 128u))
      throw std::invalid_argument(std::string("invalid network in ") + name + ": " + s);
    ClientAddress c;
    if (a.is_v4()) {
      c = ClientAddress::of(a);
    } else {  // as written: a network of mapped addresses stays IPv6
      auto b = a.to_v6().to_bytes();
      std::copy(b.begin(), b.end(), c.bytes.begin());
    }
    c.mask(static_cast<unsigned>(bits));
    return {c, static_cast<unsigned>(bits)};
  }

  std::vector<std::pair<ClientAddress, unsigned>> networks_;
};

}  // namespace wh
