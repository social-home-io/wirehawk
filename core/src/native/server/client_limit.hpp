// wirehawk core: open connections per client address.
#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "base/io.hpp"
#include "server/config.hpp"

namespace wh {

// An IPv4-mapped IPv6 address (what a dual-stack socket reports for an IPv4
// peer) as the IPv4 address it stands for; any other as it is. What decides
// about a peer by its address asks for this one.
inline asio::ip::address unmapped(const asio::ip::address& a) {
  if (a.is_v6() && a.to_v6().is_v4_mapped()) return asio::ip::make_address_v4(asio::ip::v4_mapped, a.to_v6());
  return a;
}

// Counts the open connections of each client: one IPv4 address, or one IPv6
// network of `client_ipv6_prefix` bits. Thread-safe.
class ClientLimiter : public std::enable_shared_from_this<ClientLimiter> {
  using Bytes = std::array<uint8_t, 16>;
  struct Client {
    bool v4 = false;
    Bytes bytes{};
    bool operator==(const Client& o) const { return v4 == o.v4 && bytes == o.bytes; }
    bool operator<(const Client& o) const { return v4 != o.v4 ? v4 < o.v4 : bytes < o.bytes; }
  };

 public:
  // Throws std::invalid_argument for a malformed exempt network.
  explicit ClientLimiter(const ServerLimits& l) : limit_(l.max_connections_per_client), v6_bits_(l.client_ipv6_prefix) {
    if (v6_bits_ < 1 || v6_bits_ > 128) throw std::invalid_argument("client_ipv6_prefix must be in [1, 128]");
    for (const auto& s : l.exempt_clients) exempt_.push_back(parse(s));
  }

  // One counted connection; it is given back when the slot is destroyed.
  class Slot {
   public:
    Slot(std::shared_ptr<ClientLimiter> l, Client c) : limiter_(std::move(l)), client_(c) {}
    ~Slot() { limiter_->release(client_); }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;

   private:
    std::shared_ptr<ClientLimiter> limiter_;
    Client client_;
  };
  using SlotPtr = std::shared_ptr<Slot>;

  bool enabled() const noexcept { return limit_ != 0; }

  // Whether `a` lies in one of ServerLimits::exempt_clients, which hold the
  // trusted proxies as well (wirehawk.web.ServerConfig adds them): with or
  // without a limit.
  bool exempt(const asio::ip::address& a) const {
    if (exempt_.empty()) return false;
    const Client c = whole(a);
    for (const auto& [net, bits] : exempt_) {
      Client m = c;
      mask(m.bytes, bits);
      if (m == net) return true;
    }
    return false;
  }

  // False: `a` has as many connections as it may; `slot` is left alone. An
  // unlimited client gets no slot. `unverified`: the address may be forged,
  // so this connection may not take `a` past half of its limit.
  [[nodiscard]] bool acquire(const asio::ip::address& a, SlotPtr& slot, bool unverified = false) {
    SlotPtr taken;
    if (!unlimited(a)) {
      const Client c = client(a);
      std::lock_guard lk(mu_);
      auto it = counts_.find(c);
      if ((it == counts_.end() ? 0 : it->second) >= (unverified ? limit_ / 2 : limit_)) return false;
      if (it == counts_.end()) it = counts_.emplace(c, 0).first;
      try {
        taken = std::make_shared<Slot>(shared_from_this(), c);
      } catch (...) {  // out of memory: no slot will remove a new entry
        if (it->second == 0) counts_.erase(it);
        throw;
      }
      ++it->second;
    }
    slot = std::move(taken);  // unlocked: this may give back the slot it held
    return true;
  }

 private:
  static Client whole(const asio::ip::address& given) {
    const asio::ip::address a = unmapped(given);
    Client c;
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

  static void mask(Bytes& b, unsigned bits) {
    for (unsigned i = 0; i < b.size(); ++i) {
      const unsigned keep = bits > i * 8 ? std::min(bits - i * 8, 8u) : 0;
      b[i] = static_cast<uint8_t>(b[i] & (0xff00u >> keep));
    }
  }

  static std::pair<Client, unsigned> parse(const std::string& s) {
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
      throw std::invalid_argument("invalid network in exempt_clients: " + s);
    Client c;
    if (a.is_v4()) {
      c = whole(a);
    } else {
      auto b = a.to_v6().to_bytes();
      std::copy(b.begin(), b.end(), c.bytes.begin());
    }
    mask(c.bytes, static_cast<unsigned>(bits));
    return {c, static_cast<unsigned>(bits)};
  }

  Client client(const asio::ip::address& a) const {
    Client c = whole(a);
    if (!c.v4) mask(c.bytes, v6_bits_);
    return c;
  }

  bool unlimited(const asio::ip::address& a) const { return !limit_ || exempt(a); }

  void release(const Client& c) {
    std::lock_guard lk(mu_);
    auto it = counts_.find(c);
    if (it != counts_.end() && --it->second == 0) counts_.erase(it);
  }

  const size_t limit_;
  const unsigned v6_bits_;
  std::vector<std::pair<Client, unsigned>> exempt_;
  std::mutex mu_;
  // Ordered: peers choose their addresses, so they could make a hash table's keys collide.
  std::map<Client, size_t> counts_;
};

}  // namespace wh
