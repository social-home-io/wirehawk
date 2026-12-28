// wirehawk core: open connections per client address.
#pragma once

#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>

#include "base/io.hpp"
#include "server/client_address.hpp"
#include "server/config.hpp"

namespace wh {

// Counts the open connections of each client: one IPv4 address, or one IPv6
// network of `client_ipv6_prefix` bits. Thread-safe.
class ClientLimiter : public std::enable_shared_from_this<ClientLimiter> {
 public:
  // Throws std::invalid_argument for a malformed exempt network.
  explicit ClientLimiter(const ServerLimits& l)
      : limit_(l.max_connections_per_client),
        v6_bits_(l.client_ipv6_prefix),
        exempt_(l.exempt_clients, "exempt_clients") {
    if (v6_bits_ < 1 || v6_bits_ > 128) throw std::invalid_argument("client_ipv6_prefix must be in [1, 128]");
  }

  // One counted connection; it is given back when the slot is destroyed.
  class Slot {
   public:
    Slot(std::shared_ptr<ClientLimiter> l, ClientAddress c) : limiter_(std::move(l)), client_(c) {}
    ~Slot() { limiter_->release(client_); }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;

   private:
    std::shared_ptr<ClientLimiter> limiter_;
    ClientAddress client_;
  };
  using SlotPtr = std::shared_ptr<Slot>;

  bool enabled() const noexcept { return limit_ != 0; }

  // Whether `a` lies in one of ServerLimits::exempt_clients, which hold the
  // trusted proxies as well (wirehawk.web.ServerConfig adds them): with or
  // without a limit.
  bool exempt(const asio::ip::address& a) const { return exempt_.contains(a); }

  // False: `a` has as many connections as it may; `slot` is left alone. An
  // unlimited client gets no slot. `unverified`: the address may be forged,
  // so this connection may not take `a` past half of its limit.
  [[nodiscard]] bool acquire(const asio::ip::address& a, SlotPtr& slot, bool unverified = false) {
    SlotPtr taken;
    if (!unlimited(a)) {
      const ClientAddress c = ClientAddress::client(a, v6_bits_);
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
  bool unlimited(const asio::ip::address& a) const { return !limit_ || exempt(a); }

  void release(const ClientAddress& c) {
    std::lock_guard lk(mu_);
    auto it = counts_.find(c);
    if (it != counts_.end() && --it->second == 0) counts_.erase(it);
  }

  const size_t limit_;
  const unsigned v6_bits_;
  const NetworkSet exempt_;
  std::mutex mu_;
  // Ordered: peers choose their addresses, so they could make a hash table's keys collide.
  std::map<ClientAddress, size_t> counts_;
};

}  // namespace wh
