// wirehawk core: counts what the server refuses before a handler runs.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "server/client_address.hpp"

namespace wh {

enum class RefusalReason : uint8_t {
  malformed,           // not valid HTTP, or a part of it that the server doesn't implement
  head_too_large,      // ServerLimits::max_request_line, max_header_size, max_headers
  slow_head,           // ServerTimeouts::request_header
  unknown_host,        // ServerConfig::allowed_hosts
  too_many_resets,     // Http2Settings::max_rst_per_second
  client_connections,  // ServerLimits::max_connections_per_client
  connections,         // ServerLimits::max_connections
  // Decided and counted in Python.
  ambiguous_path,
  forwarding_headers,
  websocket_origin,
  plain_http,
  websockets,  // ServerLimits::max_websockets
};
inline constexpr size_t kRefusals = 12;
// The values of wirehawk.web.RefusalReason, by RefusalReason.
inline constexpr std::array<std::string_view, kRefusals> kRefusalNames = {
    "malformed",   "head_too_large", "slow_head",          "unknown_host",     "too_many_resets", "client_connections",
    "connections", "ambiguous_path", "forwarding_headers", "websocket_origin", "plain_http",      "websockets"};

constexpr std::optional<RefusalReason> refusal_of(std::string_view name) {
  for (size_t i = 0; i < kRefusals; ++i)
    if (kRefusalNames[i] == name) return static_cast<RefusalReason>(i);
  return std::nullopt;
}

// The refusal behind a response that the server gives by itself.
constexpr RefusalReason refusal_of_status(int status) {
  switch (status) {
    case 408: return RefusalReason::slow_head;
    case 414:
    case 431: return RefusalReason::head_too_large;
    case 421: return RefusalReason::unknown_host;
    default: return RefusalReason::malformed;
  }
}

// Counts refusals per reason and client until take() fetches them, in bounded
// memory: past `max_groups` pairs of a reason and a client, new pairs are
// counted without their client. Thread-safe.
class RefusalCounter {
 public:
  struct Group {
    RefusalReason reason;
    std::optional<ClientAddress> client;  // an IPv6 one is masked
    uint64_t count;
  };

  // `proxies`: networks whose addresses stand for other clients, and are not
  // reported. Throws std::invalid_argument for a malformed one.
  RefusalCounter(size_t max_groups, unsigned v6_bits, const std::vector<std::string>& proxies)
      : max_groups_(max_groups), v6_bits_(v6_bits), proxies_(proxies, "trusted_proxies") {
    if (v6_bits < 1 || v6_bits > 128) throw std::invalid_argument("client_ipv6_prefix must be in [1, 128]");
  }

  // Without a client: nobody knows it, or its address may be forged.
  void count(RefusalReason reason) noexcept {
    std::lock_guard lk(mu_);
    ++unknown_[static_cast<size_t>(reason)];
  }

  // The unspecified address (a Unix domain socket's peer) is no client.
  void count(RefusalReason reason, const asio::ip::address& peer) noexcept {
    if (unmapped(peer).is_unspecified() || proxies_.contains(peer)) return count(reason);
    const std::pair key{reason, ClientAddress::client(peer, v6_bits_)};
    std::lock_guard lk(mu_);
    if (auto it = known_.find(key); it != known_.end()) {
      ++it->second;
      return;
    }
    if (known_.size() < max_groups_) {
      try {
        known_.emplace(key, 1);
        return;
      } catch (const std::bad_alloc&) {  // counted without the client
      }
    }
    ++unknown_[static_cast<size_t>(reason)];
  }

  void count(RefusalReason reason, const std::string& peer) noexcept {
    asio::error_code ec;
    const auto a = asio::ip::make_address(peer, ec);
    if (ec) return count(reason);
    count(reason, a);
  }

  // What was counted since the last call.
  std::vector<Group> take() {
    std::map<std::pair<RefusalReason, ClientAddress>, uint64_t> known;
    std::array<uint64_t, kRefusals> unknown{};
    {
      std::lock_guard lk(mu_);
      known.swap(known_);
      std::swap(unknown, unknown_);
    }
    std::vector<Group> out;
    out.reserve(known.size() + kRefusals);
    for (const auto& [key, n] : known) out.push_back({key.first, key.second, n});
    for (size_t i = 0; i < kRefusals; ++i)
      if (unknown[i]) out.push_back({static_cast<RefusalReason>(i), std::nullopt, unknown[i]});
    return out;
  }

 private:
  const size_t max_groups_;
  const unsigned v6_bits_;
  const NetworkSet proxies_;
  std::mutex mu_;
  // Ordered: peers choose their addresses, so they could make a hash table's keys collide.
  std::map<std::pair<RefusalReason, ClientAddress>, uint64_t> known_;
  std::array<uint64_t, kRefusals> unknown_{};
};

}  // namespace wh
