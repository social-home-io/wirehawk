#include "client/slots.hpp"

namespace wh {

struct PoolSlots::Use {
  std::shared_ptr<PoolSlots> slots;
  bool stream = false, alone = false;
  Hosts::value_type* host = nullptr;  // stays: an entry with a request isn't erased
  ~Use() {
    if (!host) return;
    std::lock_guard lk(slots->mu_);
    slots->change(*host, [this](Host& h) {
      auto& c = alone ? h.alone : h.shared;
      --c.requests;
      c.streams -= stream;
      if (!h.shared.requests && h.guess) {
        h.conns = h.capacity = 0;
        h.guess = false;
      }
    });
  }
};

template <class F>
void PoolSlots::change(Hosts::value_type& entry, F f) {
  Host& h = entry.second;
  used_ -= capped(h.used());
  held_ -= capped(h.held());
  kept_ -= capped(h.kept());
  full_hosts_ -= full(h);
  f(h);
  used_ += capped(h.used());
  held_ += capped(h.held());
  kept_ += capped(h.kept());
  full_hosts_ += full(h);
  crowded_.store(full_hosts_ || (total_ && used_ >= total_), std::memory_order_relaxed);
  tight_.store(full_hosts_ || (total_ && kept_ >= total_), std::memory_order_relaxed);
  if (h.empty()) hosts_.erase(hosts_.find(entry.first));
}

std::shared_ptr<void> PoolSlots::take(const Origin& o, bool stream, Sharing sharing) {
  if (!total_ && !per_host_) return nullptr;
  auto use = std::make_shared<Use>();
  use->slots = shared_from_this();
  use->stream = stream;
  use->alone = sharing == Sharing::never;
  std::string key = o.key();
  std::lock_guard lk(mu_);
  auto it = hosts_.try_emplace(std::move(key)).first;
  use->host = &*it;
  change(*it, [&](Host& h) {
    if (sharing == Sharing::yes && !h.conns && !h.shared.requests) {
      h.conns = 1;
      h.capacity = SIZE_MAX;  // not known yet
      h.guess = true;
    }
    auto& c = use->alone ? h.alone : h.shared;
    ++c.requests;
    c.streams += stream;
  });
  return use;
}

void PoolSlots::connections(const std::string& key, size_t conns, size_t capacity, size_t others) {
  if (!total_ && !per_host_) return;
  std::lock_guard lk(mu_);
  auto it = hosts_.find(key);
  if (it == hosts_.end()) {
    if (!conns && !others) return;
    it = hosts_.try_emplace(key).first;
  }
  change(*it, [&](Host& h) {
    h.others = others;
    if (h.guess && !conns) return;  // still dialling: what the request asks for
    h.conns = conns;
    h.capacity = capacity;
    h.guess = false;
  });
}

Shortage PoolSlots::shortage(const Origin& o, bool alone) const {
  if (!tight()) return Shortage::none;
  const std::string key = o.key();
  std::lock_guard lk(mu_);
  auto it = hosts_.find(key);
  const Host h = it == hosts_.end() ? Host{} : it->second;
  if (!alone && h.room()) return Shortage::none;
  const bool all = total_ && used_ >= total_;
  if (!all && !full(h))
    return total_ && kept_ >= total_ && (alone || !h.idle()) ? Shortage::evicts : Shortage::none;
  return (all && held_ >= total_) || (per_host_ && h.held() >= per_host_) ? Shortage::streams : Shortage::waits;
}

}  // namespace wh
