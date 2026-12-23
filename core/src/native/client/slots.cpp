#include "client/slots.hpp"

namespace wh {

struct PoolSlots::Use {
  std::shared_ptr<PoolSlots> slots;
  bool stream = false;
  Hosts::value_type* host = nullptr;  // stays: an entry with a request isn't erased
  ~Use() {
    if (!host) return;
    std::lock_guard lk(slots->mu_);
    slots->change(*host, [this](Host& h) {
      --h.requests;
      h.streams -= stream;
      if (!h.requests && h.guess) h = {};
    });
  }
};

template <class F>
void PoolSlots::change(Hosts::value_type& entry, F f) {
  Host& h = entry.second;
  used_ -= h.used();
  held_ -= h.held();
  full_hosts_ -= full(h);
  f(h);
  used_ += h.used();
  held_ += h.held();
  full_hosts_ += full(h);
  crowded_.store(full_hosts_ || (total_ && used_ >= total_), std::memory_order_relaxed);
  if (!h.requests && !h.conns) hosts_.erase(hosts_.find(entry.first));
}

std::shared_ptr<void> PoolSlots::take(const Origin& o, bool stream, bool multiplexed) {
  if (!total_ && !per_host_) return nullptr;
  auto use = std::make_shared<Use>();
  use->slots = shared_from_this();
  use->stream = stream;
  std::lock_guard lk(mu_);
  auto [it, added] = hosts_.try_emplace(o.key());
  use->host = &*it;
  change(*it, [&](Host& h) {
    ++h.requests;
    h.streams += stream;
    if (added && multiplexed) {
      h.conns = 1;
      h.room = h.guess = true;
    }
  });
  return use;
}

void PoolSlots::multiplexed(const std::string& key, size_t conns, bool room) {
  if (!total_ && !per_host_) return;
  std::lock_guard lk(mu_);
  auto it = hosts_.find(key);
  if (it == hosts_.end()) {
    if (!conns) return;
    it = hosts_.try_emplace(key).first;
  }
  change(*it, [&](Host& h) {
    h.conns = conns;
    h.room = room;
    h.guess = false;
  });
}

Shortage PoolSlots::shortage(const Origin& o) const {
  if (!crowded()) return Shortage::none;
  std::lock_guard lk(mu_);
  auto it = hosts_.find(o.key());
  const Host h = it == hosts_.end() ? Host{} : it->second;
  if (h.conns && h.room) return Shortage::none;
  const bool all = total_ && used_ >= total_;
  if (!all && !full(h)) return Shortage::none;
  return (all && held_ >= total_) || (per_host_ && h.held() >= per_host_) ? Shortage::streams : Shortage::waits;
}

}  // namespace wh
