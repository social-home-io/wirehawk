#include "client/slots.hpp"

#include "client/shards.hpp"

namespace wh {

struct PoolSlots::Use {
  std::shared_ptr<PoolSlots> slots;
  bool stream = false, alone = false;
  Hosts::value_type* host = nullptr;  // stays: an entry with a request isn't erased
  std::string key;  // its key, for the queue: the entry may go with the request. Empty without a queue
  ~Use() {
    if (!host) return;
    bool wanted = false;
    {
      std::lock_guard lk(slots->mu_);
      wanted = slots->queue_ && slots->queue_->waiting();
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
    if (wanted) slots->queue_->room(slots->shard_, key);
  }
};

void PoolSlots::watch(std::shared_ptr<WaitQueue> queue, size_t shard) {
  queue_ = std::move(queue);
  shard_ = shard;
}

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
  tight_.store(full_hosts_ || (total_ && kept_ >= total_), std::memory_order_relaxed);
  if (h.empty()) hosts_.erase(hosts_.find(entry.first));
}

std::shared_ptr<PoolSlots::Use> PoolSlots::make_use(bool stream, Sharing sharing) {
  auto use = std::make_shared<Use>();
  use->slots = shared_from_this();
  use->stream = stream;
  use->alone = sharing == Sharing::never;
  return use;
}

void PoolSlots::add(Use& use, Hosts::value_type& entry, Sharing sharing) {
  use.host = &entry;
  change(entry, [&](Host& h) {
    if (sharing == Sharing::yes && !h.conns && !h.shared.requests) {
      h.conns = 1;
      h.capacity = SIZE_MAX;  // not known yet
      h.guess = true;
    }
    auto& c = use.alone ? h.alone : h.shared;
    ++c.requests;
    c.streams += use.stream;
  });
}

std::shared_ptr<void> PoolSlots::take(const Origin& o, bool stream, Sharing sharing) {
  if (!total_ && !per_host_) return nullptr;
  auto use = make_use(stream, sharing);
  std::string key = o.key();
  if (queue_) use->key = key;
  std::lock_guard lk(mu_);
  add(*use, *hosts_.try_emplace(std::move(key)).first, sharing);
  return use;
}

std::shared_ptr<void> PoolSlots::try_take(const std::string& key, bool stream, Sharing sharing, bool spare,
                                          Refusal& why) {
  auto use = make_use(stream, sharing);
  std::lock_guard lk(mu_);
  auto it = hosts_.find(key);
  const Host h = it == hosts_.end() ? Host{} : it->second;
  if ((use->alone || !h.room()) && (full(h) || all_used() || spare)) {
    why = full(h) ? Refusal::host : Refusal::total;
    return nullptr;
  }
  if (it == hosts_.end()) it = hosts_.try_emplace(key).first;
  add(*use, *it, sharing);
  return use;
}

void PoolSlots::keep_key(const std::shared_ptr<void>& slot, std::string key) noexcept {
  static_cast<Use*>(slot.get())->key = std::move(key);
}

void PoolSlots::connections(const std::string& key, size_t conns, size_t capacity, size_t others) {
  if (!total_ && !per_host_) return;
  bool wanted = false;
  {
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
    wanted = queue_ && queue_->waiting();
  }
  if (wanted) queue_->room(shard_, key);
}

Shortage PoolSlots::shortage(const Origin& o, bool alone) const {
  if (!total_ && !per_host_) return Shortage::none;  // nothing is counted
  const std::string key = o.key();
  std::lock_guard lk(mu_);
  auto it = hosts_.find(key);
  const Host h = it == hosts_.end() ? Host{} : it->second;
  if (!alone && h.room()) return Shortage::none;
  const bool all = all_used();
  if (!all && !full(h)) {
    if (!alone && h.idle()) return Shortage::none;
    return total_ && kept_ >= total_ ? Shortage::evicts : Shortage::opens;
  }
  return (all && held_ >= total_) || (per_host_ && h.held() >= per_host_) ? Shortage::streams : Shortage::waits;
}

}  // namespace wh
