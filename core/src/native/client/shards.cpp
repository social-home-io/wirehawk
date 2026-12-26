#include "client/shards.hpp"

#include <algorithm>

namespace wh {

namespace {
Error no_memory() { return Error::make(ErrorKind::internal, "out of memory"); }
}  // namespace

// ---------------------------------------------------------------- WaitQueue
std::shared_ptr<WaitQueue> WaitQueue::create(const std::vector<std::shared_ptr<Pool>>& pools) {
  std::shared_ptr<WaitQueue> queue(new WaitQueue(pools.size()));
  for (size_t i = 0; i < pools.size(); ++i) {
    Pool& pool = *pools[i];
    queue->shards_[i].pool = pools[i];
    queue->shards_[i].slots = pool.slots_;
    pool.queue_ = queue;
    pool.shard_ = i;
    pool.slots_->watch(queue, i);
  }
  return queue;
}

std::unique_lock<std::mutex> WaitQueue::lock() {
  std::unique_lock lk(mu_);
  locks_.fetch_add(1, std::memory_order_relaxed);
  return lk;
}

bool WaitQueue::add(const SubmissionPtr& s, size_t first) {
  if (inherited()) return false;
  // What needs memory comes first, for the most part: nothing fails halfway.
  auto next = std::make_shared<RequestHandle>();
  s->start_clocks();
  const auto until = std::min(s->pool_until, s->total_until);
  decltype(deadlines_) deadline{{until, s.get()}};
  Waiters node{s}, placed;
  bool earlier = false;
  {
    auto lk = lock();
    if (closed_) return false;
    Waiters& group = origins_.try_emplace(s->key).first->second[s->sharing == Sharing::never];
    // Before a pool is asked for room: whoever makes some after that sees it.
    waiting_.fetch_add(1, std::memory_order_relaxed);
    s->ticket = ++tickets_;
    s->group = &group;
    s->at = node.begin();
    s->placed = std::move(next);
    s->handle->waiting_ = s.get();
    group.splice(group.end(), node);
    deadlines_.insert(deadline.extract(deadline.begin()));
    // Behind others with the same needs there is nothing for it either.
    if (group.size() == 1) {
      scan(shards_[first], s->key, placed);
      for (size_t i = 0; i < shards_.size() && s->handle->waiting_; ++i)
        if (i != first) scan(shards_[i], s->key, placed);
    }
    if (s->handle->waiting_ && until < alarm_) {
      alarm_ = until;
      earlier = true;
    }
  }
  start(placed);
  if (!earlier) return true;
  try {
    if (auto pool = shards_[0].pool.lock()) pool->io_.try_submit([pool] { pool->queue_->expire(*pool); });
  } catch (const std::bad_alloc&) {
    lose_alarm();
  }
  return true;
}

void WaitQueue::room(size_t shard, const std::string& key) noexcept {
  if (inherited()) return;
  Waiters placed;
  {
    auto lk = lock();
    scan(shards_[shard], key, placed);
  }
  start(placed);
}

void WaitQueue::scan(Shard& shard, const std::string& key, Waiters& placed) noexcept {
  const auto slots = shard.slots.lock();
  if (!slots) return;
  bool spare = false;             // an older request lacks a slot of the pool: no other gets one
  std::array<bool, 2> refused{};  // the two of `key`
  for (;;) {
    Waiters* next = spare || shard.starved.empty() ? nullptr : shard.starved.begin()->second;
    if (auto own = origins_.find(key); own != origins_.end())
      for (size_t i = 0; i < refused.size(); ++i)
        if (Waiters& w = own->second[i]; !refused[i] && !w.empty())
          if (!next || w.front()->ticket < next->front()->ticket) next = &w;
    if (!next) return;
    Submission& s = *next->front();
    try {
      Refusal why{};
      if (auto slot = slots->try_take(s.key, s.req.stream, s.sharing, spare, why)) {
        s.slot = std::move(slot);
        s.placed->pool_ = shard.pool;
        s.handle->placed_ = s.placed;
        take_out(s, placed);
        continue;
      }
      // First what may fail: if it does, the next one with the same needs has its turn. (No memory is needed for
      // an entry that is there.)
      if (why == Refusal::total) {
        shard.starved.insert({s.ticket, next});
        spare = true;
      } else {
        shard.starved.erase({s.ticket, next});
      }
      if (s.key == key) refused[s.sharing == Sharing::never] = true;
    } catch (const std::bad_alloc&) {
      // Nothing may tell of this room again. Better it ends, in start(), than that it waits beside it.
      take_out(s, placed);
    }
  }
}

void WaitQueue::take_out(Submission& s, Waiters& to) noexcept {
  Waiters& group = *s.group;
  const bool first = group.front().get() == &s;
  s.handle->waiting_ = nullptr;
  deadlines_.erase({std::min(s.pool_until, s.total_until), &s});
  to.splice(to.end(), group, s.at);
  waiting_.fetch_sub(1, std::memory_order_relaxed);
  if (first)
    for (Shard& shard : shards_) {
      auto entry = shard.starved.extract({s.ticket, &group});
      if (!entry || group.empty()) continue;
      entry.value().first = group.front()->ticket;
      shard.starved.insert(std::move(entry));
    }
  if (auto origin = origins_.find(s.key); origin->second[0].empty() && origin->second[1].empty()) origins_.erase(origin);
}

void WaitQueue::start(const Waiters& placed) noexcept {
  bool stopped = false;
  for (auto& s : placed) {
    if (!s->slot) {
      s->fail(no_memory());
      continue;
    }
    PoolSlots::keep_key(s->slot, std::exchange(s->key, {}));
    try {
      const auto pool = s->placed->pool_.lock();
      if (!pool || !pool->start(s)) stopped = true;
    } catch (const std::bad_alloc&) {
      // It ends with `placed`.
    }
  }
  // Nobody is left to serve the others. (Before the slot of this one is free, and the next one gets it.)
  if (stopped) close(Error::make(ErrorKind::cancelled, "request abandoned"));
}

void WaitQueue::cancel(RequestHandle& h) {
  Waiters gone;
  RequestHandlePtr placed;
  {
    auto lk = lock();
    if (h.waiting_)
      take_out(*h.waiting_, gone);
    else
      placed = h.placed_;
  }
  if (placed) placed->cancel();
  for (auto& s : gone) s->fail(Error::make(ErrorKind::cancelled, "request cancelled"));
}

void WaitQueue::close(const Error& e) {
  if (inherited()) return;
  Waiters gone;
  {
    auto lk = lock();
    closed_ = true;
    for (Shard& shard : shards_) shard.starved.clear();
    deadlines_.clear();
    for (auto& [key, groups] : origins_)
      for (Waiters& group : groups) gone.splice(gone.end(), group);
    origins_.clear();
    for (auto& s : gone) s->handle->waiting_ = nullptr;
    waiting_.store(0, std::memory_order_relaxed);
  }
  for (auto& s : gone) s->fail(e);
}

void WaitQueue::expire(Pool& first) {
  Waiters gone;
  const auto now = Clock::now();
  Clock::time_point next;
  {
    auto lk = lock();
    while (!deadlines_.empty() && deadlines_.begin()->first <= now) take_out(*deadlines_.begin()->second, gone);
    next = alarm_ = timer_ = deadlines_.empty() ? Clock::time_point::max() : deadlines_.begin()->first;
  }
  if (next != Clock::time_point::max()) {
    try {
      first.queue_alarm_.expires_at(next);
      first.queue_alarm_.async_wait([weak = first.weak_from_this()](const asio::error_code& ec) {
        if (ec) return;
        if (auto pool = weak.lock()) pool->queue_->expire(*pool);
      });
    } catch (const std::bad_alloc&) {
      {
        auto lk = lock();
        timer_ = Clock::time_point::max();
      }
      lose_alarm();
    }
  }
  for (auto& s : gone) {
    Error e = no_memory();
    try {
      e = s->expired(now);
    } catch (const std::bad_alloc&) {
      // It ends with the other one.
    }
    s->fail(std::move(e));
  }
}

void WaitQueue::lose_alarm() noexcept {
  Waiters gone;
  {
    auto lk = lock();
    alarm_ = timer_;
    while (!deadlines_.empty() && deadlines_.begin()->first < timer_) take_out(*deadlines_.begin()->second, gone);
  }
  for (auto& s : gone) s->fail(no_memory());
}

// --------------------------------------------------------------- PoolShards
PoolShards::PoolShards(std::vector<std::shared_ptr<Pool>> pools) : pools_(std::move(pools)) {
  const PoolOptions& o = pools_[0]->options();
  if (pools_.size() > 1 && (o.max_connections || o.max_connections_per_host)) queue_ = WaitQueue::create(pools_);
}

int PoolShards::pick(uint32_t spill, bool limited) const {
  if (limited)
    for (auto& p : pools_)
      if (p->slots().tight()) return -1;
  uint32_t least = pools_[0]->load();
  if (least < spill) return 0;
  size_t best = 0;
  for (size_t i = 1; i < pools_.size(); ++i)
    if (uint32_t load = pools_[i]->load(); load < least) least = load, best = i;
  return static_cast<int>(best);
}

}  // namespace wh
