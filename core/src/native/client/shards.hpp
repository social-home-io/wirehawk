// wirehawk core: the pools of a client, one per I/O thread, seen as one: where
// a request goes, and the queue of those that no pool has a connection for.
#pragma once

#include <array>
#include <atomic>
#include <list>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "client/pool.hpp"

namespace wh {

// Requests that would have to wait for a connection in every pool of a group.
// They belong to none of them and hold nothing until PoolSlots has room for
// one somewhere: that pool gets it, as if it were just submitted. The oldest
// goes first, but not to a pool where its host is at its limit.
//
// Thread-safe. Nothing is called back, posted or destroyed under the mutex,
// which comes before those of PoolSlots.
class WaitQueue {
 public:
  // For pools with the same options but for their share of the limits, before their first request.
  static std::shared_ptr<WaitQueue> create(const std::vector<std::shared_ptr<Pool>>& pools);

  // How many wait. Only a request that finds none may take a slot itself.
  size_t waiting() const noexcept { return waiting_.load(std::memory_order_relaxed); }

  // Places `s`, or keeps it until there is room, its time is up or it is cancelled.
  // `first`: the index of the pool to try first. false: the queue is closed, `s` is left alone.
  bool add(const SubmissionPtr& s, size_t first);
  // Something changed for the origin `key` in a pool, by its index. PoolSlots calls it
  // if waiting() isn't 0, read under the mutex that the change was made under.
  void room(size_t shard, const std::string& key) noexcept;
  // Takes the request out, or cancels it where it went. On the I/O thread of the pool it was given to.
  void cancel(RequestHandle& h);
  // Fails those that wait, on this thread. No other is accepted.
  void close(const Error& e);
  // Fails those whose time is up, and sets the timer for the next one. On the I/O thread of the first pool.
  void expire(Pool& first);

  // How often the mutex was taken; for tests.
  size_t locks() const noexcept { return locks_.load(std::memory_order_relaxed); }

 private:
  // By ticket. All have the same needs as far as PoolSlots can tell: what refuses the first refuses all.
  using Waiters = std::list<SubmissionPtr>;
  struct Shard {
    std::weak_ptr<Pool> pool;
    std::weak_ptr<PoolSlots> slots;
    // Those that lack nothing but a slot of the pool here, by the ticket of their first. The
    // others wait behind the limit of their host until something changes for it.
    std::set<std::pair<uint64_t, Waiters*>> starved;
  };

  explicit WaitQueue(size_t shards) : shards_(shards) {}
  std::unique_lock<std::mutex> lock();
  // With mu_ held: hands out the room of a pool, first of all if something changed there for the origin `key`.
  void scan(Shard& shard, const std::string& key, Waiters& placed) noexcept;
  void take_out(Submission& s, Waiters& to) noexcept;
  // Without it. One in `placed` without a slot found no memory for that, and fails.
  void start(const Waiters& placed) noexcept;
  // There was no memory to wait for `alarm_`: fails those that `timer_` would come too late for, or that have a
  // timeout at all if it is the `timer` that could not be set.
  void lose_alarm(bool timer) noexcept;
  // In a fork() child: a thread of the parent may have held the mutex.
  bool inherited() const noexcept { return fork_ != fork_generation(); }

  const unsigned fork_ = fork_generation();
  alignas(64) std::atomic<size_t> waiting_{0};  // read for each request, written only when some wait
  alignas(64) std::mutex mu_;
  std::atomic<size_t> locks_{0};
  bool closed_ = false;
  uint64_t tickets_ = 0;
  // For each origin: the requests that may share a connection, and those that don't.
  std::unordered_map<std::string, std::array<Waiters, 2>> origins_;
  std::vector<Shard> shards_;
  std::set<std::pair<Clock::time_point, Submission*>> deadlines_;
  Clock::time_point alarm_ = Clock::time_point::max();  // the next expire(): `timer_`, or one on its way before that
  Clock::time_point timer_ = Clock::time_point::max();  // what the last expire() set the timer to
};

// The shards of a PoolGroup, for the choice that needs nothing but their load, and what they share.
class PoolShards {
 public:
  // Not empty, before the first request of any of them. Two or more with a limit get a WaitQueue.
  explicit PoolShards(std::vector<std::shared_ptr<Pool>> pools);

  // The first shard below `spill`, else the least loaded one. -1: a connection limit is reached somewhere,
  // so it matters where the host has a connection (PoolGroup.pick() decides).
  int pick(uint32_t spill, bool limited) const;
  // For tests.
  size_t waiting() const noexcept { return queue_ ? queue_->waiting() : 0; }
  size_t queue_locks() const noexcept { return queue_ ? queue_->locks() : 0; }

 private:
  const std::vector<std::shared_ptr<Pool>> pools_;
  std::shared_ptr<WaitQueue> queue_;
};

}  // namespace wh
