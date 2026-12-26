// wirehawk core: which connections of a pool are in use, known to every
// thread from the moment a request is submitted.
#pragma once

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "client/request.hpp"

namespace wh {

class WaitQueue;

// What a request for an origin has to put up with, the least first.
enum class Shortage : int {
  none = 0,     // there is a connection to the origin
  opens = 1,    // there is room for a new one
  evicts = 2,   // an idle connection is closed to make room: to another origin, or one that can't be used
  waits = 3,    // a limit is reached: the request waits for another one to end
  streams = 4,  // and streamed responses have all connections, perhaps for long
};

// Whether a request shares a connection with others.
enum class Sharing : int {
  never,  // HTTP/1.1 only, or a connection of its own
  maybe,  // depends on what the server speaks
  yes,    // HTTP/2 or HTTP/3 only
};

// Which limit PoolSlots::try_take() ran into.
enum class Refusal : int {
  host,   // the one of the host, whatever the one of the pool says
  total,  // only the one of the pool
};

// Counts the requests against a pool's connection limits. The pool itself only
// knows them once its I/O thread runs, too late for whoever chooses a pool
// right now. Thread-safe.
class PoolSlots : public std::enable_shared_from_this<PoolSlots> {
 public:
  // 0: no limit.
  PoolSlots(size_t total, size_t per_host) : total_(total), per_host_(per_host) {}
  // `queue` learns of every change while requests wait there; `shard` is this pool for it. Before the first request.
  void watch(std::shared_ptr<WaitQueue> queue, size_t shard);

  // A request was submitted. It holds a slot until the result is destroyed.
  std::shared_ptr<void> take(const Origin& o, bool stream, Sharing sharing);
  // take(), unless the request had to wait: exactly while shortage() is Shortage::waits or worse. Null then, and
  // `why` is set. `spare`: only room on a connection that the origin shares already will do, no slot of the pool.
  // For a pool with a limit. `key`: Origin::key().
  std::shared_ptr<void> try_take(const std::string& key, bool stream, Sharing sharing, bool spare, Refusal& why);
  // The slot of a request that may have waited keeps its key: giving it back needs no memory then.
  static void keep_key(const std::shared_ptr<void>& slot, std::string key) noexcept;
  // The pool has `conns` HTTP/2 or HTTP/3 connections to the origin. Together
  // they carry `capacity` requests (one that takes no more: those it still has).
  // `others`: how many it has that carry one request at a time.
  void connections(const std::string& key, size_t conns, size_t capacity, size_t others = 0);

  // Some limit is reached, by requests and idle connections together.
  bool tight() const noexcept { return tight_.load(std::memory_order_relaxed); }
  // `alone`: for a request that never shares a connection.
  Shortage shortage(const Origin& o, bool alone = false) const;

 private:
  struct Host {
    struct Count {
      size_t requests = 0, streams = 0;
    };
    Count alone, shared;  // requests that never share a connection, and the others
    size_t conns = 0;     // multiplexed ones; 0: each request has a connection of its own
    size_t capacity = 0;  // of those
    size_t others = 0;    // the pool has, busy or idle, for one request at a time
    bool guess = false;   // `conns` is what a request asks for, not what the pool has

    bool empty() const noexcept { return !alone.requests && !shared.requests && !conns && !others; }
    bool room() const noexcept { return conns && shared.requests < capacity; }
    // An idle connection for one request.
    bool idle() const noexcept { return others > alone.requests + (conns ? 0 : shared.requests); }
    // Connections in use or needed. An idle one gives way to another origin:
    // it holds no slot. Requests beyond the capacity need one more.
    size_t used() const noexcept {
      if (!conns) return alone.requests + shared.requests;
      return alone.requests + (shared.requests ? conns + (shared.requests > capacity) : 0);
    }
    // Those and the idle ones.
    size_t kept() const noexcept {
      if (!conns) return std::max(others, used());
      return std::max(others, alone.requests) + conns + (shared.requests > capacity);
    }
    // Connections that streamed responses have.
    size_t held() const noexcept {
      if (!conns) return alone.streams + shared.streams;
      return alone.streams + (shared.streams && shared.streams >= capacity ? conns : 0);
    }
  };
  struct Use;
  using Hosts = std::unordered_map<std::string, Host>;

  std::shared_ptr<Use> make_use(bool stream, Sharing sharing);
  void add(Use& use, Hosts::value_type& entry, Sharing sharing);  // with mu_ held

  // Requests that wait behind the limit of their origin take nothing from the others.
  size_t capped(size_t n) const noexcept { return per_host_ ? std::min(n, per_host_) : n; }
  bool full(const Host& h) const noexcept { return per_host_ && h.used() >= per_host_; }
  bool all_used() const noexcept { return total_ && used_ >= total_; }
  template <class F>
  void change(Hosts::value_type& entry, F f);  // with mu_ held

  const size_t total_, per_host_;
  std::shared_ptr<WaitQueue> queue_;  // may be null
  size_t shard_ = 0;
  mutable std::mutex mu_;
  Hosts hosts_;  // with a request or a connection
  size_t used_ = 0, held_ = 0, kept_ = 0, full_hosts_ = 0;
  std::atomic<bool> tight_{false};
};

}  // namespace wh
