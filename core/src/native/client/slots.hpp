// wirehawk core: which connections of a pool are in use, known to every
// thread from the moment a request is submitted.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>

#include "client/request.hpp"

namespace wh {

// How long a request may have to wait for a connection.
enum class Shortage : int {
  none = 0,
  waits = 1,    // a limit is reached: the request waits for another one to end
  streams = 2,  // and streamed responses have all connections, perhaps for long
};

// Counts the requests against a pool's connection limits. The pool itself only
// knows them once its I/O thread runs, too late for whoever chooses a pool
// right now. Thread-safe.
class PoolSlots : public std::enable_shared_from_this<PoolSlots> {
 public:
  // 0: no limit.
  PoolSlots(size_t total, size_t per_host) : total_(total), per_host_(per_host) {}

  // A request was submitted. It holds a slot until the result is destroyed.
  // `multiplexed`: it asks for HTTP/2 or HTTP/3, so that others can share its connection.
  std::shared_ptr<void> take(const Origin& o, bool stream, bool multiplexed);
  // The pool has `conns` HTTP/2 or HTTP/3 connections to the origin; `room`:
  // one of them takes more requests.
  void multiplexed(const std::string& key, size_t conns, bool room);

  bool crowded() const noexcept { return crowded_.load(std::memory_order_relaxed); }  // some limit is reached
  Shortage shortage(const Origin& o) const;

 private:
  struct Host {
    size_t requests = 0, streams = 0;
    size_t conns = 0;  // multiplexed ones; 0: each request has a connection of its own
    bool room = false;
    bool guess = false;  // `conns` is what a request asks for, not what the pool has
    // An idle connection gives way to another origin: it holds no slot.
    size_t used() const noexcept { return conns ? (requests ? conns : 0) : requests; }
    size_t held() const noexcept { return conns ? 0 : streams; }  // by streamed responses
  };
  struct Use;
  using Hosts = std::unordered_map<std::string, Host>;

  bool full(const Host& h) const noexcept { return per_host_ && !(h.conns && h.room) && h.used() >= per_host_; }
  template <class F>
  void change(Hosts::value_type& entry, F f);  // with mu_ held

  const size_t total_, per_host_;
  mutable std::mutex mu_;
  Hosts hosts_;  // with a request or a multiplexed connection
  size_t used_ = 0, held_ = 0, full_hosts_ = 0;
  std::atomic<bool> crowded_{false};
};

}  // namespace wh
