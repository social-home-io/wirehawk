// wirehawk core: how many WebSockets a client or a server has open.
#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <utility>

namespace wh {

class WebSocketLimit;

// One of the places of a WebSocketLimit, from the start of the handshake to the end of the session.
class WebSocketPlace {
 public:
  explicit WebSocketPlace(std::shared_ptr<WebSocketLimit> limit) : limit_(std::move(limit)) {}
  WebSocketPlace(const WebSocketPlace&) = delete;
  WebSocketPlace& operator=(const WebSocketPlace&) = delete;
  ~WebSocketPlace() { leave(); }
  // Any thread, and each does nothing the second time.
  void leave() noexcept;    // it is free for another one from now on
  void abandon() noexcept;  // leave(), but only during the handshake: once that is over, the session has the place
  // The handshake succeeded: the session has the place from now on. False: it was given back before.
  bool opened() noexcept;
  // Server side, once after opened() and before anyone else has the session: it counts in sessions().
  void started() noexcept;

 private:
  friend class WebSocketLimit;
  enum class State { none, handshake, open, session };
  const std::shared_ptr<WebSocketLimit> limit_;
  std::atomic<State> state_{State::none};
};

// Shared by the pools of a client, or by the listeners of a server. Thread-safe.
class WebSocketLimit : public std::enable_shared_from_this<WebSocketLimit> {
 public:
  explicit WebSocketLimit(size_t max) : max_(max) {}
  // Null: all places are taken.
  std::shared_ptr<WebSocketPlace> take() {
    auto place = std::make_shared<WebSocketPlace>(shared_from_this());  // may throw: nothing is counted yet
    size_t n = open_.load(std::memory_order_relaxed);
    do {
      if (n >= max_) return nullptr;
    } while (!open_.compare_exchange_weak(n, n + 1, std::memory_order_relaxed));
    place->state_.store(WebSocketPlace::State::handshake, std::memory_order_relaxed);
    return place;
  }
  size_t max() const noexcept { return max_; }
  // The places that are taken, with those of handshakes.
  size_t open() const noexcept { return open_.load(std::memory_order_relaxed); }
  // Those whose session has started(): without handshakes.
  size_t sessions() const noexcept { return sessions_.load(std::memory_order_relaxed); }

 private:
  friend class WebSocketPlace;
  const size_t max_;
  std::atomic<size_t> open_{0};
  std::atomic<size_t> sessions_{0};
};

inline void WebSocketPlace::leave() noexcept {
  const State was = state_.exchange(State::none, std::memory_order_relaxed);
  if (was == State::session) limit_->sessions_.fetch_sub(1, std::memory_order_relaxed);
  if (was != State::none) limit_->open_.fetch_sub(1, std::memory_order_relaxed);
}

inline void WebSocketPlace::abandon() noexcept {
  State s = State::handshake;
  if (state_.compare_exchange_strong(s, State::none, std::memory_order_relaxed))
    limit_->open_.fetch_sub(1, std::memory_order_relaxed);
}

inline bool WebSocketPlace::opened() noexcept {
  State s = State::handshake;
  return state_.compare_exchange_strong(s, State::open, std::memory_order_relaxed);
}

inline void WebSocketPlace::started() noexcept {
  limit_->sessions_.fetch_add(1, std::memory_order_relaxed);
  state_.store(State::session, std::memory_order_relaxed);
}

}  // namespace wh
