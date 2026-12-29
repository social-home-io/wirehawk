// wirehawk core: a lazily re-armed deadline. Moving the deadline later is a
// single store (no timer syscalls); the timer is only re-armed when it fires
// early or when the deadline moves earlier. This keeps per-request timeout
// bookkeeping off the hot path of keep-alive connections.
#pragma once

#include <asio.hpp>

#include <functional>
#include <memory>

#include "base/common.hpp"
#include "base/io.hpp"

namespace wh {

class Deadline {
 public:
  explicit Deadline(IoThread& io) : timer_(io), alive_(std::make_shared<char>(0)) {}
  ~Deadline() {
    alive_.reset();
    timer_.cancel();
  }
  Deadline(const Deadline&) = delete;
  Deadline& operator=(const Deadline&) = delete;

  void on_expire(std::function<void()> cb) { cb_ = std::move(cb); }

  void expire_after(double seconds) {
    if (!(seconds > 0)) {  // 0, negative or NaN: no deadline
      clear();
      return;
    }
    at_ = Clock::now() + timer_duration(seconds);
    arm();
  }
  bool is_set() const noexcept { return at_ != Clock::time_point::max(); }
  void clear() noexcept { at_ = Clock::time_point::max(); }
  void cancel() {
    clear();
    armed_ = false;
    timer_.cancel();
  }

 private:
  void arm() {
    if (armed_ && armed_at_ <= at_) return;  // fires earlier; will re-check
    armed_ = false;                          // unless there is memory for it
    uint64_t gen = ++gen_;
    timer_.expires_at(at_);
    std::weak_ptr<char> alive = alive_;
    timer_.async_wait([this, alive, gen](const asio::error_code& ec) {
      if (alive.expired() || ec || gen != gen_) return;
      armed_ = false;
      if (at_ == Clock::time_point::max()) return;
      if (Clock::now() >= at_) {
        at_ = Clock::time_point::max();
        if (cb_) cb_();
      } else {
        try {
          arm();
        } catch (const std::bad_alloc&) {
          // No time left that could be waited for.
          at_ = Clock::time_point::max();
          if (cb_) cb_();
        }
      }
    });
    armed_ = true;
    armed_at_ = at_;
  }

  Timer timer_;
  std::shared_ptr<char> alive_;
  std::function<void()> cb_;
  Clock::time_point at_ = Clock::time_point::max();
  Clock::time_point armed_at_{};
  bool armed_ = false;
  uint64_t gen_ = 0;
};

}  // namespace wh
