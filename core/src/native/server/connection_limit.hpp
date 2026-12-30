// wirehawk core: open connections of a server, all listeners and transports.
#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <utility>

namespace wh {

// Counts connections from their admission on, handshake included. Checking the
// limit and taking a slot is one step, so listeners on several threads can't
// exceed it together. Thread-safe.
class ConnectionLimiter : public std::enable_shared_from_this<ConnectionLimiter> {
 public:
  explicit ConnectionLimiter(size_t limit) : limit_(limit) {}  // 0 = unlimited

  // One counted connection; it is given back when the slot is destroyed. It
  // holds the limiter only, not the server, whose registry holds slots.
  class Slot {
   public:
    explicit Slot(std::shared_ptr<ConnectionLimiter> l) : limiter_(std::move(l)) {}
    ~Slot() { limiter_->release(); }
    Slot(const Slot&) = delete;
    Slot& operator=(const Slot&) = delete;

   private:
    std::shared_ptr<ConnectionLimiter> limiter_;
  };
  using SlotPtr = std::shared_ptr<Slot>;

  // False: every slot is taken; `slot` is left alone. Without a limit there is
  // nothing to hold: `slot` stays null.
  [[nodiscard]] bool acquire(SlotPtr& slot) {
    if (!limit_) return true;
    size_t n = count_.load(std::memory_order_relaxed);
    do {
      if (n >= limit_) return false;
    } while (!count_.compare_exchange_weak(n, n + 1, std::memory_order_relaxed));
    try {
      slot = std::make_shared<Slot>(shared_from_this());
    } catch (...) {  // out of memory
      release();
      throw;
    }
    return true;
  }

  // A hint, to refuse early: only acquire() decides.
  bool full() const noexcept { return limit_ && count_.load(std::memory_order_relaxed) >= limit_; }

  // The slots that are taken; always 0 without a limit.
  size_t count() const noexcept { return count_.load(std::memory_order_relaxed); }

 private:
  void release() noexcept { count_.fetch_sub(1, std::memory_order_relaxed); }

  const size_t limit_;
  std::atomic<size_t> count_{0};
};

}  // namespace wh
