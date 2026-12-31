// wirehawk core: connections that a listener could not take, mostly for lack of file descriptors.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <utility>

namespace wh {

// Counts them, and reports the first one, then at most one per interval: a
// listener that can't accept tries again 20 times a second. Thread-safe.
class AcceptFailures {
 public:
  using Clock = std::chrono::steady_clock;
  static constexpr Clock::duration kInterval = std::chrono::minutes(1);
  // Called on the listener's I/O thread, so it must not block: the errno, and
  // the failures since the last report, this one included.
  using Report = std::function<void(int os_errno, uint64_t count)>;

  explicit AcceptFailures(Report report) : report_(std::move(report)) {}

  void failed(int os_errno, Clock::time_point now = Clock::now()) {
    uint64_t count = 0;
    {
      std::lock_guard lk(mu_);
      ++total_;
      ++unreported_;
      if (!report_ || (last_ && now - *last_ < kInterval)) return;
      last_ = now;
      count = std::exchange(unreported_, 0);
    }
    report_(os_errno, count);
  }

  uint64_t total() const {
    std::lock_guard lk(mu_);
    return total_;
  }

 private:
  const Report report_;
  mutable std::mutex mu_;
  std::optional<Clock::time_point> last_;
  uint64_t total_ = 0;
  uint64_t unreported_ = 0;
};

}  // namespace wh
