// wirehawk core: the CPU time that a thread has used, asked from any other thread.
#pragma once

#include <chrono>
#include <optional>
#include <thread>

#if defined(__linux__)
#include <pthread.h>
#include <time.h>
#endif

namespace wh {

// Empty where there is none (all but Linux), and once the thread is gone.
class CpuClock {
 public:
  CpuClock() = default;
  // Of a thread that runs, or was not joined yet.
  explicit CpuClock([[maybe_unused]] std::thread::native_handle_type thread) {
#if defined(__linux__)
    if (clockid_t id; ::pthread_getcpuclockid(thread, &id) == 0) id_ = id;
#endif
  }
  static CpuClock mine() {
#if defined(__linux__)
    return CpuClock(::pthread_self());
#else
    return {};
#endif
  }

  std::optional<std::chrono::nanoseconds> now() const noexcept {
#if defined(__linux__)
    timespec t{};
    if (id_ && ::clock_gettime(*id_, &t) == 0)
      return std::chrono::seconds(t.tv_sec) + std::chrono::nanoseconds(t.tv_nsec);
#endif
    return std::nullopt;
  }

 private:
#if defined(__linux__)
  std::optional<clockid_t> id_;
#endif
};

}  // namespace wh
