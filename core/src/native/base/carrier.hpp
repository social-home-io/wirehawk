// wirehawk core: a thread that serves several event loops, which can move to another one.
#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include "base/cpu_clock.hpp"
#include "base/io.hpp"

namespace wh {

// Serves some of an engine's loops. Each one stays an io_context with a reactor of its own, so a
// connection never notices who serves it; the thread waits for all of them at once, in an epoll of
// their epolls. For that it needs four private members of asio (carrier.cpp): Linux only.
//
// A loop moves between two rounds of its carrier, when none of its handlers is on a stack. Who had
// it lets go first, and hands it over itself: what is posted or becomes ready meanwhile stays in the
// loop's own queue and epoll, where the new carrier looks before it sleeps.
class Carrier {
 public:
  static bool supported() noexcept;
  // The one whose thread this is, or null.
  static Carrier* current() noexcept;

  // For an engine with `loops` loops. Throws std::system_error.
  Carrier(const Engine* engine, size_t loops);
  ~Carrier();
  Carrier(const Carrier&) = delete;
  Carrier& operator=(const Carrier&) = delete;

  const Engine* engine() const noexcept { return engine_; }
  // Before start(): makes `loop` one that carriers serve, and takes it.
  void take_first(IoThread& loop);
  void start();

  // Any thread. This one serves `loop`, and no move of it is under way: `to` serves it from soon on.
  void hand_over(IoThread& loop, Carrier& to);

  // Once its loops are stopped. The thread ends; join() waits for that, but not on the thread itself.
  void quit();
  void join();
  void abandon();

  // CPU time of the thread so far.
  std::chrono::nanoseconds cpu() const {
    std::lock_guard lk(mu_);
    return clock_.now().value_or(std::chrono::nanoseconds());
  }

 private:
  friend struct CarrierTest;  // the native tests
  void run();
  bool commands();
  void let_go(IoThread& loop);
  static void free(IoThread& loop);
  void adopt(IoThread& loop);
  void tell();
  bool add(IoThread& loop);
  void watch(IoThread& loop);
  void unwatch(IoThread& loop);
  bool serve(IoThread& loop);

  const Engine* const engine_;
  int epoll_ = -1, event_ = -1;
  mutable std::mutex mu_;
  std::vector<std::pair<IoThread*, Carrier*>> leaving_;  // under mu_
  std::vector<IoThread*> coming_;                        // under mu_
  bool quit_ = false;                                    // under mu_
  std::atomic<bool> told_{false};
  // The thread's own.
  std::vector<IoThread*> loops_, ready_, unwatched_;
  std::thread thread_;
  CpuClock clock_;  // under mu_
};

}  // namespace wh
