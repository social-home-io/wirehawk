// wirehawk bindings: native threads running Python callables (sync handlers).
#pragma once

#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace whpy {

// GIL strategy (as in aiolibdatachannel's inbox): a worker takes the GIL
// once and keeps it while the queue has work, draining bursts without a
// GIL hand-off per job. More workers are woken only when needed:
//  * immediately, when queued jobs outnumber draining workers;
//  * by a supervisor thread, when the oldest queued job has waited longer
//    than `kStall` (the draining workers are probably blocked in I/O with
//    the GIL released). The supervisor only ticks while jobs are queued.
// CPU-bound bursts therefore stay on one thread (no GIL ping-pong), while
// blocking handlers still overlap.
class WorkerPool {
 public:
  using Job = std::function<void()>;  // runs with the GIL held
  static constexpr auto kStall = std::chrono::microseconds(1000);

  explicit WorkerPool(unsigned n);
  ~WorkerPool() { stop(); }
  WorkerPool(const WorkerPool&) = delete;
  WorkerPool& operator=(const WorkerPool&) = delete;

  // Thread-safe.
  void push(Job job);
  // Joins the workers after the queue drained; call without the GIL.
  void stop();

 private:
  using Clock = std::chrono::steady_clock;
  struct Entry {
    Job job;
    Clock::time_point queued;
  };

  void run();
  void supervise();

  std::vector<std::thread> threads_;
  std::thread supervisor_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable sup_cv_;
  std::deque<Entry> q_;
  size_t draining_ = 0;
  size_t idle_ = 0;
  bool stopped_ = false;
};

}  // namespace whpy
