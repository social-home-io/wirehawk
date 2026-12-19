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
  // Preferred factory: in a fork() child the parent's pool is leaked, never
  // destroyed (its workers do not exist there, and destroying a condition
  // variable that phantom waiters still reference blocks forever).
  static std::shared_ptr<WorkerPool> create(unsigned n);
  WorkerPool(const WorkerPool&) = delete;
  WorkerPool& operator=(const WorkerPool&) = delete;

  // Thread-safe. Returns false (and drops the job, which never runs) once
  // the pool is stopped.
  [[nodiscard]] bool push(Job job);
  // Joins the workers after the queue drained; call without the GIL.
  void stop();

  // Process exit, in two steps. cancel() (GIL held) stops the pool and
  // hands back the jobs that have not started, for the caller to destroy
  // under the GIL. join_for() (GIL released) waits for the workers to finish
  // their current job and joins them; on timeout it detaches them and
  // returns false: the pool must then never be destroyed.
  std::vector<Job> cancel();
  bool join_for(std::chrono::milliseconds timeout);

 private:
  using Clock = std::chrono::steady_clock;
  struct Entry {
    Job job;
    Clock::time_point queued;
  };

  // fork() child of the creating process: the workers do not exist here.
  bool inherited() const noexcept;
  void run();
  void supervise();
  void spawn(void (WorkerPool::*fn)(), std::thread& slot);

  std::vector<std::thread> threads_;
  std::thread supervisor_;
  std::mutex mu_;
  std::condition_variable cv_;
  std::condition_variable sup_cv_;
  std::deque<Entry> q_;
  std::condition_variable exit_cv_;
  std::mutex join_mu_;  // serializes joining/detaching the threads
  size_t draining_ = 0;
  size_t idle_ = 0;
  size_t live_ = 0;  // started threads that have not returned yet
  bool stopped_ = false;
  const long pid_;
};

}  // namespace whpy
