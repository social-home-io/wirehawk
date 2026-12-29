// wirehawk bindings: native threads running Python callables (sync handlers).
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

namespace whpy {

// GIL strategy (as in aiolibdatachannel's inbox): a worker takes the GIL
// once and keeps it while the queue has work, draining bursts without a
// GIL hand-off per job. More workers are woken only when needed:
//  * by push(), when no worker is awake, or none of them has taken a job for
//    `kStall`: they are probably blocked in I/O with the GIL released;
//  * by a supervisor thread, when jobs are queued and none was taken for
//    `kStall`, or the oldest one has waited for `kLate`. It only ticks while
//    jobs are queued;
//  * by a worker that was woken for a stall, if no job has ended by the time it
//    has the GIL: so a burst of blocking handlers has its threads soon.
// Never while a woken worker still waits for the GIL: another one would only
// wait as well.
// It is always the worker that slept for the shortest time: taking turns, each
// one would start with cold caches.
// CPU-bound bursts therefore stay on one thread (no GIL ping-pong), while
// blocking handlers still overlap. On a free-threaded build there is no GIL
// to fight for: every job that finds no free worker awake wakes one.
class WorkerPool {
 public:
  using Job = std::function<void()>;  // runs with the GIL held
  static constexpr auto kStall = std::chrono::microseconds(100);
  static constexpr auto kLate = std::chrono::microseconds(1000);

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

  // On the stack of a worker.
  struct Sleeper {
    std::condition_variable cv;
    bool woken = false;    // taken from `asleep_` by wake()
    bool stalled = false;  // why: see wake()
  };

  // fork() child of the creating process: the workers do not exist here.
  bool inherited() const noexcept;
  // mu_ held: one more worker, the one that slept for the shortest time. `stalled`: it wakes the next one
  // itself if that goes on. False: none sleeps, or one is on its way.
  bool wake(bool stalled);
  void run();
  void supervise();
  void spawn(void (WorkerPool::*fn)(), std::thread& slot);

  std::vector<std::thread> threads_;
  std::thread supervisor_;
  std::mutex mu_;
  std::condition_variable sup_cv_;
  std::deque<Entry> q_;
  std::condition_variable exit_cv_;
  std::mutex join_mu_;            // serializes joining/detaching the threads
  std::vector<Sleeper*> asleep_;  // the last one that went to sleep is at the back
  size_t draining_ = 0;
  size_t waking_ = 0;              // notified, not yet awake
  size_t entering_ = 0;            // awake, waiting for the GIL
  uint64_t done_ = 0;              // jobs that ended, of workers that looked for another one
  const Sleeper* last_ = nullptr;  // who took it
  Clock::time_point taken_{};      // when a worker last took a job
  size_t live_ = 0;                // started threads that have not returned yet
  bool stopped_ = false;
  bool watcher_asleep_ = false;  // the supervisor waits for the next push()
  const long pid_;
};

}  // namespace whpy
