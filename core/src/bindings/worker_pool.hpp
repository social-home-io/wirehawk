// wirehawk bindings: native threads running Python callables (sync handlers).
#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include "base/cpu_clock.hpp"

namespace whpy {

// GIL strategy (as in aiolibdatachannel's inbox): a worker takes the GIL
// once and keeps it while the queue has work, draining bursts without a
// GIL hand-off per job. More workers are woken only when needed:
//  * by push(), when no worker is awake, or none of them has taken a job for
//    `kStall`: they are probably blocked in I/O with the GIL released;
//  * by a supervisor thread, when jobs are queued and none was taken for
//    `kStall`, or the oldest one has waited for `kLate`. It only ticks while
//    jobs are queued;
//  * by a worker that was woken for a stall, if by the time it has the GIL no job
//    has ended, or not the one that was in the way: so a burst with blocking
//    handlers has its threads soon.
// Never while a woken worker still waits for the GIL: another one would only
// wait as well.
// It is always the worker that slept for the shortest time: taking turns, each
// one would start with cold caches.
// A thread that waits for the GIL takes it from another one in the middle of that
// one's job (after sys.getswitchinterval()), which then waits along with all the
// others, for many turns if they are many. So no more workers than needed stay awake:
//  * one that had to wait for the GIL for kLate, while jobs went on, goes back to
//    sleep: nobody gave it up, so the jobs don't block;
//  * jobs that began come before new ones: a worker that ended a job goes to sleep if
//    another one is at its job for kSwitch. That one can have the GIL now. If it is
//    blocked instead, the supervisor wakes a worker after kStall, and nobody steps
//    aside for that job again.
// CPU-bound bursts therefore stay on one thread (no GIL ping-pong), while
// blocking handlers still overlap. On a free-threaded build there is no GIL
// to fight for: every job that finds no free worker awake wakes one.
class WorkerPool {
 public:
  using Job = std::function<void()>;  // runs with the GIL held
  static constexpr auto kStall = std::chrono::microseconds(100);
  static constexpr auto kLate = std::chrono::microseconds(1000);
  static constexpr auto kSwitch = std::chrono::microseconds(5000);  // as sys.getswitchinterval() at the start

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
  // Of the workers.
  std::vector<wh::CpuClock> clocks() const { return clocks_; }
  struct Load {
    size_t threads = 0;
    size_t busy = 0;     // at a job
    size_t queued = 0;   // jobs that wait for a thread
    double waited = 0;   // the seconds that the oldest of them has waited for
    uint64_t taken = 0;  // jobs that got a thread, since the start
  };
  // Thread-safe; at this moment.
  Load load();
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

  struct Worker;
  // A job that a worker is at, until that takes another one or goes to sleep. The first one is 1; 0: none.
  struct Turn {
    const Worker* worker = nullptr;
    uint64_t job = 0;
    bool lasts() const noexcept { return job && worker->job == job; }
  };
  struct Worker {
    std::condition_variable cv;
    bool woken = false;         // taken from `asleep_` by wake()
    bool stalled = false;       // why: see wake()
    Turn behind;                // which job was in the way
    uint64_t job = 0;           // what it is at
    bool passed = false;        // another worker stepped aside for that one
    Clock::time_point since{};  // when it took that one
  };

  // fork() child of the creating process: the workers do not exist here.
  bool inherited() const noexcept;
  // mu_ held: one more worker, the one that slept for the shortest time. `stalled`: it wakes the next one
  // itself if that goes on, with `behind`. False: none sleeps, or one is on its way.
  bool wake(bool stalled, Turn behind);
  // mu_ and the GIL held, between two jobs: whether to leave the GIL to another worker, which may be waiting
  // for it in the middle of its job. Looks at most every kLate.
  bool step_aside(Clock::time_point now);
  void run();
  void supervise();
  void spawn(void (WorkerPool::*fn)(), std::thread& slot);

  const std::unique_ptr<Worker[]> workers_;  // of threads_, in the order in which they began
  size_t begun_ = 0;                         // of them
  std::vector<std::thread> threads_;
  std::vector<wh::CpuClock> clocks_;  // from the start on
  std::thread supervisor_;
  std::mutex mu_;
  std::condition_variable sup_cv_;
  std::deque<Entry> q_;
  std::condition_variable exit_cv_;
  std::mutex join_mu_;           // serializes joining/detaching the threads
  std::vector<Worker*> asleep_;  // the last one that went to sleep is at the back
  size_t draining_ = 0;
  size_t waking_ = 0;           // notified, not yet awake
  size_t entering_ = 0;         // awake, waiting for the GIL
  uint64_t done_ = 0;           // jobs that ended, of workers that looked for another one
  uint64_t jobs_ = 0;           // jobs that were taken
  Turn last_;                   // the last one of them
  Clock::time_point taken_{};   // and when that was
  Clock::time_point looked_{};  // when step_aside() last did
  size_t live_ = 0;             // started threads that have not returned yet
  bool stopped_ = false;
  bool watcher_asleep_ = false;  // the supervisor waits for the next push()
  const long pid_;
};

}  // namespace whpy
