#include "pyutil.hpp"  // first: includes Python.h

#include <unistd.h>

#include <algorithm>
#include <utility>

#include "worker_pool.hpp"

namespace nb = nanobind;

namespace whpy {

WorkerPool::WorkerPool(unsigned n)
    : workers_(std::make_unique<Worker[]>(std::max(n, 1U))), pid_(static_cast<long>(::getpid())) {
  if (n == 0) n = 1;
  threads_.resize(n);
  asleep_.reserve(n);  // so that going to sleep needs no memory
  for (auto& t : threads_) spawn(&WorkerPool::run, t);
  for (auto& t : threads_) clocks_.emplace_back(t.native_handle());
  if (n > 1) spawn(&WorkerPool::supervise, supervisor_);
}

std::shared_ptr<WorkerPool> WorkerPool::create(unsigned n) {
  return std::shared_ptr<WorkerPool>(new WorkerPool(n), [](WorkerPool* p) {
    if (p->inherited()) return;  // fork() child: leaked
    delete p;
  });
}

bool WorkerPool::inherited() const noexcept { return static_cast<long>(::getpid()) != pid_; }

void WorkerPool::spawn(void (WorkerPool::*fn)(), std::thread& slot) {
  {
    std::lock_guard lk(mu_);
    ++live_;
  }
  try {
    // A forced unwind (pthread_exit while taking the GIL during interpreter
    // finalization) skips the bookkeeping below; the process is exiting.
    slot = std::thread([this, fn] {
      (this->*fn)();
      {
        std::lock_guard lk(mu_);
        --live_;
      }
      exit_cv_.notify_all();
    });
  } catch (...) {
    std::lock_guard lk(mu_);
    --live_;
    throw;
  }
}

bool WorkerPool::push(Job job) {
  if (inherited()) return false;  // fork() child: no worker would run it
  bool watch;
  {
    std::lock_guard lk(mu_);
    if (stopped_) return false;
    const auto now = Clock::now();
    q_.push_back(Entry{std::move(job), now});
#ifdef Py_GIL_DISABLED
    const bool needed = q_.size() > draining_ + waking_;
#else
    const bool needed = draining_ == 0 || now - taken_ >= kStall;
#endif
    if (needed) wake(/*stalled=*/draining_ > 0, last_);
    watch = std::exchange(watcher_asleep_, false);
  }
  if (watch) sup_cv_.notify_one();
  return true;
}

bool WorkerPool::wake(bool stalled, Turn behind) {
#ifndef Py_GIL_DISABLED
  if (waking_ + entering_ > 0) return false;  // another one would only wait for the GIL as well
#endif
  if (asleep_.empty()) return false;
  Worker* s = asleep_.back();  // the last one that worked: its caches are warm
  asleep_.pop_back();
  s->woken = true;
  s->stalled = stalled;
  s->behind = behind;
  ++waking_;
  s->cv.notify_one();
  return true;
}

WorkerPool::Load WorkerPool::load() {
  Load load{.threads = threads_.size()};
  if (inherited()) return load;  // fork() child: the lock may be held for ever
  std::lock_guard lk(mu_);
  for (size_t i = 0; i < begun_; ++i) load.busy += workers_[i].job != 0;
  load.queued = q_.size();
  if (!q_.empty()) load.waited = std::chrono::duration<double>(Clock::now() - q_.front().queued).count();
  load.taken = jobs_;
  return load;
}

void WorkerPool::stop() {
  if (inherited()) return;
  {
    std::lock_guard lk(mu_);
    if (stopped_) return;
    stopped_ = true;
    for (auto* s : asleep_) s->cv.notify_one();
  }
  sup_cv_.notify_all();
  std::lock_guard jl(join_mu_);
  auto self = std::this_thread::get_id();
  for (auto& t : threads_)
    if (t.joinable() && t.get_id() != self) t.join();
  if (supervisor_.joinable() && supervisor_.get_id() != self) supervisor_.join();
}

std::vector<WorkerPool::Job> WorkerPool::cancel() {
  std::vector<Job> jobs;
  if (inherited()) return jobs;
  {
    std::lock_guard lk(mu_);
    stopped_ = true;
    jobs.reserve(q_.size());
    for (auto& e : q_) jobs.push_back(std::move(e.job));
    q_.clear();
    for (auto* s : asleep_) s->cv.notify_one();
  }
  sup_cv_.notify_all();
  return jobs;
}

bool WorkerPool::join_for(std::chrono::milliseconds timeout) {
  if (inherited()) return true;
  bool done;
  {
    std::unique_lock lk(mu_);
    done = exit_cv_.wait_for(lk, timeout, [this] { return live_ == 0; });
  }
  std::lock_guard jl(join_mu_);
  auto self = std::this_thread::get_id();
  auto finish = [&](std::thread& t) {
    if (!t.joinable() || t.get_id() == self) return;
    if (done)
      t.join();  // returned already: immediate
    else
      t.detach();
  };
  for (auto& t : threads_) finish(t);
  finish(supervisor_);
  return done;
}

void WorkerPool::run() {
  std::unique_lock lk(mu_);
  Worker& me = workers_[begun_++];
  for (;;) {
    // With a job that came after the last look at the queue it goes on: push() counted on this worker.
    if (!stopped_ && q_.empty()) {
      // The others that are awake took their jobs earlier, and may be held by them for long.
      if (last_.worker == &me) taken_ = {};
      me.job = 0;
      asleep_.push_back(&me);
      me.stalled = false;
      me.cv.wait(lk, [&] { return stopped_ || me.woken; });
      if (std::exchange(me.woken, false)) {
        --waking_;
      } else {
        std::erase(asleep_, &me);
      }
    }
    if (q_.empty()) {
      if (stopped_) {  // and drained
        me.job = 0;
        return;
      }
      continue;  // another worker was faster
    }
    ++draining_;
    ++entering_;
    const uint64_t done = done_;
    lk.unlock();
    // with_gil, not nb::gil_scoped_acquire: its noexcept constructor would
    // turn a forced unwind out of PyGILState_Ensure into std::terminate.
    bool ran = with_gil([&] {
      {
        std::lock_guard l2(mu_);
        --entering_;
        // Still nobody has finished a job, or what was in the way still is: it blocks. This worker may be
        // blocked next, so the others are needed, too. Short jobs that end in between say nothing about that.
        if (std::exchange(me.stalled, false) && (done_ == done || me.behind.lasts()) && q_.size() > 1)
          wake(/*stalled=*/true, me.behind);
      }
      for (bool first = true;; first = false) {
        Job job;
        {
          std::lock_guard l2(mu_);
          if (!first) ++done_;
          if (q_.empty()) break;
          job = std::move(q_.front().job);
          q_.pop_front();
          taken_ = Clock::now();
          me.job = ++jobs_;
          last_ = {&me, me.job};
        }
        try {
          job();  // destroyed under the GIL at the end of this scope
        }
        WH_RETHROW_FORCED_UNWIND
        catch (...) {
          // Jobs catch their own errors; this only keeps an unexpected C++
          // exception from terminating the process.
          report_native_exception("wirehawk worker");
        }
      }
    });
    lk.lock();
    --draining_;
    // The interpreter is finalizing: queued jobs can never run. They stay
    // queued; PyHandle leaks their references if they are destroyed
    // without the GIL while finalizing.
    if (!ran) {
      --entering_;
      return;
    }
  }
}

void WorkerPool::supervise() {
  std::unique_lock lk(mu_);
  Clock::time_point helped;
  while (!stopped_) {
    if (q_.empty()) {
      watcher_asleep_ = true;
      sup_cv_.wait(lk, [this] { return stopped_ || !watcher_asleep_; });
      // What was just queued gets its time first: most jobs are gone by then.
      sup_cv_.wait_for(lk, kStall, [this] { return stopped_; });
      continue;
    }
    const auto now = Clock::now();
    const bool stalled = now - taken_ >= kStall;
    const bool late = now - q_.front().queued >= kLate && now - helped >= kLate;
    if ((stalled || late) && wake(stalled, last_)) helped = now;
    // With every worker awake there is nothing to do but to look again.
    sup_cv_.wait_for(lk, asleep_.empty() ? kLate : kStall, [this] { return stopped_; });
  }
}

}  // namespace whpy
