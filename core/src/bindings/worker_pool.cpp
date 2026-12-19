#include "worker_pool.hpp"

#include <nanobind/nanobind.h>
#include <unistd.h>

#include "pyutil.hpp"

namespace nb = nanobind;

namespace whpy {

WorkerPool::WorkerPool(unsigned n) : pid_(static_cast<long>(::getpid())) {
  if (n == 0) n = 1;
  threads_.resize(n);
  for (auto& t : threads_) spawn(&WorkerPool::run, t);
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
  bool wake, was_empty;
  {
    std::lock_guard lk(mu_);
    if (stopped_) return false;
    was_empty = q_.empty();
    q_.push_back(Entry{std::move(job), Clock::now()});
    wake = q_.size() > draining_ && idle_ > 0;
  }
  if (wake) cv_.notify_one();
  if (was_empty) sup_cv_.notify_one();
  return true;
}

void WorkerPool::stop() {
  if (inherited()) return;
  {
    std::lock_guard lk(mu_);
    if (stopped_) return;
    stopped_ = true;
  }
  cv_.notify_all();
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
  }
  cv_.notify_all();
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
  for (;;) {
    ++idle_;
    cv_.wait(lk, [this] { return stopped_ || !q_.empty(); });
    --idle_;
    if (q_.empty()) return;  // stopped and drained
    ++draining_;
    lk.unlock();
    // with_gil, not nb::gil_scoped_acquire: its noexcept constructor would
    // turn a forced unwind out of PyGILState_Ensure into std::terminate.
    bool ran = with_gil([this] {
      for (;;) {
        Job job;
        {
          std::lock_guard l2(mu_);
          if (q_.empty()) break;
          job = std::move(q_.front().job);
          q_.pop_front();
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
    if (!ran) return;
  }
}

void WorkerPool::supervise() {
  std::unique_lock lk(mu_);
  while (!stopped_) {
    if (q_.empty()) {
      sup_cv_.wait(lk, [this] { return stopped_ || !q_.empty(); });
      continue;
    }
    auto age = Clock::now() - q_.front().queued;
    if (age >= kStall) {
      if (idle_ > 0) cv_.notify_one();
      sup_cv_.wait_for(lk, kStall);
    } else {
      sup_cv_.wait_for(lk, kStall - age);
    }
  }
}

}  // namespace whpy
