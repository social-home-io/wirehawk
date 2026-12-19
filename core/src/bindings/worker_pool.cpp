#include "worker_pool.hpp"

#include <nanobind/nanobind.h>

#include "pyutil.hpp"

namespace nb = nanobind;

namespace whpy {

WorkerPool::WorkerPool(unsigned n) {
  if (n == 0) n = 1;
  for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { run(); });
  if (n > 1) supervisor_ = std::thread([this] { supervise(); });
}

void WorkerPool::push(Job job) {
  bool wake, was_empty;
  {
    std::lock_guard lk(mu_);
    was_empty = q_.empty();
    q_.push_back(Entry{std::move(job), Clock::now()});
    wake = q_.size() > draining_ && idle_ > 0;
  }
  if (wake) cv_.notify_one();
  if (was_empty) sup_cv_.notify_one();
}

void WorkerPool::stop() {
  {
    std::lock_guard lk(mu_);
    if (stopped_) return;
    stopped_ = true;
  }
  cv_.notify_all();
  sup_cv_.notify_all();
  auto self = std::this_thread::get_id();
  for (auto& t : threads_)
    if (t.joinable() && t.get_id() != self) t.join();
  if (supervisor_.joinable() && supervisor_.get_id() != self) supervisor_.join();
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
    if (!Py_IsInitialized()) return;
    {
      nb::gil_scoped_acquire g;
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
        } catch (...) {
          // Jobs catch their own errors; this only keeps an unexpected C++
          // exception from terminating the process.
          report_native_exception("wirehawk worker");
        }
      }
    }
    lk.lock();
    --draining_;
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
