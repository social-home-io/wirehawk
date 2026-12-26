// IoThread::submit() and try_submit() without memory: they throw and forget the
// task, and later submissions still run, each exactly once. A task that
// try_submit() refuses is released at once, too.
#include <unistd.h>

#include <atomic>
#include <future>
#include <memory>
#include <thread>
#include <utility>
#include <vector>

#include "base/io.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// Runs a task and waits for it. False: the thread never got to it.
bool runs(IoThread& io) {
  auto done = std::make_shared<std::promise<void>>();
  auto f = done->get_future();
  io.submit([done] { done->set_value(); });
  return f.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
}

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  return true;
}

struct Counts {
  std::atomic<int> run{0}, released{0}, cleanup{0};
};

// What a task owns. Its cleanup submits another task, as that of a connection may.
struct Owned {
  IoThread& io;
  Counts& counts;
  Owned(IoThread& i, Counts& c) : io(i), counts(c) {}
  ~Owned() {
    ++counts.released;
    io.submit([&c = counts] { ++c.cleanup; });
  }
};

std::function<void()> make_task(IoThread& io, Counts& counts) {
  return [o = std::make_shared<Owned>(io, counts)] { ++o->counts.run; };
}

enum class Via { submit, try_submit };

// Submits `task`; the `nth` allocation in there fails. False: it threw.
bool submit_failing(IoThread& io, Via via, std::function<void()> task, size_t nth) {
  t_fail_in = nth;
  bool ok = true;
  try {
    // Not std::move(): with libc++, `task` could keep a copy of the captures.
    if (via == Via::submit)
      io.submit(std::exchange(task, {}));
    else
      CHECK(io.try_submit(std::exchange(task, {})));
  } catch (const std::bad_alloc&) {
    ok = false;
  }
  t_fail_in = 0;
  return ok;
}

// Every allocation in there fails once: the one of the wakeup and, with new
// queues, the one that grows the queue.
void test_each_allocation(Via via, bool new_queues) {
  size_t failed = 0;
  for (size_t nth = 1;; ++nth) {
    CHECK(nth < 10);
    if (nth >= 10) return;
    Counts counts;  // outlives the thread
    IoThread io;
    io.start();
    if (!new_queues)
      for (int i = 0; i < 4; ++i) CHECK(runs(io));
    const bool ok = submit_failing(io, via, make_task(io, counts), nth);
    if (!ok) {
      ++failed;
      CHECK_EQ(counts.run.load(), 0);
      CHECK_EQ(counts.released.load(), 1);  // at once, and without the lock
    }
    CHECK(runs(io));
    // The thread releases a task that ran only after its whole batch, so the
    // cleanup may be queued after the task above.
    CHECK(wait_for([&] { return counts.cleanup.load() >= 1; }));
    CHECK(runs(io));  // whatever would run a second time had its turn
    CHECK_EQ(counts.run.load(), ok ? 1 : 0);
    CHECK_EQ(counts.released.load(), 1);
    CHECK_EQ(counts.cleanup.load(), 1);
    io.stop();
    if (ok) break;
  }
  CHECK(failed >= (new_queues ? 2u : 1u));
}

// submit_kept(): a task that could not be queued is still the caller's, whole, and runs when it is
// submitted again; one that was taken leaves the caller with nothing.
void test_kept(bool new_queues) {
  size_t failed = 0;
  for (size_t nth = 1;; ++nth) {
    CHECK(nth < 10);
    if (nth >= 10) return;
    Counts counts;  // outlives the thread
    IoThread io;
    io.start();
    if (!new_queues)
      for (int i = 0; i < 4; ++i) CHECK(runs(io));
    std::function<void()> task = make_task(io, counts);
    t_fail_in = nth;
    bool ok = true;
    try {
      io.submit_kept(task);
    } catch (const std::bad_alloc&) {
      ok = false;
    }
    t_fail_in = 0;
    if (!ok) {
      ++failed;
      CHECK(static_cast<bool>(task));
      CHECK_EQ(counts.released.load(), 0);  // nothing of it was dropped
      CHECK(runs(io));
      CHECK_EQ(counts.run.load(), 0);
      io.submit_kept(task);
    }
    CHECK(!task);
    CHECK(wait_for([&] { return counts.cleanup.load() >= 1; }));
    CHECK(runs(io));
    CHECK_EQ(counts.run.load(), 1);
    CHECK_EQ(counts.released.load(), 1);
    CHECK_EQ(counts.cleanup.load(), 1);
    io.stop();
    if (ok) break;
  }
  CHECK(failed >= (new_queues ? 2u : 1u));
}

// Several threads, some of whose submissions fail.
void test_concurrent_failures() {
  constexpr int kThreads = 4, kTasks = 5000;
  IoThread io;
  io.start();
  std::vector<std::atomic<int>> ran(kThreads * kTasks);
  std::vector<char> accepted(kThreads * kTasks);
  std::atomic<int> refused{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t)
    threads.emplace_back([&, t] {
      for (int i = t * kTasks; i < (t + 1) * kTasks; ++i) {
        accepted[i] = submit_failing(io, t % 2 ? Via::try_submit : Via::submit, [&ran, i] { ++ran[i]; }, i % 3 ? 0 : 1);
        if (!accepted[i]) ++refused;
      }
    });
  for (auto& t : threads) t.join();
  CHECK(runs(io));
  int wrong = 0;
  for (size_t i = 0; i < ran.size(); ++i) wrong += ran[i].load() != accepted[i];
  CHECK_EQ(wrong, 0);
  std::fprintf(stderr, "%d of %d submissions failed\n", refused.load(), kThreads * kTasks);
}

// A loop that was told to stop refuses the task and releases it at once, without
// the lock: the cleanup submits another one.
void test_refused(bool halt) {
  Counts counts;  // outlives the thread
  IoThread io;
  io.start();
  CHECK(runs(io));
  if (halt)
    io.halt();
  else
    io.stop();
  CHECK(!io.try_submit(make_task(io, counts)));
  CHECK_EQ(counts.run.load(), 0);
  CHECK_EQ(counts.released.load(), 1);
  CHECK_EQ(counts.cleanup.load(), 0);  // queued, for no thread
}

// A manual loop that stop() has emptied takes no task: submit() releases it at once, and
// without the lock as well.
void test_dropped_by_a_stopped_manual_loop() {
  Counts counts;
  IoThread io([] {});
  io.stop();
  io.submit(make_task(io, counts));
  CHECK_EQ(counts.run.load(), 0);
  CHECK_EQ(counts.released.load(), 1);
  CHECK_EQ(counts.cleanup.load(), 0);  // dropped like the task itself
}

}  // namespace

int main() {
  ::alarm(120);  // a cleanup that ran under the lock would wait forever
  for (Via via : {Via::submit, Via::try_submit}) {
    const char* name = via == Via::submit ? "submit" : "try_submit";
    std::fprintf(stderr, "[%s: failed wakeup]\n", name);
    test_each_allocation(via, false);
    std::fprintf(stderr, "[%s: failed wakeup or queue]\n", name);
    test_each_allocation(via, true);
  }
  std::fprintf(stderr, "[submit_kept]\n");
  test_kept(false);
  test_kept(true);
  std::fprintf(stderr, "[concurrent failures]\n");
  test_concurrent_failures();
  std::fprintf(stderr, "[refused]\n");
  test_refused(false);
  test_refused(true);
  std::fprintf(stderr, "[dropped by a stopped manual loop]\n");
  ::alarm(20);
  test_dropped_by_a_stopped_manual_loop();
  return finish_tests("test_io_submit");
}
