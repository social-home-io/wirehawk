// IoThread::submit() without memory: it throws and forgets the task, and later
// submissions still run, each exactly once.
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

// Submits `task`, whose `nth` allocation in submit() fails. False: it threw.
bool submit_failing(IoThread& io, std::function<void()> task, size_t nth) {
  t_fail_in = nth;
  bool ok = true;
  try {
    // Not std::move(): with libc++, `task` could keep a copy of the captures.
    io.submit(std::exchange(task, {}));
  } catch (const std::bad_alloc&) {
    ok = false;
  }
  t_fail_in = 0;
  return ok;
}

// Every allocation in submit() fails once: the one of the wakeup and, with
// new queues, the one that grows the queue.
void test_each_allocation(bool new_queues) {
  size_t failed = 0;
  for (size_t nth = 1;; ++nth) {
    CHECK(nth < 10);
    if (nth >= 10) return;
    Counts counts;  // outlives the thread
    IoThread io;
    io.start();
    if (!new_queues)
      for (int i = 0; i < 4; ++i) CHECK(runs(io));
    const bool ok = submit_failing(io, make_task(io, counts), nth);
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
        accepted[i] = submit_failing(io, [&ran, i] { ++ran[i]; }, i % 3 ? 0 : 1);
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

}  // namespace

int main() {
  ::alarm(120);  // a cleanup that ran under the lock would wait forever
  std::fprintf(stderr, "[failed wakeup]\n");
  test_each_allocation(false);
  std::fprintf(stderr, "[failed wakeup or queue]\n");
  test_each_allocation(true);
  std::fprintf(stderr, "[concurrent failures]\n");
  test_concurrent_failures();
  return finish_tests("test_io_submit");
}
