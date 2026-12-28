// CompletionQueue wakes its runtime through a descriptor (an eventfd on
// Linux, a pipe elsewhere) or a signal function. Checked here, for both
// kinds of descriptor:
//  - the descriptor is readable exactly while callbacks wait that take() has
//    not handed out, so the runtime is neither left asleep (a lost wakeup)
//    nor woken for nothing (a readable descriptor nobody reads would spin
//    the event loop);
//  - a push into a signalled queue and a take() from a queue that is not
//    signalled make no system call (counted on Linux, where the test wraps
//    read() and write());
//  - push() racing take(), close() and set_signal() keeps all of that.
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

#include "base/io.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
using WakeFd = CompletionQueue::WakeFd;

// read() and write() on the descriptors under watch, counted. Linux only:
// the linker wraps the two for this test (see core/CMakeLists.txt).
static std::atomic<int> g_watch_read{-1};
static std::atomic<int> g_watch_write{-1};
static std::atomic<long> g_reads{0};
static std::atomic<long> g_writes{0};
#ifdef __linux__
#define WH_COUNTS 1
extern "C" ssize_t __real_read(int, void*, size_t);
extern "C" ssize_t __real_write(int, const void*, size_t);
extern "C" ssize_t __wrap_read(int fd, void* buf, size_t n) {
  if (fd == g_watch_read.load(std::memory_order_relaxed)) g_reads.fetch_add(1, std::memory_order_relaxed);
  return __real_read(fd, buf, n);
}
extern "C" ssize_t __wrap_write(int fd, const void* buf, size_t n) {
  if (fd == g_watch_write.load(std::memory_order_relaxed)) g_writes.fetch_add(1, std::memory_order_relaxed);
  return __real_write(fd, buf, n);
}
#else
#define WH_COUNTS 0
#endif

namespace {

// CHECK_EQ on a system call count; holds trivially where they are not counted.
#define CHECK_CALLS(counter, expected) CHECK(!WH_COUNTS || (counter).load() == (expected))

bool readable(int fd, int timeout_ms = 0) {
  pollfd p{fd, POLLIN, 0};
  return ::poll(&p, 1, timeout_ms) == 1 && (p.revents & POLLIN);
}

// The write end of a queue's pipe is not public: it is the next descriptor
// after the read end that is the write end of a pipe (the queue opened the
// two in one pipe() call). An eventfd is both ends.
int write_end(const CompletionQueue& q, WakeFd kind) {
#ifdef __linux__
  if (kind == WakeFd::platform) return q.fd();
#endif
  (void)kind;
  for (int fd = q.fd() + 1; fd < q.fd() + 64; ++fd) {
    struct stat st;
    int flags = ::fcntl(fd, F_GETFL);
    if (flags >= 0 && (flags & O_ACCMODE) == O_WRONLY && ::fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode)) return fd;
  }
  return -1;
}

void watch(const CompletionQueue& q, WakeFd kind) {
  g_watch_read = q.fd();
  g_watch_write = write_end(q, kind);
  CHECK(g_watch_write.load() >= 0);
  g_reads = 0;
  g_writes = 0;
}

const char* name(WakeFd kind) { return kind == WakeFd::pipe ? "pipe" : "default"; }

void test_counts(WakeFd kind) {
  CompletionQueue q(kind);
  CHECK(q.fd() >= 0);
  watch(q, kind);
  std::vector<CompletionQueue::Fn> out;
  int ran = 0;

  CHECK(!readable(q.fd()));
  q.take(out);  // nothing was pushed: nothing to read
  CHECK(out.empty());
  CHECK_CALLS(g_reads, 0);

  for (int i = 0; i < 100; ++i) q.push([&ran] { ++ran; });
  CHECK_CALLS(g_writes, 1);  // one wakeup for the batch
  CHECK(readable(q.fd()));

  q.take(out);
  CHECK_EQ(out.size(), size_t{100});
  CHECK_CALLS(g_reads, 1);
  CHECK(!readable(q.fd()));
  for (auto& fn : out) fn();
  CHECK_EQ(ran, 100);

  // What Bridge::drain() does for every batch: take until nothing comes.
  out.clear();
  q.take(out);
  CHECK(out.empty());
  CHECK_CALLS(g_reads, 1);  // the second take() of a drain reads nothing

  // One system call each way per batch, however often the queue is used.
  for (int i = 0; i < 1000; ++i) {
    q.push([] {});
    q.push([] {});
    CHECK(readable(q.fd()));
    out.clear();
    q.take(out);
    CHECK_EQ(out.size(), size_t{2});
    out.clear();
    q.take(out);
    CHECK(out.empty());
  }
  CHECK_CALLS(g_writes, 1001);
  CHECK_CALLS(g_reads, 1001);
  CHECK(!readable(q.fd()));
}

void test_signal(WakeFd kind) {
  CompletionQueue q(kind);
  watch(q, kind);
  std::vector<CompletionQueue::Fn> out;
  int signals = 0;

  // A signal function takes the wakeups: the descriptor stays untouched.
  q.set_signal([&signals] { ++signals; });
  q.push([] {});
  q.push([] {});
  CHECK_EQ(signals, 1);
  CHECK_CALLS(g_writes, 0);
  CHECK(!readable(q.fd()));
  q.take(out);
  CHECK_EQ(out.size(), size_t{2});
  CHECK_CALLS(g_reads, 0);
  out.clear();
  q.push([] {});
  CHECK_EQ(signals, 2);

  // Removed while the queue is signalled: the pending callback was announced
  // through the function; the next batch goes to the descriptor again.
  q.set_signal(nullptr);
  q.push([] {});
  CHECK_EQ(signals, 2);
  CHECK_CALLS(g_writes, 0);
  q.take(out);
  CHECK_EQ(out.size(), size_t{2});
  CHECK_CALLS(g_reads, 0);
  out.clear();
  q.push([] {});
  CHECK_CALLS(g_writes, 1);
  CHECK(readable(q.fd()));

  // Installed while the descriptor holds a wakeup: take() still reads it,
  // or the descriptor would stay readable for good.
  q.set_signal([&signals] { ++signals; });
  q.push([] {});
  CHECK_EQ(signals, 2);  // signalled already
  q.take(out);
  CHECK_EQ(out.size(), size_t{2});
  CHECK_CALLS(g_reads, 1);
  CHECK(!readable(q.fd()));
  out.clear();

  // The function may use the queue (the lock is not held while it runs).
  int nested = 0;
  q.set_signal([&] {
    std::vector<CompletionQueue::Fn> inner;
    q.take(inner);
    nested += static_cast<int>(inner.size());
  });
  q.push([] {});
  q.push([] {});
  CHECK_EQ(nested, 2);
  q.set_signal(nullptr);
}

void test_close(WakeFd kind) {
  auto q = std::make_unique<CompletionQueue>(kind);
  watch(*q, kind);
  int fd = q->fd();
  std::vector<CompletionQueue::Fn> out;
  auto alive = std::make_shared<int>(0);

  q->push([alive] {});
  CHECK(readable(fd));
  q->close();
  CHECK_EQ(q->fd(), -1);
  CHECK_EQ(alive.use_count(), 1L);  // what nobody took is destroyed, not run
  q->close();                       // twice is fine

  // The numbers may belong to other descriptors by now: a closed queue
  // neither writes nor reads them. Pushed callbacks are kept until taken.
  int reuse[2];
  CHECK(::pipe(reuse) == 0);
  long writes = g_writes.load(), reads = g_reads.load();
  q->push([alive] {});
  q->take(out);
  CHECK_EQ(out.size(), size_t{1});
  out.clear();
  q->push([alive] {});
  q->close();  // drops these as well
  CHECK_EQ(alive.use_count(), 1L);
  // Destroyed without the lock: that may push again.
  auto pushes = std::shared_ptr<int>(new int(0), [&q](int* p) {
    delete p;
    q->push([] {});
  });
  q->push([pushes = std::move(pushes)] {});
  q->close();
  q->take(out);
  CHECK_EQ(out.size(), size_t{1});
  CHECK_CALLS(g_writes, writes);
  CHECK_CALLS(g_reads, reads);
  CHECK(!readable(reuse[0]));
  ::close(reuse[0]);
  ::close(reuse[1]);

  // A signal function is not called after close() either, and is let go.
  auto owned = std::make_shared<int>(0);
  CompletionQueue s(kind);
  s.set_signal([owned] {});
  CHECK_EQ(owned.use_count(), 2L);
  s.close();
  CHECK_EQ(owned.use_count(), 1L);
  s.set_signal([owned] {});
  CHECK_EQ(owned.use_count(), 1L);

  // Callbacks that nobody took die with the queue.
  out.clear();
  q->push([alive] {});
  CHECK_EQ(alive.use_count(), 2L);
  q.reset();
  CHECK_EQ(alive.use_count(), 1L);
}

// Producers push while one consumer sleeps in poll() and takes when the
// descriptor says so, as an event loop does. Every callback arrives, every
// wakeup finds one, and the descriptor ends up not readable.
void test_race_take(WakeFd kind) {
  CompletionQueue q(kind);
  watch(q, kind);
  constexpr int producers = 4, per = 50000;
  std::atomic<long> ran{0};
  std::vector<std::thread> threads;
  for (int p = 0; p < producers; ++p) {
    threads.emplace_back([&] {
      for (int i = 0; i < per; ++i) {
        q.push([&ran] { ran.fetch_add(1, std::memory_order_relaxed); });
        if (i % 64 == 0) std::this_thread::yield();
      }
    });
  }
  long wakeups = 0, empty_wakeups = 0;
  bool lost = false;
  std::vector<CompletionQueue::Fn> out;
  while (ran.load() < producers * per) {
    if (!readable(q.fd(), 5000)) {  // callbacks are missing and nothing says so
      lost = true;
      break;
    }
    ++wakeups;
    // As Bridge::drain(): until a take() comes back empty.
    for (bool first = true;; first = false) {
      out.clear();
      q.take(out);
      if (out.empty()) {
        if (first) ++empty_wakeups;
        break;
      }
      for (auto& fn : out) fn();
    }
  }
  for (auto& t : threads) t.join();
  CHECK(!lost);
  CHECK_EQ(ran.load(), static_cast<long>(producers) * per);
  CHECK_EQ(empty_wakeups, 0L);
  CHECK(!readable(q.fd()));
  // Every write was read by the take() that followed it, and nothing else read.
  CHECK_CALLS(g_reads, g_writes.load());
  std::fprintf(stderr, "  race take (%s): %ld wakeups, %ld writes, %ld reads for %d callbacks\n", name(kind), wakeups,
               g_writes.load(), g_reads.load(), producers * per);
}

// The same with the wakeup moving between the descriptor and a signal
// function all the time. The consumer wakes for either.
void test_race_signal(WakeFd kind) {
  CompletionQueue q(kind);
  constexpr int producers = 3, per = 30000;
  std::atomic<long> ran{0}, signals{0};
  std::atomic<bool> stop{false};
  std::vector<std::thread> threads;
  for (int p = 0; p < producers; ++p) {
    threads.emplace_back([&] {
      for (int i = 0; i < per; ++i) {
        q.push([&ran] { ran.fetch_add(1, std::memory_order_relaxed); });
        if (i % 32 == 0) std::this_thread::yield();
      }
    });
  }
  std::thread toggler([&] {
    while (!stop.load()) {
      q.set_signal([&signals] { signals.fetch_add(1); });
      std::this_thread::yield();
      q.set_signal(nullptr);
      std::this_thread::yield();
    }
  });
  bool lost = false;
  long seen = 0;
  auto last = std::chrono::steady_clock::now();
  std::vector<CompletionQueue::Fn> out;
  while (ran.load() < producers * per) {
    long now = signals.load();
    if (now != seen || readable(q.fd(), 1)) {
      seen = now;
      out.clear();
      q.take(out);
      for (auto& fn : out) fn();
      if (!out.empty()) last = std::chrono::steady_clock::now();
    } else if (std::chrono::steady_clock::now() - last > std::chrono::seconds(5)) {
      lost = true;
      break;
    }
  }
  stop = true;
  toggler.join();
  for (auto& t : threads) t.join();
  CHECK(!lost);
  CHECK_EQ(ran.load(), static_cast<long>(producers) * per);
  // Nothing is left in the descriptor once the queue is empty and not signalled.
  out.clear();
  q.take(out);
  CHECK(out.empty());
  CHECK(!readable(q.fd()));
}

// close() while producers push and a consumer takes: no descriptor is used
// after it was closed (the sanitizers and the counts below would tell), and
// the queue stays usable as a plain container.
void test_race_close(WakeFd kind) {
  for (int round = 0; round < 200; ++round) {
    auto q = std::make_shared<CompletionQueue>(kind);
    watch(*q, kind);
    std::atomic<long> ran{0}, pushed{0}, dropped{0};
    struct Item {  // counts itself when it is destroyed without having run
      Item(std::atomic<long>& r, std::atomic<long>& d) : ran(r), dropped(d) {}
      ~Item() { (done ? ran : dropped).fetch_add(1, std::memory_order_relaxed); }
      std::atomic<long>&ran, &dropped;
      bool done = false;
    };
    std::atomic<bool> closed{false}, stop{false};
    std::atomic<long> late_reads{0}, late_writes{0};
    std::vector<std::thread> threads;
    for (int p = 0; p < 2; ++p) {
      threads.emplace_back([&] {
        while (!stop.load(std::memory_order_relaxed)) {
          bool after = closed.load();
          long w = g_writes.load();
          q->push([item = std::make_shared<Item>(ran, dropped)] { item->done = true; });
          pushed.fetch_add(1, std::memory_order_relaxed);
          if (after && g_writes.load() != w) late_writes.fetch_add(1);
        }
      });
    }
    threads.emplace_back([&] {
      std::vector<CompletionQueue::Fn> out;
      while (!stop.load(std::memory_order_relaxed)) {
        bool after = closed.load();
        long r = g_reads.load();
        out.clear();
        q->take(out);
        if (after && g_reads.load() != r) late_reads.fetch_add(1);
        for (auto& fn : out) fn();
      }
    });
    std::this_thread::sleep_for(std::chrono::microseconds(200 + round * 5));
    q->close();
    closed = true;
    std::this_thread::sleep_for(std::chrono::microseconds(300));
    stop = true;
    for (auto& t : threads) t.join();
    std::vector<CompletionQueue::Fn> out;
    q->take(out);
    for (auto& fn : out) fn();
    out.clear();
    CHECK_EQ(ran.load() + dropped.load(), pushed.load());
    // close() had returned before `closed` was set, so every wakeup written
    // or read by then is in the counts a late push or take started from.
    CHECK_EQ(late_reads.load(), 0L);
    CHECK_EQ(late_writes.load(), 0L);
  }
}

// A push that has no memory to call the signal function leaves the queue as it was: the next one signals.
void test_signal_without_memory(WakeFd kind) {
  struct Signal {
    int* signals;
    int* fail;  // so many copies
    std::array<char, 32> pad{};
    Signal(int* s, int* f) : signals(s), fail(f) {}
    Signal(Signal&&) = default;
    Signal(const Signal& o) : signals(o.signals), fail(o.fail) {
      if (*fail && (*fail)--) throw std::bad_alloc();
    }
    void operator()() const { ++*signals; }
  };
  int signals = 0, fail = 0;
  CompletionQueue q(kind);
  watch(q, kind);
  q.set_signal(Signal(&signals, &fail));
  fail = 1;
  bool threw = false;
  try {
    q.push([] {});
  } catch (const std::bad_alloc&) {
    threw = true;
  }
  CHECK(threw);
  CHECK_EQ(signals, 0);
  std::vector<CompletionQueue::Fn> out;
  q.push([] {});
  CHECK_EQ(signals, 1);
  q.take(out);
  CHECK_EQ(out.size(), size_t{1});
}

}  // namespace

int main() {
  std::vector<WakeFd> kinds{WakeFd::platform};
#ifdef __linux__
  kinds.push_back(WakeFd::pipe);  // elsewhere the default is the pipe
#endif
  for (WakeFd kind : kinds) {
    std::fprintf(stderr, "wake fd: %s\n", name(kind));
    test_counts(kind);
    test_signal(kind);
    test_signal_without_memory(kind);
    test_close(kind);
    test_race_take(kind);
    test_race_signal(kind);
    test_race_close(kind);
  }
  g_watch_read = -1;
  g_watch_write = -1;
  return finish_tests("test_completion_queue");
}
