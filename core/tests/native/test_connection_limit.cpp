// ConnectionLimiter: ServerLimits::max_connections, one limit for every
// listener and thread.
#include <atomic>
#include <cstdio>
#include <latch>
#include <memory>
#include <thread>
#include <vector>

#include "server/connection_limit.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

int main() {
  {  // A slot is given back when its last holder drops it; it outlives the limiter's owner.
    auto l = std::make_shared<ConnectionLimiter>(2);
    ConnectionLimiter::SlotPtr a, b, c;
    CHECK(l->acquire(a) && a && !l->full());
    CHECK(l->acquire(b) && b && l->full());
    CHECK(l->count() == 2);
    CHECK(!l->acquire(c) && !c);
    auto pending = a;  // handed from the handshake to the registry: still one slot
    a.reset();
    CHECK(l->full() && !l->acquire(c));
    pending.reset();
    CHECK(l->count() == 1);
    CHECK(!l->full() && l->acquire(c) && l->full());
    std::weak_ptr<ConnectionLimiter> weak = l;
    l.reset();
    CHECK(!weak.expired());
    b.reset();
    c.reset();
    CHECK(weak.expired());  // no cycle
  }
  {  // 0: unlimited, nothing to hold
    auto l = std::make_shared<ConnectionLimiter>(0);
    ConnectionLimiter::SlotPtr s;
    for (int i = 0; i < 3; ++i) CHECK(l->acquire(s) && !s && !l->full());
    CHECK(l->count() == 0);
  }
  {  // Threads that ask at once and keep what they get: exactly the limit gets in.
    constexpr size_t kThreads = 8, kLimit = 3;
    for (int round = 0; round < 200; ++round) {
      auto l = std::make_shared<ConnectionLimiter>(kLimit);
      std::vector<ConnectionLimiter::SlotPtr> slots(kThreads);
      std::atomic<size_t> admitted{0};
      std::latch start(kThreads);
      std::vector<std::thread> threads;
      for (size_t t = 0; t < kThreads; ++t)
        threads.emplace_back([&, t] {
          start.arrive_and_wait();
          if (l->acquire(slots[t])) ++admitted;
        });
      for (auto& t : threads) t.join();
      CHECK(admitted.load() == kLimit && l->full());
      slots.clear();
      ConnectionLimiter::SlotPtr again[kLimit];
      for (auto& s : again) CHECK(l->acquire(s));  // all of them came back
      CHECK(l->full());
    }
  }
  {  // Taken and given back all the time, never more than the limit.
    auto l = std::make_shared<ConnectionLimiter>(2);
    std::atomic<int> held{0}, most{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
      threads.emplace_back([&] {
        for (int i = 0; i < 20000; ++i) {
          ConnectionLimiter::SlotPtr s;
          if (!l->acquire(s)) continue;
          int now = ++held, seen = most.load();
          while (now > seen && !most.compare_exchange_weak(seen, now)) {
          }
          std::this_thread::yield();
          --held;
        }
      });
    for (auto& t : threads) t.join();
    CHECK(most.load() <= 2 && !l->full());
  }
  std::fprintf(stderr, "connection limit: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
