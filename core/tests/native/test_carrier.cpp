// Loops that share threads (base/carrier.hpp), and the engine that spreads them by the load. The first
// tests also say whether an update of asio changed what Carrier needs of its private members.
#include <atomic>
#include <cstdio>
#include <future>
#include <random>
#include <thread>

#include "base/adaptive.hpp"
#include "test_h2_common.hpp"

#if defined(__linux__)
#include <sys/wait.h>
#include <unistd.h>
#endif

using namespace wh;
using namespace wh::test;
using namespace std::chrono_literals;

namespace wh {
struct CarrierTest {
  // The end of a tell() whose `told_` was cleared already.
  static void wake_only([[maybe_unused]] Carrier& carrier) {
#if defined(__linux__)
    const uint64_t one = 1;
    CHECK(::write(carrier.event_, &one, sizeof(one)) == sizeof(one));
#endif
  }
};
}  // namespace wh

namespace {

template <class F>
bool eventually(F f, std::chrono::milliseconds time = 20s) {
  for (const auto end = Clock::now() + time; Clock::now() < end; std::this_thread::sleep_for(1ms))
    if (f()) return true;
  return f();
}

void spin(std::chrono::nanoseconds time) {
  for (const auto end = Clock::now() + time; Clock::now() < end;) {
  }
}

// `n` loops on `threads` carriers, without an engine that moves them.
struct Rig {
  std::vector<std::unique_ptr<IoThread>> loops;
  std::vector<std::unique_ptr<Carrier>> carriers;
  Rig(size_t n, size_t threads) {
    for (size_t i = 0; i < n; ++i) loops.push_back(std::make_unique<IoThread>());
    for (size_t i = 0; i < threads; ++i) carriers.push_back(std::make_unique<Carrier>(nullptr, n));
    for (size_t i = 0; i < n; ++i) carriers[i % threads]->take_first(*loops[i]);
    for (auto& c : carriers) c->start();
  }
  ~Rig() {
    for (auto& l : loops) l->stop();
    carriers.clear();
  }
  bool ran(IoThread& loop) {
    auto done = std::make_shared<std::promise<void>>();
    auto f = done->get_future();
    loop.submit([done] { done->set_value(); });
    return f.wait_for(10s) == std::future_status::ready;
  }
};

void a_sleeping_thread_hears_of_everything() {
  Rig rig(4, 1);
  std::minstd_rand rnd(1);  // NOLINT(bugprone-random-generator-seed): the same every time
  for (int i = 0; i < 3000; ++i) {
    // Around the moment that it goes to sleep.
    spin(std::chrono::nanoseconds(rnd() % 30000));
    if (!rig.ran(*rig.loops[rnd() % 4])) {
      CHECK(!"a task was not noticed");
      return;
    }
  }
  // A timer, a socket.
  for (auto& loop : rig.loops) {
    auto fired = std::make_shared<std::promise<bool>>();
    auto f = fired->get_future();
    loop->submit([&loop, fired] {
      auto t = std::make_shared<Timer>(*loop, 20ms);
      t->async_wait([t, fired](const asio::error_code& ec) { fired->set_value(!ec); });
    });
    CHECK(f.wait_for(10s) == std::future_status::ready);
  }
  CHECK_EQ(rig.loops[0]->busy() > 0ns, true);
}

// Two tell() at once: the second one's write can come after commands() has read the eventfd, and its
// `told_` before that is cleared. The eventfd stays readable, and nobody seems to have said anything.
void a_late_wake_up_does_not_keep_it_awake() {
  Rig rig(2, 1);
  for (auto& loop : rig.loops) CHECK(rig.ran(*loop));
  CarrierTest::wake_only(*rig.carriers[0]);
  std::this_thread::sleep_for(20ms);
  const auto before = rig.carriers[0]->cpu();
  std::this_thread::sleep_for(200ms);
  CHECK(rig.carriers[0]->cpu() - before < 50ms);
}

void sleeps_without_work() {
  Rig rig(4, 2);
  for (auto& loop : rig.loops) CHECK(rig.ran(*loop));
  rig.carriers[0]->hand_over(*rig.loops[0], *rig.carriers[1]);
  CHECK(eventually([&] { return !rig.loops[0]->moving(); }));
  CHECK(rig.loops[0]->carrier() == rig.carriers[1].get());
  std::this_thread::sleep_for(50ms);
  const auto before = rig.carriers[0]->cpu() + rig.carriers[1]->cpu();
  std::this_thread::sleep_for(400ms);
  CHECK(rig.carriers[0]->cpu() + rig.carriers[1]->cpu() - before < 20ms);
}

void one_loop_does_not_keep_the_others_waiting() {
  Rig rig(2, 1);
  std::atomic<bool> stop{false};
  std::function<void()> again = [&] {
    if (!stop) asio::post(rig.loops[0]->context(), again);
  };
  asio::post(rig.loops[0]->context(), again);
  for (int i = 0; i < 50; ++i) CHECK(rig.ran(*rig.loops[1]));
  stop = true;
  CHECK(rig.ran(*rig.loops[0]));
}

// Or whoever moves it could do so twice, and two threads would serve it.
void moves_only_after_its_thread_took_it() {
  IoThread loop;
  Carrier carrier(nullptr, 1);
  carrier.take_first(loop);
  CHECK(loop.moving());
  carrier.start();
  CHECK(eventually([&] { return !loop.moving(); }));
  loop.stop();
}

void moves_under_load() {
  constexpr size_t kLoops = 6;
  constexpr int kTasks = 100000;
  Rig rig(kLoops, 3);
  struct Seen {
    std::atomic<int> inside{0};
    int next = 0;  // the loop's own, without a lock
    int bad = 0;
    std::atomic<int> done{0};
  };
  std::vector<Seen> seen(kLoops);
  std::atomic<bool> stop{false};
  std::thread mover([&] {
    std::minstd_rand rnd(2);  // NOLINT(bugprone-random-generator-seed): the same every time
    while (!stop) {
      auto& loop = *rig.loops[rnd() % kLoops];
      if (!loop.moving()) {
        auto& to = *rig.carriers[rnd() % 3];
        if (loop.carrier() != &to) loop.carrier()->hand_over(loop, to);
      }
      spin(20us);
    }
  });
  std::vector<std::thread> posters;
  for (size_t p = 0; p < 2; ++p)
    posters.emplace_back([&, p] {
      for (int i = 0; i < kTasks; ++i)
        for (size_t l = p; l < kLoops; l += 2)
          rig.loops[l]->submit([&, l, i] {
            auto& s = seen[l];
            if (s.inside.fetch_add(1) != 0 || !rig.loops[l]->in_thread() || IoThread::current() != rig.loops[l].get() ||
                rig.loops[(l + 1) % kLoops]->in_thread() || s.next++ != i)
              ++s.bad;
            s.inside.fetch_sub(1);
            s.done.fetch_add(1);
          });
    });
  for (auto& t : posters) t.join();
  for (auto& s : seen) CHECK(eventually([&] { return s.done == kTasks; }));
  stop = true;
  mover.join();
  for (auto& loop : rig.loops) CHECK(eventually([&] { return !loop->moving(); }));
  for (auto& s : seen) CHECK_EQ(s.bad, 0);
}

void ends_during_a_move() {
  std::minstd_rand rnd(3);  // NOLINT(bugprone-random-generator-seed): the same every time
  for (int i = 0; i < 300; ++i) {
    Rig rig(4, 2);
    for (int n = 0; n < 3; ++n) {
      auto& loop = *rig.loops[rnd() % 4];
      if (loop.moving()) continue;
      auto* from = loop.carrier();
      from->hand_over(loop, from == rig.carriers[0].get() ? *rig.carriers[1] : *rig.carriers[0]);
      spin(std::chrono::nanoseconds(rnd() % 20000));
    }
    if (i % 3 == 0) {
      // From a handler: it goes on in its loop, and whoever destroys the loop waits.
      auto done = std::make_shared<std::promise<void>>();
      auto f = done->get_future();
      auto* loop = rig.loops[0].get();
      loop->submit([loop, done] {
        loop->stop();
        done->set_value();
        spin(50us);
      });
      f.wait();
    } else if (i % 3 == 1) {
      rig.loops[1]->halt();
    }
  }
}

size_t active(const Engine& e) { return e.serving().active; }

void engine_follows_the_load() {
  auto e = Engine::create(4, IoRange{.least = 2, .most = 4});
  CHECK_EQ(e->size(), 4U);
  CHECK_EQ(active(*e), 2U);
  std::atomic<bool> busy{true};
  std::atomic<int> running{0};
  std::vector<std::function<void()>> work(4);
  auto begin = [&] {
    for (size_t i = 0; i < 4; ++i) {
      ++running;
      work[i] = [&, i] {
        spin(50us);
        if (busy) return e->at(i).submit(work[i]);
        --running;
      };
      e->at(i).submit(work[i]);
    }
  };
  begin();
  const auto start = Clock::now();
  CHECK(eventually([&] { return active(*e) == 4; }));
  std::printf(
      "4 threads after %lld ms\n",
      static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count()));
  busy = false;
  CHECK(eventually([&] { return active(*e) == 2 && running == 0; }));
  CHECK_EQ(e->serving().shrunk, 2U);
}

void engine_leaves_it_behind_a_busy_python(bool later) {
  auto e = Engine::create(4, IoRange{.least = 2, .most = 4});
  std::atomic<bool> stop{false};
  std::thread python([&] {
    while (!stop) spin(1ms);
  });
  const CpuClock clock(python.native_handle());
  e->add_python(clock);  // no group yet: ignored
  CHECK_EQ(e->python_threads(), 0U);
  if (later) {
    e->count_python({PythonThreads{}});
    e->add_python(clock);
  } else {
    e->count_python({PythonThreads{.clocks = {clock}, .at_once = 1}});
  }
  CHECK_EQ(e->python_threads(), 1U);
  std::vector<std::function<void()>> work(4);
  std::atomic<int> running{4};
  for (size_t i = 0; i < 4; ++i) {
    work[i] = [&, i] {
      spin(50us);
      if (!stop) return e->at(i).submit(work[i]);
      --running;
    };
    e->at(i).submit(work[i]);
  }
  std::this_thread::sleep_for(1500ms);
  CHECK_EQ(e->serving().grown, 0U);
  stop = true;
  python.join();
  CHECK(eventually([&] { return running == 0; }));
  std::this_thread::sleep_for(150ms);  // its clock is gone
  CHECK_EQ(active(*e), 2U);
}

void engine_ends() {
  for (int i = 0; i < 100; ++i) {
    auto e = Engine::create(4, IoRange{.least = 1 + static_cast<unsigned>(i % 2), .most = 3});
    std::atomic<int> dropped{0};
    struct Last {
      std::atomic<int>* n;
      ~Last() { ++*n; }
    };
    if (i % 4 == 0) {
      e->stop();
      e->stop();
    } else if (i % 4 == 1) {
      e->halt();
      CHECK(e->halted());
      e->stop();
    } else if (i % 4 == 2) {
      // The last reference goes on one of its threads.
      Engine* raw = e.get();
      raw->at(1).submit([e = std::move(e), last = std::make_shared<Last>(&dropped)]() mutable {
        CHECK(e->on_engine_thread());
        e.reset();
      });
      CHECK(eventually([&] { return dropped == 1; }));
      CHECK(Engine::wait_deferred_deletes(10s));
    } else {
      // A stop from one of its threads, which serves another loop, too.
      auto done = std::make_shared<std::promise<void>>();
      auto f = done->get_future();
      e->at(0).submit([raw = e.get(), done] {
        raw->stop();
        done->set_value();
      });
      CHECK(f.wait_for(10s) == std::future_status::ready);
    }
    if (e) {
      CHECK(!e->on_engine_thread());
      bool ran = false;
      e->at(2).submit([&ran] { ran = true; });
      e.reset();
      CHECK(!ran);
    }
  }
}

void engine_in_a_fork() {
#if defined(__linux__) && !defined(__SANITIZE_THREAD__)
  auto e = Engine::create(4, IoRange{.least = 2, .most = 4});
  const pid_t child = ::fork();
  if (child == 0) {
    ::alarm(20);
    e->at(0).submit([] {});
    e->count_python({});
    e->stop();
    e.reset();
    ::_exit(0);
  }
  int status = -1;
  ::waitpid(child, &status, 0);
  CHECK_EQ(status, 0);
#endif
}

}  // namespace

int main() {
  if (!Engine::can_scale()) {
    // As if nobody had asked for it.
    auto e = Engine::create(3, IoRange{.least = 1, .most = 2});
    CHECK_EQ(e->serving().active, 3U);
    e->stop();
    return g_failures ? 1 : 0;
  }
  const std::pair<const char*, void (*)()> tests[] = {
      {"sleep", a_sleeping_thread_hears_of_everything},
      {"idle", sleeps_without_work},
      {"fair", one_loop_does_not_keep_the_others_waiting},
      {"late wake-up", a_late_wake_up_does_not_keep_it_awake},
      {"first", moves_only_after_its_thread_took_it},
      {"moves", moves_under_load},
      {"end", ends_during_a_move},
      {"engine", engine_follows_the_load},
      {"python", [] { engine_leaves_it_behind_a_busy_python(false); }},
      {"python, later", [] { engine_leaves_it_behind_a_busy_python(true); }},
      {"engine end", engine_ends},
      {"fork", engine_in_a_fork},
  };
  for (const auto& [name, test] : tests) {
    const auto start = Clock::now();
    test();
    std::printf(
        "%s: %lld ms\n", name,
        static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count()));
    std::fflush(stdout);
  }
  std::printf("%d checks, %d failures\n", g_checks.load(), g_failures.load());
  return g_failures ? 1 : 0;
}
