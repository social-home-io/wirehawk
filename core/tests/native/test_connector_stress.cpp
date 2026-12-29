// wirehawk core: the connector host (connector/host.cpp) under stress, and the cases a review of it
// found: ends that overlap from every side, a stop of the engine in the middle of a batch of tasks,
// a server stop that must wait for on_end(), a halt, a fork() child, and what a faulty plugin passes.
// test_connector_host.cpp has the cases of the interface one by one.
//
// Without arguments every case runs, in a few seconds. One case, longer: test_connector_stress
// <case> [seed] [rounds] (for fork_lock the second argument is the number of posting threads).
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "connector/host.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
namespace conn = wh::connector;
using Ms = std::chrono::milliseconds;

namespace {
const wh_connector_host* const host = conn::host();
void handler(std::shared_ptr<Exchange> ex) { ex->respond(200, {}, Payload::from_string("ok"), nullptr); }

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + Ms(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(Ms(1));
  }
  return true;
}

struct P {
  wh_att* att = nullptr;
  std::atomic<int> starts{0}, ends{0}, reason{0}, drains{0};
  std::atomic<int> after_end{0}, nested{0}, before_start{0}, inside{0};
  std::atomic<long> accepted{0}, ran{0}, dropped{0}, timers{0}, bad_timer{0}, bad_order{0}, not_stopped{0};
  std::atomic<bool> end_returned{false};
  std::atomic<bool> released{false};
  // I/O thread only
  std::map<uint64_t, bool> armed;
  std::map<int, long> last_seq;
  std::function<void(P&)> in_end;
  std::function<void(P&, uint64_t)> in_timer;

  struct In {
    P& p;
    explicit In(P& q, bool end = false) : p(q) {
      if (p.inside.fetch_add(1) != 0) ++p.nested;
      if (p.ends.load() && !end) ++p.after_end;
    }
    ~In() { --p.inside; }
  };
  static void on_start(void* c, wh_att* a) noexcept {
    P& p = *static_cast<P*>(c);
    In in(p);
    if (a != p.att) ++p.bad_order;
    ++p.starts;
  }
  static void on_drain(void* c, uint64_t) noexcept {
    P& p = *static_cast<P*>(c);
    In in(p);
    if (!p.starts) ++p.before_start;
    ++p.drains;
  }
  static void on_end(void* c, int reason) noexcept {
    P& p = *static_cast<P*>(c);
    {
      In in(p);
      if (p.ends.load()) ++p.after_end;
      p.reason = reason;
      // Section 8: every host function that takes a wh_att answers WH_E_STOPPED here.
      wh_info info{};
      info.size = WH_INFO_SIZE_1_0;
      if (host->info(p.att, &info) != WH_E_STOPPED) p.not_stopped += 1;
      if (host->timer_set(p.att, 1, 1) != WH_E_STOPPED) p.not_stopped += 10;
      if (host->detach(p.att) != WH_E_STOPPED) p.not_stopped += 100;
      if (host->post(p.att, [](void*, int) noexcept {}, nullptr) != WH_E_STOPPED) p.not_stopped += 1000;
      if (p.in_end) p.in_end(p);
      ++p.ends;
    }
    p.end_returned = true;
  }
  static void on_timer(void* c, uint64_t id) noexcept {
    P& p = *static_cast<P*>(c);
    In in(p);
    if (!p.starts) ++p.before_start;
    auto it = p.armed.find(id);
    if (it == p.armed.end() || !it->second)
      ++p.bad_timer;
    else
      it->second = false;
    ++p.timers;
    if (p.in_timer) p.in_timer(p, id);
  }
  int attach(void* listener) {
    wh_connector_plugin t{};
    t.size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
    t.major = WH_CONNECTOR_MAJOR;
    t.minor = WH_CONNECTOR_MINOR;
    t.on_start = on_start;
    t.on_end = on_end;
    t.on_drain = on_drain;
    t.on_timer = on_timer;
    wh_attach args{};
    args.size = WH_ATTACH_SIZE_1_0;
    args.plugin = &t;
    args.ctx = this;
    args.name = {"rev", 3};
    return host->attach(listener, &args, &att);
  }
  struct Job {
    P* p;
    std::function<void(P&)> fn;
    int poster;
    long seq;
  };
  static void job(void* arg, int run) noexcept {
    std::unique_ptr<Job> j(static_cast<Job*>(arg));
    P& p = *j->p;
    In in(p);
    if (run == WH_POST_RUN) {
      if (!p.starts) ++p.before_start;
      if (j->poster >= 0) {
        long& last = p.last_seq[j->poster];
        if (j->seq <= last) ++p.bad_order;
        last = j->seq;
      }
      ++p.ran;
      if (j->fn) j->fn(p);
    } else {
      // only frees; and a host function with att says STOPPED
      if (host->timer_cancel(p.att, 1) != WH_E_STOPPED) p.not_stopped += 10000;
      ++p.dropped;
    }
  }
  int post(std::function<void(P&)> fn, int poster = -1, long seq = 0) {
    auto* j = new Job{this, std::move(fn), poster, seq};
    const int rc = host->post(att, job, j);
    if (rc == WH_OK)
      ++accepted;
    else
      delete j;
    return rc;
  }
};

struct Waiter {
  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  std::atomic<int> calls{0};
  std::function<void()> on_done;
  std::function<void()> done() {
    return [this] {
      if (on_done) on_done();
      if (calls.fetch_add(1) == 0) promise.set_value();
    };
  }
  bool ready(int ms = 5000) { return future.wait_for(Ms(ms)) == std::future_status::ready; }
};

struct Blocked {
  std::promise<void> release;
  Blocked(Engine& engine, unsigned index) {
    std::promise<void> blocked;
    auto released = release.get_future().share();
    engine.at(index).submit([released, &blocked] {
      blocked.set_value();
      released.wait();
    });
    blocked.get_future().wait();
  }
  void go() { release.set_value(); }
};

uint32_t open_adopted(Server& s) {
  AdoptedListenSpec spec;
  uint32_t made = 0;
  CHECK(!s.open_adopted(spec, made));
  return made;
}

// ---- 1. Is a server stop / listener close reported complete before on_end() of every attachment
// has returned, when the engine's stop ends them? (header section 8: "complete only when on_end() of
// every attachment has returned")
void case_done_before_end() {
  for (int k : {1, 2, 8, 40, 300}) {
    for (int mode = 0; mode < 2; ++mode) {
      auto engine = Engine::create(1);
      TestServer srv(engine, {}, handler);
      const uint32_t id = open_adopted(*srv.server);
      auto listener = conn::make_listener(srv.server->core(), id);
      std::vector<std::unique_ptr<P>> ps;
      for (int i = 0; i < k; ++i) {
        ps.push_back(std::make_unique<P>());
        CHECK_EQ(ps.back()->attach(listener->ref.listener), WH_OK);
      }
      CHECK(wait_for([&] {
        for (auto& p : ps)
          if (!p->starts) return false;
        return true;
      }));
      auto ended = [&] {
        int n = 0;
        for (auto& p : ps) n += p->end_returned.load();
        return n;
      };
      std::atomic<int> at_done{-1};
      Waiter w;
      w.on_done = [&] { at_done = ended(); };
      Blocked busy(*engine, 0);
      if (mode == 0)
        srv.server->stop(30.0, w.done());
      else
        CHECK(srv.server->close_adopted(id, 30.0, w.done()));
      std::thread stopper([&] { engine->stop(); });
      CHECK(wait_for([&] { return engine->at(0).stopped(); }));
      busy.go();
      stopper.join();
      CHECK(w.ready());
      std::printf(
          "done_before_end: attachments=%d mode=%s: on_end returned for %d of %d when `done` ran; after stop %d\n", k,
          mode ? "close_adopted" : "server.stop", at_done.load(), k, ended());
      CHECK_EQ(at_done.load(), k);
      for (auto& p : ps) host->release(p->att);
    }
  }
}

// ---- 2. A timer set to the past from inside on_timer(): does the loop get a turn in between?
void case_timer_spin() {
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, handler);
  const uint32_t id = open_adopted(*srv.server);
  auto listener = conn::make_listener(srv.server->core(), id);
  P p;
  const auto t0 = std::chrono::steady_clock::now();
  const auto limit = t0 + Ms(1500);
  p.in_timer = [&](P& q, uint64_t tid) {
    if (std::chrono::steady_clock::now() < limit) {
      q.armed[tid] = true;
      host->timer_set(q.att, tid, 1);  // "at once if that is the past"
    }
  };
  CHECK_EQ(p.attach(listener->ref.listener), WH_OK);
  CHECK(wait_for([&] { return p.starts.load() == 1; }));
  std::atomic<long> other_ran_after_ms{-1};
  p.post([&](P& q) {
    q.armed[7] = true;
    host->timer_set(q.att, 7, 1);
  });
  std::this_thread::sleep_for(Ms(50));
  const long fired_before = p.timers.load();
  const auto posted = std::chrono::steady_clock::now();
  p.post([&](P&) {
    other_ran_after_ms = std::chrono::duration_cast<Ms>(std::chrono::steady_clock::now() - posted).count();
  });
  CHECK(wait_for([&] { return other_ran_after_ms.load() >= 0; }, 4000));
  std::printf(
      "timer_spin: on_timer fired %ld times in 50 ms; a task posted then ran after %ld ms (the plugin stops re-arming "
      "after 1500 ms)\n",
      fired_before, other_ran_after_ms.load());
  CHECK(other_ran_after_ms.load() < 500);
  host->release(p.att);
  CHECK(wait_for([&] { return p.end_returned.load(); }));
}

// ---- 3. A drain that begins while Engine::halt() waits for its last thread.
void case_halt_drain() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, handler);
  const uint32_t id = open_adopted(*srv.server);
  auto listener = conn::make_listener(srv.server->core(), id);
  P p;
  CHECK_EQ(p.attach(listener->ref.listener), WH_OK);
  CHECK(wait_for([&] { return p.starts.load() == 1; }));
  Blocked busy(*engine, 1);
  std::thread halter([&] { engine->halt(); });
  CHECK(wait_for([&] { return engine->at(0).stopped() && engine->at(1).stopped(); }));
  Waiter closed, stopped;
  const bool found = srv.server->close_adopted(id, 0.05, closed.done());
  srv.server->stop(0.05, stopped.done());
  busy.go();
  halter.join();
  const bool c = closed.ready(1500), s = stopped.ready(100);
  std::printf(
      "halt_drain: close_adopted found=%d; 1.5 s after the halt returned: close done=%d, stop done=%d, on_end=%d\n",
      found, c, s, p.ends.load());
  Waiter late;
  srv.server->stop(0.05, late.done());
  std::printf("halt_drain: a stop() asked after the halt: done=%d\n", late.ready(500));
  CHECK(c && s);
  engine->stop();
  std::printf("halt_drain: after Engine::stop(): close done=%d, stop done=%d, on_end=%d\n", closed.ready(200),
              stopped.ready(200), p.ends.load());
  host->release(p.att);
}

volatile sig_atomic_t g_stage = 0;
// ---- 4. release() in a fork() child while a thread of the parent was inside post().
void case_fork_lock(unsigned posters_n, int forks) {
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, handler);
  const uint32_t id = open_adopted(*srv.server);
  auto listener = conn::make_listener(srv.server->core(), id);
  P p;
  CHECK_EQ(p.attach(listener->ref.listener), WH_OK);
  CHECK(wait_for([&] { return p.starts.load() == 1; }));
  std::atomic<bool> stop{false};
  std::vector<std::thread> posters;
  for (unsigned i = 0; i < posters_n; ++i)
    posters.emplace_back([&] {
      while (!stop) {
        host->post(p.att, [](void*, int) noexcept {}, nullptr);
        std::this_thread::sleep_for(std::chrono::microseconds(20));
      }
    });
  int hung = 0, ok = 0, other = 0;
  for (int i = 0; i < forks; ++i) {
    const pid_t pid = ::fork();
    if (pid == 0) {
      ::signal(SIGALRM, [](int) { ::_exit(10 + g_stage); });
      ::alarm(2);
      g_stage = 2;
      if (host->detach(p.att) != WH_E_STOPPED) ::_exit(3);
      g_stage = 3;
      host->release(p.att);  // "release() alone ends it"
      ::_exit(0);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == 13)
      ++hung;
    else if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
      ++ok;
    else
      ++other;
    if (hung >= 5) break;
  }
  stop = true;
  for (auto& t : posters) t.join();
  std::printf(
      "fork_lock: %u posting threads: children: %d returned from release(), %d hung inside release() itself, %d "
      "other\n",
      posters_n, ok, hung, other);
  CHECK_EQ(hung, 0);
  host->release(p.att);
  CHECK(wait_for([&] { return p.end_returned.load(); }));
}

// ---- 5. Everything at once.
void case_chaos(unsigned seed, int rounds) {
  const long base = conn::live_attachments();
  long total_att = 0, total_posts = 0, total_timers = 0, by_reason[6] = {};
  for (int round = 0; round < rounds; ++round) {
    std::mt19937 rng(seed + static_cast<unsigned>(round) * 7919u);
    auto pick = [&](int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); };
    const unsigned threads = 1 + static_cast<unsigned>(pick(3));
    auto engine = Engine::create(threads);
    auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler);
    const uint32_t ids[2] = {open_adopted(*srv->server), open_adopted(*srv->server)};
    std::unique_ptr<conn::Listener> ls[2] = {conn::make_listener(srv->server->core(), ids[0]),
                                             conn::make_listener(srv->server->core(), ids[1])};
    // The last two are used by no other thread than the one that releases them: `att` is not to be
    // used by the plugin's other threads once one of them called release() (section 8).
    static constexpr int n = 8, shared = 6, late_n = 4;
    std::vector<std::unique_ptr<P>> ps;
    std::vector<std::atomic<int>> attached(n + late_n);
    for (int i = 0; i < n + late_n; ++i) {
      ps.push_back(std::make_unique<P>());
      attached[static_cast<size_t>(i)] = 0;
    }
    for (int i = 0; i < n; ++i) {
      P& p = *ps[static_cast<size_t>(i)];
      const bool in_end_release = i == n - 1;
      p.in_end = [in_end_release](P& q) {
        if (in_end_release && !q.released.exchange(true)) host->release(q.att);
      };
      p.in_timer = [&ps](P& q, uint64_t tid) {
        if (tid % 3 == 0) {
          q.armed[tid + 3] = true;
          if (host->timer_set(q.att, tid + 3, host->now_ns() + 200000) != WH_OK) q.armed[tid + 3] = false;
        }
        if (tid % 17 == 5) host->detach(q.att);
        if (tid % 23 == 7)
          host->detach(ps[static_cast<size_t>(tid) % static_cast<size_t>(shared)]
                           ->att);  // another one's, on this or another thread
      };
      CHECK_EQ(p.attach(ls[i % 2]->ref.listener), WH_OK);
      attached[static_cast<size_t>(i)] = 1;
    }
    std::promise<void> gate;
    const auto go = gate.get_future().share();
    std::vector<std::thread> actors;
    // posters
    for (int t = 0; t < 3; ++t)
      actors.emplace_back([&, t, s = rng()] {
        std::mt19937 r(s);
        go.wait();
        for (long seq = 1; seq <= 400; ++seq) {
          P& p = *ps[r() % static_cast<unsigned>(shared)];
          const unsigned what = r() % 16;
          p.post(
              [what, seq](P& q) {
                const uint64_t tid = static_cast<uint64_t>(seq % 50);
                if (what < 6) {
                  q.armed[tid] = true;
                  if (host->timer_set(q.att, tid, what == 0 ? 1 : host->now_ns() + what * 100000ull) != WH_OK)
                    q.armed[tid] = false;
                } else if (what < 8) {
                  if (host->timer_cancel(q.att, tid) == WH_OK) q.armed[tid] = false;
                } else if (what == 8) {
                  q.post([](P&) {});  // from the I/O thread
                }
              },
              t, seq);
          if (seq % 64 == 0) std::this_thread::yield();
        }
      });
    // enders
    const int enders = 2 + pick(3);
    for (int e = 0; e < enders; ++e)
      actors.emplace_back([&, kind = pick(7), delay = pick(3000), s = rng()] {
        std::mt19937 r(s);
        go.wait();
        std::this_thread::sleep_for(std::chrono::microseconds(delay));
        switch (kind) {
          case 0: engine->stop(); break;
          case 1: srv->server->stop(0.001 * static_cast<double>(r() % 20), [] {}); break;
          case 2: (void)srv->server->close_adopted(ids[r() % 2], 0.001 * static_cast<double>(r() % 20), [] {}); break;
          case 3:
            for (int i = 0; i < shared; ++i) host->detach(ps[static_cast<size_t>(i)]->att);
            break;
          case 4:
            // a live one, released from this thread, with tasks still queued
            if (!ps[static_cast<size_t>(n - 2)]->released.exchange(true)) {
              P& v = *ps[static_cast<size_t>(n - 2)];
              for (int k = 0; k < 20; ++k) v.post([](P&) {});
              host->release(v.att);
            }
            break;
          case 5: {  // on the I/O thread, from a task: detach itself and a neighbour
            for (int i = 0; i < shared; ++i)
              ps[static_cast<size_t>(i)]->post([&ps, i](P& q) {
                host->detach(ps[static_cast<size_t>((i + 1) % shared)]->att);
                host->detach(q.att);
                if (host->timer_set(q.att, 999, 1) != WH_E_STOPPED) q.not_stopped += 100000;
                if (q.post([](P&) {}) != WH_E_STOPPED) q.not_stopped += 1000000;
              });
            break;
          }
          default: break;  // nothing: the end of the round ends them
        }
      });
    // late attachers, racing with the enders
    actors.emplace_back([&] {
      go.wait();
      for (int i = n; i < n + late_n; ++i) {
        P& p = *ps[static_cast<size_t>(i)];
        wh_att* const before = reinterpret_cast<wh_att*>(uintptr_t{0x1234});
        p.att = before;
        const int rc = p.attach(ls[i % 2]->ref.listener);
        if (rc == WH_OK) {
          attached[static_cast<size_t>(i)] = 1;
          p.post([](P& q) { host->detach(q.att); });
        } else if (p.att != before) {
          ++p.bad_order;  // *out must be untouched
        }
        std::this_thread::sleep_for(std::chrono::microseconds(300));
      }
    });
    gate.set_value();
    for (auto& a : actors) a.join();
    // The end of the round: one of several ways.
    const int fin = pick(4);
    if (fin == 0) {
      engine->stop();
    } else if (fin == 1) {
      Waiter w;
      srv->server->stop(0.01, w.done());
      CHECK(w.ready());
    } else if (fin == 2) {
      srv.reset();  // destroyed without a stop
    }
    // First the end of all (an ended attachment calls nothing, so none uses another one's `att` any
    // more), then release().
    for (size_t i = 0; i < ps.size(); ++i)
      if (attached[i] && static_cast<int>(i) != n - 1 && static_cast<int>(i) != n - 2) host->detach(ps[i]->att);
    (void)wait_for([&] {
      for (size_t i = 0; i < ps.size(); ++i)
        if (attached[i] && static_cast<int>(i) != n - 1 && static_cast<int>(i) != n - 2 && !ps[i]->end_returned)
          return false;
      return true;
    });
    for (size_t i = 0; i < ps.size(); ++i)
      if (attached[i] && !ps[i]->released.exchange(true)) host->release(ps[i]->att);
    bool all = wait_for([&] {
      for (size_t i = 0; i < ps.size(); ++i)
        if (attached[i] && !ps[i]->end_returned) return false;
      return true;
    });
    if (!all)
      std::printf("chaos round %d (seed %u): an attachment got no on_end() (threads=%u fin=%d)\n", round, seed, threads,
                  fin);
    CHECK(all);
    for (size_t i = 0; i < ps.size(); ++i) {
      P& p = *ps[i];
      if (!attached[i]) {
        CHECK_EQ(p.starts.load() + p.ends.load() + static_cast<int>(p.ran.load() + p.dropped.load()), 0);
        continue;
      }
      ++total_att;
      total_posts += p.accepted;
      total_timers += p.timers;
      by_reason[std::min(5, p.reason.load())]++;
      CHECK_EQ(p.ends.load(), 1);
      CHECK(p.starts.load() <= 1);
      CHECK_EQ(p.after_end.load(), 0);
      CHECK_EQ(p.nested.load(), 0);
      CHECK_EQ(p.before_start.load(), 0);
      CHECK_EQ(p.bad_timer.load(), 0L);
      CHECK_EQ(p.bad_order.load(), 0L);
      if (p.not_stopped.load())
        std::printf("chaos round %d: not_stopped code %ld (index %zu, reason %d, threads %u)\n", round,
                    p.not_stopped.load(), i, p.reason.load(), threads);
      CHECK_EQ(p.not_stopped.load(), 0L);
      CHECK_EQ(p.ran.load() + p.dropped.load(), p.accepted.load());
      CHECK(p.reason.load() >= 1 && p.reason.load() <= 4);
      // After the end, and until release(), `att` answers.
    }
    CHECK(wait_for([&] { return conn::live_attachments() == base; }));
    if (conn::live_attachments() != base)
      std::printf("chaos round %d: %ld attachments left\n", round, conn::live_attachments() - base);
    srv.reset();
    engine->stop();
  }
  std::printf(
      "chaos: seed %u, %d rounds, %ld attachments, %ld tasks, %ld timer calls; reasons detached=%ld closed=%ld "
      "forced=%ld engine=%ld\n",
      seed, rounds, total_att, total_posts, total_timers, by_reason[1], by_reason[2], by_reason[3], by_reason[4]);
}

// ---- 6. The boundary: what a faulty plugin passes.
void case_boundary() {
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, handler);
  const uint32_t id = open_adopted(*srv.server);
  auto listener = conn::make_listener(srv.server->core(), id);
  void* l = listener->ref.listener;
  P ctx;
  wh_connector_plugin t{};
  t.size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
  t.major = 1;
  t.on_start = P::on_start;
  t.on_end = P::on_end;
  struct Big {
    wh_attach a;
    uint64_t more[2];
  } big{};
  auto fresh = [&] {
    big = {};
    big.a.size = WH_ATTACH_SIZE_1_0;
    big.a.plugin = &t;
    big.a.ctx = &ctx;
    big.a.name = {"x", 1};
  };
  wh_att* const mark = reinterpret_cast<wh_att*>(uintptr_t{0x5555});
  wh_att* out = mark;
  auto att = [&] { return host->attach(l, &big.a, &out); };
  fresh();
  CHECK_EQ(host->attach(nullptr, &big.a, &out), WH_E_INVALID);
  CHECK_EQ(host->attach(l, nullptr, &out), WH_E_INVALID);
  CHECK_EQ(host->attach(l, &big.a, nullptr), WH_E_INVALID);
  for (uint32_t s : {0u, 8u, 32u, 39u, 41u, 44u}) {
    fresh();
    big.a.size = s;
    CHECK_EQ(att(), WH_E_INVALID);
  }
  fresh();
  big.a.size = 56;  // a later version's length, all zero beyond: taken
  CHECK_EQ(att(), WH_OK);
  CHECK(out != mark);
  host->release(out);
  CHECK(wait_for([&] { return ctx.end_returned.load(); }));
  out = mark;
  fresh();
  big.a.size = 56;
  big.more[1] = 1;
  CHECK_EQ(att(), WH_E_UNSUPPORTED);
  fresh();
  big.a.zero = 1;
  CHECK_EQ(att(), WH_E_UNSUPPORTED);
  fresh();
  big.a.min_host_minor = 1;
  CHECK_EQ(att(), WH_E_VERSION);
  fresh();
  big.a.plugin = nullptr;
  CHECK_EQ(att(), WH_E_INVALID);
  for (auto name : {wh_span{nullptr, 3}, wh_span{"", 0}, wh_span{"A", 1}, wh_span{"a b", 3}, wh_span{"a\0b", 3},
                    wh_span{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 65}}) {
    fresh();
    big.a.name = name;
    CHECK_EQ(att(), WH_E_INVALID);
  }
  fresh();
  t.major = 2;
  CHECK_EQ(att(), WH_E_VERSION);
  t.major = 1;
  t.size = 112;  // minor 0 with another length
  CHECK_EQ(att(), WH_E_INVALID);
  t.size = 96;
  CHECK_EQ(att(), WH_E_INVALID);
  t.size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
  t.zero2 = 1;
  CHECK_EQ(att(), WH_E_UNSUPPORTED);
  t.zero2 = 0;
  t.on_end = nullptr;
  CHECK_EQ(att(), WH_E_INVALID);
  t.on_end = P::on_end;
  CHECK(out == mark);
  // null attachments
  wh_info info{};
  CHECK_EQ(host->detach(nullptr), WH_E_INVALID);
  host->release(nullptr);
  CHECK_EQ(host->info(nullptr, &info), WH_E_INVALID);
  CHECK_EQ(host->post(nullptr, nullptr, nullptr), WH_E_INVALID);
  CHECK_EQ(host->timer_set(nullptr, 1, 1), WH_E_INVALID);
  // a live one
  P p;
  CHECK_EQ(p.attach(l), WH_OK);
  CHECK(wait_for([&] { return p.starts.load() == 1; }));
  CHECK_EQ(host->post(p.att, nullptr, nullptr), WH_E_INVALID);
  CHECK_EQ(host->info(p.att, &info), WH_E_THREAD);
  std::promise<void> ran;
  p.post([&](P& q) {
    struct {
      wh_info i;
      uint32_t more[2];
    } wide;
    std::memset(&wide, 0xee, sizeof(wide));
    CHECK_EQ(host->info(q.att, nullptr), WH_E_INVALID);
    wide.i.size = 24;
    CHECK_EQ(host->info(q.att, &wide.i), WH_E_INVALID);
    wide.i.size = 36;
    CHECK_EQ(host->info(q.att, &wide.i), WH_E_INVALID);
    wide.i.size = 40;
    CHECK_EQ(host->info(q.att, &wide.i), WH_OK);
    CHECK_EQ(wide.i.size, 32u);
    CHECK_EQ(wide.more[0], 0xeeeeeeeeu);  // "leaves the rest alone"
    CHECK(wide.i.iov_max >= 64 && wide.i.conn_input_low <= wide.i.conn_input_high && wide.i.conn_output_max > 0);
    std::printf(
        "boundary: info: flags=%u in_high=%u in_low=%u out_max=%u tcp_read_max=%u iov_max=%u write_timeout_ms=%u\n",
        wide.i.listener_flags, wide.i.conn_input_high, wide.i.conn_input_low, wide.i.conn_output_max,
        wide.i.tcp_read_max, wide.i.iov_max, wide.i.write_timeout_ms);
    // timers: extremes
    for (uint64_t d : {uint64_t{0}, uint64_t{1}, UINT64_MAX, UINT64_MAX / 2, host->now_ns() + 1000000}) {
      q.armed[d] = true;
      CHECK_EQ(host->timer_set(q.att, d, d), WH_OK);
    }
    CHECK_EQ(host->timer_cancel(q.att, 424242), WH_OK);
    wh_sock s = 77;
    wh_conn c = 78;
    wh_tcp_connect tc{};
    tc.size = WH_TCP_CONNECT_SIZE_1_0;
    tc.timeout_ms = 1;
    tc.host = {"h", 1};
    tc.port = 1;
    CHECK_EQ(host->tcp_connect(q.att, &tc, &s), WH_E_INVALID);  // the four on_tcp_* are not set
    CHECK_EQ(s, wh_sock{77});
    wh_conn_open co{};
    co.size = WH_CONN_OPEN_SIZE_1_0;
    co.remote.family = WH_IPV4;
    CHECK_EQ(host->conn_open(q.att, &co, &c), WH_E_INVALID);
    CHECK_EQ(host->tcp_close(q.att, 0), WH_E_STALE);
    CHECK_EQ(host->conn_close(q.att, 0, 0), WH_E_STALE);
    CHECK_EQ(host->conn_feed(q.att, 5, nullptr, 0), WH_E_STALE);
    CHECK_EQ(host->conn_pause_output(q.att, 5, 2), WH_E_UNSUPPORTED);
    ran.set_value();
  });
  ran.get_future().wait();
  CHECK(wait_for([&] { return p.timers.load() == 3; }, 2000));  // 0, 1 and now+1ms; the two far ones never
  std::this_thread::sleep_for(Ms(50));
  CHECK_EQ(p.timers.load(), 3L);
  CHECK_EQ(p.bad_timer.load(), 0L);
  host->release(p.att);
  CHECK(wait_for([&] { return p.end_returned.load(); }));
  // crypto
  uint8_t key[32] = {1}, iv[16] = {2}, buf[48] = {3}, orig[48];
  std::memcpy(orig, buf, 48);
  wh_cipher_spec spec{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.encrypt = 1;
  spec.key = key;
  spec.key_size = 32;
  spec.iv = iv;
  spec.iv_size = 16;
  wh_cipher *e = nullptr, *d = nullptr;
  CHECK_EQ(host->cipher_new(&spec, &e), WH_OK);
  spec.encrypt = 0;
  CHECK_EQ(host->cipher_new(&spec, &d), WH_OK);
  spec.encrypt = 2;
  wh_cipher* none = nullptr;
  CHECK_EQ(host->cipher_new(&spec, &none), WH_E_UNSUPPORTED);
  spec.encrypt = 1;
  spec.key_size = 16;
  CHECK_EQ(host->cipher_new(&spec, &none), WH_E_INVALID);
  CHECK(none == nullptr);
  CHECK_EQ(host->cipher_update(e, buf, 15), WH_E_INVALID);
  CHECK_EQ(host->cipher_update(e, buf, 16), WH_OK);
  CHECK_EQ(host->cipher_update(e, buf + 16, 32), WH_OK);
  CHECK(std::memcmp(buf, orig, 48) != 0);
  CHECK_EQ(host->cipher_update(d, buf, 32), WH_OK);
  CHECK_EQ(host->cipher_update(d, buf + 32, 16), WH_OK);
  CHECK(std::memcmp(buf, orig, 48) == 0);
  CHECK_EQ(host->cipher_update(d, nullptr, 0), WH_OK);
  host->cipher_free(e);
  host->cipher_free(d);
  host->cipher_free(nullptr);
  CHECK_EQ(host->random_bytes(nullptr, 0), WH_OK);
  CHECK_EQ(host->random_bytes(nullptr, 1), WH_E_INVALID);
  uint8_t dg[32];
  CHECK_EQ(host->sha256(nullptr, 0, dg), WH_OK);
  CHECK_EQ(dg[0], 0xe3);
  engine->stop();
}

// ---- 8. The engine stops while a batch of tasks is being run: is each task called exactly once?
struct Counted {
  std::atomic<int> run{0}, dropped{0};
  std::function<void()> body;
  static void fn(void* arg, int run) noexcept {
    auto& c = *static_cast<Counted*>(arg);
    if (run == WH_POST_RUN) {
      ++c.run;
      if (c.body) c.body();
    } else {
      ++c.dropped;
    }
  }
};
void case_double_call() {
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, handler);
  const uint32_t id = open_adopted(*srv.server);
  auto listener = conn::make_listener(srv.server->core(), id);
  P p;
  auto busy = std::make_unique<Blocked>(*engine, 0);
  CHECK_EQ(p.attach(listener->ref.listener), WH_OK);  // start() waits behind `busy`
  std::promise<void> in_a, let_a;
  Counted a, b;
  a.body = [&] {
    in_a.set_value();
    let_a.get_future().wait();
  };
  CHECK_EQ(host->post(p.att, Counted::fn, &a), WH_OK);  // serve() is queued behind start()
  CHECK_EQ(host->post(p.att, Counted::fn, &b), WH_OK);
  busy->go();
  in_a.get_future().wait();  // start() -> serve() runs the batch [a, b]; the queued serve() waits
  std::thread stopper([&] { engine->stop(); });
  CHECK(wait_for([&] { return engine->at(0).stopped(); }));
  let_a.set_value();
  stopper.join();
  std::printf("double_call: task a: run=%d dropped=%d; task b: run=%d dropped=%d; on_end=%d reason=%d\n", a.run.load(),
              a.dropped.load(), b.run.load(), b.dropped.load(), p.ends.load(), p.reason.load());
  CHECK_EQ(a.run.load() + a.dropped.load(), 1);
  CHECK_EQ(b.run.load() + b.dropped.load(), 1);
  host->release(p.att);
}

}  // namespace

int main(int argc, char** argv) {
  const std::string which = argc > 1 ? argv[1] : "all";
  const bool all = which == "all";
  const unsigned seed = argc > 2 ? static_cast<unsigned>(std::stoul(argv[2])) : 1;
  const int rounds = argc > 3 ? std::stoi(argv[3]) : all ? 12 : 50;
  if (all || which == "boundary") case_boundary();
  if (all || which == "double_call") case_double_call();
  if (all || which == "done_before_end") case_done_before_end();
  if (all || which == "timer_spin") case_timer_spin();
  if (all || which == "halt_drain") case_halt_drain();
  if (all || which == "fork_lock") case_fork_lock(all ? 2 : seed, all ? 40 : 300);
  if (all || which == "chaos") case_chaos(seed, rounds);
  return finish_tests(("test_connector_stress:" + which).c_str());
}
