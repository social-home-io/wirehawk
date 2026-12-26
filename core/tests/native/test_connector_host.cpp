// The host side of connector plugins (wirehawk/connector.h) against a plugin
// written for the test: the attachment from attach() to on_end(), the tasks of
// post(), timers and the crypto functions. The plugin counts every call it
// gets, so each case ends with: on_start() at most once and first, on_end()
// exactly once and last (or never, where section 8 says so), every posted task
// called exactly once, and no attachment left.
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <functional>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "connector/host.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
namespace conn = wh::connector;

namespace {

using Ms = std::chrono::milliseconds;

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + Ms(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(Ms(2));
  }
  return true;
}

void handler(std::shared_ptr<Exchange> ex) { ex->respond(200, {}, Payload::from_string("ok"), nullptr); }

const wh_connector_host* const host = conn::host();

struct Waiter {
  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  std::atomic<int> calls{0};
  std::function<void()> done() {
    return [this] {
      if (calls.fetch_add(1) == 0) promise.set_value();
    };
  }
  bool ready(int ms = 5000) { return future.wait_for(Ms(ms)) == std::future_status::ready; }
};

// A server with one adopted listener, and what a capsule would point to.
struct Fixture {
  std::shared_ptr<Engine> engine;
  TestServer srv;
  uint32_t id = 0;
  std::unique_ptr<conn::Listener> listener;
  explicit Fixture(unsigned threads = 2, ServerConfig cfg = {}) : engine(Engine::create(threads)), srv(engine, std::move(cfg), handler) {
    id = open();
    listener = conn::make_listener(srv.server->core(), id);
  }
  uint32_t open() {
    AdoptedListenSpec spec;
    uint32_t made = 0;
    CHECK(!srv.server->open_adopted(spec, made));
    return made;
  }
  void* target() { return listener->ref.listener; }
};

// The plugin of one attachment.
struct Plugin {
  wh_att* att = nullptr;
  std::atomic<int> starts{0}, drains{0}, ends{0}, reason{0};
  std::atomic<int> late{0};      // calls after on_end(): always 0
  std::atomic<int> early{0};     // calls before on_start() that are not on_end() or a dropped task: always 0
  std::atomic<int> nested{0};    // a plugin function called while another one runs: always 0
  std::atomic<int> ran{0}, dropped{0};
  std::atomic<uint64_t> drain_deadline{0};
  std::atomic<bool> end_returned{false};
  std::atomic<std::thread::id> start_thread{}, end_thread{};
  std::atomic<wh_att*> started_with{nullptr};
  std::atomic<int> inside{0};
  std::function<void()> in_start, in_drain, in_end;
  std::function<void(uint64_t)> in_timer;
  std::mutex mu;
  std::vector<std::string> events;
  bool with_timer = true, with_drain = true;

  void note(std::string what) {
    std::lock_guard lk(mu);
    events.push_back(std::move(what));
  }
  std::vector<std::string> seen() {
    std::lock_guard lk(mu);
    return events;
  }
  int count(const std::string& prefix) {
    std::lock_guard lk(mu);
    int n = 0;
    for (auto& e : events) n += e.rfind(prefix, 0) == 0;
    return n;
  }
  struct Inside {
    Plugin& p;
    explicit Inside(Plugin& plugin, bool last = false) : p(plugin) {
      if (p.inside.fetch_add(1) != 0) ++p.nested;
      if (p.ends.load() && !last) ++p.late;
    }
    ~Inside() { --p.inside; }
  };

  static void on_start(void* ctx, wh_att* att) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    p.start_thread = std::this_thread::get_id();
    p.started_with = att;
    ++p.starts;
    p.note("start");
    if (p.in_start) p.in_start();
  }
  static void on_drain(void* ctx, uint64_t deadline_ns) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    if (!p.starts) ++p.early;
    p.drain_deadline = deadline_ns;
    ++p.drains;
    p.note("drain");
    if (p.in_drain) p.in_drain();
  }
  static void on_end(void* ctx, int reason) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    {
      Inside in(p);
      p.end_thread = std::this_thread::get_id();
      p.reason = reason;
      p.note("end:" + std::to_string(reason));
      if (p.in_end) p.in_end();
      ++p.ends;
    }
    p.end_returned = true;  // the last use of the plugin's state: the test may free it from here on
  }
  static void on_timer(void* ctx, uint64_t id) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    if (!p.starts) ++p.early;
    p.note("timer:" + std::to_string(id));
    if (p.in_timer) p.in_timer(id);
  }

  wh_connector_plugin table() const {
    wh_connector_plugin t{};
    t.size = WH_CONNECTOR_PLUGIN_SIZE_1_0;
    t.major = WH_CONNECTOR_MAJOR;
    t.minor = WH_CONNECTOR_MINOR;
    t.on_start = on_start;
    t.on_end = on_end;
    if (with_drain) t.on_drain = on_drain;
    if (with_timer) t.on_timer = on_timer;
    return t;
  }
  int attach(void* listener, const char* name = "test") {
    const wh_connector_plugin t = table();
    wh_attach args{};
    args.size = WH_ATTACH_SIZE_1_0;
    args.plugin = &t;
    args.ctx = this;
    args.name = {name, std::strlen(name)};
    return host->attach(listener, &args, &att);
  }

  // A task that runs `fn` on the I/O thread; says how it was called.
  struct Job {
    Plugin* plugin;
    std::function<void()> fn;
    std::promise<int> done;
    int label;
  };
  static void job(void* arg, int run) noexcept {
    std::unique_ptr<Job> j(static_cast<Job*>(arg));
    Plugin& p = *j->plugin;
    Inside in(p);
    if (run == WH_POST_RUN) {
      if (!p.starts) ++p.early;
      ++p.ran;
      if (j->label >= 0) p.note("run:" + std::to_string(j->label));
      if (j->fn) j->fn();
    } else {
      ++p.dropped;
      if (j->label >= 0) p.note("drop:" + std::to_string(j->label));
    }
    j->done.set_value(run);
  }
  // The result of post(), and with WH_OK what the task will be called with.
  int post(std::function<void()> fn, std::future<int>* called = nullptr, int label = -1) {
    auto* j = new Job{this, std::move(fn), {}, label};
    if (called) *called = j->done.get_future();
    const int rc = host->post(att, job, j);
    if (rc != WH_OK) delete j;
    return rc;
  }
  // Runs `fn` on the I/O thread and waits for it. False: it was not run.
  bool on_io(std::function<void()> fn) {
    std::future<int> called;
    if (post(std::move(fn), &called) != WH_OK) return false;
    return called.get() == WH_POST_RUN;
  }
  bool wait_started() {
    return wait_for([&] { return starts.load() == 1; });
  }
  bool wait_ended() {
    return wait_for([&] { return end_returned.load(); }) && ends.load() == 1;
  }
  // What holds for every attachment that ended, whatever ended it.
  void check_whole(int posted) {
    CHECK_EQ(ends.load(), 1);
    CHECK(starts.load() <= 1);
    CHECK_EQ(late.load(), 0);
    CHECK_EQ(early.load(), 0);
    CHECK_EQ(nested.load(), 0);
    CHECK_EQ(ran.load() + dropped.load(), posted);
    const auto all = seen();
    CHECK(!all.empty() && all.back().rfind("end:", 0) == 0);
    if (starts.load()) CHECK(all.front() == "start");
  }
};

uint64_t now_ns() { return host->now_ns(); }

// The attachments that exist when no case runs. An attachment is freed when on_end() has returned,
// which is a moment after a test saw that it was called: each case starts from a count that is settled.
long g_baseline = 0;
long baseline() {
  CHECK(wait_for([] { return conn::live_attachments() == g_baseline; }));
  return g_baseline;
}

// ------------------------------------------------------------------ the table
void test_the_table() {
  Fixture f;
  const wh_connector_ref& ref = f.listener->ref;
  CHECK_EQ(ref.size, WH_CONNECTOR_REF_SIZE_1_0);
  CHECK_EQ(ref.zero, 0u);
  CHECK(ref.host == host && ref.listener != nullptr);
  CHECK_EQ(host->size, WH_CONNECTOR_HOST_SIZE_1_0);
  CHECK_EQ(int{host->major}, WH_CONNECTOR_MAJOR);
  CHECK_EQ(int{host->minor}, WH_CONNECTOR_MINOR);
  CHECK(host->zero == 0 && host->zero2 == 0);
  // Every function is there: a plugin never has to ask.
  const auto* slots = reinterpret_cast<void* const*>(reinterpret_cast<const char*>(host) + 16);
  for (size_t i = 0; i < (WH_CONNECTOR_HOST_SIZE_1_0 - 16) / 8; ++i) CHECK(slots[i] != nullptr);
  const uint64_t a = now_ns();
  std::this_thread::sleep_for(Ms(2));
  const uint64_t b = now_ns();
  CHECK(a != 0 && b >= a + 2'000'000 && b < a + 5'000'000'000ull);
}

// ------------------------------------------------------- attach to on_end()
void test_attach_start_detach() {
  Fixture f;
  const long before = baseline();
  Plugin p;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.att != nullptr);
  CHECK_EQ(conn::live_attachments(), before + 1);
  CHECK(p.wait_started());
  CHECK(p.started_with.load() == p.att);
  CHECK(p.start_thread.load() != std::this_thread::get_id());

  // info(): on the I/O thread only, and the numbers of this server.
  wh_info info{};
  info.size = WH_INFO_SIZE_1_0;
  CHECK_EQ(host->info(p.att, &info), WH_E_THREAD);
  CHECK_EQ(info.iov_max, 0u);
  int rc = -1;
  std::thread::id task_thread;
  CHECK(p.on_io([&] {
    rc = host->info(p.att, &info);
    task_thread = std::this_thread::get_id();
  }));
  CHECK_EQ(rc, WH_OK);
  CHECK(task_thread == p.start_thread.load());
  CHECK_EQ(info.size, WH_INFO_SIZE_1_0);
  CHECK_EQ(info.listener_flags, 0u);
  CHECK_EQ(info.conn_input_high, 256u * 1024);
  CHECK_EQ(info.conn_input_low, 64u * 1024);
  CHECK_EQ(info.conn_output_max, 64u * 1024);
  CHECK(info.tcp_read_max >= 16u * 1024);
  CHECK(info.iov_max >= 64u);
  CHECK_EQ(info.write_timeout_ms, 60000u);

  CHECK_EQ(host->detach(p.att), WH_OK);
  CHECK_EQ(host->detach(p.att), WH_E_STOPPED);  // it is ending already
  CHECK(p.wait_ended());
  CHECK_EQ(p.reason.load(), WH_END_DETACHED);
  CHECK(p.end_thread.load() == p.start_thread.load());
  // Ended, and `att` is still the plugin's: every function says so.
  CHECK_EQ(conn::live_attachments(), before + 1);
  CHECK_EQ(host->detach(p.att), WH_E_STOPPED);
  CHECK_EQ(host->info(p.att, &info), WH_E_STOPPED);
  CHECK_EQ(p.post(nullptr), WH_E_STOPPED);
  CHECK_EQ(host->timer_set(p.att, 1, now_ns()), WH_E_STOPPED);
  host->release(p.att);
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
  p.check_whole(1);

  // The listener is as it was: the next attachment starts, and a close ends it.
  Plugin q;
  CHECK_EQ(q.attach(f.target(), "second-one_2"), WH_OK);
  CHECK(q.wait_started());
  host->release(q.att);  // release() on a live attachment detaches it
  CHECK(q.wait_ended());
  CHECK_EQ(q.reason.load(), WH_END_DETACHED);
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
  q.check_whole(0);
}

void test_info_of_a_tls_listener() {
  ServerConfig cfg;
  cfg.timeouts.write = 0;  // no limit
  Fixture f(1, cfg);
  TempCert cert;
  AdoptedListenSpec spec;
  spec.tls = server_tls(cert);
  uint32_t id = 0;
  CHECK(!f.srv.server->open_adopted(spec, id));
  auto listener = conn::make_listener(f.srv.server->core(), id);
  Plugin p;
  CHECK_EQ(p.attach(listener->ref.listener), WH_OK);
  union {
    wh_info info;
    unsigned char bytes[sizeof(wh_info) + 16];
  } u;
  std::memset(&u, 0xee, sizeof(u));
  u.info.size = sizeof(u.bytes);  // a plugin of a later version: the host writes what it has
  int rc = -1;
  CHECK(p.on_io([&] { rc = host->info(p.att, &u.info); }));
  CHECK_EQ(rc, WH_OK);
  CHECK_EQ(u.info.size, WH_INFO_SIZE_1_0);
  CHECK_EQ(u.info.listener_flags, WH_LISTENER_TLS);
  CHECK_EQ(u.info.write_timeout_ms, 0u);
  CHECK(u.bytes[WH_INFO_SIZE_1_0] == 0xee && u.bytes[sizeof(u.bytes) - 1] == 0xee);
  u.info.size = WH_INFO_SIZE_1_0 - 8;
  CHECK(p.on_io([&] { rc = host->info(p.att, &u.info); }));
  CHECK_EQ(rc, WH_E_INVALID);
  CHECK(p.on_io([&] { rc = host->info(p.att, nullptr); }));
  CHECK_EQ(rc, WH_E_INVALID);
  host->release(p.att);
  CHECK(p.wait_ended());
}

void test_attach_is_refused() {
  const long before = baseline();
  Fixture f;
  Plugin p;
  wh_connector_plugin t = p.table();
  wh_attach args{};
  args.size = WH_ATTACH_SIZE_1_0;
  args.plugin = &t;
  args.ctx = &p;
  args.name = {"ok", 2};
  wh_att* const untouched = reinterpret_cast<wh_att*>(uintptr_t{0x10});
  wh_att* att = untouched;
  auto refused = [&](int why) {
    CHECK_EQ(host->attach(f.target(), &args, &att), why);
    CHECK(att == untouched);
  };
  CHECK_EQ(host->attach(nullptr, &args, &att), WH_E_INVALID);
  CHECK_EQ(host->attach(f.target(), &args, nullptr), WH_E_INVALID);
  CHECK_EQ(host->attach(f.target(), nullptr, &att), WH_E_INVALID);
  // The name: 1 to 64 of [a-z0-9_-].
  for (const char* bad : {"", "Upper", "sp ace", "dot.", "\xc3\xa4"}) {
    args.name = {bad, std::strlen(bad)};
    refused(WH_E_INVALID);
  }
  const std::string longest(64, 'a'), too_long(65, 'a');
  args.name = {too_long.data(), too_long.size()};
  refused(WH_E_INVALID);
  args.name = {nullptr, 3};
  refused(WH_E_INVALID);
  args.name = {"ok", 2};
  // The table.
  t.on_start = nullptr;
  refused(WH_E_INVALID);
  t = p.table();
  t.major = 2;
  refused(WH_E_VERSION);
  t = p.table();
  t.zero = 1;
  refused(WH_E_UNSUPPORTED);
  t = p.table();
  args.plugin = nullptr;
  refused(WH_E_INVALID);
  args.plugin = &t;
  args.min_host_minor = WH_CONNECTOR_MINOR + 1;
  refused(WH_E_VERSION);
  args.min_host_minor = 0;
  args.zero = 1;
  refused(WH_E_UNSUPPORTED);
  args.zero = 0;
  // What is not this server's listener: an id that never was, and a closed one.
  auto never = conn::make_listener(f.srv.server->core(), 4242);
  CHECK_EQ(host->attach(never->ref.listener, &args, &att), WH_E_LISTENER_CLOSED);
  const uint32_t closing = f.open();
  auto closed = conn::make_listener(f.srv.server->core(), closing);
  Waiter done;
  CHECK(f.srv.server->close_adopted(closing, 1.0, done.done()));
  CHECK(done.ready());
  CHECK_EQ(host->attach(closed->ref.listener, &args, &att), WH_E_LISTENER_CLOSED);
  CHECK(att == untouched);
  // The longest name is one, and after all of that the listener still takes an attachment.
  args.name = {longest.data(), longest.size()};
  CHECK_EQ(host->attach(f.target(), &args, &att), WH_OK);
  CHECK(att != untouched && att != nullptr);
  CHECK(p.wait_started());
  // The host copied the table: the plugin's own is not read again.
  std::memset(&t, 0, sizeof(t));
  host->release(att);
  CHECK(p.wait_ended());
  // A stopped server, one that is gone, a stopped engine.
  f.srv.stop(0.5);
  att = untouched;
  args.name = {"ok", 2};
  t = p.table();
  refused(WH_E_LISTENER_CLOSED);
  {
    // A server that was destroyed without a stop, while something else still holds what it was made of.
    Fixture g;
    const auto core = g.srv.server->core();
    g.srv.server.reset();
    CHECK_EQ(host->attach(g.target(), &args, &att), WH_E_LISTENER_CLOSED);
    CHECK(att == untouched);
  }
  f.srv.server.reset();
  refused(WH_E_LISTENER_CLOSED);
  {
    Fixture g;
    g.engine->stop();
    CHECK_EQ(host->attach(g.target(), &args, &att), WH_E_STOPPED);
    CHECK(att == untouched);
  }
  CHECK_EQ(p.starts.load(), 1);
  CHECK_EQ(p.ends.load(), 1);
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

// ---------------------------------------------------------------------- post
void test_post_runs_in_order() {
  Fixture f(1);
  Plugin p;
  // The loop is busy while the attachment is made: tasks posted before on_start() wait for it.
  std::promise<void> release;
  f.engine->at(0).submit([&, wait = release.get_future().share()] { wait.wait(); });
  CHECK_EQ(p.attach(f.target()), WH_OK);
  int posted = 0;
  for (int i = 0; i < 5; ++i, ++posted) CHECK_EQ(p.post(nullptr, nullptr, i), WH_OK);
  CHECK_EQ(p.starts.load(), 0);
  release.set_value();
  CHECK(wait_for([&] { return p.ran.load() == 5; }));
  {
    const auto all = p.seen();
    const std::vector<std::string> expect = {"start", "run:0", "run:1", "run:2", "run:3", "run:4"};
    CHECK(all == expect);
  }
  // From several threads at once: each thread's own order is kept. From a task: after those that wait.
  constexpr int kThreads = 4, kEach = 200;
  std::vector<std::thread> threads;
  for (int t = 0; t < kThreads; ++t)
    threads.emplace_back([&, t] {
      for (int i = 0; i < kEach; ++i) CHECK_EQ(p.post(nullptr, nullptr, 1000 * (t + 1) + i), WH_OK);
    });
  for (auto& t : threads) t.join();
  posted += kThreads * kEach;
  std::future<int> inner;
  CHECK(p.on_io([&] { CHECK_EQ(p.post(nullptr, &inner, 9), WH_OK); }));
  ++posted;
  CHECK_EQ(inner.get(), WH_POST_RUN);
  ++posted;
  {
    const auto all = p.seen();
    int last[kThreads] = {-1, -1, -1, -1}, found = 0;
    for (auto& e : all) {
      if (e.rfind("run:", 0) != 0) continue;
      const int label = std::stoi(e.substr(4));
      if (label < 1000) continue;
      const int t = label / 1000 - 1, i = label % 1000;
      CHECK(i == last[t] + 1);
      last[t] = i;
      ++found;
    }
    CHECK_EQ(found, kThreads * kEach);
  }
  int rc = -1;
  CHECK(p.on_io([&] { rc = host->post(p.att, nullptr, nullptr); }));
  ++posted;
  CHECK_EQ(rc, WH_E_INVALID);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(posted);
  CHECK_EQ(p.dropped.load(), 0);
}

void test_tasks_are_dropped_at_the_end() {
  Fixture f(1);
  Plugin p;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // A task detaches: those behind it are dropped, in order, on the same thread, before on_end().
  std::vector<std::future<int>> called(4);
  std::atomic<int> after_detach{-1}, in_dropped{-1};
  std::promise<void> go;
  f.engine->at(0).submit([wait = go.get_future().share()] { wait.wait(); });
  CHECK_EQ(p.post([&] {
    CHECK_EQ(host->detach(p.att), WH_OK);
    after_detach = p.post(nullptr);  // from the moment detach() returned
    CHECK_EQ(p.ends.load(), 0);      // on_end() is never called from inside a host function
  }, &called[0], 0), WH_OK);
  for (int i = 1; i < 4; ++i) CHECK_EQ(p.post(nullptr, &called[i], i), WH_OK);
  p.in_end = [&] { in_dropped = p.post(nullptr); };
  go.set_value();
  CHECK(p.wait_ended());
  CHECK_EQ(called[0].get(), WH_POST_RUN);
  for (int i = 1; i < 4; ++i) CHECK_EQ(called[i].get(), WH_POST_DROPPED);
  CHECK_EQ(after_detach.load(), WH_E_STOPPED);
  CHECK_EQ(in_dropped.load(), WH_E_STOPPED);
  const std::vector<std::string> expect = {"start", "run:0", "drop:1", "drop:2", "drop:3", "end:1"};
  CHECK(p.seen() == expect);
  host->release(p.att);
  p.check_whole(4);
}

// -------------------------------------------------------------------- timers
void test_timers() {
  Fixture f(1);
  Plugin p;
  std::mutex mu;
  std::vector<std::pair<uint64_t, uint64_t>> fired;  // id, when
  p.in_timer = [&](uint64_t id) {
    std::lock_guard lk(mu);
    fired.emplace_back(id, now_ns());
  };
  auto count = [&] {
    std::lock_guard lk(mu);
    return fired.size();
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK_EQ(host->timer_set(p.att, 1, now_ns()), WH_E_THREAD);
  CHECK_EQ(host->timer_cancel(p.att, 1), WH_E_THREAD);

  // In order of their deadlines, each once and not before its time; the past is "at once", from the loop.
  uint64_t base = 0;
  CHECK(p.on_io([&] {
    base = now_ns();
    CHECK_EQ(host->timer_set(p.att, 30, base + 30'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 10, base + 10'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 20, base + 20'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 1, 1), WH_OK);  // long ago
    CHECK_EQ(count(), size_t{0});                   // never from inside timer_set()
  }));
  CHECK(wait_for([&] { return count() == 4; }));
  std::this_thread::sleep_for(Ms(30));
  {
    std::lock_guard lk(mu);
    CHECK_EQ(fired.size(), size_t{4});
    const uint64_t order[] = {1, 10, 20, 30};
    for (size_t i = 0; i < 4 && i < fired.size(); ++i) {
      CHECK_EQ(fired[i].first, order[i]);
      if (order[i] > 1) CHECK(fired[i].second >= base + order[i] * 1'000'000);
    }
    fired.clear();
  }
  // Cancelled, set again (one per id), and far beyond what any clock holds.
  CHECK(p.on_io([&] {
    const uint64_t now = now_ns();
    CHECK_EQ(host->timer_set(p.att, 1, now + 20'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 2, now + 20'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 3, now + 3'600'000'000'000ull), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 3, now + 40'000'000), WH_OK);  // sooner
    CHECK_EQ(host->timer_set(p.att, 4, now + 5'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 4, now + 60'000'000), WH_OK);  // later
    CHECK_EQ(host->timer_set(p.att, 5, UINT64_MAX), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 6, UINT64_MAX - 1), WH_OK);
    CHECK_EQ(host->timer_cancel(p.att, 1), WH_OK);
    CHECK_EQ(host->timer_cancel(p.att, 1), WH_OK);   // none is set
    CHECK_EQ(host->timer_cancel(p.att, 77), WH_OK);  // nor ever was
    CHECK_EQ(host->timer_cancel(p.att, 6), WH_OK);
  }));
  CHECK(wait_for([&] { return count() == 3; }));
  std::this_thread::sleep_for(Ms(30));
  {
    std::lock_guard lk(mu);
    CHECK_EQ(fired.size(), size_t{3});
    const uint64_t order[] = {2, 3, 4};
    for (size_t i = 0; i < 3 && i < fired.size(); ++i) CHECK_EQ(fired[i].first, order[i]);
    fired.clear();
  }
  // From inside on_timer(): one that is due as well is cancelled and does not come; the timer sets
  // itself again; another id is set for the past and comes from the loop, not from inside the call.
  std::atomic<int> rounds{0};
  p.in_timer = [&](uint64_t id) {
    {
      std::lock_guard lk(mu);
      fired.emplace_back(id, now_ns());
    }
    if (id == 100) {
      CHECK_EQ(host->timer_cancel(p.att, 101), WH_OK);
      const size_t seen = count();
      CHECK_EQ(host->timer_set(p.att, 102, 1), WH_OK);
      CHECK_EQ(count(), seen);
      if (++rounds < 3) CHECK_EQ(host->timer_set(p.att, 100, now_ns() + 2'000'000), WH_OK);
    }
  };
  CHECK(p.on_io([&] {
    const uint64_t now = now_ns();
    CHECK_EQ(host->timer_set(p.att, 100, now + 5'000'000), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 101, now + 5'000'000), WH_OK);
    std::this_thread::sleep_for(Ms(10));  // both are due when the loop gets to them
  }));
  CHECK(wait_for([&] { return count() == 6; }));
  std::this_thread::sleep_for(Ms(30));
  {
    std::lock_guard lk(mu);
    CHECK_EQ(fired.size(), size_t{6});
    for (auto& [id, when] : fired) CHECK(id == 100 || id == 102);
    fired.clear();
  }
  // The attachment ends: what is set never comes (5 is still set, 200 is due at once).
  CHECK(p.on_io([&] {
    CHECK_EQ(host->timer_set(p.att, 200, 1), WH_OK);
    CHECK_EQ(host->detach(p.att), WH_OK);
    CHECK_EQ(host->timer_set(p.att, 201, 1), WH_E_STOPPED);
    CHECK_EQ(host->timer_cancel(p.att, 200), WH_E_STOPPED);
  }));
  CHECK(p.wait_ended());
  std::this_thread::sleep_for(Ms(30));
  CHECK_EQ(count(), size_t{0});
  host->release(p.att);
  p.check_whole(4);

  // A plugin without on_timer cannot set one.
  Plugin q;
  q.with_timer = false;
  CHECK_EQ(q.attach(f.target()), WH_OK);
  int rc = -1;
  CHECK(q.on_io([&] { rc = host->timer_set(q.att, 1, 1); }));
  CHECK_EQ(rc, WH_E_INVALID);
  CHECK(q.on_io([&] { rc = host->timer_cancel(q.att, 1); }));
  CHECK_EQ(rc, WH_OK);
  host->release(q.att);
  CHECK(q.wait_ended());
}

// ----------------------------------------------- the other entries' functions
// No socket and no connection exists in this build, so every handle is stale; the order of section 4
// holds all the same: stopped, thread, arguments, stale.
void test_handles_and_threads() {
  Fixture f(1);
  Plugin p;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  wh_iovec iov{"x", 1};
  const uint8_t byte = 0;
  wh_sock sock = 99;
  wh_conn made = 98;
  wh_tcp_connect connect{};
  connect.size = WH_TCP_CONNECT_SIZE_1_0;
  connect.timeout_ms = 1000;
  connect.host = {"localhost", 9};
  wh_conn_open open{};
  open.size = WH_CONN_OPEN_SIZE_1_0;
  open.remote.family = WH_IPV4;
  open.remote.bytes[0] = 203;
  auto all = [&](int expect) {
    CHECK_EQ(host->tcp_connect(p.att, &connect, &sock), expect == WH_E_STALE ? WH_E_INVALID : expect);
    CHECK_EQ(host->tcp_writev(p.att, 7, &iov, 1), expect);
    CHECK_EQ(host->tcp_pause_read(p.att, 7, 1), expect);
    CHECK_EQ(host->tcp_close(p.att, 7), expect);
    CHECK_EQ(host->conn_open(p.att, &open, &made), expect == WH_E_STALE ? WH_E_INVALID : expect);
    CHECK_EQ(host->conn_feed(p.att, 7, &byte, 1), expect);
    CHECK_EQ(host->conn_pause_output(p.att, 7, 0), expect);
    CHECK_EQ(host->conn_close(p.att, 7), expect);
    CHECK(sock == 99 && made == 98);
  };
  all(WH_E_THREAD);
  // On the I/O thread: this plugin has neither group of functions, and no number is a handle.
  CHECK(p.on_io([&] {
    all(WH_E_STALE);
    for (wh_sock n : {wh_sock{0}, wh_sock{1}, ~wh_sock{0}}) {
      CHECK_EQ(host->tcp_close(p.att, n), WH_E_STALE);
      CHECK_EQ(host->conn_close(p.att, n), WH_E_STALE);
    }
    // Arguments come before the handle.
    CHECK_EQ(host->tcp_writev(p.att, 7, &iov, 0), WH_E_INVALID);
    CHECK_EQ(host->tcp_writev(p.att, 7, &iov, 65), WH_E_INVALID);
    CHECK_EQ(host->tcp_writev(p.att, 7, nullptr, 1), WH_E_INVALID);
    CHECK_EQ(host->tcp_pause_read(p.att, 7, 2), WH_E_UNSUPPORTED);  // a choice of 0 or 1
    CHECK_EQ(host->conn_pause_output(p.att, 7, -1), WH_E_UNSUPPORTED);
    CHECK_EQ(host->conn_feed(p.att, 7, nullptr, 1), WH_E_INVALID);
    connect.zero[2] = 1;
    CHECK_EQ(host->tcp_connect(p.att, &connect, &sock), WH_E_UNSUPPORTED);
    connect.zero[2] = 0;
    connect.timeout_ms = 0;
    CHECK_EQ(host->tcp_connect(p.att, &connect, &sock), WH_E_INVALID);
    connect.timeout_ms = 1000;
    open.flags = 1;
    CHECK_EQ(host->conn_open(p.att, &open, &made), WH_E_UNSUPPORTED);
    open.flags = 0;
    open.remote.family = 5;
    CHECK_EQ(host->conn_open(p.att, &open, &made), WH_E_INVALID);
    open.remote.family = WH_IPV4;
    // Stopped comes before everything, from the moment detach() returned.
    CHECK_EQ(host->detach(p.att), WH_OK);
    all(WH_E_STOPPED);
    CHECK_EQ(host->tcp_pause_read(p.att, 7, 2), WH_E_STOPPED);
  }));
  CHECK(p.wait_ended());
  all(WH_E_STOPPED);  // on another thread as well: stopped before thread
  host->release(p.att);
}

// -------------------------------------------------- what ends an attachment
// The plugin ends its attachment from inside each of its functions.
void test_ended_from_inside_each_function() {
  for (const char* where : {"start", "drain", "timer", "task", "end", "dropped"}) {
    for (bool by_release : {false, true}) {
      Fixture f(1);
      const long before = baseline();
      Plugin p;
      std::atomic<int> results{0}, checked{0};
      const std::string at = where;
      auto end_it = [&] {
        const bool over = p.ends.load() || at == "end" || at == "dropped";
        if (by_release) {
          host->release(p.att);
        } else {
          CHECK_EQ(host->detach(p.att), over ? WH_E_STOPPED : WH_OK);
          // Every handle has ended, and nothing was called for the end yet.
          CHECK_EQ(host->timer_set(p.att, 5, 1), WH_E_STOPPED);
          CHECK_EQ(host->detach(p.att), WH_E_STOPPED);
          wh_info info{};
          info.size = WH_INFO_SIZE_1_0;
          CHECK_EQ(host->info(p.att, &info), WH_E_STOPPED);
        }
        if (!over) CHECK_EQ(p.count("end:"), 0);
        ++checked;
      };
      if (at == "start") p.in_start = end_it;
      if (at == "drain") p.in_drain = end_it;
      if (at == "timer") p.in_timer = [&](uint64_t) { end_it(); };
      if (at == "end") p.in_end = end_it;
      CHECK_EQ(p.attach(f.target()), WH_OK);
      int posted = 0;
      std::future<int> dropped;
      if (at == "timer") {
        CHECK(p.on_io([&] {
          CHECK_EQ(host->timer_set(p.att, 1, 1), WH_OK);
          CHECK_EQ(host->timer_set(p.att, 2, 1), WH_OK);  // due as well: it never comes
        }));
        ++posted;
      } else if (at == "task") {
        CHECK(p.on_io(end_it));
        ++posted;
      } else if (at == "drain") {
        Waiter closed;
        CHECK(f.srv.server->close_adopted(f.id, 5.0, closed.done()));
        CHECK(closed.ready());
      } else if (at == "end" || at == "dropped") {
        CHECK(p.wait_started());
        std::promise<void> go;
        f.engine->at(0).submit([wait = go.get_future().share()] { wait.wait(); });
        if (at == "dropped") {
          // The task is dropped, and in it the plugin lets go of the attachment.
          auto* j = new Plugin::Job{&p, nullptr, {}, 0};
          dropped = j->done.get_future();
          CHECK_EQ(host->post(p.att, [](void* arg, int run) noexcept {
            std::unique_ptr<Plugin::Job> job(static_cast<Plugin::Job*>(arg));
            Plugin& plugin = *job->plugin;
            Plugin::Inside in(plugin);
            ++(run ? plugin.ran : plugin.dropped);
            plugin.note(run ? "run:0" : "drop:0");
            if (!run) host->release(plugin.att);
            job->done.set_value(run);
          }, j), WH_OK);
          ++posted;
        }
        CHECK_EQ(host->detach(p.att), WH_OK);
        go.set_value();
      }
      CHECK(p.wait_ended());
      if (at == "dropped") {
        CHECK_EQ(dropped.get(), WH_POST_DROPPED);
      } else {
        CHECK_EQ(checked.load(), 1);
      }
      // release() in on_end() or in a dropped task: `att` is valid until on_end() has returned.
      const bool released = by_release || at == "dropped";
      if (!released) host->release(p.att);
      CHECK(wait_for([&] { return conn::live_attachments() == before; }));
      CHECK_EQ(p.reason.load(), at == "drain" && by_release ? WH_END_DETACHED : at == "drain" ? WH_END_DETACHED : WH_END_DETACHED);
      CHECK_EQ(p.count("timer:"), at == "timer" ? 1 : 0);
      p.check_whole(posted);
      (void)results;
      std::this_thread::sleep_for(Ms(5));
      CHECK_EQ(p.late.load(), 0);
    }
  }
}

void test_listener_close_and_server_stop() {
  // The listener closes: on_drain() with the deadline, then on_end(); the close is done when on_end()
  // has returned and not before.
  for (bool stop_server : {false, true}) {
    Fixture f;
    const long before = baseline();
    Plugin p, q, plain;
    plain.with_drain = false;  // on_drain is optional
    std::atomic<bool> closed_in_end{false}, closed_at_all{false};
    Waiter closed;
    p.in_end = [&] {
      std::this_thread::sleep_for(Ms(100));
      closed_in_end = closed_at_all.load();
    };
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK_EQ(q.attach(f.target()), WH_OK);
    CHECK_EQ(plain.attach(f.target()), WH_OK);
    CHECK(p.wait_started() && q.wait_started() && plain.wait_started());
    const uint64_t asked = now_ns();
    auto done = [&, fn = closed.done()] {
      closed_at_all = true;
      fn();
    };
    if (stop_server)
      f.srv.server->stop(5.0, done);
    else
      CHECK(f.srv.server->close_adopted(f.id, 5.0, done));
    CHECK(closed.ready());
    CHECK_EQ(p.ends.load(), 1);  // already: the close waited for it
    CHECK_EQ(q.ends.load(), 1);
    CHECK_EQ(plain.ends.load(), 1);
    CHECK(!closed_in_end.load());
    for (Plugin* x : {&p, &q}) {
      CHECK_EQ(x->drains.load(), 1);
      CHECK_EQ(x->reason.load(), WH_END_LISTENER_CLOSED);
      CHECK(x->drain_deadline.load() >= asked + 4'900'000'000ull && x->drain_deadline.load() <= now_ns() + 5'000'000'000ull);
      const std::vector<std::string> expect = {"start", "drain", "end:2"};
      CHECK(x->seen() == expect);
      CHECK_EQ(host->detach(x->att), WH_E_STOPPED);
      host->release(x->att);
      x->check_whole(0);
    }
    CHECK_EQ(plain.drains.load(), 0);
    CHECK_EQ(plain.reason.load(), WH_END_LISTENER_CLOSED);
    host->release(plain.att);
    CHECK(wait_for([&] { return conn::live_attachments() == before; }));
    // Nobody attaches to what is closed.
    Plugin late;
    CHECK_EQ(late.attach(f.target()), WH_E_LISTENER_CLOSED);
    CHECK_EQ(late.starts.load() + late.ends.load(), 0);
  }
  // A plugin that detaches while the listener drains: the first reason holds, and the close is done.
  {
    Fixture f(1);
    Plugin p;
    p.in_drain = [&] { CHECK_EQ(host->detach(p.att), WH_OK); };
    CHECK_EQ(p.attach(f.target()), WH_OK);
    Waiter closed;
    CHECK(f.srv.server->close_adopted(f.id, 5.0, closed.done()));
    CHECK(closed.ready());
    CHECK_EQ(p.reason.load(), WH_END_DETACHED);
    host->release(p.att);
    p.check_whole(0);
  }
  // The close comes before the attachment has started: on_start() first, as always.
  {
    Fixture f(1);
    Plugin p;
    std::promise<void> go;
    f.engine->at(0).submit([wait = go.get_future().share()] { wait.wait(); });
    CHECK_EQ(p.attach(f.target()), WH_OK);
    Waiter closed;
    CHECK(f.srv.server->close_adopted(f.id, 5.0, closed.done()));
    CHECK(!closed.ready(50));
    go.set_value();
    CHECK(closed.ready());
    const std::vector<std::string> expect = {"start", "drain", "end:2"};
    CHECK(p.seen() == expect);
    host->release(p.att);
  }
  // The deadline moves earlier before the loop came to the drain (a stop of the server with less
  // patience follows the listener's close): on_drain() is called once, with the deadline that holds.
  {
    Fixture f(1);
    Plugin p;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    std::promise<void> go;
    std::atomic<bool> held{false};
    f.engine->at(0).submit([&, wait = go.get_future().share()] {
      held = true;
      wait.wait();
    });
    CHECK(wait_for([&] { return held.load(); }));
    Waiter closed, stopped;
    CHECK(f.srv.server->close_adopted(f.id, 60.0, closed.done()));
    f.srv.server->stop(5.0, stopped.done());
    const uint64_t asked = now_ns();
    go.set_value();
    CHECK(closed.ready() && stopped.ready());
    CHECK_EQ(p.drains.load(), 1);
    CHECK(p.drain_deadline.load() <= asked + 5'000'000'000ull && p.drain_deadline.load() >= asked + 3'000'000'000ull);
    CHECK_EQ(p.reason.load(), WH_END_LISTENER_CLOSED);
    host->release(p.att);
    p.check_whole(0);
  }
  // The server is destroyed without a stop: there is no drain, and the end is forced.
  {
    Fixture f;
    Plugin p;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    f.srv.server.reset();
    CHECK(p.wait_ended());
    CHECK_EQ(p.reason.load(), WH_END_FORCED);
    CHECK_EQ(p.drains.load(), 0);
    CHECK(p.end_thread.load() == p.start_thread.load());
    host->release(p.att);
    p.check_whole(0);
  }
}

void test_engine_stop() {
  const long before = baseline();
  // The engine stops: on_end() on the thread that stops it, after the dropped tasks, and nothing waits.
  for (unsigned threads : {1u, 2u, 3u}) {
    Fixture f(threads);
    Plugin p, idle;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK_EQ(idle.attach(f.target()), WH_OK);
    CHECK(p.wait_started() && idle.wait_started());
    std::atomic<int> in_end{-1};
    p.in_end = [&] { in_end = host->detach(p.att); };
    f.engine->stop();
    CHECK_EQ(p.ends.load(), 1);  // before stop() returned
    CHECK_EQ(idle.ends.load(), 1);
    // With several threads the engine stops them one after the other, and the server hears of it with
    // the first: a thread that still runs may be the one that calls on_end(). The reason is the same.
    if (threads == 1) CHECK(p.end_thread.load() == std::this_thread::get_id());
    CHECK_EQ(p.reason.load(), WH_END_ENGINE_STOPPED);
    CHECK_EQ(idle.reason.load(), WH_END_ENGINE_STOPPED);
    CHECK_EQ(in_end.load(), WH_E_STOPPED);
    CHECK_EQ(p.post(nullptr), WH_E_STOPPED);
    CHECK_EQ(host->detach(p.att), WH_E_STOPPED);
    host->release(p.att);
    host->release(idle.att);
    p.check_whole(0);
    idle.check_whole(0);
    CHECK_EQ(p.attach(f.target()), WH_E_STOPPED);
  }
  // Before it started, with tasks that wait and a detach() that was asked for: no on_start(), the
  // tasks are dropped, and the reason is the engine's.
  {
    Fixture f(1);
    Plugin p;
    std::promise<void> go;
    std::atomic<bool> held{false};
    f.engine->at(0).submit([&, wait = go.get_future().share()] {
      held = true;
      wait.wait();
    });
    CHECK(wait_for([&] { return held.load(); }));
    CHECK_EQ(p.attach(f.target()), WH_OK);
    std::future<int> first, second;
    CHECK_EQ(p.post(nullptr, &first, 1), WH_OK);
    CHECK_EQ(p.post(nullptr, &second, 2), WH_OK);
    CHECK_EQ(host->detach(p.att), WH_OK);
    std::thread stopper([&] { f.engine->stop(); });
    CHECK(wait_for([&] { return f.engine->at(0).stopped(); }));
    CHECK_EQ(p.post(nullptr), WH_E_STOPPED);  // the engine is stopped
    go.set_value();
    stopper.join();
    CHECK_EQ(first.get(), WH_POST_DROPPED);
    CHECK_EQ(second.get(), WH_POST_DROPPED);
    const std::vector<std::string> expect = {"drop:1", "drop:2", "end:4"};
    CHECK(p.seen() == expect);
    host->release(p.att);
    p.check_whole(2);
  }
  // The engine stops while the loop is inside a batch of tasks it had taken: the loop calls nothing
  // more of the plugin. The other tasks of the batch are dropped, not run, and a detach() made
  // before the stop does not give the reason: the engine's does, on the stopping thread.
  for (const bool detaches : {false, true}) {
    Fixture f(1);
    Plugin p;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    std::promise<void> hold, go;
    std::atomic<bool> held{false}, inside{false};
    f.engine->at(0).submit([&, wait = hold.get_future().share()] {
      held = true;
      wait.wait();
    });
    CHECK(wait_for([&] { return held.load(); }));
    std::future<int> first, second, third;
    CHECK_EQ(p.post(
                 [&, wait = go.get_future().share()] {
                   if (detaches) CHECK_EQ(host->detach(p.att), WH_OK);
                   inside = true;
                   wait.wait();
                   CHECK_EQ(host->post(p.att, nullptr, nullptr), WH_E_STOPPED);  // the engine is stopped
                 },
                 &first, 1),
             WH_OK);
    CHECK_EQ(p.post(nullptr, &second, 2), WH_OK);
    CHECK_EQ(p.post(nullptr, &third, 3), WH_OK);
    hold.set_value();  // one batch: the three tasks
    CHECK(wait_for([&] { return inside.load(); }));
    std::thread::id stopping;
    std::thread stopper([&] {
      stopping = std::this_thread::get_id();
      f.engine->stop();
    });
    CHECK(wait_for([&] { return f.engine->at(0).stopped(); }));
    CHECK_EQ(p.ends.load(), 0);
    go.set_value();
    stopper.join();
    CHECK_EQ(first.get(), WH_POST_RUN);
    CHECK_EQ(second.get(), WH_POST_DROPPED);
    CHECK_EQ(third.get(), WH_POST_DROPPED);
    const std::vector<std::string> expect = {"start", "run:1", "drop:2", "drop:3", "end:4"};
    CHECK(p.seen() == expect);
    CHECK(p.end_thread.load() == stopping);
    host->release(p.att);
    p.check_whole(3);
  }
  // In the middle of a drain: the listener's close is complete, on the stopping thread.
  {
    Fixture f(1);
    Plugin p;
    std::promise<void> go;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    f.engine->at(0).submit([wait = go.get_future().share()] { wait.wait(); });
    Waiter closed;
    CHECK(f.srv.server->close_adopted(f.id, 30.0, closed.done()));
    CHECK(!closed.ready(30));
    std::thread stopper([&] { f.engine->stop(); });
    CHECK(wait_for([&] { return f.engine->at(0).stopped(); }));
    go.set_value();
    stopper.join();
    CHECK(closed.ready(0));
    CHECK_EQ(p.ends.load(), 1);
    CHECK_EQ(p.reason.load(), WH_END_ENGINE_STOPPED);
    CHECK_EQ(p.drains.load(), 0);  // the loop never came to it
    host->release(p.att);
    p.check_whole(0);
  }
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

// A terminal halt (the interpreter exits): nothing is called, ever, and release() alone ends `att`.
void test_terminal_halt() {
  const long before = baseline();
  Fixture f;
  Plugin p, unreleased;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK_EQ(unreleased.attach(f.target()), WH_OK);
  CHECK(p.wait_started() && unreleased.wait_started());
  std::future<int> never;
  f.engine->halt();
  CHECK_EQ(p.post(nullptr, &never), WH_E_STOPPED);
  CHECK_EQ(host->detach(p.att), WH_E_STOPPED);
  wh_info info{};
  info.size = WH_INFO_SIZE_1_0;
  CHECK_EQ(host->info(p.att, &info), WH_E_STOPPED);
  // The crypto functions and the clock work as always.
  uint8_t digest[32];
  CHECK_EQ(host->sha256(nullptr, 0, digest), WH_OK);
  CHECK(now_ns() != 0);
  host->release(p.att);
  CHECK_EQ(p.ends.load(), 0);
  // Whoever destroys the engine later drops what was kept: still nothing is called.
  f.srv.server.reset();
  f.engine->stop();
  CHECK_EQ(p.ends.load() + unreleased.ends.load(), 0);
  CHECK_EQ(p.drains.load() + unreleased.drains.load(), 0);
  CHECK_EQ(conn::live_attachments(), before + 1);
  host->release(unreleased.att);
  CHECK_EQ(conn::live_attachments(), before);
}

// A child of fork(): the attachment is the parent's. Nothing is called there, and every function that
// takes it says that it is stopped.
void test_fork_child() {
  Fixture f;
  Plugin p;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  std::fflush(nullptr);
  const pid_t pid = ::fork();
  if (pid == 0) {
    int bad = 0;
    wh_info info{};
    info.size = WH_INFO_SIZE_1_0;
    bad += host->detach(p.att) != WH_E_STOPPED;
    bad += host->info(p.att, &info) != WH_E_STOPPED;
    bad += host->timer_set(p.att, 1, 1) != WH_E_STOPPED;
    bad += host->post(p.att, [](void*, int) noexcept {}, nullptr) != WH_E_STOPPED;
    Plugin child;
    bad += child.attach(f.target()) != WH_E_STOPPED;
    uint8_t digest[32];
    bad += host->sha256(reinterpret_cast<const uint8_t*>("abc"), 3, digest) != WH_OK || digest[0] != 0xba;
    bad += host->now_ns() == 0;
    host->release(p.att);  // alone ends `att` here
    bad += p.ends.load() != 0 || child.starts.load() != 0;
    // The server goes, with its listener: the attachment is the parent's, so nothing of the plugin is
    // called, and nothing waits for a thread that does not exist here.
    f.listener.reset();
    f.srv.server.reset();
    bad += p.ends.load() != 0 || p.drains.load() != 0 || p.dropped.load() != 0;
    ::_exit(bad);
  }
  CHECK(pid > 0);
  int status = -1;
  CHECK_EQ(::waitpid(pid, &status, 0), pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  // The parent's is untouched by all of that.
  int rc = -1;
  CHECK(p.on_io([&] { rc = host->timer_cancel(p.att, 1); }));
  CHECK_EQ(rc, WH_OK);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(1);
}

// Everything that ends an attachment, at once and from every side, many times: whatever wins, the
// plugin sees one whole life, and every task it was promised.
void test_overlaps() {
  const long before = baseline();
  constexpr int kRounds = 150, kPlugins = 3;
  for (int round = 0; round < kRounds; ++round) {
    Fixture f(2);
    struct One {
      Plugin plugin;
      std::atomic<int> accepted{0};
    };
    std::vector<std::unique_ptr<One>> ones;
    for (int i = 0; i < kPlugins; ++i) ones.push_back(std::make_unique<One>());
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    auto wait = [&] {
      while (!go.load()) std::this_thread::yield();
    };
    for (int i = 0; i < kPlugins; ++i) {
      One& one = *ones[i];
      // From the I/O thread as well: a task that detaches, and timers that are due.
      if ((round + i) % 3 == 0) one.plugin.in_timer = [&one](uint64_t) { host->detach(one.plugin.att); };
      CHECK_EQ(one.plugin.attach(f.target()), WH_OK);
      threads.emplace_back([&, i] {
        wait();
        for (int n = 0; n < 20; ++n) {
          std::function<void()> fn;
          if (n == 3) fn = [&one] { host->timer_set(one.plugin.att, 1, 1); };
          if (n == 7 && (round + i) % 2) fn = [&one] { host->detach(one.plugin.att); };
          if (one.plugin.post(fn) == WH_OK) ++one.accepted;
        }
      });
      threads.emplace_back([&, i] {
        wait();
        if ((round + i) % 4 == 1) host->detach(one.plugin.att);
      });
    }
    Waiter closed, stopped;
    threads.emplace_back([&] {
      wait();
      if (round % 5 == 1) f.srv.server->close_adopted(f.id, round % 2 ? 0.0 : 5.0, closed.done());
    });
    threads.emplace_back([&] {
      wait();
      if (round % 5 == 2) f.srv.server->stop(round % 2 ? 0.0 : 5.0, stopped.done());
    });
    threads.emplace_back([&] {
      wait();
      if (round % 5 == 3) f.engine->stop();
    });
    threads.emplace_back([&] {
      wait();
      if (round % 5 == 4) {
        Waiter done;
        f.srv.server->stop(0.0, done.done());
        CHECK(done.ready());
        f.srv.server.reset();
      }
    });
    if (round % 7 == 0) std::this_thread::sleep_for(Ms(1));  // some are started by then, some are not
    go = true;
    for (auto& t : threads) t.join();
    if (round % 5 == 1) CHECK(closed.ready());
    if (round % 5 == 2) CHECK(stopped.ready());
    // Whatever is still attached goes with release(), from here or with the engine.
    for (auto& one : ones) host->release(one->plugin.att);
    if (round % 2) f.engine->stop();
    for (auto& one : ones) {
      CHECK(one->plugin.wait_ended());
      one->plugin.check_whole(one->accepted.load());
    }
    CHECK(wait_for([&] { return conn::live_attachments() == before; }));
  }
}

// ------------------------------------------------------------------- memory
// Out of memory at each allocation of each function that begins something: it says so, nothing was
// begun, and nothing of the plugin is called for it.
void test_out_of_memory() {
  const long before = baseline();
  Fixture f(1);
  // attach()
  int failed = 0;
  for (size_t n = 1; n < 64; ++n) {
    Plugin p;
    wh_att* const untouched = reinterpret_cast<wh_att*>(uintptr_t{0x10});
    p.att = untouched;
    t_fail_in = n;
    const int rc = p.attach(f.target());
    const bool hit = t_fail_in == 0;
    t_fail_in = 0;
    if (rc == WH_OK) {
      CHECK(!hit || n > 1);
      CHECK(p.wait_started());
      host->release(p.att);
      CHECK(p.wait_ended());
      if (!hit) break;
      continue;  // the allocation that failed was not one the attachment depends on
    }
    ++failed;
    CHECK_EQ(rc, WH_E_NOMEM);
    CHECK(p.att == untouched);
    std::this_thread::sleep_for(Ms(2));
    CHECK_EQ(p.starts.load() + p.ends.load(), 0);
    CHECK(wait_for([&] { return conn::live_attachments() == before; }));
  }
  CHECK(failed >= 3);

  Plugin p;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // post(): the task is never called, and the tasks around it are.
  int posted = 0, refused = 0;
  for (size_t n = 1; n < 16; ++n) {
    static std::atomic<int> calls;
    calls = 0;
    auto count = [](void*, int) noexcept { ++calls; };
    // Enough of them that the queue has to grow at some point.
    int rc = WH_OK, accepted = 0;
    bool hit = false;
    CHECK(p.on_io([&] {
      for (int i = 0; i < 40 && rc == WH_OK; ++i) {
        t_fail_in = n;
        rc = host->post(p.att, count, nullptr);
        hit = t_fail_in == 0;
        t_fail_in = 0;
        if (rc == WH_OK) ++accepted;
      }
    }));
    ++posted;
    CHECK(p.on_io([] {}));  // everything before it has run
    ++posted;
    CHECK_EQ(calls.load(), accepted);
    if (rc != WH_OK) {
      CHECK_EQ(rc, WH_E_NOMEM);
      CHECK(hit);
      ++refused;
    }
  }
  CHECK(refused >= 1);
  // The same from another thread, where the task for the loop has to be made as well.
  for (size_t n = 1; n < 8; ++n) {
    CHECK(p.on_io([] {}));
    ++posted;
    std::future<int> called;
    auto* j = new Plugin::Job{&p, nullptr, {}, -1};
    called = j->done.get_future();
    t_fail_in = n;
    const int rc = host->post(p.att, Plugin::job, j);
    const bool hit = t_fail_in == 0;
    t_fail_in = 0;
    if (rc == WH_OK) {
      ++posted;
      CHECK_EQ(called.get(), WH_POST_RUN);
      if (!hit) break;
    } else {
      CHECK_EQ(rc, WH_E_NOMEM);
      delete j;
    }
  }
  // timer_set(): the timer that was set keeps its deadline, a new one is not set.
  std::mutex mu;
  std::vector<uint64_t> fired;
  p.in_timer = [&](uint64_t id) {
    std::lock_guard lk(mu);
    fired.push_back(id);
  };
  int nomem = 0;
  for (size_t n = 1; n < 12; ++n) {
    {
      std::lock_guard lk(mu);
      fired.clear();
    }
    int first = -1, again = -1, fresh = -1;
    CHECK(p.on_io([&] {
      const uint64_t now = now_ns();
      first = host->timer_set(p.att, 1, now + 20'000'000);
      t_fail_in = n;
      again = host->timer_set(p.att, 1, now + 3'600'000'000'000ull);  // would never come in this test
      t_fail_in = 0;
      t_fail_in = n;
      fresh = host->timer_set(p.att, 2, now + 10'000'000);
      t_fail_in = 0;
    }));
    ++posted;
    CHECK_EQ(first, WH_OK);
    CHECK(again == WH_OK || again == WH_E_NOMEM);
    CHECK(fresh == WH_OK || fresh == WH_E_NOMEM);
    nomem += (again == WH_E_NOMEM) + (fresh == WH_E_NOMEM);
    std::this_thread::sleep_for(Ms(60));
    {
      std::lock_guard lk(mu);
      std::vector<uint64_t> expect;
      if (fresh == WH_OK) expect.push_back(2);
      if (again == WH_E_NOMEM) expect.push_back(1);
      CHECK(fired == expect);
    }
    CHECK(p.on_io([&] { host->timer_cancel(p.att, 1); }));
    ++posted;
  }
  CHECK(nomem >= 1);
  // cipher_new()
  uint8_t key[32] = {}, iv[16] = {};
  wh_cipher_spec spec{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.key = key;
  spec.key_size = 32;
  spec.iv = iv;
  spec.iv_size = 16;
  wh_cipher* cipher = nullptr;
  CHECK_EQ(host->cipher_new(&spec, &cipher), WH_OK);
  host->cipher_free(cipher);

  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(posted);
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

// -------------------------------------------------------------------- crypto
std::string hex(const uint8_t* data, size_t size) {
  static const char digits[] = "0123456789abcdef";
  std::string out;
  for (size_t i = 0; i < size; ++i) {
    out += digits[data[i] >> 4];
    out += digits[data[i] & 15];
  }
  return out;
}
std::vector<uint8_t> unhex(std::string_view text) {
  std::vector<uint8_t> out;
  for (size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
  return out;
}

// What a review of the host found, one case each (test_connector_stress.cpp has the races).
void test_review_findings() {
  const long before = baseline();
  Fixture f(1);
  // A `size` far beyond every length of this major version is no length at all: refused before
  // anything of the struct is read, however much memory really follows.
  {
    std::vector<uint64_t> room(1024 + 1);  // 8 KiB of zeros, aligned
    Plugin p;
    const wh_connector_plugin t = p.table();
    auto* args = reinterpret_cast<wh_attach*>(room.data());
    args->plugin = &t;
    args->ctx = &p;
    args->name = {"big", 3};
    wh_att* const untouched = reinterpret_cast<wh_att*>(uintptr_t{0x10});
    wh_att* att = untouched;
    for (uint32_t size : {uint32_t{8192}, uint32_t{4104}, UINT32_MAX - 7}) {
      args->size = size;
      CHECK_EQ(host->attach(f.target(), args, &att), WH_E_INVALID);
      CHECK(att == untouched);
    }
    auto* spec = reinterpret_cast<wh_cipher_spec*>(room.data());
    uint8_t key[32] = {1}, iv[16] = {2};
    *spec = {};
    spec->size = 8192;
    spec->cipher = WH_CIPHER_AES_256_CBC;
    spec->key = key;
    spec->key_size = 32;
    spec->iv = iv;
    spec->iv_size = 16;
    wh_cipher* cipher = nullptr;
    CHECK_EQ(host->cipher_new(spec, &cipher), WH_E_INVALID);
    CHECK(cipher == nullptr);
    spec->size = 4096;  // the longest that is one: taken, with nothing but zeros beyond what is known
    CHECK_EQ(host->cipher_new(spec, &cipher), WH_OK);
    host->cipher_free(cipher);
    CHECK_EQ(p.starts.load() + p.ends.load(), 0);
  }
  // detach() on the I/O thread of an attachment that another thread has detached already: it has
  // ended for the caller when WH_E_STOPPED comes back, as when WH_OK does.
  {
    Plugin p;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    std::promise<void> inside, go;
    int second = -1, timer = -1, posted = -1;
    std::future<int> called;
    CHECK_EQ(p.post(
                 [&] {
                   inside.set_value();
                   go.get_future().wait();
                   second = host->detach(p.att);
                   timer = host->timer_set(p.att, 1, now_ns());
                   posted = host->post(p.att, [](void*, int) noexcept {}, nullptr);
                 },
                 &called),
             WH_OK);
    inside.get_future().wait();
    CHECK_EQ(host->detach(p.att), WH_OK);  // from this thread
    go.set_value();
    CHECK_EQ(called.get(), WH_POST_RUN);
    CHECK_EQ(second, WH_E_STOPPED);
    CHECK_EQ(timer, WH_E_STOPPED);
    CHECK_EQ(posted, WH_E_STOPPED);
    CHECK(p.wait_ended());
    CHECK_EQ(p.count("timer:"), 0);
    host->release(p.att);
    p.check_whole(1);
  }
  // detach() from another thread without memory for anything: WH_OK is a promise that on_end() comes.
  {
    Plugin p;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    CHECK(p.on_io([] {}));  // idle from here on: nothing else brings the loop to this attachment
    std::this_thread::sleep_for(Ms(20));
    t_fail_in = 1;
    const int rc = host->detach(p.att);
    t_fail_in = 0;
    CHECK_EQ(rc, WH_OK);
    CHECK(p.wait_ended());
    CHECK_EQ(p.reason.load(), WH_END_DETACHED);
    host->release(p.att);
    p.check_whole(1);
  }
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

void test_crypto() {
  // SHA-256 (FIPS 180-4, the examples).
  uint8_t digest[32];
  CHECK_EQ(host->sha256(reinterpret_cast<const uint8_t*>("abc"), 3, digest), WH_OK);
  CHECK(hex(digest, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  CHECK_EQ(host->sha256(nullptr, 0, digest), WH_OK);
  CHECK(hex(digest, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  CHECK_EQ(host->sha256(nullptr, 1, digest), WH_E_INVALID);
  CHECK_EQ(host->sha256(digest, 1, nullptr), WH_E_INVALID);

  // AES-256-CBC (NIST SP 800-38A, F.2.5 and F.2.6), in place, the state carried from call to call.
  const auto key = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
  const auto iv = unhex("000102030405060708090a0b0c0d0e0f");
  const std::string plain =
      "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52ef"
      "f69f2445df4f9b17ad2b417be66c3710";
  const std::string secret =
      "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461"
      "b2eb05e2c39be9fcda6c19078c6a9d1b";
  wh_cipher_spec spec{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.encrypt = 1;
  spec.key = key.data();
  spec.key_size = key.size();
  spec.iv = iv.data();
  spec.iv_size = iv.size();
  wh_cipher* enc = nullptr;
  wh_cipher* dec = nullptr;
  CHECK_EQ(host->cipher_new(&spec, &enc), WH_OK);
  spec.encrypt = 0;
  CHECK_EQ(host->cipher_new(&spec, &dec), WH_OK);
  CHECK(enc && dec && enc != dec);
  auto data = unhex(plain);
  CHECK_EQ(host->cipher_update(enc, data.data(), 16), WH_OK);
  CHECK_EQ(host->cipher_update(enc, data.data() + 16, 0), WH_OK);
  CHECK_EQ(host->cipher_update(enc, data.data() + 16, 48), WH_OK);
  CHECK(hex(data.data(), data.size()) == secret);
  // No padding: only whole blocks, and a refused call changes neither the bytes nor the state.
  CHECK_EQ(host->cipher_update(dec, data.data(), 15), WH_E_INVALID);
  CHECK_EQ(host->cipher_update(dec, nullptr, 16), WH_E_INVALID);
  CHECK_EQ(host->cipher_update(nullptr, data.data(), 16), WH_E_INVALID);
  CHECK(hex(data.data(), data.size()) == secret);
  CHECK_EQ(host->cipher_update(dec, data.data(), 32), WH_OK);
  CHECK_EQ(host->cipher_update(dec, data.data() + 32, 32), WH_OK);
  CHECK(hex(data.data(), data.size()) == plain);
  host->cipher_free(enc);
  host->cipher_free(dec);
  host->cipher_free(nullptr);

  // What is refused.
  wh_cipher* const untouched = reinterpret_cast<wh_cipher*>(uintptr_t{0x10});
  wh_cipher* c = untouched;
  auto refused = [&](int why) {
    CHECK_EQ(host->cipher_new(&spec, &c), why);
    CHECK(c == untouched);
  };
  spec.key_size = 16;
  refused(WH_E_INVALID);
  spec.key_size = 32;
  spec.iv_size = 12;
  refused(WH_E_INVALID);
  spec.iv_size = 16;
  spec.key = nullptr;
  refused(WH_E_INVALID);
  spec.key = key.data();
  spec.cipher = 2;
  refused(WH_E_UNSUPPORTED);
  spec.cipher = WH_CIPHER_AES_256_CBC;
  spec.encrypt = 2;  // a choice of 0 or 1
  refused(WH_E_UNSUPPORTED);
  spec.encrypt = 1;
  spec.size = WH_CIPHER_SPEC_SIZE_1_0 - 8;
  refused(WH_E_INVALID);
  spec.size = WH_CIPHER_SPEC_SIZE_1_0 + 4;
  refused(WH_E_INVALID);
  CHECK_EQ(host->cipher_new(nullptr, &c), WH_E_INVALID);
  CHECK_EQ(host->cipher_new(&spec, nullptr), WH_E_INVALID);
  // A spec of a later version: taken with its new member at zero, refused with it set.
  union {
    wh_cipher_spec spec;
    unsigned char bytes[sizeof(wh_cipher_spec) + 8];
  } later{};
  spec.size = WH_CIPHER_SPEC_SIZE_1_0;
  later.spec = spec;
  later.spec.size = sizeof(later.bytes);
  CHECK_EQ(host->cipher_new(&later.spec, &c), WH_OK);
  host->cipher_free(c);
  c = untouched;
  later.bytes[sizeof(later.bytes) - 1] = 1;
  CHECK_EQ(host->cipher_new(&later.spec, &c), WH_E_UNSUPPORTED);
  CHECK(c == untouched);

  // random_bytes()
  uint8_t a[32] = {}, b[32] = {};
  CHECK_EQ(host->random_bytes(a, sizeof(a)), WH_OK);
  CHECK_EQ(host->random_bytes(b, sizeof(b)), WH_OK);
  CHECK(std::memcmp(a, b, sizeof(a)) != 0);
  CHECK_EQ(host->random_bytes(nullptr, 0), WH_OK);
  CHECK_EQ(host->random_bytes(nullptr, 1), WH_E_INVALID);

  // From any thread, each with a cipher of its own.
  std::vector<std::thread> threads;
  std::atomic<int> good{0};
  for (int t = 0; t < 4; ++t)
    threads.emplace_back([&] {
      wh_cipher_spec mine = spec;
      wh_cipher* cipher = nullptr;
      auto bytes = unhex(plain);
      uint8_t sum[32];
      if (host->cipher_new(&mine, &cipher) == WH_OK && host->cipher_update(cipher, bytes.data(), bytes.size()) == WH_OK &&
          hex(bytes.data(), bytes.size()) == secret && host->sha256(bytes.data(), bytes.size(), sum) == WH_OK)
        ++good;
      host->cipher_free(cipher);
    });
  for (auto& t : threads) t.join();
  CHECK_EQ(good.load(), 4);
}

}  // namespace

int main() {
  g_baseline = conn::live_attachments();
#define RUN(name)                           \
  std::fprintf(stderr, "[%s]\n", #name); \
  test_##name();                            \
  baseline()
  RUN(the_table);
  RUN(attach_start_detach);
  RUN(info_of_a_tls_listener);
  RUN(attach_is_refused);
  RUN(post_runs_in_order);
  RUN(tasks_are_dropped_at_the_end);
  RUN(timers);
  RUN(handles_and_threads);
  RUN(ended_from_inside_each_function);
  RUN(listener_close_and_server_stop);
  RUN(engine_stop);
  RUN(terminal_halt);
  RUN(fork_child);
  RUN(overlaps);
  RUN(out_of_memory);
  RUN(review_findings);
  RUN(crypto);
  return finish_tests("test_connector_host");
}
