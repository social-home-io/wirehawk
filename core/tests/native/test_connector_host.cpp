// The host side of connector plugins (wirehawk/connector.h) against a plugin
// written for the test: the attachment from attach() to on_end(), the tasks of
// post(), timers and the crypto functions. The plugin counts every call it
// gets, so each case ends with: on_start() at most once and first, on_end()
// exactly once and last (or never, where section 8 says so), every posted task
// called exactly once, and no attachment left.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <functional>
#include <future>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "connector/host.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

// Without the flag (an older macOS SDK) main() ignores the signal instead.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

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

// Inside conn_feed() or conn_pause_output(conn, 0) of this thread: the two that may call on_conn_*.
thread_local int t_feeding = 0;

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
  explicit Fixture(unsigned threads = 2, ServerConfig cfg = {}, RequestHandler h = handler)
      : engine(Engine::create(threads)), srv(engine, std::move(cfg), std::move(h)) {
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
  std::atomic<int> late{0};    // calls after on_end(): always 0
  std::atomic<int> early{0};   // calls before on_start() that are not on_end() or a dropped task: always 0
  std::atomic<int> nested{0};  // a plugin function called while another one runs: always 0
  std::atomic<int> ran{0}, dropped{0}, posts{0};
  std::atomic<uint64_t> drain_deadline{0};
  std::atomic<bool> end_returned{false};
  std::atomic<long> fail_in_at_end{-1};  // what was left of an allocation failure set up for the end
  std::atomic<std::thread::id> start_thread{}, end_thread{};
  std::atomic<wh_att*> started_with{nullptr};
  std::atomic<int> inside{0};
  std::function<void()> in_start, in_drain, in_end;
  std::function<void(uint64_t)> in_timer;
  std::mutex mu;
  std::vector<std::string> events;
  bool with_timer = true, with_drain = true, with_tcp = false, with_conn = false;
  // The TCP client and the byte entry. What arrives is kept per `user`.
  std::function<void(wh_sock, uint64_t, int, int)> in_connected, in_tcp_closed;
  std::function<void(wh_sock, uint64_t, uint8_t*, size_t)> in_read;
  std::function<void(wh_sock, uint64_t, int)> in_written;
  std::function<void(wh_conn, uint64_t, const uint8_t*, size_t)> in_output;
  std::function<void(wh_conn, uint64_t, int)> in_wanted, in_conn_closed;
  std::map<uint64_t, std::string> rx, out;          // under mu
  std::atomic<int> conn_inside{0}, conn_nested{0};  // an on_conn_* function inside another one: always 0
  std::atomic<int> outputs{0}, biggest_output{0};
  std::string received(uint64_t user) {
    std::lock_guard lk(mu);
    return rx[user];
  }
  std::string output(uint64_t user) {
    std::lock_guard lk(mu);
    return out[user];
  }
  bool saw(const std::string& event) {
    std::lock_guard lk(mu);
    return std::find(events.begin(), events.end(), event) != events.end();
  }
  bool wait_event(const std::string& event, int ms = 5000) {
    return wait_for([&] { return saw(event); }, ms);
  }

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
    p.fail_in_at_end = static_cast<long>(std::exchange(t_fail_in, 0));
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

  // An on_conn_* function: never inside another one, and inside any other plugin function only when
  // that one is in conn_feed() or conn_pause_output(conn, 0) (section 6).
  // What the test plugin allocates itself never fails: a failure that a test has set up for the call
  // this comes from waits until the function has returned.
  struct InConn {
    Plugin& p;
    const size_t fail_in = std::exchange(t_fail_in, 0);
    explicit InConn(Plugin& plugin) : p(plugin) {
      if (p.conn_inside.fetch_add(1) != 0) ++p.conn_nested;
      if (p.inside.fetch_add(1) != 0 && !t_feeding) ++p.nested;
      if (p.ends.load()) ++p.late;
      if (!p.starts) ++p.early;
    }
    ~InConn() {
      --p.inside;
      --p.conn_inside;
      if (fail_in) t_fail_in = fail_in;
    }
  };
  static void on_tcp_connected(void* ctx, wh_sock sock, uint64_t user, int error, int detail) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    p.note("connected:" + std::to_string(user) + ":" + std::to_string(error));
    if (p.in_connected) p.in_connected(sock, user, error, detail);
  }
  static void on_tcp_read(void* ctx, wh_sock sock, uint64_t user, uint8_t* data, size_t size) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    {
      std::lock_guard lk(p.mu);
      p.rx[user].append(reinterpret_cast<char*>(data), size);
    }
    if (p.in_read) p.in_read(sock, user, data, size);
  }
  static void on_tcp_written(void* ctx, wh_sock sock, uint64_t user, int error) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    p.note("written:" + std::to_string(user) + ":" + std::to_string(error));
    if (p.in_written) p.in_written(sock, user, error);
  }
  static void on_tcp_closed(void* ctx, wh_sock sock, uint64_t user, int error, int detail) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    Inside in(p);
    p.note("closed:" + std::to_string(user) + ":" + std::to_string(error));
    if (p.in_tcp_closed) p.in_tcp_closed(sock, user, error, detail);
  }
  static void on_conn_output(void* ctx, wh_conn conn, uint64_t user, const uint8_t* data, size_t size) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    InConn in(p);
    ++p.outputs;
    if (static_cast<int>(size) > p.biggest_output.load()) p.biggest_output = static_cast<int>(size);
    {
      std::lock_guard lk(p.mu);
      p.out[user].append(reinterpret_cast<const char*>(data), size);
    }
    if (p.in_output) p.in_output(conn, user, data, size);
  }
  static void on_conn_input_wanted(void* ctx, wh_conn conn, uint64_t user, int wanted) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    InConn in(p);
    p.note("wanted:" + std::to_string(user) + ":" + std::to_string(wanted));
    if (p.in_wanted) p.in_wanted(conn, user, wanted);
  }
  static void on_conn_closed(void* ctx, wh_conn conn, uint64_t user, int reset) noexcept {
    auto& p = *static_cast<Plugin*>(ctx);
    InConn in(p);
    p.note("conn_closed:" + std::to_string(user) + ":" + std::to_string(reset));
    if (p.in_conn_closed) p.in_conn_closed(conn, user, reset);
  }

  // ---- for the I/O thread
  wh_sock connect(uint16_t port, uint64_t user, int* result = nullptr, const char* name = "127.0.0.1",
                  uint32_t timeout_ms = 5000) {
    wh_tcp_connect c{};
    c.size = WH_TCP_CONNECT_SIZE_1_0;
    c.timeout_ms = timeout_ms;
    c.host = {name, std::strlen(name)};
    c.user = user;
    c.port = port;
    wh_sock sock = 0;
    const int rc = host->tcp_connect(att, &c, &sock);
    if (result) *result = rc;
    return sock;
  }
  // The pieces stay where they are until the next write of the same `user`.
  std::map<uint64_t, std::vector<std::string>> writes;
  int write(wh_sock sock, uint64_t user, std::vector<std::string> pieces) {
    auto& kept = writes[user] = std::move(pieces);
    std::vector<wh_iovec> iov;
    for (auto& piece : kept) iov.push_back({piece.data(), piece.size()});
    return host->tcp_writev(att, sock, iov.data(), iov.size());
  }
  static wh_address address(const char* ip, uint16_t port) {
    wh_address a{};
    a.port = port;
    if (std::strchr(ip, ':')) {
      a.family = WH_IPV6;
      CHECK_EQ(::inet_pton(AF_INET6, ip, a.bytes), 1);
    } else {
      a.family = WH_IPV4;
      CHECK_EQ(::inet_pton(AF_INET, ip, a.bytes), 1);
    }
    return a;
  }
  wh_conn open(uint64_t user, int* result = nullptr, const char* ip = "203.0.113.7", uint16_t port = 4321) {
    wh_conn_open o{};
    o.size = WH_CONN_OPEN_SIZE_1_0;
    o.user = user;
    o.remote = address(ip, port);
    wh_conn c = 0;
    const int rc = host->conn_open(att, &o, &c);
    if (result) *result = rc;
    return c;
  }
  int feed(wh_conn c, std::string_view data) {
    ++t_feeding;
    const int rc = host->conn_feed(att, c, reinterpret_cast<const uint8_t*>(data.data()), data.size());
    --t_feeding;
    return rc;
  }
  int pause_output(wh_conn c, int paused) {
    t_feeding += !paused;
    const int rc = host->conn_pause_output(att, c, paused);
    t_feeding -= !paused;
    return rc;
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
    if (with_tcp) {
      t.on_tcp_connected = on_tcp_connected;
      t.on_tcp_read = on_tcp_read;
      t.on_tcp_written = on_tcp_written;
      t.on_tcp_closed = on_tcp_closed;
    }
    if (with_conn) {
      t.on_conn_output = on_conn_output;
      t.on_conn_input_wanted = on_conn_input_wanted;
      t.on_conn_closed = on_conn_closed;
    }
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
    if (rc != WH_OK)
      delete j;
    else
      ++posts;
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
    CHECK_EQ(conn_nested.load(), 0);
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
  CHECK_EQ(p.post(
               [&] {
                 CHECK_EQ(host->detach(p.att), WH_OK);
                 after_detach = p.post(nullptr);  // from the moment detach() returned
                 CHECK_EQ(p.ends.load(), 0);      // on_end() is never called from inside a host function
               },
               &called[0], 0),
           WH_OK);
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
    CHECK_EQ(host->conn_close(p.att, 7, 0), expect);
    CHECK(sock == 99 && made == 98);
  };
  all(WH_E_THREAD);
  // On the I/O thread: this plugin has neither group of functions, and no number is a handle.
  CHECK(p.on_io([&] {
    all(WH_E_STALE);
    for (wh_sock n : {wh_sock{0}, wh_sock{1}, ~wh_sock{0}}) {
      CHECK_EQ(host->tcp_close(p.att, n), WH_E_STALE);
      CHECK_EQ(host->conn_close(p.att, n, 0), WH_E_STALE);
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
          CHECK_EQ(host->post(
                       p.att,
                       [](void* arg, int run) noexcept {
                         std::unique_ptr<Plugin::Job> job(static_cast<Plugin::Job*>(arg));
                         Plugin& plugin = *job->plugin;
                         Plugin::Inside in(plugin);
                         ++(run ? plugin.ran : plugin.dropped);
                         plugin.note(run ? "run:0" : "drop:0");
                         if (!run) host->release(plugin.att);
                         job->done.set_value(run);
                       },
                       j),
                   WH_OK);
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
      CHECK_EQ(p.reason.load(), at == "drain" && by_release ? WH_END_DETACHED
                                : at == "drain"             ? WH_END_DETACHED
                                                            : WH_END_DETACHED);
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
      CHECK(x->drain_deadline.load() >= asked + 4'900'000'000ull &&
            x->drain_deadline.load() <= now_ns() + 5'000'000'000ull);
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
  for (size_t i = 0; i + 1 < text.size(); i += 2)
    out.push_back(static_cast<uint8_t>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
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

// ---------------------------------------------------------------- TCP client
// A TCP listener on the loopback, and what a test does with a connection of it.
struct Listen {
  int fd = -1;
  uint16_t port = 0;
  explicit Listen(int backlog = 16) {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    CHECK(::listen(fd, backlog) == 0);
    socklen_t len = sizeof(a);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
  }
  ~Listen() { shut(); }
  void shut() {
    if (fd >= 0) ::close(fd);
    fd = -1;
  }
  int accept(int timeout_ms = 5000) const {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, timeout_ms) <= 0) return -1;
    return ::accept(fd, nullptr, nullptr);
  }
  // Up to `n` bytes; fewer if the peer closed or nothing came in time.
  static std::string recv(int conn, size_t n, int timeout_ms = 5000) {
    std::string got;
    char buf[65536];
    while (got.size() < n) {
      pollfd p{conn, POLLIN, 0};
      if (::poll(&p, 1, timeout_ms) <= 0) break;
      const ssize_t r = ::recv(conn, buf, std::min(sizeof(buf), n - got.size()), 0);
      if (r <= 0) break;
      got.append(buf, static_cast<size_t>(r));
    }
    return got;
  }
  static void send(int conn, std::string_view data) {
    CHECK_EQ(::send(conn, data.data(), data.size(), MSG_NOSIGNAL), static_cast<ssize_t>(data.size()));
  }
  // The other side closed or reset (after whatever it sent, which is read away).
  static bool gone(int conn, int timeout_ms = 5000) {
    char buf[65536];
    for (;;) {
      pollfd p{conn, POLLIN, 0};
      if (::poll(&p, 1, timeout_ms) <= 0) return false;
      if (::recv(conn, buf, sizeof(buf), 0) <= 0) return true;
    }
  }
  // Closes with a reset: what a broken connection is to the other side.
  static void reset(int conn) {
    linger l{1, 0};
    ::setsockopt(conn, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
    ::close(conn);
  }
};

size_t index_of(const std::vector<std::string>& all, const std::string& event) {
  return static_cast<size_t>(std::find(all.begin(), all.end(), event) - all.begin());
}

void test_tcp_echo() {
  const long before = baseline();
  Fixture f;
  Listen peer;
  Plugin p;
  p.with_tcp = true;
  std::atomic<int> first{-1}, second{-1}, detail_seen{-1};
  std::atomic<std::thread::id> connected_on{};
  p.in_connected = [&](wh_sock sock, uint64_t user, int, int detail) {
    connected_on = std::this_thread::get_id();
    detail_seen = detail;
    first = p.write(sock, user, {"hello ", "", "world"});
    const wh_iovec more = {"x", 1};
    second = host->tcp_writev(p.att, sock, &more, 1);  // one is in flight
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_sock sock = 0;
  int rc = -1, early_write = -1, early_pause = -1;
  CHECK(p.on_io([&] {
    sock = p.connect(peer.port, 7, &rc);
    // A handle at once, and connecting: nothing to write to or to pause yet.
    early_write = p.write(sock, 7, {"too early"});
    early_pause = host->tcp_pause_read(p.att, sock, 1);
  }));
  CHECK_EQ(rc, WH_OK);
  CHECK(sock != 0);
  CHECK_EQ(early_write, WH_E_STATE);
  CHECK_EQ(early_pause, WH_E_STATE);
  const int conn = peer.accept();
  CHECK(conn >= 0);
  CHECK(Listen::recv(conn, 11) == "hello world");
  CHECK(p.wait_event("written:7:0"));
  CHECK_EQ(first.load(), WH_OK);
  CHECK_EQ(second.load(), WH_E_STATE);
  CHECK_EQ(detail_seen.load(), 0);
  CHECK(connected_on.load() == p.start_thread.load());
  Listen::send(conn, "pong");
  CHECK(wait_for([&] { return p.received(7) == "pong"; }));
  // What is refused, with a socket that is open.
  CHECK(p.on_io([&] {
    const wh_iovec empty[2] = {{"", 0}, {nullptr, 0}};
    const wh_iovec one = {"x", 1};
    CHECK_EQ(host->tcp_writev(p.att, sock, empty, 2), WH_E_INVALID);  // no byte
    CHECK_EQ(host->tcp_writev(p.att, sock, &one, 0), WH_E_INVALID);
    CHECK_EQ(host->tcp_writev(p.att, sock, &one, 65), WH_E_INVALID);
    CHECK_EQ(host->tcp_writev(p.att, sock, nullptr, 1), WH_E_INVALID);
    CHECK_EQ(host->tcp_writev(p.att, sock + 100, empty, 2), WH_E_INVALID);  // the arguments before the handle
    CHECK_EQ(host->tcp_writev(p.att, sock + 100, &one, 1), WH_E_STALE);
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 2), WH_E_UNSUPPORTED);
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 0), WH_OK);  // the state it has
    // A handle of the other kind is none of this kind.
    CHECK_EQ(host->conn_close(p.att, sock, 0), WH_E_STALE);
    CHECK_EQ(host->conn_feed(p.att, sock, reinterpret_cast<const uint8_t*>("x"), 1), WH_E_STALE);
  }));
  // A second write, of more than one piece of the kernel's buffer, arrives whole and in order.
  std::string big(3 * 1024 * 1024, 'a');
  for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + i % 23);
  CHECK(p.on_io([&] { CHECK_EQ(p.write(sock, 7, {big.substr(0, 1000), big.substr(1000)}), WH_OK); }));
  CHECK(Listen::recv(conn, big.size()) == big);
  CHECK(wait_for([&] { return p.count("written:7:0") == 2; }));
  // The peer closes: the handle ends with on_tcp_closed(WH_E_EOF).
  ::close(conn);
  CHECK(p.wait_event("closed:7:16"));
  CHECK(p.on_io([&] {
    const wh_iovec one = {"x", 1};
    CHECK_EQ(host->tcp_close(p.att, sock), WH_E_STALE);
    CHECK_EQ(host->tcp_writev(p.att, sock, &one, 1), WH_E_STALE);
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 1), WH_E_STALE);
  }));
  CHECK_EQ(p.count("connected:"), 1);
  CHECK_EQ(p.count("closed:"), 1);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

void test_tcp_connect_fails() {
  Fixture f;
  Plugin p;
  p.with_tcp = true;
  std::atomic<int> stale{-1}, refused_detail{0};
  p.in_connected = [&](wh_sock sock, uint64_t user, int error, int detail) {
    if (user == 1) refused_detail = detail;
    if (error) stale = host->tcp_close(p.att, sock);  // ended already
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // Nobody listens there. The port stays bound, so that nobody else begins to meanwhile.
  const int bound = ::socket(AF_INET, SOCK_STREAM, 0);
  uint16_t nobody = 0;
  {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(bound, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    socklen_t len = sizeof(a);
    ::getsockname(bound, reinterpret_cast<sockaddr*>(&a), &len);
    nobody = ntohs(a.sin_port);
  }
#ifdef __APPLE__
  // There a bound port that does not listen drops what connects to it; only a free one refuses.
  ::close(bound);
#endif
  int rc = -1;
  CHECK(p.on_io([&] { p.connect(nobody, 1, &rc); }));
  CHECK_EQ(rc, WH_OK);
  CHECK(p.wait_event("connected:1:13"));
  CHECK_EQ(refused_detail.load(), ECONNREFUSED);
  CHECK_EQ(stale.load(), WH_E_STALE);
#ifndef __APPLE__
  ::close(bound);
#endif
  // A name that is none.
  CHECK(p.on_io([&] { p.connect(80, 2, &rc, "nowhere.invalid"); }));
  CHECK_EQ(rc, WH_OK);
  CHECK(p.wait_event("connected:2:12", 20000));
#if defined(__linux__)
  // A listener whose queue is full answers no more: the time limit ends the attempt.
  {
    Listen full(0);
    std::vector<int> fill;
    for (int i = 0; i < 4; ++i) {
      const int c = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
      sockaddr_in a{};
      a.sin_family = AF_INET;
      a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      a.sin_port = htons(full.port);
      ::connect(c, reinterpret_cast<sockaddr*>(&a), sizeof(a));
      fill.push_back(c);
    }
    std::this_thread::sleep_for(Ms(50));
    const uint64_t asked = now_ns();
    CHECK(p.on_io([&] { p.connect(full.port, 3, &rc, "127.0.0.1", 300); }));
    CHECK_EQ(rc, WH_OK);
    CHECK(p.wait_event("connected:3:14"));
    CHECK(now_ns() - asked >= 250'000'000ull);
    for (int c : fill) ::close(c);
  }
#endif
  // What tcp_connect() itself refuses.
  CHECK(p.on_io([&] {
    p.connect(80, 4, &rc, "127.0.0.1", 0);
    CHECK_EQ(rc, WH_E_INVALID);  // no time limit
    p.connect(80, 4, &rc, "");
    CHECK_EQ(rc, WH_E_INVALID);
    // Port 0 is none, and a name is 1 to 253 bytes without a 0 among them.
    p.connect(0, 4, &rc);
    CHECK_EQ(rc, WH_E_INVALID);
    const wh_sock untouched = 4711;
    auto with_name = [&](std::string_view name, uint64_t user) {
      wh_tcp_connect c{};
      c.size = WH_TCP_CONNECT_SIZE_1_0;
      c.timeout_ms = 5000;
      c.host = {name.data(), name.size()};
      c.user = user;
      c.port = 80;
      wh_sock sock = untouched;
      const int result = host->tcp_connect(p.att, &c, &sock);
      CHECK(result == WH_OK ? sock != untouched : sock == untouched);
      return result;
    };
    using namespace std::string_view_literals;
    CHECK_EQ(with_name("127.0.0.1\0x"sv, 4), WH_E_INVALID);  // not the address before the 0
    CHECK_EQ(with_name("\0"sv, 4), WH_E_INVALID);
    CHECK_EQ(with_name("a.invalid\0"sv, 4), WH_E_INVALID);
    const std::string label(49, 'a');
    std::string longest;  // four labels of 49, one of 45 and ".invalid": 253
    for (int i = 0; i < 4; ++i) longest += label + ".";
    longest += std::string(45, 'b') + ".invalid";
    CHECK_EQ(longest.size(), 253u);
    CHECK_EQ(with_name(longest + "x", 4), WH_E_INVALID);
    CHECK_EQ(with_name(std::string(70000, 'a'), 4), WH_E_INVALID);
    CHECK_EQ(with_name(longest, 5), WH_OK);  // the longest there is: looked up, and not found
  }));
  CHECK(p.wait_event("connected:5:12", 20000));
  CHECK_EQ(p.count("connected:4"), 0);
  CHECK_EQ(p.count("closed:"), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

void test_tcp_close() {
  Fixture f;
  Listen peer;
  Plugin p;
  p.with_tcp = true;
  wh_sock held = 0;
  p.in_connected = [&](wh_sock sock, uint64_t user, int error, int) {
    CHECK_EQ(error, WH_OK);
    if (user == 2) {
      held = sock;
      CHECK_EQ(p.write(sock, 2, {std::string(32 * 1024 * 1024, 'w')}), WH_OK);  // more than the peer takes unread
    }
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // While connecting: on_tcp_connected() never comes.
  int first = -1, again = -1;
  CHECK(p.on_io([&] {
    const wh_sock sock = p.connect(peer.port, 1);
    first = host->tcp_close(p.att, sock);
    again = host->tcp_close(p.att, sock);
  }));
  CHECK_EQ(first, WH_OK);
  CHECK_EQ(again, WH_E_STALE);
  // With a write in flight: no on_tcp_written() for it, and the peer sees the end.
  CHECK(p.on_io([&] { p.connect(peer.port, 2); }));
  CHECK(p.wait_event("connected:2:0"));
  int conn = -1;
  for (int i = 0; i < 2 && conn < 0; ++i) {  // the first attempt may have reached the listener too
    const int c = peer.accept();
    CHECK(c >= 0);
    if (Listen::recv(c, 1) == "w")  // the first attempt's connection is closed: nothing to wait for there
      conn = c;
    else
      ::close(c);
  }
  CHECK(conn >= 0);
  CHECK(p.on_io([&] { first = host->tcp_close(p.att, held); }));
  CHECK_EQ(first, WH_OK);
  CHECK(Listen::gone(conn));
  ::close(conn);
  std::this_thread::sleep_for(Ms(100));
  CHECK_EQ(p.count("connected:1"), 0);
  CHECK_EQ(p.count("written:"), 0);
  CHECK_EQ(p.count("closed:"), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

void test_tcp_pause() {
  Fixture f;
  Listen peer;
  Plugin p;
  p.with_tcp = true;
  wh_sock sock = 0;
  std::atomic<int> paused_rc{-1}, same_rc{-1};
  std::string at_close;
  p.in_connected = [&](wh_sock s, uint64_t, int, int) { sock = s; };
  p.in_read = [&](wh_sock s, uint64_t user, uint8_t* data, size_t size) {
    if (user != 1 || paused_rc.load() != -1) return;
    data[0] = '!';  // the plugin's to change (it was copied before)
    (void)size;
    paused_rc = host->tcp_pause_read(p.att, s, 1);  // from inside on_tcp_read(): no further call
    same_rc = host->tcp_pause_read(p.att, s, 1);
  };
  p.in_tcp_closed = [&](wh_sock, uint64_t user, int, int) { at_close = p.received(user); };
  // on_tcp_closed() may still be running when its event is seen: asked for on its thread.
  auto seen_at_close = [&] {
    std::string out;
    CHECK(p.on_io([&] { out = at_close; }));
    return out;
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());

  // Paused from inside on_tcp_read(): what the peer sends then, and its close, wait for paused 0.
  CHECK(p.on_io([&] { p.connect(peer.port, 1); }));
  int conn = peer.accept();
  CHECK(conn >= 0);
  Listen::send(conn, "one");
  CHECK(wait_for([&] { return p.received(1) == "one" && same_rc.load() != -1; }));
  CHECK_EQ(paused_rc.load(), WH_OK);
  CHECK_EQ(same_rc.load(), WH_OK);
  Listen::send(conn, "two");
  ::close(conn);
  std::this_thread::sleep_for(Ms(150));
  CHECK(p.received(1) == "one");
  CHECK_EQ(p.count("closed:"), 0);
  std::string inside_call;
  CHECK(p.on_io([&] {
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 0), WH_OK);
    inside_call = p.received(1);
  }));
  CHECK(inside_call == "one");
  CHECK(p.wait_event("closed:1:16"));
  CHECK(seen_at_close() == "onetwo");  // the bytes before the close

  // Paused while the host reads: what it had read already is held, and comes first after paused 0,
  // from the loop and not from inside the call. The close after it comes after it.
  CHECK(p.on_io([&] { p.connect(peer.port, 2); }));
  conn = peer.accept();
  CHECK(conn >= 0);
  CHECK(p.wait_event("connected:2:0"));
  CHECK(p.on_io([&] { CHECK_EQ(host->tcp_pause_read(p.att, sock, 1), WH_OK); }));
  Listen::send(conn, "three");
  std::this_thread::sleep_for(Ms(100));
  CHECK(p.received(2).empty());
  // Unpaused and paused again before the loop came to it: still held.
  CHECK(p.on_io([&] {
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 0), WH_OK);
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 1), WH_OK);
  }));
  Listen::send(conn, "four");
  ::close(conn);
  std::this_thread::sleep_for(Ms(100));
  CHECK(p.received(2).empty());
  CHECK(p.on_io([&] {
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 0), WH_OK);
    inside_call = p.received(2);
  }));
  CHECK(inside_call.empty());
  CHECK(p.wait_event("closed:2:16"));
  CHECK(seen_at_close() == "threefour");
  // Writes go on while reads are paused.
  CHECK(p.on_io([&] { p.connect(peer.port, 3); }));
  conn = peer.accept();
  CHECK(conn >= 0);
  CHECK(p.wait_event("connected:3:0"));
  CHECK(p.on_io([&] {
    CHECK_EQ(host->tcp_pause_read(p.att, sock, 1), WH_OK);
    CHECK_EQ(p.write(sock, 3, {"written while paused"}), WH_OK);
  }));
  CHECK(Listen::recv(conn, 20) == "written while paused");
  CHECK(p.wait_event("written:3:0"));
  ::close(conn);
  host->release(p.att);
  CHECK(p.wait_ended());
  CHECK_EQ(p.count("closed:3"), 0);  // the attachment ended first
  p.check_whole(p.posts.load());
}

// A socket that fails with a write in flight: on_tcp_written(WH_E_IO), then on_tcp_closed().
void test_tcp_write_fails() {
  for (int variant = 0; variant < 3; ++variant) {
    Fixture f;
    Listen peer;
    Plugin p;
    p.with_tcp = true;
    std::atomic<int> again{-1}, closed_inside{-1};
    p.in_connected = [&](wh_sock sock, uint64_t user, int, int) {
      CHECK_EQ(p.write(sock, user, {std::string(32 * 1024 * 1024, 'w')}), WH_OK);
    };
    p.in_written = [&](wh_sock sock, uint64_t user, int error) {
      CHECK_EQ(error, WH_E_IO);
      // 1: one more write on the socket that failed: it fails as well, before on_tcp_closed().
      if (variant == 1 && again.load() == -1) again = p.write(sock, user, {"more"});
      // 2: the plugin closes it in between: no on_tcp_closed().
      if (variant == 2) closed_inside = host->tcp_close(p.att, sock);
    };
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    CHECK(p.on_io([&] { p.connect(peer.port, 5); }));
    const int conn = peer.accept();
    CHECK(conn >= 0);
    CHECK(Listen::recv(conn, 1) == "w");
    Listen::reset(conn);
    CHECK(p.wait_event("written:5:15"));
    if (variant == 2) {
      std::this_thread::sleep_for(Ms(100));
      CHECK_EQ(closed_inside.load(), WH_OK);
      CHECK_EQ(p.count("closed:"), 0);
    } else {
      CHECK(p.wait_event("closed:5:15"));
      const auto all = p.seen();
      const size_t written = index_of(all, "written:5:15");
      const std::vector<std::string> tail(all.begin() + static_cast<long>(written), all.end());
      const std::vector<std::string> once = {"written:5:15", "closed:5:15"};
      const std::vector<std::string> twice = {"written:5:15", "written:5:15", "closed:5:15"};
      CHECK(tail == (variant == 1 ? twice : once));
      if (variant == 1) CHECK_EQ(again.load(), WH_OK);
    }
    host->release(p.att);
    CHECK(p.wait_ended());
    p.check_whole(p.posts.load());
  }
}

// ---------------------------------------------------------------- byte entry
const std::string kBig = [] {
  std::string s(4 * 1024 * 1024, 'x');
  for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>('a' + i % 26);
  return s;
}();

struct Held {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> exchanges;
  void take(std::shared_ptr<Exchange> ex) {
    std::lock_guard lk(mu);
    exchanges.push_back(std::move(ex));
  }
  size_t size() {
    std::lock_guard lk(mu);
    return exchanges.size();
  }
  void drop() {
    std::vector<std::shared_ptr<Exchange>> all;
    {
      std::lock_guard lk(mu);
      all.swap(exchanges);
    }
    for (auto& ex : all) ex->abort();
  }
};

// Answers with what the server takes the peer for.
RequestHandler who(Held* held = nullptr) {
  return [held](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/big") return ex->respond(200, {}, Payload::from_string(std::string(kBig)), nullptr);
    if (ex->head.target == "/hold" && held) return held->take(std::move(ex));
    if (ex->head.target == "/cut") {  // a body that the server gives up after its first part
      ex->start_response(200, {}, nullptr);
      return ex->write(Payload::from_string("part;"), [ex](Error) { ex->abort(); });
    }
    ex->respond(200, {},
                Payload::from_string("peer=" + ex->peer.address + " port=" + std::to_string(ex->peer.port) +
                                     " listener=" + std::to_string(ex->peer.listener) + ";"),
                nullptr);
  };
}

const char kGet[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
const char kLast[] = "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

int count_of(const std::string& in, const std::string& what) {
  int n = 0;
  for (size_t at = in.find(what); at != std::string::npos; at = in.find(what, at + 1)) ++n;
  return n;
}

void test_conn_serves_requests() {
  const long before = baseline();
  Fixture f(2, {}, who());
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn c = 0, six = 0, mapped = 0;
  int rc = -1, fed = -1;
  // Fed at once, in the call that opened it.
  CHECK(p.on_io([&] {
    c = p.open(1, &rc);
    fed = p.feed(c, kGet);
  }));
  CHECK_EQ(rc, WH_OK);
  CHECK_EQ(fed, WH_OK);
  CHECK(c != 0);
  const std::string listener = "listener=" + std::to_string(f.id) + ";";
  CHECK(wait_for([&] { return p.output(1).find("peer=203.0.113.7 port=4321 " + listener) != std::string::npos; }));
  CHECK(p.output(1).rfind("HTTP/1.1 200", 0) == 0);
  CHECK_EQ(f.srv.server->core()->connection_count(f.id), 1u);
  // In pieces, and more than one request.
  CHECK(p.on_io([&] {
    const std::string_view request(kLast);
    CHECK_EQ(p.feed(c, request.substr(0, 5)), WH_OK);
    CHECK_EQ(p.feed(c, {}), WH_OK);
    CHECK_EQ(host->conn_feed(p.att, c, nullptr, 0), WH_OK);
    CHECK_EQ(p.feed(c, request.substr(5)), WH_OK);
  }));
  CHECK(p.wait_event("conn_closed:1:0"));
  CHECK_EQ(count_of(p.output(1), "peer=203.0.113.7"), 2);
  // Server closed: feeding and pausing do nothing, and conn_close() ends the handle.
  CHECK(p.on_io([&] {
    CHECK_EQ(p.feed(c, kGet), WH_OK);
    CHECK_EQ(p.pause_output(c, 1), WH_OK);
    CHECK_EQ(p.pause_output(c, 0), WH_OK);
    CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK);
    CHECK_EQ(host->conn_close(p.att, c, 0), WH_E_STALE);
    CHECK_EQ(p.feed(c, kGet), WH_E_STALE);
    CHECK_EQ(p.pause_output(c, 1), WH_E_STALE);
    CHECK_EQ(host->tcp_close(p.att, c), WH_E_STALE);
  }));
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  // IPv6, and an IPv4-mapped address, which is the IPv4 address to the server.
  CHECK(p.on_io([&] {
    six = p.open(2, &rc, "2001:db8::5", 0);
    CHECK_EQ(rc, WH_OK);
    mapped = p.open(3, &rc, "::ffff:198.51.100.9", 99);
    CHECK_EQ(rc, WH_OK);
    CHECK(six != c && mapped != six && six != 0 && mapped != 0);
    CHECK_EQ(p.feed(six, kLast), WH_OK);
    CHECK_EQ(p.feed(mapped, kLast), WH_OK);
  }));
  CHECK(p.wait_event("conn_closed:2:0") && p.wait_event("conn_closed:3:0"));
  CHECK(p.output(2).find("peer=2001:db8::5 port=0 ") != std::string::npos);
  CHECK(p.output(3).find("peer=198.51.100.9 port=99 ") != std::string::npos);
  CHECK_EQ(p.count("conn_closed:"), 3);
  CHECK_EQ(p.count("wanted:"), 0);
  // The two are left open: the end of the attachment ends them.
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  CHECK(wait_for([&] { return conn::live_attachments() == before; }));
}

void test_conn_is_refused() {
  ServerConfig cfg;
  cfg.limits.exempt_clients = {"10.0.0.0/8", "fd00::/8"};
  cfg.limits.max_connections_per_client = 1;
  Held held;
  Fixture f(2, cfg, who(&held));
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn first = 0;
  CHECK(p.on_io([&] {
    int rc = -1;
    const wh_conn untouched = 4711;
    // Section 9: no address of a client, or one the server trusts (IPv4-mapped counts as IPv4).
    // Nor the machine itself, whatever the configuration says: the server's own rules take loopback
    // for trusted.
    for (const char* ip : {"0.0.0.0", "::", "::ffff:0.0.0.0", "10.1.2.3", "::ffff:10.200.0.1", "fd12::1", "127.0.0.1",
                           "127.255.255.254", "127.0.0.0", "::1", "::ffff:127.0.0.1", "::ffff:127.9.9.9"}) {
      wh_conn_open o{};
      o.size = WH_CONN_OPEN_SIZE_1_0;
      o.remote = Plugin::address(ip, 1);
      wh_conn c = untouched;
      CHECK_EQ(host->conn_open(p.att, &o, &c), WH_E_ADDRESS);
      CHECK_EQ(c, untouched);
    }
    // What lies next to loopback is an address like any other.
    for (const char* ip : {"126.255.255.255", "128.0.0.0", "::2", "::ffff:128.0.0.1"}) {
      const wh_conn c = p.open(9, &rc, ip);
      CHECK_EQ(rc, WH_OK);
      CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK);
    }
    // The server's limit per client.
    first = p.open(1, &rc);
    CHECK_EQ(rc, WH_OK);
    CHECK_EQ(p.open(2, &rc), 0u);
    CHECK_EQ(rc, WH_E_LIMIT);
    p.open(2, &rc, "::ffff:203.0.113.7");
    CHECK_EQ(rc, WH_E_LIMIT);
    const wh_conn other = p.open(3, &rc, "203.0.113.8");
    CHECK_EQ(rc, WH_OK);
    CHECK_EQ(host->conn_close(p.att, other, 0), WH_OK);
    // What is no address at all.
    wh_conn_open o{};
    o.size = WH_CONN_OPEN_SIZE_1_0;
    o.remote = Plugin::address("203.0.113.9", 1);
    o.remote.family = 5;
    wh_conn c = untouched;
    CHECK_EQ(host->conn_open(p.att, &o, &c), WH_E_INVALID);
    o.remote = Plugin::address("203.0.113.9", 1);
    o.remote.bytes[9] = 1;  // beyond the four of IPv4
    CHECK_EQ(host->conn_open(p.att, &o, &c), WH_E_INVALID);
    CHECK_EQ(c, untouched);
  }));
  // The client is gone (conn_close() of an open connection): its place is free again.
  CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, first, 0), WH_OK); }));
  int rc = -1;
  wh_conn next = 0;
  CHECK(wait_for([&] {
    CHECK(p.on_io([&] { next = p.open(4, &rc); }));
    return rc == WH_OK;
  }));
  CHECK_EQ(p.count("conn_closed:"), 0);
  // A connection counts from conn_open() to conn_close() (section 7): one that the server has closed
  // keeps its place for as long as the plugin has its output to pass on.
  CHECK(p.on_io([&] { CHECK_EQ(p.feed(next, kLast), WH_OK); }));
  CHECK(p.wait_event("conn_closed:4:0"));
  std::this_thread::sleep_for(Ms(50));  // the server's own connection is gone by now
  CHECK(p.on_io([&] {
    CHECK_EQ(p.open(5, &rc), 0u);
    CHECK_EQ(rc, WH_E_LIMIT);
    CHECK_EQ(host->conn_close(p.att, next, 0), WH_OK);
    CHECK(p.open(6, &rc) != 0);  // at once: the place went with the call
    CHECK_EQ(rc, WH_OK);
  }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// From inside on_conn_*: the host takes what the plugin says and calls no on_conn_* before the one
// that runs has returned (section 6).
void test_conn_calls_from_inside() {
  Fixture f(2, {}, who());
  Plugin p;
  p.with_conn = true;
  std::atomic<int> fed{-1}, paused{-1}, resumed{-1}, closed{-1}, closed_again{-1}, opened{-1};
  std::atomic<int> outputs_at_feed{-1}, outputs_after_feed{-1};
  p.in_output = [&](wh_conn c, uint64_t user, const uint8_t*, size_t) {
    if (user != 1 || fed.load() != -1) return;
    outputs_at_feed = p.outputs.load();
    fed = p.feed(c, kLast);
    paused = p.pause_output(c, 1);
    resumed = p.pause_output(c, 0);
    // One more connection, opened and fed from in here: its answer waits as well.
    int rc = -1;
    const wh_conn other = p.open(2, &rc, "203.0.113.50");
    opened = rc;
    CHECK_EQ(p.feed(other, kLast), WH_OK);
    outputs_after_feed = p.outputs.load();
  };
  p.in_conn_closed = [&](wh_conn c, uint64_t user, int) {
    if (user != 1) return;
    closed = host->conn_close(p.att, c, 0);
    closed_again = host->conn_close(p.att, c, 0);
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  CHECK(p.on_io([&] { CHECK_EQ(p.feed(p.open(1), kGet), WH_OK); }));
  CHECK(p.wait_event("conn_closed:1:0") && p.wait_event("conn_closed:2:0"));
  CHECK_EQ(fed.load(), WH_OK);
  CHECK_EQ(paused.load(), WH_OK);
  CHECK_EQ(resumed.load(), WH_OK);
  CHECK_EQ(opened.load(), WH_OK);
  CHECK_EQ(closed.load(), WH_OK);
  CHECK_EQ(closed_again.load(), WH_E_STALE);
  CHECK_EQ(outputs_at_feed.load(), outputs_after_feed.load());
  CHECK_EQ(count_of(p.output(1), "peer=203.0.113.7"), 2);
  CHECK_EQ(count_of(p.output(2), "peer=203.0.113.50"), 1);
  CHECK_EQ(p.conn_nested.load(), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

void test_conn_output_pauses() {
  Fixture f(2, {}, who());
  Plugin p;
  p.with_conn = true;
  wh_info info{};
  info.size = WH_INFO_SIZE_1_0;
  std::atomic<int> paused{-1};
  p.in_output = [&](wh_conn c, uint64_t, const uint8_t*, size_t) {
    if (paused.load() == -1) paused = p.pause_output(c, 1);  // from inside the call
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn c = 0;
  CHECK(p.on_io([&] {
    CHECK_EQ(host->info(p.att, &info), WH_OK);
    c = p.open(1);
    CHECK_EQ(p.feed(c, "GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"), WH_OK);
  }));
  CHECK(wait_for([&] { return p.outputs.load() >= 1; }));
  std::this_thread::sleep_for(Ms(150));
  CHECK_EQ(paused.load(), WH_OK);
  CHECK_EQ(p.outputs.load(), 1);
  CHECK(p.output(1).size() <= info.conn_output_max);
  CHECK_EQ(p.count("conn_closed:"), 0);
  // Paused and unpaused in one go is the state it had; unpaused, the rest comes.
  CHECK(p.on_io([&] {
    CHECK_EQ(p.pause_output(c, 1), WH_OK);
    CHECK_EQ(p.outputs.load(), 1);
    CHECK_EQ(p.pause_output(c, 0), WH_OK);
  }));
  CHECK(p.wait_event("conn_closed:1:0"));
  const std::string all = p.output(1);
  const size_t body = all.find("\r\n\r\n");
  CHECK(body != std::string::npos);
  CHECK(all.substr(body + 4) == kBig);
  CHECK(static_cast<uint32_t>(p.biggest_output.load()) <= info.conn_output_max);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

void test_conn_input_is_bounded() {
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Fixture f(2, cfg, who(&held));
  Plugin p;
  p.with_conn = true;
  wh_info info{};
  info.size = WH_INFO_SIZE_1_0;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn c = 0;
  CHECK(p.on_io([&] {
    CHECK_EQ(host->info(p.att, &info), WH_OK);
    c = p.open(1);
    CHECK_EQ(p.feed(c, "POST /hold HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000000\r\n\r\n"), WH_OK);
  }));
  CHECK(wait_for([&] { return held.size() == 1; }));
  // Nobody reads the body: the host says "enough" long before all of it was fed, and takes what
  // is fed after that all the same.
  size_t fed = 0;
  auto enough = [&] { return p.count("wanted:1:0") > p.count("wanted:1:1"); };
  while (fed < 64u * 256 * 1024) {
    if (enough() && !wait_for([&] { return !enough(); }, 100)) break;
    CHECK(p.on_io([&] { CHECK_EQ(p.feed(c, std::string_view(kBig).substr(0, 256 * 1024)), WH_OK); }));
    fed += 256 * 1024;
  }
  CHECK(p.count("wanted:1:0") >= 1);
  CHECK(fed <= 8u * 1024 * 1024);
  CHECK(p.on_io([&] { CHECK_EQ(p.feed(c, std::string_view(kBig).substr(0, 256 * 1024)), WH_OK); }));
  // The server gives the request up: the connection is reset, and the handle is the plugin's to end.
  held.drop();
  CHECK(wait_for([&] { return p.count("conn_closed:1:") == 1; }));
  CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK); }));
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// on_conn_closed(reset): 1 where the server would reset a socket, which is where nothing else tells
// the client that the answer was cut short; 0 otherwise, also for an answer that is not whole.
void test_conn_reset() {
  Fixture f(2, {}, who());
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn old = 0, chunked = 0;
  CHECK(p.on_io([&] {
    old = p.open(1);
    CHECK_EQ(p.feed(old, "GET /cut HTTP/1.0\r\n\r\n"), WH_OK);  // the body ends where the connection does
    chunked = p.open(2, nullptr, "203.0.113.8");
    CHECK_EQ(p.feed(chunked, "GET /cut HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK);  // the framing shows the cut
  }));
  CHECK(wait_for([&] { return p.count("conn_closed:") == 2; }));
  CHECK(p.saw("conn_closed:1:1"));
  CHECK(p.saw("conn_closed:2:0"));
  CHECK(p.output(1).find("part;") != std::string::npos);
  CHECK(p.output(2).find("part;") != std::string::npos);
  CHECK(p.output(2).find("\r\n0\r\n") == std::string::npos);  // no last chunk
  CHECK(p.on_io([&] {
    CHECK_EQ(host->conn_close(p.att, old, 0), WH_OK);
    CHECK_EQ(host->conn_close(p.att, chunked, 0), WH_OK);
  }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// What a handler got of a request body, read to its end.
struct BodyRead {
  std::string data;
  Error error;  // none: the whole body
};
BodyRead read_all(const std::shared_ptr<Exchange>& ex) {
  auto got = std::make_shared<BodyRead>();
  auto done = std::make_shared<std::promise<void>>();
  auto step = std::make_shared<std::function<void()>>();
  *step = [ex, got, done, weak = std::weak_ptr<std::function<void()>>(step)] {
    ex->read_body([got, done, next = weak.lock()](Payload chunk, bool eof, Error err) {
      got->data.append(chunk.data, chunk.size);
      if (err) got->error = std::move(err);
      if (err || eof || !next) return done->set_value();
      (*next)();
    });
  };
  (*step)();
  BodyRead out;
  if (done->get_future().wait_for(std::chrono::seconds(20)) != std::future_status::ready) {
    out.error = Error::make(ErrorKind::timeout, "the test's read did not end");
    return out;
  }
  out = *got;
  return out;
}

std::string post_head(const char* target, size_t length) {
  return std::string("POST ") + target + " HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(length) +
         "\r\n\r\n";
}

// conn_close(conn, reset) of an open connection whose handler does not read. reset 0: all that was
// fed stays for the handler. reset 1, and any value that is not 0: what the server has not read is
// dropped, and its memory is free when the call returns, while the handler still holds the request.
void test_conn_close_reset() {
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Fixture f(2, cfg, who(&held));
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  const size_t read_ahead = cfg.limits.body_high_water + 256 * 1024;  // what the server may have taken, at most
  CHECK(kBig.size() >= read_ahead + 2 * 1024 * 1024);
  uint64_t user = 0;
  for (int reset : {0, 1, 2, -1}) {
    ++user;
    const std::string at = std::to_string(user);
    wh_conn c = 0;
    CHECK(p.on_io([&] {
      c = p.open(user, nullptr, ("203.0.113." + std::to_string(30 + user)).c_str());
      CHECK_EQ(p.feed(c, post_head("/hold", kBig.size())), WH_OK);
    }));
    CHECK(wait_for([&] { return held.size() == 1; }));
    // The whole body, in pieces. The server stops reading it and says so; it is taken all the same.
    for (size_t off = 0; off < kBig.size(); off += 256 * 1024)
      CHECK(p.on_io([&] { CHECK_EQ(p.feed(c, std::string_view(kBig).substr(off, 256 * 1024)), WH_OK); }));
    // The server may have asked for more in between (a slow one drains what it has first): what
    // counts is that it wants none now.
    CHECK(wait_for([&] {
      const auto events = p.seen();
      for (auto e = events.rbegin(); e != events.rend(); ++e)
        if (e->rfind("wanted:" + at + ":", 0) == 0) return *e == "wanted:" + at + ":0";
      return false;
    }));
    std::this_thread::sleep_for(Ms(50));  // the server has read what it reads without the handler
    long long before = 0, after = 0;
    CHECK(p.on_io([&] {
      before = g_live_bytes.load();
      CHECK_EQ(host->conn_close(p.att, c, reset), WH_OK);
      after = g_live_bytes.load();
      CHECK_EQ(host->conn_close(p.att, c, reset), WH_E_STALE);  // whatever the value: the handle has ended
      CHECK_EQ(p.feed(c, "more"), WH_E_STALE);
    }));
    const long long freed = before - after;
    if (reset) {
      // Free when the call returns, and the handler has not moved.
      CHECK(freed >= static_cast<long long>(kBig.size() - read_ahead));
    } else {
      CHECK(freed < 64 * 1024);
    }
    CHECK_EQ(held.size(), 1u);
    std::shared_ptr<Exchange> ex;
    {
      std::lock_guard lk(held.mu);
      ex = held.exchanges.at(0);
    }
    const BodyRead got = read_all(ex);
    if (reset) {
      // What the server had read before, then the error of a socket that was reset.
      CHECK(got.error.kind == ErrorKind::closed);
      CHECK(got.data.size() <= read_ahead);
      CHECK(got.data == kBig.substr(0, got.data.size()));
    } else {
      CHECK(!got.error);
      CHECK(got.data == kBig);
    }
    ex.reset();
    held.drop();
    CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
    CHECK_EQ(p.count("conn_closed:"), 0);  // the handle had ended: nothing is said of the server's close
    CHECK_EQ(p.outputs.load(), 0);
  }
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// reset 1 from inside the functions of the connection: the memory is free when conn_close() returns
// there too, also what the host kept of a conn_feed() from inside. And after on_conn_closed(), where
// it changes nothing.
void test_conn_close_reset_from_inside() {
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Fixture f(2, cfg, who(&held));
  Plugin p;
  p.with_conn = true;
  std::atomic<long long> freed_in_wanted{-1}, freed_in_output{-1};
  std::atomic<int> rc_in_wanted{-1}, rc_in_output{-1}, rc_in_closed{-1}, fed_in_output{-1};
  p.in_wanted = [&](wh_conn c, uint64_t user, int wanted) {
    if (user != 1 || wanted) return;
    const long long before = g_live_bytes.load();
    rc_in_wanted = host->conn_close(p.att, c, 1);
    freed_in_wanted = before - g_live_bytes.load();
  };
  std::atomic<int> whole_in_output{-1}, same_in_output{-1};
  std::string seen;
  seen.reserve(64 * 1024);
  p.in_output = [&](wh_conn c, uint64_t user, const uint8_t* data, size_t size) {
    if (user != 2 || rc_in_output.load() != -1) return;
    const std::string_view given(reinterpret_cast<const char*>(data), size);
    seen.assign(given);
    // A small head and its body come in one call, from a buffer of the connection.
    whole_in_output = given.find("\r\n\r\npeer=203.0.113.32") != std::string_view::npos && given.back() == ';';
    fed_in_output = p.feed(c, std::string_view(kBig).substr(0, 2 * 1024 * 1024));  // kept: this is inside
    const long long before = g_live_bytes.load();
    rc_in_output = host->conn_close(p.att, c, 1);
    freed_in_output = before - g_live_bytes.load();
    same_in_output = given == seen;  // the bytes of this call stay until it returns
  };
  p.in_conn_closed = [&](wh_conn c, uint64_t user, int) {
    if (user == 3) rc_in_closed = host->conn_close(p.att, c, 1);
  };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // 1: one call feeds far more than the server takes, and the host says "enough" from inside it.
  wh_conn one = 0;
  CHECK(p.on_io([&] {
    one = p.open(1);
    CHECK_EQ(p.feed(one, post_head("/hold", kBig.size())), WH_OK);
  }));
  CHECK(wait_for([&] { return held.size() == 1; }));
  CHECK(p.on_io([&] {
    CHECK_EQ(p.feed(one, kBig), WH_OK);
    CHECK_EQ(p.feed(one, "more"), WH_E_STALE);  // closed from inside that call
  }));
  CHECK_EQ(rc_in_wanted.load(), WH_OK);
  CHECK(freed_in_wanted.load() >= 2 * 1024 * 1024);
  std::shared_ptr<Exchange> ex;
  {
    std::lock_guard lk(held.mu);
    ex = held.exchanges.at(0);
  }
  const BodyRead got = read_all(ex);
  CHECK(got.error.kind == ErrorKind::closed);
  CHECK(got.data.size() < kBig.size() - 2 * 1024 * 1024);
  ex.reset();
  held.drop();
  // 2: an answer comes, and from inside on_conn_output() the plugin feeds and resets.
  CHECK(p.on_io([&] { CHECK_EQ(p.feed(p.open(2, nullptr, "203.0.113.32"), kGet), WH_OK); }));
  CHECK(wait_for([&] { return rc_in_output.load() != -1; }));
  CHECK_EQ(fed_in_output.load(), WH_OK);
  CHECK_EQ(rc_in_output.load(), WH_OK);
  CHECK_EQ(whole_in_output.load(), 1);
  CHECK_EQ(same_in_output.load(), 1);
  CHECK(freed_in_output.load() >= 2 * 1024 * 1024 - 64 * 1024);  // but for what other threads took meanwhile
  // 3: the server closed first. reset 1 is then what reset 0 is: the answer was handed over whole.
  CHECK(p.on_io([&] { CHECK_EQ(p.feed(p.open(3, nullptr, "203.0.113.33"), kLast), WH_OK); }));
  CHECK(p.wait_event("conn_closed:3:0"));
  CHECK(wait_for([&] { return rc_in_closed.load() != -1; }));
  CHECK_EQ(rc_in_closed.load(), WH_OK);
  CHECK(p.output(3).find("peer=203.0.113.33") != std::string::npos);
  // 4: the same from outside, after the function has returned.
  wh_conn four = 0;
  CHECK(p.on_io([&] {
    four = p.open(4, nullptr, "203.0.113.34");
    CHECK_EQ(p.feed(four, kLast), WH_OK);
  }));
  CHECK(p.wait_event("conn_closed:4:0"));
  CHECK(p.on_io([&] {
    CHECK_EQ(host->conn_close(p.att, four, 1), WH_OK);
    CHECK_EQ(host->conn_close(p.att, four, 1), WH_E_STALE);
  }));
  CHECK(p.output(4).find("peer=203.0.113.34") != std::string::npos);
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  CHECK_EQ(p.count("conn_closed:"), 2);  // 3 and 4: the two that the server closed
  CHECK_EQ(p.conn_nested.load(), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// A handler that waits for the body when the client goes: it gets from conn_close(conn, reset) what
// it gets from a socket that was closed (0) or reset (1) at the same point.
void test_conn_close_is_what_a_socket_does() {
  struct Results {
    std::mutex mu;
    std::map<std::string, BodyRead> by_target;
    std::atomic<int> waiting{0};
  } results;
  Fixture f(2, {}, [&results](std::shared_ptr<Exchange> ex) {
    ++results.waiting;
    std::thread([&results, ex] {
      BodyRead got = read_all(ex);
      {
        std::lock_guard lk(results.mu);
        results.by_target[ex->head.target] = std::move(got);
      }
      ex->abort();
    }).detach();
  });
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  const std::string part(100, 'p');
  auto result = [&](const std::string& target) {
    BodyRead out;
    CHECK(wait_for([&] {
      std::lock_guard lk(results.mu);
      return results.by_target.count(target) == 1;
    }));
    std::lock_guard lk(results.mu);
    out = results.by_target[target];
    return out;
  };
  uint64_t user = 0;
  for (int reset : {0, 1}) {
    const std::string name = reset ? "reset" : "closed";
    // Through the byte entry.
    wh_conn c = 0;
    const int waiting = results.waiting.load();
    CHECK(p.on_io([&] {
      c = p.open(++user, nullptr, reset ? "203.0.113.41" : "203.0.113.40");
      CHECK_EQ(p.feed(c, post_head(("/conn-" + name).c_str(), 1000000) + part), WH_OK);
    }));
    CHECK(wait_for([&] { return results.waiting.load() == waiting + 1; }));
    std::this_thread::sleep_for(Ms(100));  // the reader has what came and waits for more
    CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, reset), WH_OK); }));
    // A socket of the same server.
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(f.srv.port);
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK_EQ(::connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof(to)), 0);
    const std::string request = post_head(("/socket-" + name).c_str(), 1000000) + part;
    CHECK_EQ(::send(fd, request.data(), request.size(), MSG_NOSIGNAL), static_cast<ssize_t>(request.size()));
    CHECK(wait_for([&] { return results.waiting.load() == waiting + 2; }));
    std::this_thread::sleep_for(Ms(100));
    if (reset) {
      linger l{1, 0};
      ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
    }
    ::close(fd);
    const BodyRead of_conn = result("/conn-" + name), of_socket = result("/socket-" + name);
    CHECK(of_socket.error.kind == ErrorKind::closed);
    CHECK(of_conn.error.kind == of_socket.error.kind);
    CHECK_EQ(of_conn.error.message, of_socket.error.message);
    CHECK_EQ(of_conn.data, of_socket.data);
    CHECK_EQ(of_conn.data, part);
  }
  CHECK(wait_for([&] { return f.srv.server->connection_count() == 0; }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// conn_close() of an open connection: the client is gone. Nothing is called for it any more.
void test_conn_close_while_open() {
  Held held;
  Fixture f(2, {}, who(&held));
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn c = 0;
  CHECK(p.on_io([&] {
    c = p.open(1);
    CHECK_EQ(p.feed(c, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK);
  }));
  CHECK(wait_for([&] { return held.size() == 1; }));
  CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK); }));
  // What was fed before the close is still read by the server: fed and closed in one go.
  CHECK(p.on_io([&] {
    const wh_conn d = p.open(2, nullptr, "203.0.113.20");
    CHECK_EQ(p.feed(d, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK);
    CHECK_EQ(host->conn_close(p.att, d, 0), WH_OK);
  }));
  CHECK(wait_for([&] { return held.size() == 2; }));
  held.drop();
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  CHECK_EQ(p.count("conn_closed:"), 0);
  CHECK_EQ(p.outputs.load(), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// The listener closes with connections open: the attachment ends when the plugin has closed the
// last of them, and at the deadline whatever it has open (section 8).
void test_drain_with_connections() {
  // The plugin closes them: WH_END_LISTENER_CLOSED.
  {
    Fixture f(2, {}, who());
    Plugin p;
    p.with_conn = true;
    std::atomic<int> opened_in_drain{-1};
    p.in_drain = [&] {
      int rc = 0;
      p.open(9, &rc);
      opened_in_drain = rc;
    };
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    wh_conn a = 0, b = 0;
    CHECK(p.on_io([&] {
      a = p.open(1);
      b = p.open(2, nullptr, "203.0.113.30");
    }));
    Waiter closed;
    CHECK(f.srv.server->close_adopted(f.id, 5.0, closed.done()));
    // on_drain() counts before it calls in_drain: the answer of its conn_open() is there a moment later.
    CHECK(wait_for([&] { return p.drains.load() == 1 && opened_in_drain.load() != -1; }));
    CHECK_EQ(opened_in_drain.load(), WH_E_LISTENER_CLOSED);
    // The server closes the idle connections; the handles are still the plugin's.
    CHECK(p.wait_event("conn_closed:1:0") && p.wait_event("conn_closed:2:0"));
    std::this_thread::sleep_for(Ms(100));
    CHECK_EQ(p.ends.load(), 0);
    CHECK(!closed.ready(0));
    int rc = -1;
    CHECK(p.on_io([&] {
      CHECK_EQ(host->conn_close(p.att, a, 0), WH_OK);
      p.open(9, &rc);
    }));
    CHECK_EQ(rc, WH_E_LISTENER_CLOSED);
    std::this_thread::sleep_for(Ms(50));
    CHECK_EQ(p.ends.load(), 0);  // one is left
    // The last one, from inside a task: the task ends, then the attachment.
    CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, b, 0), WH_OK); }));
    CHECK(p.wait_ended());
    CHECK(closed.ready());
    CHECK_EQ(p.reason.load(), WH_END_LISTENER_CLOSED);
    host->release(p.att);
    p.check_whole(p.posts.load());
  }
  // It does not: WH_END_FORCED at the deadline.
  {
    Held held;
    Fixture f(2, {}, who(&held));
    Plugin p;
    p.with_conn = true;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    CHECK(p.on_io([&] { CHECK_EQ(p.feed(p.open(1), "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK); }));
    CHECK(wait_for([&] { return held.size() == 1; }));
    Waiter closed;
    const uint64_t asked = now_ns();
    CHECK(f.srv.server->close_adopted(f.id, 0.3, closed.done()));
    CHECK(p.wait_ended());
    CHECK(now_ns() - asked >= 250'000'000ull);
    CHECK_EQ(p.drains.load(), 1);
    CHECK_EQ(p.reason.load(), WH_END_FORCED);
    held.drop();
    CHECK(closed.ready());
    CHECK_EQ(f.srv.server->core()->connection_count(f.id), 0u);
    host->release(p.att);
    p.check_whole(p.posts.load());
  }
}

// The attachment ends with a socket and connections open: detached from inside on_conn_output(),
// and by the engine's stop. Nothing is called for a handle after the end.
void test_end_with_handles_open() {
  for (bool engine_stops : {false, true}) {
    const long before = baseline();
    Held held;
    Fixture f(2, {}, who(&held));
    Listen peer;
    Plugin p;
    p.with_conn = p.with_tcp = true;
    wh_sock sock = 0;
    wh_conn idle = 0;
    std::atomic<int> detached{-1}, after_feed{-1}, after_close{-1}, after_tcp{-1}, after_open{-1};
    p.in_connected = [&](wh_sock s, uint64_t, int, int) { sock = s; };
    p.in_output = [&](wh_conn c, uint64_t, const uint8_t*, size_t) {
      if (engine_stops || detached.load() != -1) return;
      detached = host->detach(p.att);
      // Every handle has ended with that.
      after_feed = p.feed(c, kGet);
      after_close = host->conn_close(p.att, idle, 0);
      after_tcp = host->tcp_close(p.att, sock);
      int rc = 0;
      p.open(5, &rc);
      after_open = rc;
    };
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    CHECK(p.on_io([&] {
      p.connect(peer.port, 1);
      idle = p.open(2, nullptr, "203.0.113.40");
      CHECK_EQ(p.feed(p.open(3, nullptr, "203.0.113.41"), "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK);
    }));
    const int conn = peer.accept();
    CHECK(conn >= 0);
    CHECK(p.wait_event("connected:1:0"));
    CHECK(wait_for([&] { return held.size() == 1; }));
    // What the peer of the socket sees while on_end() runs: 1 the close, 0 nothing. It may take the
    // system a moment to bring the close over (macOS), but it was sent before on_end().
    std::atomic<int> peer_at_end{-1};
    p.in_end = [&] {
      pollfd fd{conn, POLLIN, 0};
      char byte;
      peer_at_end = ::poll(&fd, 1, 2000) == 1 && ::recv(conn, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
    };
    if (engine_stops) {
      f.engine->stop();
      // Section 8: on_end() has returned by now, and the socket was closed before it was called.
      CHECK(p.end_returned.load());
      CHECK_EQ(peer_at_end.load(), 1);
      CHECK_EQ(p.reason.load(), WH_END_ENGINE_STOPPED);
      CHECK(Listen::gone(conn, 0));
      held.drop();
    } else {
      CHECK(p.on_io([&] { CHECK_EQ(p.feed(p.open(4, nullptr, "203.0.113.42"), kGet), WH_OK); }));
      CHECK(p.wait_ended());
      CHECK_EQ(p.reason.load(), WH_END_DETACHED);
      CHECK_EQ(detached.load(), WH_OK);
      CHECK_EQ(after_feed.load(), WH_E_STOPPED);
      CHECK_EQ(after_close.load(), WH_E_STOPPED);
      CHECK_EQ(after_tcp.load(), WH_E_STOPPED);
      CHECK_EQ(after_open.load(), WH_E_STOPPED);
      CHECK_EQ(peer_at_end.load(), 1);
      CHECK(Listen::gone(conn));  // the socket was closed
      held.drop();
      CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
    }
    ::close(conn);
    std::this_thread::sleep_for(Ms(50));
    CHECK_EQ(p.count("closed:"), 0);
    CHECK_EQ(p.count("conn_closed:"), 0);
    host->release(p.att);
    p.check_whole(p.posts.load());
    CHECK(wait_for([&] { return conn::live_attachments() == before; }));
  }
}

// Out of memory in the functions that begin something: WH_E_NOMEM and nothing was begun. conn_feed()
// never fails for it: the connection ends as one that went wrong.
void test_handles_out_of_memory() {
  Fixture f(1, {}, who());
  Listen peer;
  Plugin p;
  p.with_conn = p.with_tcp = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  // tcp_connect()
  int failed = 0;
  for (size_t n = 1; n < 64; ++n) {
    int rc = -1;
    bool hit = false;
    const wh_sock untouched = 4711;
    wh_sock sock = untouched;
    const uint64_t user = 100 + n;
    CHECK(p.on_io([&] {
      wh_tcp_connect c{};
      c.size = WH_TCP_CONNECT_SIZE_1_0;
      c.timeout_ms = 5000;
      c.host = {"127.0.0.1", 9};
      c.user = user;
      c.port = peer.port;
      t_fail_in = n;
      rc = host->tcp_connect(p.att, &c, &sock);
      hit = t_fail_in == 0;
      t_fail_in = 0;
      if (rc != WH_OK) CHECK_EQ(sock, untouched);
    }));
    if (rc == WH_OK) {
      CHECK(p.wait_event("connected:" + std::to_string(user) + ":0"));
      CHECK(p.on_io([&] { CHECK_EQ(host->tcp_close(p.att, sock), WH_OK); }));
      if (!hit) break;
      continue;
    }
    ++failed;
    CHECK_EQ(rc, WH_E_NOMEM);
  }
  CHECK(failed >= 2);
  std::this_thread::sleep_for(Ms(50));
  for (const auto& e : p.seen()) CHECK(e.rfind("connected:", 0) != 0 || e.substr(e.size() - 2) == ":0");
  // tcp_writev()
  wh_sock sock = 0;
  p.in_connected = [&](wh_sock s, uint64_t, int, int) { sock = s; };
  CHECK(p.on_io([&] { p.connect(peer.port, 1); }));
  CHECK(p.wait_event("connected:1:0"));
  int refused = 0, accepted = 0;
  for (size_t n = 1; n < 16; ++n) {
    int rc = -1;
    bool hit = false;
    CHECK(wait_for([&] { return p.count("written:1:0") == accepted; }));
    CHECK(p.on_io([&] {
      auto& kept = p.writes[1] = {"abc"};
      const wh_iovec one = {kept[0].data(), kept[0].size()};
      t_fail_in = n;
      rc = host->tcp_writev(p.att, sock, &one, 1);
      hit = t_fail_in == 0;
      t_fail_in = 0;
    }));
    if (rc == WH_OK) {
      ++accepted;
      if (!hit) break;
      continue;
    }
    ++refused;
    CHECK_EQ(rc, WH_E_NOMEM);
  }
  CHECK(accepted >= 1);
  CHECK(wait_for([&] { return p.count("written:1:0") == accepted; }));  // and none for a refused one
  CHECK_EQ(p.count("written:1:"), accepted);
  CHECK_EQ(refused, 0);  // a write allocates nothing: its memory is the socket's
  // conn_open()
  failed = 0;
  for (size_t n = 1; n < 64; ++n) {
    int rc = -1;
    bool hit = false;
    const wh_conn untouched = 4711;
    wh_conn c = untouched;
    CHECK(p.on_io([&] {
      wh_conn_open o{};
      o.size = WH_CONN_OPEN_SIZE_1_0;
      o.user = 200 + n;
      o.remote = Plugin::address("203.0.113.7", 1);
      t_fail_in = n;
      rc = host->conn_open(p.att, &o, &c);
      hit = t_fail_in == 0;
      t_fail_in = 0;
      if (rc == WH_OK)
        CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK);
      else
        CHECK_EQ(c, untouched);
    }));
    if (rc == WH_OK) {
      if (!hit) break;
      continue;
    }
    ++failed;
    CHECK_EQ(rc, WH_E_NOMEM);
  }
  CHECK(failed >= 2);
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  // conn_feed() from inside on_conn_output(), where the host keeps the bytes for later: WH_OK in every
  // case, and without memory for them the connection is reset.
  std::atomic<size_t> fail_in{0};
  std::atomic<int> fed{-1};
  std::atomic<bool> hit{false};
  const std::string more = std::string(kLast) + std::string(1024, ' ');
  p.in_output = [&](wh_conn c, uint64_t, const uint8_t*, size_t) {
    if (fed.load() != -1) return;
    t_fail_in = fail_in.load();
    fed = p.feed(c, more);
    hit = t_fail_in == 0;
    t_fail_in = 0;
  };
  int resets = 0;
  for (size_t n = 1; n < 8; ++n) {
    fail_in = n;
    fed = -1;
    hit = false;
    const uint64_t user = 300 + n;
    wh_conn c = 0;
    CHECK(p.on_io([&] {
      c = p.open(user);
      CHECK_EQ(p.feed(c, kGet), WH_OK);
    }));
    const std::string closed = "conn_closed:" + std::to_string(user) + ":";
    CHECK(wait_for([&] { return p.count(closed) == 1; }));
    CHECK_EQ(fed.load(), WH_OK);
    resets += p.count(closed + "1");
    CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK); }));
    if (!hit.load()) break;
  }
  CHECK(resets >= 1);
  CHECK_EQ(p.conn_nested.load(), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// conn_feed() outside of every on_conn_* function, where the server reads at once: whatever has no
// memory in there, conn_feed() answers WH_OK, and the request is answered all the same or the plugin
// is told of the reset (section 3). Never a connection that nobody reads on and nobody ends: after
// conn_close() the server counts none, for the listener and in all.
// `established`: the feed that fails is the second request of a connection that has served one. Its
// read is all that keeps the server's connection then, and what would tell it of the client's end.
void feed_out_of_memory(bool established) {
  Fixture f(1, {}, who());
  Plugin p;
  p.with_conn = true;
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  const auto counted = [&] { return f.srv.server->core()->connection_count(f.id) + f.srv.server->connection_count(); };
  int failed = 0, resets = 0;
  for (size_t n = 1; n < 200; ++n) {
    bool hit = false;
    int opened = -1, fed = -1;
    wh_conn c = 0;
    const uint64_t user = (established ? 2000 : 1000) + n;
    const std::string ip = std::string(established ? "198.18.3." : "198.18.2.") + std::to_string(n);
    // Opened in a task of its own: the server reads from the next one on, and the bytes go straight to it.
    CHECK(p.on_io([&] { c = p.open(user, &opened, ip.c_str()); }));
    CHECK_EQ(opened, WH_OK);
    size_t before = 0;
    if (established) {
      CHECK(p.on_io([&] { CHECK_EQ(p.feed(c, kGet), WH_OK); }));
      CHECK(wait_for([&] { return p.output(user).find("peer=") != std::string::npos; }));
      CHECK(p.on_io([] {}));  // the server reads again
      before = p.output(user).size();
    }
    CHECK(p.on_io([&] {
      t_fail_in = n;
      fed = p.feed(c, kGet);
      hit = std::exchange(t_fail_in, 0) == 0;
    }));
    CHECK_EQ(fed, WH_OK);
    const std::string closed = "conn_closed:" + std::to_string(user) + ":";
    const auto answered = [&] { return p.output(user).find("peer=", before) != std::string::npos; };
    CHECK(wait_for([&] { return p.count(closed) == 1 || answered(); }));
    if (!hit) CHECK(answered());
    if (!answered()) CHECK_EQ(p.count(closed + "1"), 1);  // never an end that passes for an ordinary one
    resets += p.count(closed + "1");
    CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK); }));
    CHECK(wait_for([&] { return counted() == 0; }));
    if (counted() != 0) break;  // nothing after it would tell anything
    if (!hit) break;
    ++failed;
  }
  CHECK(failed >= 3);
  CHECK(resets >= 1);
  CHECK_EQ(p.conn_nested.load(), 0);
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

void test_feed_out_of_memory() {
  feed_out_of_memory(false);
  feed_out_of_memory(true);
}

// A feed without memory ends the connection from the loop. Until then the server goes on with what it
// had: output that the plugin pauses in between waits, as on any other connection.
void test_paused_after_a_failed_feed() {
  Fixture f(1, {}, who());
  Plugin p;
  p.with_conn = true;
  bool paused = false;  // I/O thread
  int while_paused = 0, at_end = -1, opened = -1, fed = -1, pause_rc = -1;
  bool hit = false;
  p.in_output = [&](wh_conn, uint64_t, const uint8_t*, size_t) { while_paused += paused; };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  wh_conn c = 0;
  CHECK(p.on_io([&] { c = p.open(1, &opened); }));
  CHECK_EQ(opened, WH_OK);
  const std::string more(64 * 1024, 'x');  // needs memory wherever it is kept
  CHECK(p.on_io([&] {
    // The first is answered at once; the second waits for the server to read again.
    CHECK_EQ(p.feed(c, std::string(kGet) + kGet), WH_OK);
    t_fail_in = 1;
    fed = p.feed(c, more);
    hit = std::exchange(t_fail_in, 0) == 0;
    pause_rc = p.pause_output(c, 1);
    paused = true;
  }));
  CHECK(hit);
  CHECK_EQ(fed, WH_OK);
  CHECK_EQ(pause_rc, WH_OK);
  CHECK(p.wait_event("conn_closed:1:1"));
  CHECK(p.on_io([] {}));
  CHECK(p.on_io([&] { at_end = while_paused; }));
  CHECK_EQ(at_end, 0);
  CHECK_EQ(count_of(p.output(1), "peer="), 1);
  CHECK(p.on_io([&] { CHECK_EQ(host->conn_close(p.att, c, 0), WH_OK); }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
}

// The functions that end something never fail, and nothing in them may: without memory inside
// tcp_close(), conn_close(), conn_pause_output(0), the loop's work for a connection or the end of the
// attachment, the handle has ended all the same and the process lives.
void test_ends_out_of_memory() {
  Fixture f(1, {}, who());
  Listen peer;
  const char kBigGet[] = "GET /big HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
  // tcp_close() of a socket that is connecting.
  {
    Plugin p;
    p.with_tcp = true;
    CHECK_EQ(p.attach(f.target()), WH_OK);
    CHECK(p.wait_started());
    int failed = 0;
    for (size_t n = 1; n < 32; ++n) {
      int rc = -1, again = -1;
      bool hit = false;
      CHECK(p.on_io([&] {
        const wh_sock sock = p.connect(peer.port, 400 + n);
        t_fail_in = n;
        rc = host->tcp_close(p.att, sock);
        hit = std::exchange(t_fail_in, 0) == 0;
        again = host->tcp_close(p.att, sock);
      }));
      CHECK_EQ(rc, WH_OK);
      CHECK_EQ(again, WH_E_STALE);
      if (!hit) break;
      ++failed;
    }
    CHECK(failed >= 1);
    std::this_thread::sleep_for(Ms(50));
    CHECK_EQ(p.count("connected:"), 0);
    host->release(p.att);
    CHECK(p.wait_ended());
    p.check_whole(p.posts.load());
  }
  // A connection whose answer waits in the server, because the plugin takes no output: what the
  // three cases below start from. `first`: called in the first on_conn_output() of each.
  struct Waiting {
    Plugin p;
    std::function<void(wh_conn, uint64_t)> first;
    std::map<uint64_t, int> calls;  // the I/O thread's
    explicit Waiting(Fixture& f) {
      p.with_conn = true;
      p.in_output = [this](wh_conn c, uint64_t user, const uint8_t*, size_t) {
        if (calls[user]++) return;
        CHECK_EQ(p.pause_output(c, 1), WH_OK);
        if (first) first(c, user);
      };
      CHECK_EQ(p.attach(f.target()), WH_OK);
      CHECK(p.wait_started());
    }
    wh_conn open(uint64_t user, const char* request) {
      wh_conn c = 0;
      CHECK(p.on_io([&] {
        c = p.open(user, nullptr, ("198.18.0." + std::to_string(1 + user % 200)).c_str());
        CHECK_EQ(p.feed(c, request), WH_OK);
      }));
      CHECK(wait_for([&] { return !p.output(user).empty(); }));
      return c;
    }
    void end() {
      host->release(p.att);
      CHECK(p.wait_ended());
      CHECK_EQ(p.conn_nested.load(), 0);
      p.check_whole(p.posts.load());
    }
  };
  // conn_close() of it, with and without a reset. Each time the server's connection ends as well:
  // what it had waiting is completed, whether or not there was memory to do that in its own time.
  for (int reset : {0, 1}) {
    Waiting w(f);
    int failed = 0;
    for (size_t n = 1; n < 32; ++n) {
      const wh_conn c = w.open(500 + 50 * static_cast<uint64_t>(reset) + n, kBigGet);
      int rc = -1, again = -1;
      bool hit = false;
      CHECK(w.p.on_io([&] {
        t_fail_in = n;
        rc = host->conn_close(w.p.att, c, reset);
        hit = std::exchange(t_fail_in, 0) == 0;
        again = host->conn_close(w.p.att, c, reset);
      }));
      CHECK_EQ(rc, WH_OK);
      CHECK_EQ(again, WH_E_STALE);
      CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
      if (!hit) break;
      ++failed;
    }
    CHECK(failed >= 1);
    CHECK_EQ(w.p.count("conn_closed:"), 0);
    w.end();
  }
  // conn_pause_output(0) of it, from a task and from inside on_conn_output(), where the loop does it;
  // and a connection whose input had no memory, with none for its end either.
  for (int how = 0; how < 3; ++how) {
    Waiting w(f);
    std::atomic<size_t> fail_in{0};
    const std::string more(64 * 1024, ' ');
    if (how > 0)
      w.first = [&](wh_conn c, uint64_t) {
        if (how == 1) {
          CHECK_EQ(w.p.pause_output(c, 0), WH_OK);
        } else {
          t_fail_in = 1;
          CHECK_EQ(w.p.feed(c, more), WH_OK);  // kept for the loop, for which there is no memory
          CHECK_EQ(std::exchange(t_fail_in, 0), 0u);
        }
        t_fail_in = fail_in.load();  // for what follows this call
      };
    int failed = 0, whole = 0;
    for (size_t n = 1; n < 24; ++n) {
      const uint64_t user = 600 + 100 * static_cast<uint64_t>(how) + n;
      fail_in = n;
      const wh_conn c = w.open(user, kBigGet);
      bool hit = false;
      int rc = -1;
      CHECK(w.p.on_io([&] {
        if (how == 0) {
          t_fail_in = n;
          rc = w.p.pause_output(c, 0);
        } else {
          rc = WH_OK;
        }
        hit = std::exchange(t_fail_in, 0) == 0;
      }));
      CHECK_EQ(rc, WH_OK);
      const std::string closed = "conn_closed:" + std::to_string(user) + ":";
      if (!hit || how == 2) {
        // Nothing failed (or, for the broken one, whatever did): the answer is whole, or the reset is told.
        CHECK(wait_for([&] { return w.p.count(closed) == 1; }));
        if (how == 2) CHECK_EQ(w.p.count(closed + "1"), 1);
        if (w.p.count(closed + "0")) {
          const std::string all = w.p.output(user);
          CHECK(all.substr(all.find("\r\n\r\n") + 4) == kBig);
          ++whole;
        }
      }
      CHECK(w.p.on_io([&] { CHECK_EQ(host->conn_close(w.p.att, c, 0), WH_OK); }));
      failed += hit;
      if (!hit) break;
    }
    CHECK(failed >= 1);
    if (how < 2) CHECK(whole >= 1);
    CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
    w.end();
  }
  // The end of the attachment, with a socket that connects and connections of both kinds.
  int failed = 0;
  for (size_t n = 1; n < 48; ++n) {
    Waiting w(f);
    w.open(1, kBigGet);
    int rc = -1;
    CHECK(w.p.on_io([&] {
      w.p.open(2, nullptr, "198.18.1.1");
      t_fail_in = n;
      rc = host->detach(w.p.att);  // the handles end in here, the rest when this task has returned
    }));
    CHECK_EQ(rc, WH_OK);
    CHECK(w.p.wait_ended());
    CHECK_EQ(w.p.reason.load(), WH_END_DETACHED);
    const bool hit = w.p.fail_in_at_end.load() == 0;
    w.end();
    if (!hit) break;
    ++failed;
  }
  CHECK(failed >= 1);
}

// A socket's read and its write take their memory from the socket (two slots), which is what keeps
// an allocation out of the place where asio cannot bear one to fail. Nothing in this program was
// larger than its slot or came while the slot was taken.
void test_slots_suffice() { CHECK_EQ(conn::slot_misses(), 0); }

// A child of fork() with a socket and connections open: every function says WH_E_STOPPED there and
// touches nothing, and the parent's handles work on.
void test_fork_child_with_handles() {
  Held held;
  Fixture f(2, {}, who(&held));
  Listen peer;
  Plugin p;
  p.with_conn = p.with_tcp = true;
  wh_sock sock = 0;
  wh_conn idle = 0, busy = 0;
  p.in_connected = [&](wh_sock s, uint64_t, int, int) { sock = s; };
  CHECK_EQ(p.attach(f.target()), WH_OK);
  CHECK(p.wait_started());
  CHECK(p.on_io([&] {
    p.connect(peer.port, 1);
    idle = p.open(2, nullptr, "203.0.113.60");
    busy = p.open(3, nullptr, "203.0.113.61");
    CHECK_EQ(p.feed(busy, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n"), WH_OK);
  }));
  const int conn = peer.accept();
  CHECK(conn >= 0);
  CHECK(p.wait_event("connected:1:0"));
  CHECK(wait_for([&] { return held.size() == 1; }));
  std::fflush(nullptr);
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::alarm(30);  // nothing in here waits for a thread that this process does not have
    int bad = 0;
    const wh_iovec one = {"child", 5};
    wh_tcp_connect c{};
    c.size = WH_TCP_CONNECT_SIZE_1_0;
    c.timeout_ms = 1000;
    c.host = {"127.0.0.1", 9};
    c.port = peer.port;
    wh_conn_open o{};
    o.size = WH_CONN_OPEN_SIZE_1_0;
    o.remote.family = WH_IPV4;
    o.remote.bytes[0] = 203;
    wh_sock s = 4711;
    wh_conn opened = 4711;
    bad += host->tcp_writev(p.att, sock, &one, 1) != WH_E_STOPPED;
    bad += host->tcp_pause_read(p.att, sock, 1) != WH_E_STOPPED;
    bad += host->tcp_close(p.att, sock) != WH_E_STOPPED;
    bad += host->tcp_connect(p.att, &c, &s) != WH_E_STOPPED || s != 4711;
    bad += host->conn_open(p.att, &o, &opened) != WH_E_STOPPED || opened != 4711;
    bad += host->conn_feed(p.att, idle, reinterpret_cast<const uint8_t*>("GET"), 3) != WH_E_STOPPED;
    bad += host->conn_pause_output(p.att, busy, 1) != WH_E_STOPPED;
    bad += host->conn_close(p.att, busy, 0) != WH_E_STOPPED;
    bad += host->detach(p.att) != WH_E_STOPPED;
    host->release(p.att);
    f.listener.reset();
    f.srv.server.reset();
    bad += p.ends.load() != 0 || p.count("closed:") != 0 || p.count("conn_closed:") != 0 || p.outputs.load() != 0;
    ::_exit(bad);
  }
  CHECK(pid > 0);
  int status = -1;
  CHECK_EQ(::waitpid(pid, &status, 0), pid);
  CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  // The parent's socket and connections are as they were: nothing of the child reached the peer.
  CHECK(p.on_io([&] {
    CHECK_EQ(p.write(sock, 1, {"parent"}), WH_OK);
    CHECK_EQ(p.feed(idle, kLast), WH_OK);
  }));
  CHECK(Listen::recv(conn, 6) == "parent");
  Listen::send(conn, "pong");
  CHECK(wait_for([&] { return p.received(1) == "pong"; }));
  CHECK(p.wait_event("conn_closed:2:0"));
  CHECK(p.output(2).find("peer=203.0.113.60") != std::string::npos);
  held.drop();
  CHECK(wait_for([&] { return p.count("conn_closed:3:") == 1; }));
  CHECK(p.on_io([&] {
    CHECK_EQ(host->conn_close(p.att, idle, 0), WH_OK);
    CHECK_EQ(host->conn_close(p.att, busy, 0), WH_OK);
    CHECK_EQ(host->tcp_close(p.att, sock), WH_OK);
  }));
  CHECK(Listen::gone(conn));
  ::close(conn);
  CHECK(wait_for([&] { return f.srv.server->core()->connection_count(f.id) == 0; }));
  host->release(p.att);
  CHECK(p.wait_ended());
  p.check_whole(p.posts.load());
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
      if (host->cipher_new(&mine, &cipher) == WH_OK &&
          host->cipher_update(cipher, bytes.data(), bytes.size()) == WH_OK &&
          hex(bytes.data(), bytes.size()) == secret && host->sha256(bytes.data(), bytes.size(), sum) == WH_OK)
        ++good;
      host->cipher_free(cipher);
    });
  for (auto& t : threads) t.join();
  CHECK_EQ(good.load(), 4);
}

}  // namespace

// With arguments: only the cases that are named.
int main(int argc, char** argv) {
  ::signal(SIGPIPE, SIG_IGN);  // a test writes to sockets whose peer may be gone
  g_baseline = conn::live_attachments();
  const auto wanted = [&](const char* name) {
    return argc < 2 || std::find(argv + 1, argv + argc, std::string(name)) != argv + argc;
  };
#define RUN(name)                          \
  if (wanted(#name)) {                     \
    std::fprintf(stderr, "[%s]\n", #name); \
    test_##name();                         \
    baseline();                            \
  }                                        \
  static_cast<void>(0)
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
  RUN(tcp_echo);
  RUN(tcp_connect_fails);
  RUN(tcp_close);
  RUN(tcp_pause);
  RUN(tcp_write_fails);
  RUN(conn_serves_requests);
  RUN(conn_is_refused);
  RUN(conn_calls_from_inside);
  RUN(conn_output_pauses);
  RUN(conn_input_is_bounded);
  RUN(conn_reset);
  RUN(conn_close_while_open);
  RUN(conn_close_reset);
  RUN(conn_close_reset_from_inside);
  RUN(conn_close_is_what_a_socket_does);
  RUN(drain_with_connections);
  RUN(end_with_handles_open);
  RUN(handles_out_of_memory);
  RUN(feed_out_of_memory);
  RUN(paused_after_a_failed_feed);
  RUN(ends_out_of_memory);
  RUN(fork_child_with_handles);
  RUN(crypto);
  RUN(slots_suffice);
  return finish_tests("test_connector_host");
}
