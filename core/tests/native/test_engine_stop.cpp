// Engine::stop() while its loops have work: nothing that waited in them keeps the stopped engine
// alive. A read that waits for a kept connection owns the connection, which owns the server's core,
// which owns the engine: left in the io_context it would only go with the engine, which it holds.
// Here the engine goes with its last reference, with a connection that is idle, one whose request
// the application holds (HTTP/1.1, HTTP/2 with TLS, a WebSocket), a drain that waits, and a client on
// the same engine, whose requests in flight get their result. And what comes to a stopped loop
// afterwards is destroyed, not kept.
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <future>
#include <iterator>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if !defined(_WIN32)
#include <sys/wait.h>
#include <unistd.h>
#endif

#include "client/pool.hpp"
#include "client/shards.hpp"
#include "websocket/websocket.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;
using asio::ip::tcp;
using Ms = std::chrono::milliseconds;

namespace {

const std::string kHttp1 = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
const std::string kWs = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

template <class F>
bool eventually(F f, int ms = 5000) {
  for (int i = 0; i < ms; ++i) {
    if (f()) return true;
    std::this_thread::sleep_for(Ms(1));
  }
  return f();
}

// Runs `fn` when the calling thread is over. A thread that has stopped its own engine is joined by
// nobody and uses the engine until then. (Not std::promise's set_value_at_thread_exit(): the thread
// sanitizer does not see into the library that keeps it.)
void at_thread_exit(std::function<void()> fn) {
  struct AtExit {
    std::function<void()> fn;
    ~AtExit() {
      if (fn) fn();
    }
  };
  thread_local AtExit last;
  last.fn = std::move(fn);
}

// What the application keeps of its requests.
struct Kept {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> held;
  std::vector<std::shared_ptr<WebSocket>> sessions;
  std::atomic<int> gone{0};  // on_disconnect() of a held request
  size_t count() {
    std::lock_guard lk(mu);
    return held.size() + sessions.size();
  }
  void clear() {
    std::vector<std::shared_ptr<Exchange>> h;
    std::vector<std::shared_ptr<WebSocket>> s;
    std::lock_guard lk(mu);
    h.swap(held);
    s.swap(sessions);
  }
};

RequestHandler handler(const std::shared_ptr<Kept>& kept) {
  return [kept](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/held") {
      ex->on_disconnect([kept](const std::shared_ptr<Exchange>&) { ++kept->gone; });
      std::lock_guard lk(kept->mu);
      kept->held.push_back(std::move(ex));
      return;
    }
    if (ex->head.target == "/ws") {
      ex->accept_websocket({}, WsOptions{}, [kept](std::shared_ptr<WebSocket> ws, Error) {
        if (!ws) return;
        std::lock_guard lk(kept->mu);
        kept->sessions.push_back(std::move(ws));
      });
      return;
    }
    ex->respond(200, {}, Payload::from_string("ok"), nullptr);
  };
}

// A client that is none of the engine's: a socket of the test's own.
struct Peer {
  asio::io_context ctx;
  tcp::socket sock{ctx};
  bool connect(uint16_t port) {
    asio::error_code ec;
    sock.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
    return !ec;
  }
  void send(const std::string& data) {
    asio::error_code ec;
    asio::write(sock, asio::buffer(data), ec);
  }
  // Reads until `what` has come, the peer has closed, or two seconds are over.
  std::string read_until(const std::string& what) {
    std::string got;
    timeval tv{2, 0};
    ::setsockopt(sock.native_handle(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char buf[4096];
    while (what.empty() || got.find(what) == std::string::npos) {
      const ssize_t n = ::recv(sock.native_handle(), buf, sizeof(buf), 0);
      if (n <= 0) {
        closed = n == 0 || errno == ECONNRESET;
        break;
      }
      got.append(buf, static_cast<size_t>(n));
    }
    return got;
  }
  bool closed = false;  // by the peer
};

enum class What { idle, held, held_h2_tls, websocket };
// When the application lets go of what it holds, and whether it still answers first.
enum class Late { before_the_server, after_the_server, answered };

void server_round(What what, Late late, const TempCert& cert, const char* name) {
  auto kept = std::make_shared<Kept>();
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  auto other = Engine::create(1);
  const bool tls = what == What::held_h2_tls;
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler(kept), tls ? server_tls(cert) : nullptr);
  std::weak_ptr<ServerCore> core = srv->server->core();
  Peer peer;
  std::shared_ptr<Pool> pool;
  RequestHandlePtr handle;
  std::atomic<int> results{0};
  if (what == What::held_h2_tls) {
    PoolOptions opts;
    opts.tls = client_tls({"h2", "http/1.1"});
    pool = Pool::create(other, opts);
    ClientRequest r = make_req(srv->port, "GET", "/held", true);
    r.version = 2;
    handle = pool->request(std::move(r), [&results](std::shared_ptr<ClientResponse>, Error) { ++results; });
  } else {
    CHECK(peer.connect(srv->port));
    if (what == What::idle) {
      peer.send(kHttp1);
      CHECK(peer.read_until("ok").find("ok") != std::string::npos);
    } else if (what == What::held) {
      peer.send("GET /held HTTP/1.1\r\nHost: x\r\n\r\n");
    } else {
      peer.send(kWs);
      CHECK(peer.read_until("\r\n\r\n").find(" 101 ") != std::string::npos);
    }
  }
  const size_t holds = what == What::idle ? 0 : 1;
  CHECK(eventually([&] { return kept->count() == holds && srv->server->connection_count() == 1; }));

  engine->stop();
  // The server's books are right at once, and whoever watched its request has heard.
  CHECK_EQ(srv->server->connection_count(), size_t{0});
  if (what == What::held || what == What::held_h2_tls) CHECK_EQ(kept->gone.load(), 1);
  // The client sees the end. A WebSocket's goes with its session, which the application holds: a
  // session whose loop has stopped keeps what it has until then (WebSocket::release_when_idle()).
  auto sees_the_end = [&] {
    peer.read_until({});
    if (!peer.closed) std::fprintf(stderr, "%s: the client's connection is still open\n", name);
    CHECK(peer.closed);
  };
  if (!pool && what != What::websocket) sees_the_end();
  if (late == Late::answered) {
    // An answer to a request that is gone is refused, and keeps nothing.
    std::vector<std::shared_ptr<Exchange>> held;
    {
      std::lock_guard lk(kept->mu);
      held = kept->held;
    }
    for (auto& ex : held) ex->respond(200, {}, Payload::from_string("late"), nullptr);
  }
  if (late != Late::after_the_server) kept->clear();
  srv.reset();
  kept->clear();
  if (what == What::websocket) sees_the_end();
  CHECK(core.expired());
  engine.reset();
  if (!weak.expired()) std::fprintf(stderr, "%s: the engine is still held by %ld\n", name, weak.use_count());
  CHECK(weak.expired());
  if (pool) {
    pool->close();
    handle.reset();
    pool.reset();
  }
  other->stop();
  other.reset();
  if (tls) CHECK_EQ(results.load(), 1);
}

// A server and a client on one engine: the requests in flight, and one that waits for a
// connection, get their result when the engine stops, and nothing is left of either.
// Calls `fn` on a thread of its own and gives it five seconds: what hangs here would hang the test.
template <class F>
bool returns(F fn, const char* what) {
  auto done = std::make_shared<std::promise<void>>();
  auto f = done->get_future();
  std::thread t([fn = std::move(fn), done]() mutable {
    fn();
    done->set_value();
  });
  if (f.wait_for(std::chrono::seconds(5)) == std::future_status::ready) {
    t.join();
    return true;
  }
  std::fprintf(stderr, "%s never returned\n", what);
  std::fflush(stderr);
  std::_Exit(1);
}

bool stopped_engine(const Error& e) {
  return e.kind == ErrorKind::cancelled && e.message == "the engine was stopped";
}

void test_a_client_on_the_engine() {
  auto kept = std::make_shared<Kept>();
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler(kept));
  PoolOptions opts;
  opts.max_connections = 2;
  auto pool = Pool::create(engine, opts);
  std::mutex mu;
  std::vector<Error> errors;
  std::atomic<int> answered{0};
  std::vector<RequestHandlePtr> handles;
  for (int i = 0; i < 3; ++i) {
    ClientRequest r = make_req(srv->port, "GET", "/held");
    r.version = 1;
    handles.push_back(pool->request(std::move(r), [&](std::shared_ptr<ClientResponse> resp, Error e) {
      if (resp) ++answered;
      std::lock_guard lk(mu);
      errors.push_back(std::move(e));
    }));
  }
  CHECK(eventually([&] { return kept->count() == 2; }));
  engine->stop();
  // During the stop: nobody has to let go of the pool or of a handle for it.
  {
    std::lock_guard lk(mu);
    CHECK_EQ(errors.size(), size_t{3});
    for (auto& e : errors) CHECK(e);
    // The one that waited for a connection of its host is told why, like one in the queue of a group.
    CHECK_EQ(std::count_if(errors.begin(), errors.end(), stopped_engine), 1L);
  }
  CHECK_EQ(answered.load(), 0);
  CHECK_EQ(srv->server->connection_count(), size_t{0});
  // A request that comes now is refused at once.
  std::promise<Error> late;
  auto h = pool->request(make_req(srv->port, "GET", "/"), [&late](std::shared_ptr<ClientResponse>, Error e) {
    late.set_value(std::move(e));
  });
  auto told = late.get_future();
  CHECK(told.wait_for(Ms(2000)) == std::future_status::ready);
  if (told.wait_for(Ms(0)) == std::future_status::ready) CHECK(told.get());
  h.reset();
  handles.clear();
  pool->close();
  pool.reset();
  srv.reset();
  kept->clear();
  engine.reset();
  CHECK(weak.expired());
  std::lock_guard lk(mu);
  CHECK_EQ(errors.size(), size_t{3});  // and none of them twice
}

// The pools of a group share a queue for the requests that no pool has room for. It lives as long
// as any of them, and nothing serves it once the engine is stopped: the first pool that hears of the
// stop ends those that wait in it, during the stop.
void test_the_queue_of_a_group() {
  auto kept = std::make_shared<Kept>();
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler(kept));
  std::vector<std::shared_ptr<Pool>> pools;
  for (int i = 0; i < 2; ++i) {
    PoolOptions opts;
    opts.max_connections = 1;
    pools.push_back(Pool::create(engine, opts));
  }
  auto shards = std::make_unique<PoolShards>(pools);
  std::mutex mu;
  std::vector<Error> errors;
  std::vector<RequestHandlePtr> handles;
  const auto send = [&](size_t shard) {
    ClientRequest r = make_req(srv->port, "GET", "/held");
    r.version = 1;
    handles.push_back(pools[shard]->request(std::move(r), [&](std::shared_ptr<ClientResponse>, Error e) {
      std::lock_guard lk(mu);
      errors.push_back(std::move(e));
    }));
  };
  send(0);
  send(1);
  CHECK(eventually([&] { return kept->count() == 2; }));
  send(0);
  CHECK(eventually([&] { return shards->waiting() == 1; }));
  engine->stop();
  {
    std::lock_guard lk(mu);
    CHECK_EQ(errors.size(), size_t{3});
    CHECK_EQ(std::count_if(errors.begin(), errors.end(), stopped_engine), 1L);
  }
  CHECK_EQ(shards->waiting(), size_t{0});
  handles.clear();
  shards.reset();
  pools.clear();
  srv.reset();
  kept->clear();
  engine.reset();
  CHECK(weak.expired());
  std::lock_guard lk(mu);
  CHECK_EQ(errors.size(), size_t{3});
}

// Pool::close(done): whoever waits for `done` hears when nothing more comes of the close. On a
// stopped engine no thread runs it: `done` is called where that is found out, by close() itself
// after a stop or a halt, and by the stop that drops a close which was taken before it.
void test_a_close_is_told() {
  {
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    engine->stop();
    std::atomic<int> told{0};
    pool->close([&told] { ++told; });
    CHECK_EQ(told.load(), 1);
  }
  {
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    engine->halt();
    std::atomic<int> told{0};
    pool->close([&told] { ++told; });
    CHECK_EQ(told.load(), 1);
  }
  {
    // Taken, and then dropped unrun: the loop is busy until it is stopped.
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    IoThread& io = pool->io();
    std::promise<void> busy;
    io.submit([&] {
      busy.set_value();
      while (!io.context().stopped()) std::this_thread::yield();
    });
    busy.get_future().wait();
    std::atomic<int> told{0};
    std::atomic<bool> on_loop{false};
    pool->close([&] {
      on_loop = io.in_thread();
      ++told;
    });
    CHECK_EQ(told.load(), 0);
    CHECK(returns([&] { engine->stop(); }, "Engine::stop() with a close that waits in the loop"));
    CHECK_EQ(told.load(), 1);
    CHECK(!on_loop.load());
  }
  {
    // As ever on an engine that runs: on the I/O thread, when the pool has ended.
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    std::promise<bool> told;
    pool->close([&] { told.set_value(pool->io().in_thread()); });
    auto f = told.get_future();
    CHECK(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    if (f.wait_for(Ms(0)) == std::future_status::ready) CHECK(f.get());
  }
  {
    // With the close, not with the tasks that the loop took beside it: one that comes behind the
    // close finds `done` called.
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    IoThread& io = pool->io();
    std::promise<void> busy, go, told;
    io.submit([&] {
      busy.set_value();
      go.get_future().wait();
    });
    busy.get_future().wait();
    std::atomic<int> calls{0};
    pool->close([&] {
      if (++calls == 1) told.set_value();
    });
    std::promise<bool> behind;
    io.submit([&] {
      behind.set_value(told.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    });
    go.set_value();
    CHECK(behind.get_future().get());
    pool.reset();
    engine.reset();
    CHECK_EQ(calls.load(), 1);  // and not again when the task goes
  }
  {
    // From the pool's own thread the close runs in place.
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    std::promise<int> seen;
    pool->io().submit([&] {
      int told = 0;
      pool->close([&told] { ++told; });
      seen.set_value(told);
    });
    auto f = seen.get_future();
    CHECK(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    if (f.wait_for(Ms(0)) == std::future_status::ready) CHECK_EQ(f.get(), 1);
  }
#if !defined(_WIN32)
  {
    // In a fork() child nothing of the parent's is called: the task is leaked, and `done` with it.
    auto engine = Engine::create(1);
    auto pool = Pool::create(engine, {});
    const pid_t pid = ::fork();
    if (pid == 0) {
      ::alarm(10);
      bool told = false;
      pool->close([&told] { told = true; });
      ::_exit(told ? 1 : 0);
    }
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
#endif
}

// A drain that waits for a request ends with the engine: its waiter hears once, and the request
// that it waited for keeps nothing.
void test_a_drain_ends_once() {
  auto kept = std::make_shared<Kept>();
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler(kept));
  Peer peer;
  CHECK(peer.connect(srv->port));
  peer.send("GET /held HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(eventually([&] { return kept->count() == 1; }));
  std::atomic<int> done{0};
  srv->server->stop(60.0, [&done] { ++done; });
  std::this_thread::sleep_for(Ms(50));
  CHECK_EQ(done.load(), 0);
  engine->stop();
  CHECK_EQ(done.load(), 1);
  CHECK_EQ(srv->server->connection_count(), size_t{0});
  kept->clear();
  srv.reset();
  engine.reset();
  CHECK(weak.expired());
  CHECK_EQ(done.load(), 1);
}

// What waits in a loop goes with the stop, not with the engine, and so does what comes afterwards.
void test_the_loop_is_emptied() {
  auto engine = Engine::create(2);
  IoThread& io = engine->at(0);
  auto waits = std::make_shared<int>(1), task = std::make_shared<int>(2);
  auto timer = std::make_unique<asio::steady_timer>(io.context());
  std::promise<void> armed;
  io.submit([&] {
    timer->expires_after(std::chrono::hours(1));
    timer->async_wait([waits](const asio::error_code&) {});
    armed.set_value();
  });
  armed.get_future().wait();
  CHECK_EQ(waits.use_count(), 2L);
  engine->stop();
  CHECK_EQ(waits.use_count(), 1L);
  // Afterwards: a task is destroyed where it is submitted, kept or not.
  io.submit([task] {});
  CHECK_EQ(task.use_count(), 1L);
  std::function<void()> kept_task = [task] {};
  io.submit_kept(kept_task);
  CHECK(!kept_task);
  CHECK_EQ(task.use_count(), 1L);
  CHECK(!io.try_submit([task] {}));
  CHECK_EQ(task.use_count(), 1L);
  // A timer that outlives the stop is cancelled and destroyed like any other.
  CHECK_EQ(timer->cancel(), size_t{0});
  timer.reset();
  // Twice is once; and the engine ends as it always did.
  engine->stop();
  std::weak_ptr<Engine> weak = engine;
  engine.reset();
  CHECK(weak.expired());
}

// What stop() runs may stop the engine again, or halt it: a parked drop, and the destructor of
// something that a dropped handler held. Both are under the lock of the stop that runs them.
void test_stop_from_what_it_runs() {
  auto engine = Engine::create(2);
  std::atomic<int> parked{0}, destroyed{0};
  auto ticket = engine->at(0).park([&] {
    engine->stop();
    engine->halt();
    ++parked;
  });
  struct Again {
    Engine* engine;
    std::atomic<int>& count;
    ~Again() {
      engine->stop();
      engine->halt();
      ++count;
    }
  };
  // Behind a handler that only returns when the loop is stopped, so that it still waits then.
  asio::io_context& loop = engine->at(1).context();
  std::promise<void> busy;
  asio::post(loop, [&] {
    busy.set_value();
    while (!loop.stopped()) std::this_thread::yield();
  });
  asio::post(loop, [again = std::make_shared<Again>(engine.get(), destroyed)] {});
  busy.get_future().wait();
  CHECK(returns([&] { engine->stop(); }, "Engine::stop() that is called again from what it runs"));
  CHECK_EQ(parked.load(), 1);
  CHECK_EQ(destroyed.load(), 1);
  ticket.release();
  std::weak_ptr<Engine> weak = engine;
  engine.reset();
  CHECK(weak.expired());
}

// What stop() runs may let go of the last reference to the engine: a parked drop that owns it, or
// the destructor of something dropped. The engine then lives until that stop() has returned.
void test_stop_drops_the_last_reference() {
  for (const bool parked : {true, false}) {
    auto engine = Engine::create(2);
    std::weak_ptr<Engine> weak = engine;
    Engine* raw = engine.get();
    IoThread::Ticket ticket;
    if (parked) {
      // On the first loop: the stop still has the second one to go.
      ticket = raw->at(0).park([owned = std::move(engine)]() mutable { owned.reset(); });
    } else {
      asio::io_context& loop = raw->at(0).context();
      std::promise<void> busy;
      asio::post(loop, [&] {
        busy.set_value();
        while (!loop.stopped()) std::this_thread::yield();
      });
      asio::post(loop, [owned = std::move(engine)] {});
      busy.get_future().wait();
    }
    CHECK(!weak.expired());
    CHECK(returns([raw] { raw->stop(); }, "Engine::stop() that drops the last reference to its engine"));
    CHECK(weak.expired());
    ticket.release();
  }
}

// A task that a loop refuses is destroyed where it was offered, with what it owns: a listener, a
// connection's socket. Not while the stop empties the loop, which asio does without its locks: the
// task is kept then and goes behind the emptying, like one that was queued before the stop.
void test_a_refused_task_waits_for_the_emptying() {
  {
    auto engine = Engine::create(2);
    IoThread& io = engine->at(0);
    auto held = std::make_shared<int>(0);
    long during = 0;
    bool taken = true;
    // A parked drop runs when the loop has stopped and before it is emptied.
    auto ticket = io.park([&] {
      taken = io.try_submit([held] {});
      during = held.use_count();
    });
    engine->stop();
    CHECK(!taken);
    CHECK_EQ(during, 2L);
    CHECK_EQ(held.use_count(), 1L);
    // Afterwards, as ever: here.
    CHECK(!io.try_submit([held] {}));
    CHECK_EQ(held.use_count(), 1L);
    ticket.release();
  }
  {
    // A halt empties nothing, and what it refuses does not wait for a stop that may never come.
    auto engine = Engine::create(1);
    auto held = std::make_shared<int>(0);
    engine->halt();
    CHECK(!engine->at(0).try_submit([held] {}));
    CHECK_EQ(held.use_count(), 1L);
  }
  {
    // Nor does a loop that was stopped from its own thread: it is emptied with the engine only.
    auto engine = Engine::create(1);
    auto held = std::make_shared<int>(0);
    std::promise<long> stopped;
    engine->at(0).submit([&] {
      engine->stop();
      const bool taken = engine->at(0).try_submit([held] {});
      at_thread_exit([&, count = taken ? -1 : held.use_count()] { stopped.set_value(count); });
    });
    auto f = stopped.get_future();
    CHECK(f.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    if (f.wait_for(Ms(0)) == std::future_status::ready) CHECK_EQ(f.get(), 1L);
  }
}

// The descriptors of this process: a listener that is closed is not among them. (Whether its port is
// free again depends on every other program, too.)
size_t open_descriptors() {
#if defined(_WIN32)
  return 0;
#else
  const std::filesystem::directory_iterator all("/dev/fd");
  return static_cast<size_t>(std::distance(begin(all), end(all)));
#endif
}

// The same before the engine has a socket: a loop opens its own descriptors for its first one.
size_t descriptors_of_idle(Engine& engine) {
  for (size_t i = 0; i < engine.size(); ++i) tcp::acceptor first(engine.at(i).context());
  return open_descriptors();
}

// A server that is destroyed on a halted engine closes its listeners itself, as nothing else will:
// it is closed when the destructor returns.
void test_a_server_goes_on_a_halted_engine() {
  auto engine = Engine::create(1);
  const size_t before = descriptors_of_idle(*engine);
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {});
  engine->halt();
#if !defined(_WIN32)
  CHECK(open_descriptors() > before);
#endif
  srv.reset();
  CHECK_EQ(open_descriptors(), before);
}

// A server is destroyed on another thread while the engine stops. Its listeners cannot close on
// their loops any more, and closing them beside the emptying of a loop would corrupt the reactor:
// they go with the stop, and are closed when both have returned. (The sanitizers judge.)
void test_a_server_goes_beside_the_stop() {
  for (int round = 0; round < 40; ++round) {
    auto engine = Engine::create(2);
    const size_t before = descriptors_of_idle(*engine);
    auto server = std::make_unique<Server>(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {});
    for (int i = 0; i < 100; ++i) {
      uint16_t bound = 0;
      CHECK(!server->listen(ListenSpec{}, bound));
    }
#if !defined(_WIN32)
    UnixListenSpec spec;
    const std::string name = "wh_beside_" + std::to_string(::getpid()) + ".sock";
    spec.path = (std::filesystem::temp_directory_path() / name).string();
    uint32_t id = 0;
    CHECK(!server->listen_unix(spec, id));
#endif
    server->start();
    std::atomic<bool> go{false};
    std::thread other([&] {
      while (!go.load()) std::this_thread::yield();
      std::this_thread::sleep_for(std::chrono::microseconds(10 * round));
      server.reset();
    });
    go.store(true);
    engine->stop();
    other.join();
    CHECK_EQ(open_descriptors(), before);
    std::weak_ptr<Engine> weak = engine;
    engine.reset();
    CHECK(weak.expired());
  }
}

// Nothing is begun on a stopped engine: a listener there would wait for ever.
void test_no_listener_on_a_stopped_engine() {
  auto engine = Engine::create(1);
  Server server(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {});
  engine->stop();
  uint16_t port = 0;
  Error e = server.listen(ListenSpec{}, port);
  CHECK(e);
  CHECK(e.kind == ErrorKind::closed);
#if !defined(_WIN32)
  UnixListenSpec spec;
  spec.path = (std::filesystem::temp_directory_path() / ("wh_stop_" + std::to_string(::getpid()) + ".sock")).string();
  uint32_t id = 0;
  e = server.listen_unix(spec, id);
  CHECK(e);
  CHECK(e.kind == ErrorKind::closed);
  CHECK(!std::filesystem::exists(spec.path));
#endif
}

// A halt is silent, and a stop that follows it is as well: nobody is told, and nothing breaks.
void test_stop_after_a_halt_is_silent() {
  auto kept = std::make_shared<Kept>();
  auto engine = Engine::create(2);
  auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, handler(kept));
  Peer peer;
  CHECK(peer.connect(srv->port));
  peer.send("GET /held HTTP/1.1\r\nHost: x\r\n\r\n");
  auto pool = Pool::create(engine, {});
  std::atomic<int> results{0};
  ClientRequest r = make_req(srv->port, "GET", "/held");
  r.version = 1;
  auto handle = pool->request(std::move(r), [&results](std::shared_ptr<ClientResponse>, Error) { ++results; });
  CHECK(eventually([&] { return kept->count() == 2; }));
  engine->halt();
  engine->stop();
  CHECK_EQ(kept->gone.load(), 0);
  CHECK_EQ(results.load(), 0);
  handle.reset();
  pool.reset();
  CHECK_EQ(results.load(), 1);  // with the pool, as ever
  // The request that the application holds keeps its connection, as it does after a halt alone:
  // nothing was told that it is over. The test lets go of it by hand, for the leak check.
  for (size_t i = 0; i < engine->size(); ++i) srv->server->core()->forsake(engine->at(i));
  kept->clear();
  srv.reset();
  std::weak_ptr<Engine> weak = engine;
  engine.reset();
  CHECK(weak.expired());
}

// From one of the engine's own threads the stop returns, and what waits in
// that thread's loop ends with the engine (a handler of the loop is on the stack). The other
// loops are emptied.
void test_stop_from_a_thread_of_the_engine() {
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  auto own = std::make_shared<int>(0), other = std::make_shared<int>(1);
  std::promise<void> armed[2];
  std::unique_ptr<asio::steady_timer> timers[2];
  for (size_t i = 0; i < 2; ++i) {
    timers[i] = std::make_unique<asio::steady_timer>(engine->at(i).context());
    engine->at(i).submit([&, i, held = i ? other : own] {
      timers[i]->expires_after(std::chrono::hours(1));
      timers[i]->async_wait([held](const asio::error_code&) {});
      armed[i].set_value();
    });
    armed[i].get_future().wait();
  }
  // The loop still has the task that armed the timer for a moment, with a reference of its own.
  CHECK(eventually([&] { return own.use_count() == 2 && other.use_count() == 2; }));
  std::promise<void> stopped;
  engine->at(0).submit([&] {
    engine->stop();
    at_thread_exit([&] { stopped.set_value(); });
  });
  CHECK(stopped.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  CHECK_EQ(own.use_count(), 2L);
  CHECK_EQ(other.use_count(), 1L);
  for (auto& timer : timers) timer.reset();
  engine.reset();
  CHECK(eventually([&] { return weak.expired(); }));
  CHECK(Engine::wait_deferred_deletes(Ms(5000)));
}

// The engine outlives the handler that stopped it, whoever lets go of the last reference meanwhile:
// the loop goes on when the handler returns, and so must be there.
void test_the_engine_waits_for_the_handler_that_stopped_it() {
  {
    // The handler itself.
    auto engine = Engine::create(2);
    std::weak_ptr<Engine> weak = engine;
    IoThread& io = engine->at(0);
    std::promise<void> gone, go_on;
    io.submit([&, engine = std::move(engine), go = go_on.get_future().share()]() mutable {
      engine->stop();
      engine.reset();
      gone.set_value();
      go.wait();
    });
    CHECK(gone.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    CHECK(weak.expired());
    CHECK(!Engine::wait_deferred_deletes(Ms(100)));
    go_on.set_value();
    CHECK(Engine::wait_deferred_deletes(Ms(5000)));
  }
  // Another thread, which waits: after a stop, after a halt (which is not meant for a handler, but
  // leaves the same thread to be joined), and where a runtime lock is released for the wait, as the
  // bindings do.
  enum class By { stop, halt, stop_with_hook };
  for (By by : {By::stop, By::halt, By::stop_with_hook}) {
    static std::atomic<int> released;
    released = 0;
    if (by == By::stop_with_hook)
      Engine::set_teardown_hooks({nullptr, [](void (*fn)(void*), void* arg) {
                                    ++released;
                                    fn(arg);
                                  }});
    auto engine = Engine::create(1);
    std::promise<void> stopped;
    std::atomic<bool> over{false};
    engine->at(0).submit([&, engine = engine.get()] {
      if (by == By::halt)
        engine->halt();
      else
        engine->stop();
      stopped.set_value();
      std::this_thread::sleep_for(Ms(100));
      over = true;
    });
    CHECK(stopped.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    engine.reset();
    Engine::set_teardown_hooks({});
    CHECK(over.load());
    CHECK_EQ(released.load(), by == By::stop_with_hook ? 1 : 0);
    while (!over) std::this_thread::sleep_for(Ms(1));  // it uses what is here
  }
}

// Other threads submit to the loops while the engine stops: tasks, and tasks that own a socket of
// the loop, whose end takes its place out of the reactor. None of that meets the emptying of the
// loop, which asio does without its locks: what comes while it runs waits in the queue, and is
// destroyed behind it. (The thread sanitizer is the judge here.)
void test_submits_meet_the_stop() {
  for (int round = 0; round < 20; ++round) {
    auto engine = Engine::create(2);
    constexpr size_t kThreads = 4, kEach = 40;
    std::vector<std::vector<std::unique_ptr<tcp::socket>>> socks(kThreads);
    std::promise<void> opened;
    engine->at(0).submit([&] {
      asio::error_code ec;
      for (auto& mine : socks)
        for (size_t i = 0; i < kEach; ++i) {
          mine.push_back(std::make_unique<tcp::socket>(engine->at(i % 2).context()));
          mine.back()->open(tcp::v4(), ec);
        }
      opened.set_value();
    });
    opened.get_future().wait();
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    for (size_t t = 0; t < kThreads; ++t)
      threads.emplace_back([&, t] {
        while (!go.load()) std::this_thread::yield();
        for (size_t i = 0; i < kEach; ++i) {
          IoThread& io = engine->at(i % 2);
          io.submit([] {});
          // The task may be all that has the socket: the pointer is shared for std::function's sake.
          io.submit([sock = std::shared_ptr<tcp::socket>(std::move(socks[t][i]))] {});
          if (i % 8 == 0) std::this_thread::yield();
        }
      });
    go.store(true);
    std::this_thread::sleep_for(std::chrono::microseconds(50 * round));
    engine->stop();
    for (auto& th : threads) th.join();
    std::weak_ptr<Engine> weak = engine;
    engine.reset();
    CHECK(weak.expired());
  }
}

}  // namespace

int main() {
  TempCert cert;
  const std::pair<What, const char*> whats[] = {{What::idle, "an idle connection"},
                                                {What::held, "a held request"},
                                                {What::held_h2_tls, "a held request, HTTP/2 with TLS"},
                                                {What::websocket, "a WebSocket"}};
  for (const auto& [what, name] : whats)
    for (const Late late : {Late::before_the_server, Late::after_the_server, Late::answered}) {
      if (late == Late::answered && (what == What::idle || what == What::websocket)) continue;
      server_round(what, late, cert, name);
    }
  test_a_client_on_the_engine();
  test_the_queue_of_a_group();
  test_a_close_is_told();
  test_a_drain_ends_once();
  test_the_loop_is_emptied();
  test_stop_from_what_it_runs();
  test_stop_drops_the_last_reference();
  test_a_refused_task_waits_for_the_emptying();
  test_a_server_goes_on_a_halted_engine();
  test_a_server_goes_beside_the_stop();
  test_no_listener_on_a_stopped_engine();
  test_stop_after_a_halt_is_silent();
  test_stop_from_a_thread_of_the_engine();
  test_the_engine_waits_for_the_handler_that_stopped_it();
  test_submits_meet_the_stop();
  return finish_tests("test_engine_stop");
}
