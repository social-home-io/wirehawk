// A drain when memory runs out. The last hold of a draining listener, or of a stopping server, is
// let go of in a destructor, on whatever thread: nothing in it may fail, and it asks for no memory.
// Every waiter is told exactly once, the listener is gone, and the process lives. A waiter that
// throws keeps no other from being told. Where the drain begins, each allocation fails in turn, and
// then all of them: the call throws and has begun nothing, or the drain runs as any other.
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <filesystem>
#include <future>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <sys/time.h>

#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

void who(std::shared_ptr<Exchange> ex) { ex->respond(200, {}, Payload::from_string("ok"), nullptr); }

uint32_t open_adopted(Server& server) {
  AdoptedListenSpec spec;
  uint32_t id = 0;
  CHECK(!server.open_adopted(spec, id));
  CHECK(id != 0);
  return id;
}

// Every thread of the engine has done what was asked of it so far (the deadlines are armed).
void settle(Engine& engine) {
  for (int round = 0; round < 2; ++round)
    for (size_t i = 0; i < engine.size(); ++i) {
      std::promise<void> p;
      engine.at(i).submit([&p] { p.set_value(); });
      p.get_future().wait();
    }
}

struct Waiters {
  std::atomic<int> calls[3] = {};
  bool throws = false;
  std::function<void()> done(int i) {
    return [this, i] {
      ++calls[i];
      if (throws) throw std::runtime_error("a waiter that throws");
    };
  }
  bool none() const { return calls[0] + calls[1] + calls[2] == 0; }
  bool each_once() const { return calls[0] == 1 && calls[1] == 1 && calls[2] == 1; }
};

enum class Fail { nth, all_from_nth };

// The last hold of a listener that drains, with three waiters and a deadline on each thread.
// True: an allocation failed inside the release.
bool listener_round(size_t n, Fail how, bool throws) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  std::shared_ptr<ListenerHold> hold;
  CHECK(core.own(id, ListenerOwner{}, hold) == Owned::taken);
  Waiters w;
  w.throws = throws;
  CHECK(srv.server->close_adopted(id, 30.0, w.done(0)));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(1)));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(2)));
  settle(*engine);
  CHECK(w.none());
  CHECK_EQ(core.listener_count(), size_t{1});
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  hold.reset();
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK(w.each_once());  // on this thread, and never twice
  CHECK_EQ(core.listener_count(), size_t{0});
  srv.stop();
  CHECK(w.each_once());
  return hit;
}

// The last hold of a server that stops, with a listener that drains with it.
bool server_round(size_t n, Fail how, bool throws) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  std::shared_ptr<ListenerHold> hold;
  CHECK(core.own(id, ListenerOwner{}, hold) == Owned::taken);
  Waiters w;
  w.throws = throws;
  srv.server->stop(30.0, w.done(0));
  srv.server->stop(30.0, w.done(1));
  CHECK(!srv.server->close_adopted(id, 30.0, w.done(2)));  // joins the drain that the stop began
  settle(*engine);
  std::this_thread::sleep_for(std::chrono::milliseconds(50));  // the server's own sockets are closed
  settle(*engine);
  CHECK(w.none());
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  hold.reset();
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK(w.each_once());  // this was the last hold: all of it on this thread
  CHECK_EQ(core.listener_count(), size_t{0});
  engine->stop();
  CHECK(w.each_once());
  return hit;
}

// A Unix listener of its own. False where there are none.
bool open_unix(Server& server, const char* what, std::string& path, uint32_t& id) {
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  UnixListenSpec spec;
  spec.path = (std::filesystem::temp_directory_path() /
               ("wh_dn_" + std::string(what) + "_" + std::to_string(::getpid()) + ".sock"))
                  .string();
  CHECK(!server.listen_unix(spec, id));
  CHECK(std::filesystem::exists(spec.path));
  path = spec.path;
  return true;
#else
  (void)server;
  (void)what;
  (void)path;
  (void)id;
  return false;
#endif
}

#if defined(ASIO_HAS_LOCAL_SOCKETS)
// A client of a Unix listener that says nothing: the server waits for its first bytes.
struct Silent {
  asio::io_context ctx;
  asio::local::stream_protocol::socket sock{ctx};
  explicit Silent(const std::string& path) {
    asio::error_code ec;
    sock.connect(asio::local::stream_protocol::endpoint(path), ec);
    CHECK(!ec);
    sock.non_blocking(true, ec);
  }
  bool closed() {
    char byte;
    asio::error_code ec;
    sock.read_some(asio::buffer(&byte, 1), ec);
    return ec == asio::error::eof || ec == asio::error::connection_reset;
  }
};
#endif

bool listens(uint16_t port) {
  asio::io_context ctx;
  tcp::socket probe(ctx);
  asio::error_code ec;
  probe.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
  return ec != asio::error::connection_refused;
}

template <class F>
bool soon(F cond) {
  for (int i = 0; i < 5000 && !cond(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
  return cond();
}

// One request on `idle`, which then waits for its next: a connection that the server counts.
void serve_one(tcp::socket& idle, TestServer& srv) {
  asio::error_code ec;
  idle.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), srv.port), ec);
  CHECK(!ec);
  asio::write(idle, asio::buffer(std::string("GET / HTTP/1.1\r\nHost: x\r\n\r\n")), ec);
  std::string answer;
  char part[256];
  while (!ec && answer.find("\r\n\r\nok") == std::string::npos)
    answer.append(part, idle.read_some(asio::buffer(part), ec));
  CHECK(!ec);
  CHECK(soon([&] { return srv.server->connection_count() == 1; }));
}

// What a drain leaves to the deadline, the deadline does, also when the thread that comes to it
// has no memory then: the owners are told at once, and the drain ends when they have let go, the
// connections that nobody could tell being waited for no longer than kForcedWait.
void test_the_deadline_comes_without_memory(bool server) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  asio::io_context ctx;
  tcp::socket idle(ctx);
  if (server) serve_one(idle, srv);
  std::atomic<int> drains{0}, forced{0}, told{0};
  ListenerOwner owner;
  owner.drain = [&drains](Clock::time_point) { ++drains; };
  owner.force = [&forced](Forced why) {
    if (why == Forced::deadline) ++forced;
    throw std::runtime_error("an owner that throws");
  };
  std::shared_ptr<ListenerHold> hold, second;
  CHECK(core.own(id, owner, hold) == Owned::taken);
  CHECK(core.own(id, owner, second) == Owned::taken);
  if (server)
    srv.server->stop(0.3, [&told] { ++told; });
  else
    CHECK(srv.server->close_adopted(id, 0.3, [&told] { ++told; }));
  settle(*engine);  // the deadline is armed on every thread
  CHECK_EQ(drains.load(), 2);
  for (size_t i = 0; i < engine->size(); ++i) {
    std::promise<void> p;
    engine->at(i).submit([&p] {
      p.set_value();
      t_fail_stays = true;  // last: nothing of this task allocates after it
      t_fail_in = 1;
    });
    p.get_future().wait();
  }
  CHECK(soon([&] { return forced.load() == 2; }));              // with no memory yet
  std::this_thread::sleep_for(std::chrono::milliseconds(100));  // and kForcedWait after it
  static std::atomic<size_t> failed;
  failed = 0;
  for (size_t i = 0; i < engine->size(); ++i) {
    std::promise<void> p;
    std::function<void()> again = [&p] {
      t_fail_in = 0;
      t_fail_stays = false;
      failed += std::exchange(t_failed, 0);
      p.set_value();
    };
    for (;;) {
      try {
        engine->at(i).submit_kept(again);
        break;
      } catch (const std::bad_alloc&) {
      }
    }
    p.get_future().wait();
  }
  CHECK(failed.load() >= 1);  // the deadline did ask for memory, and got none
  CHECK_EQ(forced.load(), 2);
  CHECK_EQ(told.load(), 0);  // the owners have not let go
  hold.reset();
  second.reset();
  CHECK(soon([&] { return told.load() == 1; }));
  CHECK_EQ(core.listener_count(), size_t{0});
  engine->stop();
  CHECK_EQ(told.load(), 1);
  CHECK_EQ(forced.load(), 2);
}

// A connection with a request open is closed at the deadline. When the thread that comes to the
// deadline has no memory for the list of the connections just then, they are told after the wait
// that follows it.
// `stays`: there is none for the wait either, `again`: none after it. The drain ends all the same,
// and the connection with its request.
enum class Lack { once, stays, again };

void test_a_connection_is_closed_after_a_deadline_without_memory(Lack lack) {
  const bool stays = lack != Lack::once;
  static std::shared_ptr<Exchange> open;  // the request that is never answered
  auto engine = Engine::create(1);
  TestServer srv(engine, {}, [](std::shared_ptr<Exchange> ex) { open = std::move(ex); });
  asio::io_context ctx;
  tcp::socket busy(ctx);
  asio::error_code ec;
  busy.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), srv.port), ec);
  CHECK(!ec);
  asio::write(busy, asio::buffer(std::string("GET / HTTP/1.1\r\nHost: x\r\n\r\n")), ec);
  CHECK(!ec);
  CHECK(soon([&] {
    std::promise<bool> p;
    engine->at(0).submit([&p] { p.set_value(open != nullptr); });
    return p.get_future().get();
  }));
  std::atomic<int> told{0};
  srv.server->stop(0.3, [&told] { ++told; });
  settle(*engine);  // the deadline is armed
  static size_t failed;
  {
    std::promise<void> p;
    engine->at(0).submit([&p, lack] {
      p.set_value();
      failed = t_failed;
      t_fail_stays = lack == Lack::stays;
      t_fail_in = 1;  // last: the next allocation of this thread is the deadline's
    });
    p.get_future().wait();
  }
  if (lack == Lack::again) {  // from the deadline's failure on, which the wait after it survived
    static std::atomic<bool> armed;
    armed = false;
    while (!armed) {
      engine->at(0).submit([] {
        if (t_failed == failed) return;
        armed = true;
        t_fail_stays = true;
        t_fail_in = 1;
      });
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  const timeval patience{stays ? 1 : 3, 0};  // well past the deadline and the wait after it
  ::setsockopt(busy.native_handle(), SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
  char byte;
  const ssize_t got = ::recv(busy.native_handle(), &byte, 1, 0);  // until the server closes it
  if (stays)
    CHECK(got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));  // nobody could tell it
  else
    CHECK(got == 0 || (got < 0 && errno == ECONNRESET));
  CHECK(soon([&] { return told.load() == 1; }));
  {
    std::promise<void> p;
    std::function<void()> again = [&p, stays] {
      failed = t_failed - failed;
      t_fail_in = 0;
      t_fail_stays = false;
      if (auto ex = std::exchange(open, {}); ex && stays) ex->respond(200, {}, Payload::from_string("ok"), nullptr);
      p.set_value();
    };
    for (;;) {
      try {
        engine->at(0).submit_kept(again);
        break;
      } catch (const std::bad_alloc&) {
      }
    }
    p.get_future().wait();
  }
  if (stays) {
    CHECK(failed >= 2);                                                // at the deadline, and after the wait
    CHECK(soon([&] { return srv.server->connection_count() == 0; }));  // answered, and not kept
  } else {
    CHECK_EQ(failed, size_t{1});
  }
  engine->stop();
}

// The call that begins a drain, of a listener or of the server. One that throws has kept no waiter
// and has begun nothing that the next call would not begin, of a listener nothing at all: the call
// after it sets the deadline, which comes, and the drain ends as any other. Once the drain has
// begun the call does not throw, whatever there is no memory for, and whatever an owner throws.
enum class Begin { adopted, unix_listener, server };

bool begin_round(size_t n, Fail how, Begin what) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  uint32_t id = 0;
  std::string path;
  if (what == Begin::adopted)
    id = open_adopted(*srv.server);
  else if (!open_unix(*srv.server, what == Begin::server ? "stop" : "close", path, id))
    return false;
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  std::unique_ptr<Silent> silent;
  if (!path.empty()) {
    silent = std::make_unique<Silent>(path);
    std::this_thread::sleep_for(std::chrono::milliseconds(30));  // accepted, and its thread waits for it
    settle(*engine);
  }
#endif
  // A connection that has been served and waits for its next request: the drain tells it.
  asio::io_context ctx;
  tcp::socket idle(ctx);
  if (what == Begin::server) serve_one(idle, srv);
  std::atomic<int> drains{0}, forced{0};
  ListenerOwner owner;
  owner.drain = [&drains](Clock::time_point) {
    ++drains;
    throw std::runtime_error("an owner that throws");
  };
  owner.force = [&forced](Forced why) {
    if (why == Forced::deadline) ++forced;
  };
  std::shared_ptr<ListenerHold> hold, other;
  CHECK(core.own(id, owner, hold) == Owned::taken);
  Waiters w;
  auto begin = [&](double grace, std::function<void()> done) {
    if (what == Begin::server)
      srv.server->stop(grace, std::move(done));
    else if (what == Begin::adopted)
      srv.server->close_adopted(id, grace, std::move(done));
    else
      srv.server->close_unix(id, grace, std::move(done));
  };
  std::function<void()> first = w.done(0), second = w.done(1);
  bool threw = false;
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  try {
    begin(30.0, std::move(first));
  } catch (const std::bad_alloc&) {
    threw = true;
  }
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK(threw || !hit || n > 1);  // without any memory nothing begins
  if (threw && what != Begin::server) {
    CHECK(core.own(id, owner, other) == Owned::taken);  // it does not drain
    other.reset();
    CHECK_EQ(drains.load(), 0);
#if defined(ASIO_HAS_LOCAL_SOCKETS)
    settle(*engine);
    CHECK(!silent || !silent->closed());
#endif
  }
  begin(0.1, std::move(second));  // with all the memory there is, and less patience
  CHECK(soon([&] { return forced.load() == 1; }));
  CHECK(drains.load() >= 1);
  CHECK(w.none());
  hold.reset();
  CHECK(soon([&] { return w.calls[1].load() == 1; }));
  CHECK_EQ(w.calls[0].load(), threw ? 0 : 1);
  CHECK_EQ(core.listener_count(), size_t{0});
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  CHECK(!silent || soon([&] { return silent->closed(); }));
#endif
  CHECK(path.empty() || !std::filesystem::exists(path));
  // The server's own sockets were closed by their threads, whichever call asked them.
  if (what == Begin::server) CHECK(!listens(srv.port));
  engine->stop();
  CHECK_EQ(w.calls[0].load(), threw ? 0 : 1);
  CHECK_EQ(w.calls[1].load(), 1);
  CHECK_EQ(forced.load(), 1);
  return hit;
}

void begin_sweep(Begin what) {
  for (const Fail how : {Fail::nth, Fail::all_from_nth}) {
    int failed = 0;
    for (size_t n = 1; n < 200; ++n) {
      if (!begin_round(n, how, what)) break;
      ++failed;
    }
#if !defined(ASIO_HAS_LOCAL_SOCKETS)
    if (what != Begin::adopted) continue;
#endif
    CHECK(failed >= 3);
    CHECK(failed < 199);
  }
}

bool udp_bound(uint16_t port) {
  asio::io_context ctx;
  asio::ip::udp::socket probe(ctx, asio::ip::udp::v4());
  asio::error_code ec;
  probe.bind(asio::ip::udp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
  return static_cast<bool>(ec);
}

// A server with two listeners for TCP and HTTP/3 each stops, and a step of it has no memory: the
// next call asks every thread that was not asked, so that all four sockets are closed by the time
// the stop is complete.
bool h3_stop_round(size_t n, Fail how, const std::shared_ptr<TlsContext>& quic) {
  auto engine = Engine::create(2);
  ServerConfig cfg;
  cfg.http3.enabled = true;
  auto server = std::make_unique<Server>(engine, cfg, who);
  uint16_t ports[2] = {};
  for (uint16_t& port : ports) {
    ListenSpec spec;
    spec.addresses = {"127.0.0.1"};
    spec.http3 = true;
    spec.quic_tls = quic;
    const Error err = server->listen(spec, port);
    CHECK(!err);
  }
  server->start();
  settle(*engine);
  for (const uint16_t port : ports) CHECK(listens(port) && udp_bound(port));
  Waiters w;
  std::function<void()> first = w.done(0), second = w.done(1);
  bool threw = false;
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  try {
    server->stop(30.0, std::move(first));
  } catch (const std::bad_alloc&) {
    threw = true;
  }
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  server->stop(1.0, std::move(second));
  CHECK(soon([&] { return w.calls[1].load() == 1; }));
  // Nothing holds this stop back: the first can be complete before the second begins, which then
  // reports at once, also while the thread that completed the first is still about to report it.
  if (!threw) CHECK(soon([&] { return w.calls[0].load() == 1; }));
  for (const uint16_t port : ports) {
    CHECK(!listens(port));
    CHECK(!udp_bound(port));
  }
  engine->stop();
  CHECK_EQ(w.calls[0].load(), threw ? 0 : 1);
  CHECK_EQ(w.calls[1].load(), 1);
  return hit;
}

void test_a_server_with_http3_begins_to_stop() {
  TempCert cert;
  TlsOptions o;
  o.server = true;
  o.quic = true;
  o.cert_file = cert.cert;
  o.key_file = cert.key;
  o.alpn = {"h3"};
  Error err;
  const auto quic = TlsContext::create(o, err);
  CHECK(!err);
  for (const Fail how : {Fail::nth, Fail::all_from_nth}) {
    int failed = 0;
    for (size_t n = 1; n < 200; ++n) {
      if (!h3_stop_round(n, how, quic)) break;
      ++failed;
    }
    CHECK(failed >= 4);
    CHECK(failed < 199);
  }
}

// The engine stops, and the thread that stops it has no memory: the owners hear that all the same,
// each once, from the last thread that stops.
bool engine_stop_round(size_t n, Fail how, bool draining) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  const uint32_t id = open_adopted(*srv.server);
  std::atomic<int> stopped{0};
  ListenerOwner owner;
  owner.force = [&stopped](Forced why) {
    if (why == Forced::engine_stopped) ++stopped;
    throw std::runtime_error("an owner that throws");
  };
  std::shared_ptr<ListenerHold> hold, second;
  CHECK(srv.server->core()->own(id, owner, hold) == Owned::taken);
  CHECK(srv.server->core()->own(id, owner, second) == Owned::taken);
  std::atomic<int> told{0};
  if (draining) {  // the listener ends with the engine then, and its owners still hear why
    CHECK(srv.server->close_adopted(id, 60, [&told] { ++told; }));
    settle(*engine);
  }
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  try {
    engine->stop();
  } catch (const std::bad_alloc&) {
  }
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  engine->stop();
  CHECK_EQ(stopped.load(), 2);
  CHECK_EQ(told.load(), draining ? 1 : 0);
  hold.reset();
  second.reset();
  return hit;
}

void test_an_engine_stops_without_memory() {
  for (const bool draining : {false, true})
    for (const Fail how : {Fail::nth, Fail::all_from_nth}) {
      int failed = 0;
      for (size_t n = 1; n < 100; ++n) {
        if (!engine_stop_round(n, how, draining)) break;
        ++failed;
      }
      CHECK(failed < 99);
      std::fprintf(stderr, "the stop of an engine asked for memory %d times\n", failed);
    }
}

// A server that is destroyed while it runs, with an owner on a listener: a destructor has nobody
// to report to. The owner is told, the sockets are closed, and the process lives.
bool destroy_round(size_t n, Fail how) {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  const uint32_t id = open_adopted(*srv.server);
  std::string path;
  uint32_t unix_id = 0;
  open_unix(*srv.server, "gone", path, unix_id);
  std::atomic<int> destroyed{0};
  ListenerOwner owner;
  owner.force = [&destroyed](Forced why) {
    if (why == Forced::server_destroyed) ++destroyed;
    throw std::runtime_error("an owner that throws");
  };
  std::shared_ptr<ListenerHold> hold, second;
  CHECK(srv.server->core()->own(id, owner, hold) == Owned::taken);
  CHECK(srv.server->core()->own(id, owner, second) == Owned::taken);
  const uint16_t port = srv.port;
  t_fail_stays = how == Fail::all_from_nth;
  t_fail_in = n;
  srv.server.reset();
  const bool hit = t_failed != 0;
  t_fail_in = 0;
  t_fail_stays = false;
  t_failed = 0;
  CHECK_EQ(destroyed.load(), 2);
  CHECK(path.empty() || !std::filesystem::exists(path));
  CHECK(soon([&] { return !listens(port); }));  // whoever closed the socket
  hold.reset();
  second.reset();
  engine->stop();
  return hit;
}

void test_a_server_is_destroyed() {
  for (const Fail how : {Fail::nth, Fail::all_from_nth}) {
    int failed = 0;
    for (size_t n = 1; n < 100; ++n) {
      if (!destroy_round(n, how)) break;
      ++failed;
    }
    CHECK(failed >= 2);
    CHECK(failed < 99);
  }
}

template <class Round>
void sweep(Round round) {
  CHECK(!round(1, Fail::all_from_nth, false));  // none could fail: the release asks for none
  CHECK(!round(0, Fail::nth, true));            // waiters that throw, with all the memory there is
  CHECK(round(1, Fail::all_from_nth, true));    // and with none for what they throw
}

void test_the_last_hold_of_a_draining_listener() { sweep(listener_round); }
void test_the_last_hold_of_a_stopping_server() { sweep(server_round); }
void test_a_listener_begins_to_drain() {
  begin_sweep(Begin::adopted);
  begin_sweep(Begin::unix_listener);
}
void test_a_server_begins_to_stop() { begin_sweep(Begin::server); }

}  // namespace

int main() {
  ::signal(SIGPIPE, SIG_IGN);
  std::fprintf(stderr, "[the last hold of a draining listener]\n");
  test_the_last_hold_of_a_draining_listener();
  std::fprintf(stderr, "[the last hold of a stopping server]\n");
  test_the_last_hold_of_a_stopping_server();
  std::fprintf(stderr, "[a listener begins to drain]\n");
  test_a_listener_begins_to_drain();
  std::fprintf(stderr, "[a server begins to stop]\n");
  test_a_server_begins_to_stop();
  std::fprintf(stderr, "[a server with HTTP/3 begins to stop]\n");
  test_a_server_with_http3_begins_to_stop();
  std::fprintf(stderr, "[the deadline comes without memory]\n");
  test_the_deadline_comes_without_memory(/*server=*/false);
  test_the_deadline_comes_without_memory(/*server=*/true);
  for (const Lack lack : {Lack::once, Lack::stays, Lack::again})
    test_a_connection_is_closed_after_a_deadline_without_memory(lack);
  std::fprintf(stderr, "[an engine stops without memory]\n");
  test_an_engine_stops_without_memory();
  std::fprintf(stderr, "[a server is destroyed]\n");
  test_a_server_is_destroyed();
  return finish_tests("test_drain_nomem");
}
