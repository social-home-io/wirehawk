// connect_transport() for a caller outside the connection pool: what tells a
// name that does not resolve from an address that cannot be reached, that an
// attempt can be cancelled in every phase, and that nothing stays open when it
// ends early: the deadline, cancel(), or an engine that stops. The sanitizer
// build must see all of it free of leaks and use-after-free.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <future>
#include <string>
#include <thread>
#include <vector>

#include "client/connect.hpp"

using namespace wh;

namespace {

int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

template <class F>
void on_io(IoThread& io, F f) {
  std::promise<void> p;
  io.submit([&] {
    f();
    p.set_value();
  });
  p.get_future().get();
}

// A TCP listener on the loopback that accepts and says nothing.
struct Silent {
  int fd = -1;
  uint16_t port = 0;
  Silent() {
    fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    CHECK(::listen(fd, 16) == 0);
    socklen_t len = sizeof(a);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
  }
  ~Silent() { ::close(fd); }
  // The next connection, or -1 if none comes in time.
  int accept(int timeout_ms = 5000) const {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, timeout_ms) <= 0) return -1;
    return ::accept(fd, nullptr, nullptr);
  }
  // The client closed `conn` (after whatever it sent); closes our end.
  static bool closed(int conn, int timeout_ms = 3000) {
    bool gone = false;
    for (;;) {
      pollfd p{conn, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, timeout_ms) <= 0) break;
      if (::recv(conn, buf, sizeof(buf), 0) <= 0) {
        gone = true;
        break;
      }
    }
    ::close(conn);
    return gone;
  }
};

// A name server on the loopback: answers every question with "no such name",
// or not at all.
struct NameServer {
  int fd = -1;
  uint16_t port = 0;
  std::thread thread;
  explicit NameServer(bool answers) {
    fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    socklen_t len = sizeof(a);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
    if (!answers) return;
    thread = std::thread([this] {
      for (;;) {
        unsigned char q[512];
        sockaddr_in from{};
        socklen_t flen = sizeof(from);
        const ssize_t n = ::recvfrom(fd, q, sizeof(q), 0, reinterpret_cast<sockaddr*>(&from), &flen);
        if (n < 12) return;                                       // shut down
        q[2] = static_cast<unsigned char>(0x80 | (q[2] & 0x01));  // a response, recursion as asked
        q[3] = 0x83;                                              // recursion available, NXDOMAIN
        ::sendto(fd, q, static_cast<size_t>(n), 0, reinterpret_cast<sockaddr*>(&from), flen);
      }
    });
  }
  ~NameServer() {
    ::shutdown(fd, SHUT_RDWR);
    if (thread.joinable()) thread.join();
    ::close(fd);
  }
  // The caller keeps it: a connect does not (the lookup ends with the resolver).
  DnsUse use(IoThread& io) const {
    DnsOptions o;
    o.enabled = true;
    o.nameservers = {"127.0.0.1:" + std::to_string(port)};
    o.timeout_ms = 200;
    o.tries = 16;
    o.hosts_file = "/dev/null";
    DnsUse use;
    on_io(io, [&] { use = DnsUse{DnsResolver::create(io, o), "test"}; });
    return use;
  }
};

struct Outcome {
  std::shared_ptr<Transport> transport;
  Error error;
};

// One attempt, and what became of it.
struct Dial {
  std::shared_ptr<std::promise<Outcome>> promise = std::make_shared<std::promise<Outcome>>();
  std::future<Outcome> future = promise->get_future();
  std::shared_ptr<std::atomic<int>> calls = std::make_shared<std::atomic<int>>(0);
  std::shared_ptr<int> sentinel = std::make_shared<int>(0);  // the callback's, to see it destroyed
  std::weak_ptr<int> alive = sentinel;
  std::weak_ptr<ConnectAttempt> attempt;  // the I/O thread's
  bool inside = false;                    // the callback ran inside connect_transport(), or inside cancel()

  static ConnectSpec to(uint16_t port, const char* host = "127.0.0.1") {
    ConnectSpec spec;
    spec.origin.scheme = "http";
    spec.origin.host = host;
    spec.origin.port = port;
    spec.timeout = 30;
    return spec;
  }
  static std::shared_ptr<TlsContext> tls() {
    TlsOptions o;
    o.verify = false;
    o.check_hostname = false;
    o.use_system_store = false;
    Error err;
    auto ctx = TlsContext::create(o, err);
    CHECK(!err);
    return ctx;
  }
  // On the I/O thread.
  void start(IoThread& io, ConnectSpec spec) {
    auto returned = std::make_shared<bool>(false);
    attempt = connect_transport(io, std::move(spec),
                                [p = promise, n = calls, s = std::move(sentinel), returned, this](
                                    std::shared_ptr<Transport> t, std::shared_ptr<const TlsInfo>, Error e) {
                                  if (!*returned) inside = true;
                                  if (n->fetch_add(1) == 0) p->set_value(Outcome{std::move(t), std::move(e)});
                                });
    *returned = true;
  }
  void cancel() {
    auto a = attempt.lock();
    CHECK(a != nullptr);
    if (!a) return;
    const int before = calls->load();
    a->cancel();
    if (calls->load() != before) inside = true;
  }
  bool ready(int ms = 5000) { return future.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
  Error error() {
    if (!ready()) return Error::make(ErrorKind::internal, "<no outcome>");
    return future.get().error;
  }
  // The attempt and its callback are destroyed. Not at a moment that a test could name: a handler
  // that was cancelled still holds the attempt until the loop has come to it.
  bool gone(int ms = 5000) const {
    const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
    while (!attempt.expired() || !alive.expired()) {
      if (std::chrono::steady_clock::now() >= until) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return true;
  }
};

void test_resolve_and_connect_failures_differ() {
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  uint16_t unused;
  {
    Silent gone;
    unused = gone.port;
  }
  // Nobody listens: the address is known, the connect fails.
  {
    Dial d;
    on_io(io, [&] { d.start(io, Dial::to(unused)); });
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::connect);
    CHECK(e.detail == ErrorDetail::none);
    CHECK(e.message.find("cannot connect to 127.0.0.1:") == 0);
    CHECK(e.os_errno == ECONNREFUSED);  // why, for a caller that acts on it
    CHECK(!d.inside);
  }
  // The same for a Unix socket that is not there.
  {
    Dial d;
    ConnectSpec spec = Dial::to(80);
    spec.unix_path = "/nonexistent/wirehawk-test.sock";
    on_io(io, [&] { d.start(io, std::move(spec)); });
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::connect && e.detail == ErrorDetail::none);
    CHECK(e.os_errno == ENOENT);
  }
  // No such name, by the system's resolver and by the native one.
  NameServer names(true);
  for (bool native : {false, true}) {
    Dial d;
    ConnectSpec spec = Dial::to(80, "nowhere.invalid");
    const DnsUse dns = names.use(io);
    if (native) spec.dns = dns;
    on_io(io, [&] { d.start(io, std::move(spec)); });
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::connect);
    CHECK(e.detail == ErrorDetail::resolve);
    CHECK(e.message.find("cannot resolve nowhere.invalid") == 0);
    CHECK(e.os_errno == 0);  // no system call failed
    CHECK(!d.inside);
    CHECK(d.gone());
  }
  // The same failures through a proxy are the proxy's name and address.
  {
    Dial d;
    ConnectSpec spec = Dial::to(80, "service.test");
    auto proxy = std::make_shared<ProxyOptions>();
    proxy->scheme = "http";
    proxy->host = "127.0.0.1";
    proxy->port = unused;
    spec.proxy = proxy;
    on_io(io, [&] { d.start(io, std::move(spec)); });
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::connect && e.detail == ErrorDetail::none);
  }
  engine->stop();
}

// What an attempt waits for when it is ended.
enum class Phase { lookup, tls, http_proxy, socks_proxy };

ConnectSpec spec_for(Phase phase, const Silent& server, const DnsUse& dns) {
  ConnectSpec spec = Dial::to(server.port);
  switch (phase) {
    case Phase::lookup:
      spec.origin.host = "slow.test";
      spec.dns = dns;
      break;
    case Phase::tls:
      spec.origin.scheme = "https";
      spec.tls = Dial::tls();
      break;
    case Phase::http_proxy:
    case Phase::socks_proxy: {
      auto proxy = std::make_shared<ProxyOptions>();
      proxy->scheme = phase == Phase::http_proxy ? "http" : "socks5";
      proxy->host = "127.0.0.1";
      proxy->port = server.port;
      spec.proxy = proxy;
      spec.force_tunnel = true;
      spec.origin.host = "service.test";
      break;
    }
  }
  return spec;
}

void test_the_deadline_leaves_nothing_open() {
  for (Phase phase : {Phase::tls, Phase::http_proxy, Phase::socks_proxy}) {
    auto engine = Engine::create(1);
    IoThread& io = engine->at(0);
    Silent server;
    Dial d;
    ConnectSpec spec = spec_for(phase, server, {});
    spec.timeout = 0.3;
    on_io(io, [&] { d.start(io, std::move(spec)); });
    const int conn = server.accept();
    CHECK(conn >= 0);
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::timeout && e.detail == ErrorDetail::connect_timeout);
    // Closed with the deadline, not when the peer says something or the engine goes.
    CHECK(Silent::closed(conn));
    CHECK(d.gone());
    engine->stop();
  }
}

void test_cancel() {
  for (Phase phase : {Phase::lookup, Phase::tls, Phase::http_proxy, Phase::socks_proxy}) {
    auto engine = Engine::create(1);
    IoThread& io = engine->at(0);
    Silent server;
    NameServer names(false);
    const DnsUse dns = names.use(io);
    Dial d;
    on_io(io, [&] { d.start(io, spec_for(phase, server, dns)); });
    int conn = -1;
    if (phase != Phase::lookup) {
      conn = server.accept();
      CHECK(conn >= 0);
    }
    CHECK(!d.ready(100));
    on_io(io, [&] {
      d.cancel();
      d.cancel();                   // nothing more
      CHECK(d.calls->load() == 0);  // from a later task
    });
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::cancelled);
    CHECK(!d.inside);
    if (conn >= 0) CHECK(Silent::closed(conn));
    CHECK(d.gone());
    CHECK(d.calls->load() == 1);
    engine->stop();
  }
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  Silent server;
  // At once, before the attempt has done anything: while it would connect.
  {
    Dial d;
    on_io(io, [&] {
      d.start(io, Dial::to(server.port));
      d.cancel();
    });
    CHECK(d.error().kind == ErrorKind::cancelled);
    CHECK(!d.inside);
    const int conn = server.accept(200);  // whether or not the kernel got as far
    if (conn >= 0) CHECK(Silent::closed(conn));
  }
  // After it failed: that outcome stands.
  {
    Dial d;
    ConnectSpec spec = Dial::to(server.port);
    spec.origin.pin = {"not an address"};
    std::shared_ptr<ConnectAttempt> kept;
    on_io(io, [&] {
      d.start(io, std::move(spec));
      kept = d.attempt.lock();
      CHECK(kept != nullptr);
    });
    CHECK(d.error().kind == ErrorKind::invalid);
    on_io(io, [&] {
      kept->cancel();  // over: nothing happens
      kept.reset();
    });
    CHECK(d.calls->load() == 1);
  }
  // After it connected: the transport is the caller's, and stays open.
  {
    Dial d;
    std::shared_ptr<ConnectAttempt> kept;
    on_io(io, [&] {
      d.start(io, Dial::to(server.port));
      kept = d.attempt.lock();
    });
    CHECK(d.ready());
    Outcome got = d.future.get();
    CHECK(!got.error && got.transport);
    const int conn = server.accept();
    CHECK(conn >= 0);
    on_io(io, [&] {
      kept->cancel();
      kept.reset();
    });
    pollfd p{conn, POLLIN, 0};
    CHECK(::poll(&p, 1, 200) == 0);  // nothing, not even its end
    on_io(io, [&] {
      got.transport->close();
      got.transport.reset();
    });
    CHECK(Silent::closed(conn));
    CHECK(d.calls->load() == 1);
  }
  engine->stop();
}

void test_engine_stops_during_an_attempt() {
  for (Phase phase : {Phase::lookup, Phase::tls, Phase::http_proxy, Phase::socks_proxy}) {
    for (bool cancelled : {false, true}) {
      auto engine = Engine::create(1);
      IoThread& io = engine->at(0);
      Silent server;
      NameServer names(false);
      DnsUse dns = names.use(io);
      Dial d;
      std::promise<void> held;
      on_io(io, [&] { d.start(io, spec_for(phase, server, dns)); });
      const int conn = phase == Phase::lookup ? -1 : server.accept();
      CHECK(!d.ready(50));
      if (cancelled) {
        // Cancelled, and the engine stops before the callback's task runs.
        std::promise<void> entered;
        io.submit([&] {
          d.cancel();
          entered.set_value();
          held.get_future().wait();
        });
        entered.get_future().wait();
        std::thread stopper([&] { engine->stop(); });
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        held.set_value();
        stopper.join();
      } else {
        engine->stop();
      }
      dns = {};
      engine.reset();
      CHECK(d.alive.expired());  // the attempt and its callback are gone, whether it ran or not
      CHECK(d.calls->load() <= 1);
      if (conn >= 0) CHECK(Silent::closed(conn));
    }
  }
}

}  // namespace

int main() {
  std::fprintf(stderr, "[resolve and connect failures differ]\n");
  test_resolve_and_connect_failures_differ();
  std::fprintf(stderr, "[the deadline leaves nothing open]\n");
  test_the_deadline_leaves_nothing_open();
  std::fprintf(stderr, "[cancel]\n");
  test_cancel();
  std::fprintf(stderr, "[engine stops during an attempt]\n");
  test_engine_stops_during_an_attempt();
  if (g_failures) {
    std::fprintf(stderr, "test_connect: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("test_connect: ok\n");
  return 0;
}
