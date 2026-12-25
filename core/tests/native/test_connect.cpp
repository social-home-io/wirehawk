// connect_transport(): nothing stays open when an attempt ends early. The
// sanitizer build must see it free of leaks and use-after-free.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <future>
#include <string>
#include <thread>
#include <vector>

#include "client/pool.hpp"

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
    connect_transport(io, std::move(spec),
                      [p = promise, n = calls, s = std::move(sentinel)](std::shared_ptr<Transport> t,
                                                                        std::shared_ptr<const TlsInfo>, Error e) {
                        if (n->fetch_add(1) == 0) p->set_value(Outcome{std::move(t), std::move(e)});
                      });
  }
  bool ready(int ms = 5000) { return future.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
  Error error() {
    if (!ready()) return Error::make(ErrorKind::internal, "<no outcome>");
    return future.get().error;
  }
};

// What an attempt waits for when it is ended.
enum class Phase { tls, http_proxy, socks_proxy };

ConnectSpec spec_for(Phase phase, const Silent& server) {
  ConnectSpec spec = Dial::to(server.port);
  switch (phase) {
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
    ConnectSpec spec = spec_for(phase, server);
    spec.timeout = 0.3;
    on_io(io, [&] { d.start(io, std::move(spec)); });
    const int conn = server.accept();
    CHECK(conn >= 0);
    const Error e = d.error();
    CHECK(e.kind == ErrorKind::timeout && e.detail == ErrorDetail::connect_timeout);
    // Closed with the deadline, not when the peer says something or the engine goes.
    CHECK(Silent::closed(conn));
    CHECK(d.calls->load() == 1);
    on_io(io, [] {});  // the handlers that were cancelled have run
    CHECK(d.alive.expired());
    engine->stop();
  }
}

}  // namespace

int main() {
  std::fprintf(stderr, "[the deadline leaves nothing open]\n");
  test_the_deadline_leaves_nothing_open();
  if (g_failures) {
    std::fprintf(stderr, "test_connect: %d failure(s)\n", g_failures);
    return 1;
  }
  std::printf("test_connect: ok\n");
  return 0;
}
