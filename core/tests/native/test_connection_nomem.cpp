// A connection of the server whose work runs out of memory, at each allocation in turn: from the
// first bytes of the request (with TLS: of the handshake) to the end of the response, on a socket,
// on a socket with TLS and on a connection in memory, with HTTP/1.1 and HTTP/2. Whatever fails, the server's books are right afterwards: the listener
// and the server count no connection that does not exist, the client's place in the limit per
// client is free again, and the listener closes at once.
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <future>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

using Ms = std::chrono::milliseconds;
const asio::ip::address kPeer = asio::ip::make_address("203.0.113.7");
const std::string kAnswer = "the-body-of-the-answer";
const std::string kHttp1 = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
// The preface, an empty SETTINGS frame, and HEADERS of stream 1 that end it: GET / over http, authority "x".
const std::string kHttp2 = std::string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") +
                           std::string("\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9) +
                           std::string("\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01\x78", 15);
// The same request once more, as stream 3.
const std::string kHttp2Next("\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x86\x84\x41\x01\x78", 15);

template <class Pred>
bool wait_for(Pred pred, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() + Ms(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(Ms(1));
  }
  return true;
}

// Runs `fn` on the I/O thread and waits for it.
template <class F>
void on_io(IoThread& io, F fn) {
  std::promise<void> done;
  io.submit([&] {
    fn();
    done.set_value();
  });
  done.get_future().wait();
}

struct Seen {
  std::mutex mu;
  std::string out;
  bool closed = false;
};
struct MemoryPeer final : MemoryTransport::Peer {
  explicit MemoryPeer(std::shared_ptr<Seen> s) : seen(std::move(s)) {}
  std::shared_ptr<Seen> seen;
  // The test's own memory never fails: what is being tested is the server's.
  struct Mine {
    const size_t fail_in = std::exchange(t_fail_in, 0);
    ~Mine() {
      if (fail_in) t_fail_in = fail_in;
    }
  };
  void output(std::string_view data) override {
    Mine mine;
    std::lock_guard lk(seen->mu);
    seen->out.append(data);
  }
  void input_wanted(bool) override {}
  void closed(bool) override {
    std::lock_guard lk(seen->mu);
    seen->closed = true;
  }
  void abandoned() override { closed(false); }
};

enum class Kind { socket, tls, memory };

struct Rig {
  std::shared_ptr<Engine> engine = Engine::create(1);
  IoThread& io = engine->at(0);
  TempCert cert;
  std::unique_ptr<TestServer> srv;
  uint32_t id = 0;
  explicit Rig(Kind kind) {
    ServerConfig cfg;
    cfg.limits.max_connections_per_client = 1;
    srv = std::make_unique<TestServer>(engine, cfg, [](std::shared_ptr<Exchange> ex) {
      ex->respond(200, {}, Payload::from_string(std::string(kAnswer)), nullptr);
    });
    AdoptedListenSpec spec;
    if (kind == Kind::tls) spec.tls = server_tls(cert);
    CHECK(!srv->server->open_adopted(spec, id));
  }
  size_t of_listener() { return srv->server->core()->connection_count(id); }
  size_t of_server() { return srv->server->connection_count(); }
};

// One client connection of the adopted listener, of either kind, from kPeer.
struct Client {
  Rig& rig;
  const Kind kind;
  const bool memory = kind == Kind::memory;
  int fd = -1;
  std::shared_ptr<TlsContext> ctx;
  SSL* ssl = nullptr;
  std::shared_ptr<Seen> seen = std::make_shared<Seen>();
  std::shared_ptr<MemoryTransport> t;
  std::string got;
  bool ended = false;

  // `alpn`: what a TLS client offers.
  Client(Rig& r, Kind k, const char* alpn = "http/1.1") : rig(r), kind(k) {
    if (memory) {
      CHECK(rig.srv->server->adopt_memory(rig.id, kPeer, std::make_unique<MemoryPeer>(seen), &rig.io, t) == Adopted::taken);
      return;
    }
    int pair[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    fd = pair[0];
    CHECK(rig.srv->server->adopt(rig.id, pair[1], kPeer) == Adopted::taken);
    if (kind != Kind::tls) return;
    // Blocking, and bounded: a server that has given the connection up may say nothing at all.
    const timeval limit{0, 150 * 1000};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit));
    TlsOptions o;
    o.verify = false;
    o.check_hostname = false;
    o.use_system_store = false;
    o.alpn = {alpn};
    Error err;
    ctx = TlsContext::create(o, err);
    CHECK(!err);
    ssl = SSL_new(ctx->native());
    SSL_set_fd(ssl, fd);
  }
  ~Client() {
    leave();
    if (ssl) SSL_free(ssl);
  }
  // The server reads from the next turns of its loop on.
  void settle() {
    for (int i = 0; i < 3; ++i) on_io(rig.io, [] {});
  }
  // What the client sends, with the `fail_in`-th allocation of the I/O thread from here on failing.
  void send(const std::string& data, size_t fail_in) {
    if (!memory) {
      on_io(rig.io, [&] { t_fail_in = fail_in; });
      if (kind == Kind::socket) {
        CHECK_EQ(::send(fd, data.data(), data.size(), MSG_NOSIGNAL), static_cast<ssize_t>(data.size()));
      } else if (!SSL_is_init_finished(ssl) && SSL_connect(ssl) != 1) {
        ended = true;  // the handshake is part of what may fail
      } else if (SSL_write(ssl, data.data(), static_cast<int>(data.size())) <= 0) {
        ended = true;
      }
      return;
    }
    on_io(rig.io, [&] {
      t_fail_in = fail_in;
      if (!t) return;
      try {
        t->feed(data);
      } catch (const std::exception&) {  // the peer of a connection in memory hears of it like this
      }
    });
  }
  // Reads what has come. True: the answer is there, or the server closed the connection.
  bool answered_or_closed() {
    if (memory) {
      std::lock_guard lk(seen->mu);
      got = seen->out;
      ended = seen->closed || !t;
    } else if (kind == Kind::tls) {
      char buf[4096];
      while (!ended && got.find(kAnswer) == std::string::npos) {
        const int n = SSL_read(ssl, buf, sizeof(buf));
        if (n > 0) {
          got.append(buf, static_cast<size_t>(n));
          continue;
        }
        if (SSL_get_error(ssl, n) != SSL_ERROR_WANT_READ) ended = true;  // closed; otherwise nothing came in time
        break;
      }
    } else {
      char buf[4096];
      for (;;) {
        pollfd p{fd, POLLIN, 0};
        if (::poll(&p, 1, 0) <= 0) break;
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
          ended = true;
          break;
        }
        got.append(buf, static_cast<size_t>(n));
      }
    }
    return ended || got.find(kAnswer) != std::string::npos;
  }
  // The client goes away.
  void leave() {
    if (fd >= 0) ::close(fd);
    fd = -1;
    if (auto mine = std::exchange(t, nullptr))
      on_io(rig.io, [&] {
        try {
          mine->lost();
        } catch (const std::exception&) {
        }
        mine.reset();
      });
  }
};

// Whether a request from kPeer is served now: its place in the limit is free, and the server works.
bool served(Rig& rig, Kind kind, const std::string& request, const char* alpn) {
  Client c(rig, kind, alpn);
  c.settle();
  c.send(request, 0);
  const bool ok = wait_for([&] { return c.answered_or_closed(); }, 3000) && c.got.find(kAnswer) != std::string::npos;
  c.leave();
  return ok && wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 3000);
}

// `next`: the request that fails is the second of its connection, this one, after `request` was
// answered: the first comes with the bytes that the connection starts with, a later one with a read.
void test_every_allocation(Kind kind, const std::string& request, const char* what, const std::string& next = {}) {
  Rig rig(kind);
  const char* alpn = request == kHttp1 ? "http/1.1" : "h2";
  CHECK(served(rig, kind, request, alpn));
  int failed = 0, answered = 0;
  std::string kept, refused;
  size_t n = 1;
  for (; n < 600; ++n) {
    bool hit = false;
    {
      Client c(rig, kind, alpn);
      c.settle();
      if (next.empty()) {
        c.send(request, n);
      } else {
        c.send(request, 0);
        CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
        std::this_thread::sleep_for(Ms(5));  // the rest of the answer, and the server reads again
        (void)c.answered_or_closed();
        c.got.clear();
        {
          std::lock_guard lk(c.seen->mu);
          c.seen->out.clear();
        }
        c.send(next, n);
      }
      // Answered, closed, or neither: a connection that nobody serves any more. The client gives up then.
      (void)wait_for([&] { return c.answered_or_closed(); }, 150);
      on_io(rig.io, [&] { hit = std::exchange(t_fail_in, 0) == 0; });
      answered += c.got.find(kAnswer) != std::string::npos;
      c.leave();
    }
    failed += hit;
    if (!wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000)) {
      kept += " " + std::to_string(n);
      break;  // the counts never come back: nothing after this would tell anything
    }
    if (!served(rig, kind, request, alpn)) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;  // the whole exchange made fewer allocations than n
  }
  std::fprintf(stderr, "%s: %d allocations failed in turn, %d requests were answered all the same\n", what, failed, answered);
  if (!kept.empty()) std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what, kept.c_str());
  if (!refused.empty()) std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what, refused.c_str());
  CHECK(kept.empty());
  CHECK(refused.empty());
  CHECK(failed >= 10);
  CHECK(n < 600);
  // The listener has nothing left to wait for.
  std::promise<void> closed;
  auto done = closed.get_future();
  CHECK(rig.srv->server->close_adopted(rig.id, 30.0, [&] { closed.set_value(); }));
  CHECK(done.wait_for(Ms(2000)) == std::future_status::ready);
  rig.srv->stop(0.0);
}

}  // namespace

int main() {
  ::signal(SIGPIPE, SIG_IGN);
  const std::pair<Kind, const char*> kinds[] = {{Kind::socket, "socket"}, {Kind::tls, "socket with TLS"}, {Kind::memory, "memory"}};
  for (const auto& [kind, name] : kinds) {
    const std::string of = name;
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1").c_str());
    test_every_allocation(kind, kHttp2, (of + ", HTTP/2").c_str());
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1, second request").c_str(), kHttp1);
    test_every_allocation(kind, kHttp2, (of + ", HTTP/2, second request").c_str(), kHttp2Next);
  }
  return finish_tests("test_connection_nomem");
}
