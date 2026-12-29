// A connection of the server whose work runs out of memory, at each allocation in turn: from the
// first bytes of the request (with TLS: of the handshake) to the end of the response, on a socket,
// on a socket with TLS and on a connection in memory, with HTTP/1.1, HTTP/2 and a WebSocket; and a
// completion that the transport has no memory to post. Whatever fails, the server's books are right
// afterwards: the listener and the server count no connection that does not exist, the client's
// place in the limit per client is free again, and the listener closes at once.
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <csignal>
#include <future>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "server/file_send.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

using Ms = std::chrono::milliseconds;
const tcp::endpoint kPeer(asio::ip::make_address("203.0.113.7"), 40000);
const std::string kAnswer = "the-body-of-the-answer";
const std::string kHttp1 = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
// The application keeps the exchange of this one, and with it the connection, until the test lets go.
const std::string kHeld = "GET /held HTTP/1.1\r\nHost: x\r\n\r\n";
// The preface, an empty SETTINGS frame, and HEADERS of stream 1 that end it: GET / over http, authority "x".
const std::string kHttp2 = std::string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") +
                           std::string("\x00\x00\x00\x04\x00\x00\x00\x00\x00", 9) +
                           std::string("\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01\x78", 15);
// The same request once more, as stream 3.
const std::string kHttp2Next("\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x86\x84\x41\x01\x78", 15);
// GET /held over HTTP/2, as stream 1: the path as a literal.
const std::string kHttp2Held =
    kHttp2.substr(0, 24 + 9) + std::string("\x00\x00\x0c\x01\x05\x00\x00\x00\x01\x82\x86\x44\x05/held\x41\x01\x78", 21);
// An answer of 1 MiB, which a socket with TLS takes in several sends, and an upload of 200 kB.
const std::string kBig = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
const std::string kUp = "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n" + std::string(200000, 'u');
// HTTP/2 with windows that let the server send the whole answer: SETTINGS with
// INITIAL_WINDOW_SIZE 2^31-1, WINDOW_UPDATE of the connection, and GET / as stream 1.
const std::string kHttp2Wide = std::string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") +
                               std::string("\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x7f\xff\xff\xff", 15) +
                               std::string("\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x00", 13) +
                               kHttp2.substr(24 + 9);
// GET /big as stream 3.
const std::string kHttp2Big("\x00\x00\x0b\x01\x05\x00\x00\x00\x03\x82\x86\x44\x04/big\x41\x01\x78", 20);
// A WebSocket: the handshake, and a text message "hi" (masked, with a key of zeros).
const std::string kWs =
    "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
const std::string kWsMessage("\x81\x82\x00\x00\x00\x00hi", 8);
const std::string kWsWatched = "GET /ws-watched" + kWs.substr(kWs.find(" HTTP/1.1"));
// Requests that the application answers from a thread of its own. POST with its body still to come: kUpBody.
const std::string kLater = "GET /later HTTP/1.1\r\nHost: x\r\n\r\n";
const std::string kHttp2Later =
    kHttp2Wide.substr(0, kHttp2Wide.size() - 15) +
    std::string("\x00\x00\x0d\x01\x05\x00\x00\x00\x01\x82\x86\x44\x06/later\x41\x01\x78", 22);
const std::string kUpLater = "POST /later HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
const std::string kUpBody = "5\r\nhello\r\n0\r\n\r\n";
// A text message of 40 bytes: more than a string keeps without an allocation.
const std::string kWsLong = std::string("\x81\xa8\x00\x00\x00\x00", 6) + std::string(40, 'x');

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
  std::atomic<bool> lose_in_output{false};
  std::atomic<bool> lose_stays{false};  // and memory stays out when output() has returned
  std::atomic<int> lost_failures{0};
  std::mutex mu;
  std::string out;
  bool closed = false;
  bool reset = false;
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
  MemoryTransport* tr = nullptr;
  void attached(MemoryTransport& t) override { tr = &t; }
  void output(std::string_view data) override {
    Mine mine;
    {
      std::lock_guard lk(seen->mu);
      seen->out.append(data);
    }
    if (seen->lose_in_output.exchange(false)) {  // as LoopPeer::output() does when the write fails
      const size_t before = t_failed;
      t_fail_in = 1;
      t_fail_stays = true;
      try {
        tr->lost();
      } catch (const std::exception&) {
      }
      if (!seen->lose_stays) {
        t_fail_in = 0;
        t_fail_stays = false;
      }
      seen->lost_failures += static_cast<int>(t_failed - before);
    }
  }
  void input_wanted(bool) override {}
  void closed(bool reset) override {
    std::lock_guard lk(seen->mu);
    seen->closed = true;
    seen->reset = reset;
  }
  void abandoned() override { closed(false); }
};

enum class Kind { socket, tls, memory };

// The WebSocket's side of the test: the answer at once, and once more for every message.
std::atomic<int> g_ws_messages{0};  // that a receiver of answer_each() was given
void answer_each(const std::shared_ptr<WebSocket>& ws) {
  ws->send(WsMessage::text, Payload::from_string(std::string(kAnswer)), nullptr);
  ws->receive([ws](WsMessage m) {
    if (m.type != WsMessage::text) return;
    ++g_ws_messages;
    answer_each(ws);
  });
}

// The same, from a receiver that throws once it has answered and asked for the next message.
void answer_and_throw(const std::shared_ptr<WebSocket>& ws) {
  ws->send(WsMessage::text, Payload::from_string(std::string(kAnswer)), nullptr);
  ws->receive([ws](WsMessage m) {
    if (m.type != WsMessage::text) return;
    answer_and_throw(ws);
    throw std::runtime_error("the receiver's own");
  });
}

// Reads the body to its end, then answers.
void take_upload(std::shared_ptr<Exchange> ex) {
  ex->read_body([ex](Payload, bool eof, Error err) {
    if (err) return;
    if (eof) return ex->respond(200, {}, Payload::from_string(std::string(kAnswer)), nullptr);
    take_upload(ex);
  });
}

struct Rig {
  std::shared_ptr<Engine> engine = Engine::create(1);
  IoThread& io = engine->at(0);
  TempCert cert;
  std::unique_ptr<TestServer> srv;
  uint32_t id = 0;
  std::shared_ptr<Exchange> held;      // the loop's
  std::shared_ptr<WebSocket> kept_ws;  // the loop's: what a handler that waits for a message holds
  int ws_asked = 0, ws_told = 0;       // the loop's: accept_websocket() that returned, and its callbacks
  int told = 0;                        // closes that the receiver was told of
  explicit Rig(Kind kind) {
    ServerConfig cfg;
    cfg.limits.max_connections_per_client = 1;
    srv = std::make_unique<TestServer>(engine, cfg, [this](std::shared_ptr<Exchange> ex) {
      if (ex->head.target == "/ws-later" ||
          ex->head.target == "/later") {  // the test accepts it, from a task of its own
        held = ex;
        return;
      }
      if (ex->head.target == "/held") {  // an answer that has begun and does not end
        held = ex;
        ex->start_response(200, {}, nullptr);
        ex->write(Payload::from_string(std::string(kAnswer)), nullptr);
        return;
      }
      if (ex->head.target == "/ws-watched") {  // the handler watched the peer before it accepted
        ex->watch_peer([] {});
        return ex->accept_websocket({}, WsOptions{}, [](std::shared_ptr<WebSocket> ws, Error) {
          if (ws) answer_each(ws);
        });
      }
      if (ex->head.target == "/ws-kept")
        return ex->accept_websocket({}, WsOptions{}, [this](std::shared_ptr<WebSocket> ws, Error) {
          if (!ws) return;
          kept_ws = ws;
          ws->send(WsMessage::text, Payload::from_string(std::string(kAnswer)), nullptr);
          // A receiver that needs memory to pass a message on, as one that posts it to another loop does.
          ws->receive([this](WsMessage m) {
            auto passed_on = std::make_shared<std::string>(64, 'x');
            if (m.type == WsMessage::close) ++told;
          });
        });
      if (ex->head.target == "/ws-throws") {  // watched, and its receiver throws at every message
        ex->watch_peer([] {});
        return ex->accept_websocket({}, WsOptions{}, [](std::shared_ptr<WebSocket> ws, Error) {
          if (ws) answer_and_throw(ws);
        });
      }
      if (ex->head.target == "/ws") {
        ex->accept_websocket({}, WsOptions{}, [this](std::shared_ptr<WebSocket> ws, Error) {
          ++ws_told;
          if (ws) answer_each(ws);
        });
        ++ws_asked;  // not if it threw: the handler knows then
        return;
      }
      if (ex->head.target == "/big")
        return ex->respond(200, {}, Payload::from_string(std::string(1 << 20, 'b') + std::string(kAnswer)), nullptr);
      if (ex->head.target == "/up") return take_upload(ex);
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
      CHECK(rig.srv->server->adopt_memory(rig.id, kPeer, std::make_unique<MemoryPeer>(seen), &rig.io, t) ==
            Adopted::taken);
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
        // A server that gave the connection up may close it before it has taken a long request.
        const bool sent = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(data.size());
        if (!sent) ended = true;
        CHECK(sent || fail_in);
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
// `stays`: a client that got no whole answer does not go either. The server must end the connection
// by itself then: nothing that the client does would tell it.
void test_every_allocation(Kind kind, const std::string& request, const char* what, const std::string& next = {},
                           bool stays = false) {
  Rig rig(kind);
  const char* alpn = request.starts_with("PRI ") ? "h2" : "http/1.1";
  CHECK(served(rig, kind, request, alpn));
  int failed = 0, answered = 0, resets = 0;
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
      const bool whole = c.got.find(kAnswer) != std::string::npos;
      answered += whole;
      {
        std::lock_guard lk(c.seen->mu);
        resets += c.seen->reset;
      }
      if (stays && hit && !whole && !wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000)) {
        kept += " " + std::to_string(n);
        break;
      }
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
  std::fprintf(stderr, "%s: %d allocations failed in turn, %d requests were answered all the same\n", what, failed,
               answered);
  if (!kept.empty())
    std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what, kept.c_str());
  if (!refused.empty())
    std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what, refused.c_str());
  CHECK(kept.empty());
  CHECK(refused.empty());
  // A connection that the server gave up is told as broken, not as ended: what the client got is not whole.
  if (kind == Kind::memory) {
    std::fprintf(stderr, "%s: %d of them were told as a reset\n", what, resets);
    CHECK(resets >= 1);
  }
  CHECK(failed >= 5);
  CHECK(n < 600);
  // Whoever asked for a WebSocket was told of one, or that there is none.
  int asked = 0, told = 0;
  on_io(rig.io, [&] {
    asked = rig.ws_asked;
    told = rig.ws_told;
  });
  if (asked != told) std::fprintf(stderr, "%s: %d asked for a WebSocket, %d were told\n", what, asked, told);
  CHECK_EQ(told, asked);
  // The listener has nothing left to wait for.
  std::promise<void> closed;
  auto done = closed.get_future();
  CHECK(rig.srv->server->close_adopted(rig.id, 30.0, [&] { closed.set_value(); }));
  CHECK(done.wait_for(Ms(2000)) == std::future_status::ready);
  rig.srv->stop(0.0);
}

// A completion that the transport has no memory to post is dropped, and with it what it owned: the
// connection, if nothing else holds it. It never closed, and its place in the books goes with it
// all the same. Here the answer's write is in flight when the client goes (`resume` false) or takes
// output again (true), and what tells the connection of it has no memory.
// What has a write waiting when the completion fails.
enum class Waits { answer, held, held_h2, websocket };

// `stays`: every allocation from the nth on fails, until the call is over: nothing can be posted then.
// Waits::held and held_h2: the application has the exchange of an answer that has begun, so the
// connection does not end with its callbacks, and it is not reading. Waits::websocket: a session
// with a message on its way out, which holds itself through its receiver.
void test_dropped_completion(bool resume, bool stays, Waits waits) {
  Rig rig(Kind::memory);
  CHECK(served(rig, Kind::memory, kHttp1, "http/1.1"));
  int failed = 0;
  std::string kept, refused, waited;
  const auto gone = [&] { return wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000); };
  for (size_t n = 1; n < 100; ++n) {
    bool hit = false;
    {
      Client c(rig, Kind::memory);
      c.settle();
      if (waits == Waits::websocket) {
        c.send(kWs, 0);
        CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
        c.settle();
        CHECK_EQ(rig.of_server(), size_t{1});  // the session's now: the end of the HTTP/1 connection did not take it
        CHECK_EQ(rig.of_listener(), size_t{1});
      }
      on_io(rig.io, [&] { c.t->pause_output(true); });
      c.send(waits == Waits::websocket ? kWsMessage
             : waits == Waits::held_h2 ? kHttp2Held
             : waits == Waits::held    ? kHeld
                                       : kHttp1,
             0);
      c.settle();  // answered: the write waits for the client to take output
      on_io(rig.io, [&] {
        const size_t before = t_failed;
        t_fail_in = n;
        t_fail_stays = stays;
        try {
          if (resume)
            c.t->pause_output(false);
          else
            c.t->lost();
        } catch (const std::exception&) {
        }
        hit = stays ? t_failed > before : t_fail_in == 0;
        t_fail_in = 0;
        t_fail_stays = false;
      });
      // A write that could not be completed must not wait for the client to do something more, nor
      // for the application to let go of the exchange: the connection ends by itself.
      if (hit && !gone()) waited += " " + std::to_string(n);
      c.leave();
    }
    failed += hit;
    // The application ends its answer, as it does when its handler is through.
    on_io(rig.io, [&] {
      if (const auto ex = std::exchange(rig.held, nullptr)) {
        try {
          ex->finish({}, nullptr);
        } catch (const std::exception&) {
        }
      }
    });
    if (!gone()) {
      kept += " " + std::to_string(n);
      break;
    }
    if (!served(rig, Kind::memory, kHttp1, "http/1.1")) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;
  }
  const char* const with[] = {"", ", exchange held", ", exchange held, HTTP/2", ", WebSocket"};
  const std::string name = std::string(resume ? "the client takes output" : "the client goes") +
                           " and a completion has no memory" + (stays ? ", nor anything after it" : "") +
                           with[static_cast<int>(waits)];
  const char* what = name.c_str();
  std::fprintf(stderr, "%s: %d allocations failed in turn\n", what, failed);
  if (!kept.empty())
    std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what, kept.c_str());
  if (!refused.empty())
    std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what, refused.c_str());
  if (!waited.empty())
    std::fprintf(stderr, "%s: the connection did not end by itself after allocation%s failed\n", what, waited.c_str());
  CHECK(kept.empty());
  CHECK(refused.empty());
  CHECK(waited.empty());
  CHECK(failed >= 1);
  rig.srv->stop(0.0);
}

// accept_websocket() from a task of its own, as an application calls it from another thread: nothing
// of the server is on the stack that would end the connection when a step has no memory.
void test_upgrade_from_a_task(Kind kind, const char* what) {
  Rig rig(kind);
  CHECK(served(rig, kind, kHttp1, "http/1.1"));
  const std::string later = "GET /ws-later" + kWs.substr(kWs.find(" HTTP/1.1"));
  int failed = 0, answered = 0;
  std::string kept, refused;
  for (size_t n = 1; n < 600; ++n) {
    bool hit = false;
    {
      Client c(rig, kind);
      c.settle();
      c.send(later, 0);
      CHECK(wait_for(
          [&] {
            bool there = false;
            on_io(rig.io, [&] { there = rig.held != nullptr; });
            return there;
          },
          3000));
      on_io(rig.io, [&] {
        const auto ex = std::exchange(rig.held, nullptr);
        t_fail_in = n;
        try {
          ex->accept_websocket({}, WsOptions{}, [](std::shared_ptr<WebSocket> ws, Error) {
            if (ws) answer_each(ws);
          });
        } catch (const std::exception&) {
          // What an application does with a handler that failed: it answers, if the connection still takes it.
          const size_t left = std::exchange(t_fail_in, 0);
          try {
            ex->respond(500, {}, Payload::from_string("failed"), nullptr);
          } catch (const std::exception&) {
          }
          t_fail_in = left;
        }
      });
      (void)wait_for([&] { return c.answered_or_closed(); }, 150);
      on_io(rig.io, [&] { hit = std::exchange(t_fail_in, 0) == 0; });
      answered += c.got.find(kAnswer) != std::string::npos;
      c.leave();
    }
    failed += hit;
    if (!wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000)) {
      kept += " " + std::to_string(n);
      break;
    }
    if (!served(rig, kind, kHttp1, "http/1.1")) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;
  }
  std::fprintf(stderr, "%s: %d allocations failed in turn, %d requests were answered all the same\n", what, failed,
               answered);
  if (!kept.empty())
    std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what, kept.c_str());
  if (!refused.empty())
    std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what, refused.c_str());
  CHECK(kept.empty());
  CHECK(refused.empty());
  CHECK(failed >= 5);
  rig.srv->stop(0.0);
}

// The peer loses the connection from inside output(), as one does whose write fails there, and
// nothing has memory then: the connection is gone all the same.
// `resumed`: the output was paused, and comes when the peer takes it again: no call of the connection
// is under way then, and the end has nobody to be thrown to.
void test_lost_inside_output(const std::string& request, const char* what, bool resumed = false) {
  Rig rig(Kind::memory);
  CHECK(served(rig, Kind::memory, kHttp1, "http/1.1"));
  const auto gone = [&](int ms) {
    return wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, ms);
  };
  int failures = 0;
  bool went = false;
  {
    Client c(rig, Kind::memory);
    c.settle();
    if (resumed) {
      on_io(rig.io, [&] { c.t->pause_output(true); });
      c.send(request, 0);
      c.settle();
      c.seen->lose_in_output = true;
      on_io(rig.io, [&] { c.t->pause_output(false); });
    } else {
      c.seen->lose_in_output = true;
      c.send(request, 0);
    }
    c.settle();
    failures = c.seen->lost_failures.load();
    went = gone(3000);
    c.leave();
  }
  on_io(rig.io, [&] {
    if (const auto ex = std::exchange(rig.held, nullptr)) {
      try {
        ex->finish({}, nullptr);
      } catch (const std::exception&) {
      }
    }
  });
  const bool later = gone(3000);
  const bool again = served(rig, Kind::memory, kHttp1, "http/1.1");
  std::fprintf(stderr,
               "%s: allocations failed in lost(): %d; gone by itself: %d; gone after the client left: %d; served "
               "again: %d; counts %zu/%zu\n",
               what, failures, went, later, again, rig.of_listener(), rig.of_server());
  CHECK(failures >= 1);
  CHECK(later);
  CHECK(again);
  rig.srv->stop(0.0);
}

// The same, and nothing has memory either when output() has returned, until the loop has gone
// through its next turns (`stays`). `from_a_task`: the output is a message that the application
// sends on a session it holds, from a task of the loop: no call of the server is under way that
// would catch anything, and the send itself must not throw for the peer's sake.
void test_lost_and_memory_stays_out(const std::string& request, const char* what, bool from_a_task, bool stays) {
  Rig rig(Kind::memory);
  CHECK(served(rig, Kind::memory, kHttp1, "http/1.1"));
  const auto gone = [&](int ms) {
    return wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, ms);
  };
  bool went = false, threw = false;
  int failures = 0;
  {
    Client c(rig, Kind::memory);
    c.settle();
    c.seen->lose_stays = stays;
    if (!from_a_task) {
      c.seen->lose_in_output = true;
      c.send(request, 0);
    } else {
      c.send(request, 0);
      CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
      c.settle();
      c.seen->lose_in_output = true;
      on_io(rig.io, [&] {
        auto p = Payload::from_string(std::string("0123456789"));
        try {
          rig.kept_ws->send(WsMessage::text, std::move(p), nullptr);
        } catch (const std::exception&) {
          threw = true;
        }
      });
    }
    for (int i = 0; i < 3; ++i) rig.io.submit([] {});  // turns of the loop without memory
    std::this_thread::sleep_for(Ms(20));
    {
      std::promise<void> p;  // made here: the loop's thread has no memory to make anything
      auto f = p.get_future();
      rig.io.submit([&] {
        t_fail_in = 0;
        t_fail_stays = false;
        p.set_value();
      });
      f.get();
    }
    failures = c.seen->lost_failures.load();
    went = gone(1500);
    c.leave();
  }
  on_io(rig.io, [&] {
    rig.kept_ws.reset();
    if (const auto ex = std::exchange(rig.held, nullptr)) {
      try {
        ex->finish({}, nullptr);
      } catch (const std::exception&) {
      }
    }
  });
  const bool later = gone(3000);
  const bool again = served(rig, Kind::memory, kHttp1, "http/1.1");
  std::fprintf(stderr,
               "%s (stays: %d): allocations failed in lost(): %d; send threw: %d; gone by itself: %d; gone after the "
               "application let go: %d; served again: %d; counts %zu/%zu\n",
               what, stays, failures, threw, went, later, again, rig.of_listener(), rig.of_server());
  CHECK(failures >= 1);
  CHECK(!threw);
  CHECK(went);
  CHECK(later);
  CHECK(again);
  rig.srv->stop(0.0);
}

// A receiver that throws does not end its session, also not one whose handler watched the peer
// before it accepted: the first message then comes with the read of the HTTP/1 connection, whose
// catch must not take the exception for its own failure.
void test_a_watched_session_outlives_its_receiver(Kind kind, const char* what) {
  Rig rig(kind);
  const std::string request = "GET /ws-throws" + kWs.substr(kWs.find(" HTTP/1.1"));
  Client c(rig, kind);
  c.settle();
  c.send(request, 0);
  CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
  for (int i = 0; i < 3; ++i) {
    std::this_thread::sleep_for(Ms(5));
    (void)c.answered_or_closed();
    c.got.clear();
    {
      std::lock_guard lk(c.seen->mu);
      c.seen->out.clear();
    }
    c.send(kWsMessage, 0);
    const bool answered = wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended;
    if (!answered) std::fprintf(stderr, "%s: message %d was not answered\n", what, i + 1);
    CHECK(answered);
    if (!answered) break;
  }
  CHECK_EQ(rig.of_listener(), size_t{1});
  c.leave();
  CHECK(wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 3000));
  rig.srv->stop(0.0);
}

// The first message of a session whose handler watched the peer comes with the read of the HTTP/1
// connection, which hands the bytes over. Without memory for that the session ends: it never
// reads on behind bytes that it did not get.
void test_a_watched_session_never_reads_on(Kind kind, const char* what) {
  Rig rig(kind);
  int failed = 0, ended = 0;
  for (size_t n = 1; n < 100; ++n) {
    bool hit = false;
    {
      Client c(rig, kind);
      c.settle();
      c.send(kWsWatched, 0);
      CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
      std::this_thread::sleep_for(Ms(5));
      (void)c.answered_or_closed();
      const int before = g_ws_messages.load();
      c.send(kWsLong, n);
      const bool given_or_ended =
          wait_for([&] { return g_ws_messages.load() > before || (c.answered_or_closed() && c.ended); }, 1000);
      on_io(rig.io, [&] { hit = std::exchange(t_fail_in, 0) == 0; });
      if (hit && !given_or_ended)
        std::fprintf(stderr, "%s: after allocation %zu failed the session got no message and did not end\n", what, n);
      CHECK(!hit || given_or_ended);
      ended += c.ended;
      c.leave();
    }
    failed += hit;
    CHECK(wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000));
    if (!hit) break;
  }
  CHECK(failed >= 2);
  CHECK(ended >= 1);
  rig.srv->stop(0.0);
}

// The peer of a WebSocket goes, and a step of what tells the session and its receiver of it
// has no memory. The application holds the session, as a handler does that waits for a message.
void test_ws_peer_goes(Kind kind, const char* what) {
  Rig rig(kind);
  CHECK(served(rig, kind, kHttp1, "http/1.1"));
  const std::string keptreq = "GET /ws-kept" + kWs.substr(kWs.find(" HTTP/1.1"));
  const auto gone = [&](int ms) {
    return wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, ms);
  };
  int failed = 0;
  std::string counted, untold, refused;
  for (size_t n = 1; n < 60; ++n) {
    bool hit = false;
    int told = 0;
    {
      Client c(rig, kind);
      c.settle();
      c.send(keptreq, 0);
      CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
      c.settle();
      on_io(rig.io, [&] {
        rig.told = 0;
        t_fail_in = n;
      });
      c.leave();
      const bool went = gone(1500);
      on_io(rig.io, [&] {
        hit = std::exchange(t_fail_in, 0) == 0;
        told = rig.told;
      });
      if (hit && !went) counted += " " + std::to_string(n);
      if (hit && !told) untold += " " + std::to_string(n);
    }
    failed += hit;
    on_io(rig.io, [&] { rig.kept_ws.reset(); });  // the application lets go
    if (!gone(2000)) {
      std::fprintf(stderr, "%s: still counted after the application let go, allocation %zu\n", what, n);
      break;
    }
    if (!served(rig, kind, kHttp1, "http/1.1")) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;
  }
  std::fprintf(stderr, "%s: %d allocations failed in turn\n", what, failed);
  std::fprintf(stderr, "%s: counted while the application held the session, after allocation:%s\n", what,
               counted.empty() ? " (none)" : counted.c_str());
  std::fprintf(stderr, "%s: receiver never told of the close, after allocation:%s\n", what,
               untold.empty() ? " (none)" : untold.c_str());
  CHECK(counted.empty());
  CHECK(refused.empty());
  rig.srv->stop(0.0);
}
// A listener's deadline closes its connections by force, each from a task on its own thread. Without
// memory for what that close tells (the exchange of a request that is open, a handler that waits
// for a write) the connection is closed and gone from the books all the same, and its client has
// its place again, on a server that goes on with its other listeners.
// `forsaken`: the close is that of a loop which is left (ServerCore::forsake()), not of a deadline.
void test_forced_without_memory(Kind kind, const std::string& request, const char* what, bool forsaken = false) {
  Rig rig(kind);
  const char* alpn = request.starts_with("PRI ") ? "h2" : "http/1.1";
  const auto open = [&] {
    AdoptedListenSpec spec;
    if (kind == Kind::tls) spec.tls = server_tls(rig.cert);
    CHECK(!rig.srv->server->open_adopted(spec, rig.id));
  };
  CHECK(served(rig, kind, kHttp1, "http/1.1"));
  int failed = 0;
  std::string kept, refused, waited, open_still;
  size_t n = 1;
  for (; n < 200; ++n) {
    bool hit = false;
    // The owner is told after the connections were asked to close, on the thread that closes them:
    // the allocations that fail from here on are those of the close.
    ListenerOwner owner;
    owner.force = [n, forsaken](Forced) {
      if (!forsaken) t_fail_in = n;
    };
    std::shared_ptr<ListenerHold> hold;
    CHECK(rig.srv->server->core()->own(rig.id, owner, hold) == Owned::taken);
    std::promise<void> closed;
    auto done = closed.get_future();
    {
      Client c(rig, kind, alpn);
      c.settle();
      c.send(request, 0);
      CHECK(wait_for([&] { return c.answered_or_closed(); }, 3000) && !c.ended);
      c.settle();
      if (forsaken) {
        on_io(rig.io, [&] {
          t_fail_in = n;
          try {
            rig.srv->server->core()->forsake(rig.io);
          } catch (const std::bad_alloc&) {  // of its own list: nothing was closed, and the caller knows
            t_fail_in = 0;
            rig.srv->server->core()->forsake(rig.io);
          }
          hit = std::exchange(t_fail_in, 0) == 0;
        });
      }
      CHECK(rig.srv->server->close_adopted(rig.id, forsaken ? 30.0 : 0.05, [&] { closed.set_value(); }));
      // The client stays: only the deadline ends the connection.
      const bool gone = wait_for([&] { return rig.of_server() == 0; }, 2000);
      on_io(rig.io, [&] {
        if (!forsaken) hit = std::exchange(t_fail_in, 0) == 0;
        rig.held.reset();
        rig.kept_ws.reset();
      });
      if (!gone) kept += " " + std::to_string(n);
      // And the client hears of it: the close is not only in the books.
      c.got.clear();
      if (!wait_for([&] { return c.answered_or_closed() && c.ended; }, 2000)) open_still += " " + std::to_string(n);
      hold.reset();
      if (done.wait_for(Ms(2000)) != std::future_status::ready) waited += " " + std::to_string(n);
      c.leave();
    }
    failed += hit;
    open();  // the server goes on, with another listener
    if (!kept.empty() || !waited.empty() || !open_still.empty()) break;
    if (!served(rig, kind, kHttp1, "http/1.1")) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;
  }
  std::fprintf(stderr, "%s: %d allocations of a forced close failed in turn\n", what, failed);
  if (!kept.empty())
    std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what, kept.c_str());
  if (!waited.empty())
    std::fprintf(stderr, "%s: the listener's close was not told after allocation%s failed\n", what, waited.c_str());
  if (!refused.empty())
    std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what, refused.c_str());
  if (!open_still.empty())
    std::fprintf(stderr, "%s: the client's connection was still open after allocation%s failed\n", what,
                 open_still.c_str());
  CHECK(kept.empty());
  CHECK(waited.empty());
  CHECK(refused.empty());
  CHECK(open_still.empty());
  CHECK(failed >= 1);
  CHECK(n < 200);
  rig.srv->stop(0.0);
}

// What a handler on a thread of its own does, one step after the other: each waits until it is told how the one
// before ended, as Python code does that awaits it.
enum class Answer { whole, large, streamed, file, upload, websocket };
const char* name(Answer a) {
  switch (a) {
    case Answer::whole: return "answer";
    case Answer::large: return "answer of 1 MiB";
    case Answer::streamed: return "streamed answer";
    case Answer::file: return "file";
    case Answer::upload: return "upload";
    default: return "WebSocket";
  }
}

struct Handler {
  // One step: `op` gets the callback to call. False: the handler is over.
  template <class Op>
  bool step(Op op) {
    struct Told {
      std::atomic<int> times{0};
      std::promise<bool> ok;
    };
    auto told = std::make_shared<Told>();
    ++steps;
    bool threw = false;
    t_fail_in = std::exchange(fail_in, 0);
    try {
      op([told](bool ok) {
        MemoryPeer::Mine mine;
        if (++told->times == 1) told->ok.set_value(ok);
      });
    } catch (const std::bad_alloc&) {
      threw = true;
    }
    fail_in = std::exchange(t_fail_in, 0);
    if (threw) {  // that is an answer, too, and the only one: nobody keeps the callback to call it later
      ++thrown;
      if (!wait_for([&] { return told.use_count() == 1; }, 2000) || told->times.load()) ++thrown_and_told;
      return false;
    }
    auto ok = told->ok.get_future();
    if (ok.wait_for(Ms(2000)) != std::future_status::ready) {
      ++untold;
      return false;
    }
    all.push_back([told] { return told->times.load(); });
    return ok.get();
  }
  static auto done(std::function<void(bool)> cb) {
    return [cb = std::move(cb)](Error e) { cb(!e); };
  }

  void run(const std::shared_ptr<Exchange>& ex, Answer how) {
    const auto text = [](size_t n) { return Payload::from_string(std::string(n, 'b') + std::string(kAnswer)); };
    switch (how) {
      case Answer::whole:
      case Answer::large:
        step([&](auto cb) { ex->respond(200, {}, text(how == Answer::large ? 1 << 20 : 0), done(cb)); });
        return;
      case Answer::streamed:
        (void)(step([&](auto cb) { ex->start_response(200, {}, done(cb)); }) &&
               step([&](auto cb) { ex->write(text(10), done(cb)); }) &&
               step([&](auto cb) { ex->write(text(200'000), done(cb)); }) &&
               step([&](auto cb) { ex->finish({}, done(cb)); }));
        return;
      case Answer::file: {
        char path[] = "/tmp/wh-nomem-XXXXXX";
        const int fd = ::mkstemp(path);
        CHECK(fd >= 0);
        ::unlink(path);
        const std::string data(300'000, 'f');
        CHECK(::write(fd, (data + kAnswer).data(), data.size() + kAnswer.size()) ==
              static_cast<ssize_t>(data.size() + kAnswer.size()));
        auto file = std::make_shared<FileBody>(fd, 0, data.size() + kAnswer.size(), size_t{65536});
        // (Without its length no file is sent.)
        const Headers head{{"Content-Length", std::to_string(data.size() + kAnswer.size())}};
        step([&](auto cb) { ex->respond_file(200, head, std::move(file), done(cb)); });
        return;
      }
      case Answer::upload: {
        const auto more = std::make_shared<std::atomic<bool>>(true);
        while (*more)
          if (!step([&](auto cb) {
                ex->read_body([cb, more](Payload, bool eof, Error e) {
                  *more = !eof;
                  cb(!e);
                });
              }))
            return;
        step([&](auto cb) { ex->respond(200, {}, text(0), done(cb)); });
        return;
      }
      case Answer::websocket: {
        const auto got = std::make_shared<std::shared_ptr<WebSocket>>();
        if (!step([&](auto cb) {
              ex->accept_websocket({}, WsOptions{}, [cb, got](std::shared_ptr<WebSocket> w, Error) {
                *got = std::move(w);
                cb(*got != nullptr);
              });
            }))
          return;
        const auto ws = *got;
        (void)(step([&](auto cb) { ws->send(WsMessage::text, text(0), done(cb)); }) &&
               step([&](auto cb) { ws->send(WsMessage::binary, text(200'000), done(cb)); }) &&
               step([&](auto cb) { ws->close(1000, "bye", done(cb)); }));
        ws->abort();
        return;
      }
    }
  }
  bool twice() const {
    return std::any_of(all.begin(), all.end(), [](auto& times) { return times() != 1; });
  }

  int steps = 0, untold = 0, thrown = 0, thrown_and_told = 0;
  size_t fail_in = 0;  // which allocation of the steps fails on the handler's own thread; 0: none
  std::vector<std::function<int()>> all;
};

// Which thread has no memory: that of the loop (once, or from then on), the handler's own or a file worker's.
enum class Lacks { loop, loop_stays, handler, worker };

// Memory runs out there at each allocation in turn while such a handler answers. Each of its steps is told how it
// ended, once, or throws: a handler that waits for one is never left behind. And its client, which stays, gets the
// whole answer or sees the connection or its stream end.
void test_whoever_waits_is_told(Kind kind, bool http2, Answer how, Lacks who) {
  const bool stays = who == Lacks::loop_stays;
  t_spared = true;
  Rig rig(kind);
  const char* alpn = http2 ? "h2" : "http/1.1";
  const std::string what = std::string(kind == Kind::socket ? "socket"
                                       : kind == Kind::tls  ? "TLS"
                                                            : "memory") +
                           (http2 ? ", HTTP/2, " : ", HTTP/1.1, ") + name(how) + " from another thread" +
                           (stays                   ? ", memory stays out"
                            : who == Lacks::handler ? ", which has no memory"
                            : who == Lacks::worker  ? ", the file worker has no memory"
                                                    : "");
  const std::string request = how == Answer::websocket ? "GET /later" + kWs.substr(kWs.find(" HTTP/1.1"))
                              : how == Answer::upload  ? kUpLater
                              : http2                  ? kHttp2Later
                                                       : kLater;
  CHECK(served(rig, kind, http2 ? kHttp2 : kHttp1, alpn));
  int failed = 0;
  std::string untold, twice, kept, refused, silent, thrown_and_told;
  size_t n = 1;
  on_io(rig.io, [] { t_spared = true; });
  for (; n < 600; ++n) {
    bool hit = false;
    Handler handler;
    {
      Client c(rig, kind, alpn);
      c.settle();
      c.send(request, 0);
      std::shared_ptr<Exchange> ex;
      CHECK(wait_for(
          [&] {
            on_io(rig.io, [&] { ex = std::exchange(rig.held, nullptr); });
            return ex != nullptr;
          },
          3000));
      c.settle();
      size_t before = 0;
      const size_t before_of_all = g_failed;
      on_io(rig.io, [&] { before = t_failed; });
      if (who == Lacks::handler)
        handler.fail_in = n;
      else if (who == Lacks::worker)
        g_fail_in = static_cast<long>(n);
      else
        on_io(rig.io, [&] {
          t_fail_stays = stays;
          t_fail_in = n;
        });
      std::thread app([&] {
        t_spared = true;
        handler.run(ex, how);
        if (handler.thrown) ex->abort(true);  // as the server does when a handler ends with an exception
      });
      if (how == Answer::upload) {
        c.settle();
        if (kind == Kind::memory) {
          on_io(rig.io, [&] {
            if (!c.t) return;
            try {
              c.t->feed(kUpBody);
            } catch (const std::exception&) {
              c.t->abort();
            }
          });
        } else if (kind == Kind::tls) {
          (void)SSL_write(c.ssl, kUpBody.data(), static_cast<int>(kUpBody.size()));
        } else {
          (void)::send(c.fd, kUpBody.data(), kUpBody.size(), MSG_NOSIGNAL);
        }
      }
      // (A file that cannot be read on ends the stream of an HTTP/2 connection, not the connection.)
      const std::string reset("\0\0\4\3\0\0\0\0\1", 9);  // the head of RST_STREAM
      if (!wait_for([&] { return c.answered_or_closed() || (http2 && c.got.find(reset) != std::string::npos); }, 2500))
        silent += " " + std::to_string(n);
      // (It must take all of the answer, or a write waits for it.)
      std::atomic<bool> over{false};
      std::thread reader([&] {
        t_spared = true;
        while (!over) {
          c.got.clear();
          (void)c.answered_or_closed();
          std::this_thread::sleep_for(Ms(1));
        }
      });
      app.join();
      over = true;
      reader.join();
      on_io(rig.io, [&] {
        t_fail_in = 0;
        t_fail_stays = false;
        hit = t_failed != before;
      });
      g_fail_in = 0;
      hit = hit || handler.thrown || g_failed != before_of_all;
      if (handler.thrown_and_told) thrown_and_told += " " + std::to_string(n);
      if (handler.untold) untold += " " + std::to_string(n);
      if (handler.twice()) twice += " " + std::to_string(n);
      ex.reset();
      c.leave();
    }
    failed += hit;
    if (!wait_for([&] { return rig.of_listener() == 0 && rig.of_server() == 0; }, 2000)) {
      kept += " " + std::to_string(n);
      break;
    }
    if (!served(rig, kind, http2 ? kHttp2 : kHttp1, alpn)) {
      refused += " " + std::to_string(n);
      break;
    }
    if (!hit) break;
  }
  std::fprintf(stderr, "%s: %d allocations failed in turn\n", what.c_str(), failed);
  if (!untold.empty())
    std::fprintf(stderr, "%s: the handler waits for good after allocation%s failed\n", what.c_str(), untold.c_str());
  if (!silent.empty())
    std::fprintf(stderr, "%s: the client waits for good after allocation%s failed\n", what.c_str(), silent.c_str());
  if (!twice.empty())
    std::fprintf(stderr, "%s: told more than once after allocation%s failed\n", what.c_str(), twice.c_str());
  if (!kept.empty())
    std::fprintf(stderr, "%s: a connection was still counted after allocation%s failed\n", what.c_str(), kept.c_str());
  if (!refused.empty())
    std::fprintf(stderr, "%s: the client was refused after allocation%s failed\n", what.c_str(), refused.c_str());
  if (!thrown_and_told.empty())
    std::fprintf(stderr, "%s: a call threw and told the callback as well after allocation%s failed\n", what.c_str(),
                 thrown_and_told.c_str());
  CHECK(thrown_and_told.empty());
  CHECK(untold.empty());
  CHECK(silent.empty());
  CHECK(twice.empty());
  CHECK(kept.empty());
  CHECK(refused.empty());
  CHECK(failed >= 1);
  CHECK(n < 600);
  rig.srv->stop(0.0);
}

}  // namespace

// An argument: only the cases whose group has it in its name ("sweep", "peergoes", "watched",
// "lostinside", "task", "completion", "told", "thrown", "worker").
int main(int argc, char** argv) {
  ::signal(SIGPIPE, SIG_IGN);
  const auto wanted = [&](std::string_view group) { return argc < 2 || group == argv[1]; };
  const std::pair<Kind, const char*> kinds[] = {
      {Kind::socket, "socket"}, {Kind::tls, "socket with TLS"}, {Kind::memory, "memory"}};
  for (const auto& [kind, name] : kinds) {
    if (!wanted("sweep")) break;
    const std::string of = name;
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1").c_str());
    test_every_allocation(kind, kHttp2, (of + ", HTTP/2").c_str());
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1, second request").c_str(), kHttp1);
    test_every_allocation(kind, kHttp2, (of + ", HTTP/2, second request").c_str(), kHttp2Next);
    test_every_allocation(kind, kWs, (of + ", WebSocket handshake").c_str());
    test_every_allocation(kind, kWs, (of + ", WebSocket message").c_str(), kWsMessage);
  }
  for (const auto& [kind, name] : kinds) {
    if (!wanted("big")) break;
    const std::string of = name;
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1, answer of 1 MiB").c_str(), kBig);
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1, upload of 200 kB").c_str(), kUp);
    test_every_allocation(kind, kHttp2Wide, (of + ", HTTP/2, answer of 1 MiB").c_str(), kHttp2Big);
    test_every_allocation(kind, kHttp1, (of + ", HTTP/1.1, answer of 1 MiB, the client stays").c_str(), kBig, true);
    test_every_allocation(kind, kHttp2Wide, (of + ", HTTP/2, answer of 1 MiB, the client stays").c_str(), kHttp2Big,
                          true);
  }
  for (const auto& [kind, name] : kinds) {
    if (!wanted("forced")) break;
    const std::string of = name;
    test_forced_without_memory(kind, kHeld, (of + ", HTTP/1.1, forced close").c_str());
    test_forced_without_memory(kind, kHttp2Held, (of + ", HTTP/2, forced close").c_str());
    test_forced_without_memory(kind, "GET /ws-kept" + kWs.substr(kWs.find(" HTTP/1.1")),
                               (of + ", WebSocket, forced close").c_str());
    test_forced_without_memory(kind, kHeld, (of + ", HTTP/1.1, forced close of a loop that is left").c_str(), true);
    test_forced_without_memory(kind, kHttp2Held, (of + ", HTTP/2, forced close of a loop that is left").c_str(), true);
  }
  if (wanted("peergoes")) {
    test_ws_peer_goes(Kind::socket, "socket, peer of a WebSocket goes");
    test_ws_peer_goes(Kind::memory, "memory, peer of a WebSocket goes");
  }
  if (wanted("watched")) {
    for (const auto& [kind, name] : kinds) {
      const std::string of = name;
      test_every_allocation(kind, kWsWatched, (of + ", watched WebSocket, long message").c_str(), kWsLong);
      test_every_allocation(kind, kWs, (of + ", WebSocket, long message").c_str(), kWsLong);
      test_a_watched_session_outlives_its_receiver(kind, (of + ", watched WebSocket whose receiver throws").c_str());
    }
  }
  if (wanted("watched")) {
    test_a_watched_session_never_reads_on(Kind::socket, "socket, watched WebSocket, first message");
    test_a_watched_session_never_reads_on(Kind::memory, "memory, watched WebSocket, first message");
  }
  if (wanted("lostinside")) {
    test_lost_inside_output(kHttp1, "lost() inside output(), HTTP/1.1");
    test_lost_inside_output(kHeld, "lost() inside output(), HTTP/1.1 held");
    test_lost_inside_output(kHttp2, "lost() inside output(), HTTP/2");
    test_lost_inside_output(kHttp1, "lost() inside output() that the peer resumed, HTTP/1.1", true);
    test_lost_inside_output(kHeld, "lost() inside output() that the peer resumed, HTTP/1.1 held", true);
    test_lost_inside_output(kHttp2, "lost() inside output() that the peer resumed, HTTP/2", true);
    const std::string kept = "GET /ws-kept" + kWs.substr(kWs.find(" HTTP/1.1"));
    for (const bool stays : {false, true}) {
      test_lost_and_memory_stays_out(kHttp1, "lost() inside output(), HTTP/1.1", false, stays);
      test_lost_and_memory_stays_out(kHeld, "lost() inside output(), HTTP/1.1 held", false, stays);
      test_lost_and_memory_stays_out(kHttp2, "lost() inside output(), HTTP/2", false, stays);
      test_lost_and_memory_stays_out(kept, "lost() inside output(), WebSocket handshake", false, stays);
      test_lost_and_memory_stays_out(kept, "lost() inside output(), WebSocket send from a task", true, stays);
    }
  }
  if (wanted("task")) {
    test_upgrade_from_a_task(Kind::socket, "socket, WebSocket accepted from a task");
    test_upgrade_from_a_task(Kind::memory, "memory, WebSocket accepted from a task");
  }
  for (const auto& [kind, name] : kinds)
    for (const bool http2 : {false, true})
      for (const Answer how :
           {Answer::whole, Answer::large, Answer::streamed, Answer::file, Answer::upload, Answer::websocket})
        for (const bool stays : {false, true}) {
          if (http2 && (how == Answer::upload || how == Answer::websocket)) continue;
          if (wanted("told")) test_whoever_waits_is_told(kind, http2, how, stays ? Lacks::loop_stays : Lacks::loop);
        }
  if (wanted("thrown"))
    for (const Answer how : {Answer::whole, Answer::streamed, Answer::file, Answer::upload, Answer::websocket}) {
      test_whoever_waits_is_told(Kind::socket, false, how, Lacks::handler);
      if (how != Answer::upload && how != Answer::websocket)
        test_whoever_waits_is_told(Kind::socket, true, how, Lacks::handler);
    }
  if (wanted("worker")) {
    test_whoever_waits_is_told(Kind::socket, false, Answer::file, Lacks::worker);  // sendfile()
    test_whoever_waits_is_told(Kind::tls, false, Answer::file, Lacks::worker);     // FilePump
    test_whoever_waits_is_told(Kind::socket, true, Answer::file, Lacks::worker);
  }
  for (const bool stays : {false, true})
    for (const Waits waits : {Waits::answer, Waits::held, Waits::held_h2, Waits::websocket}) {
      if (!wanted("completion")) break;
      test_dropped_completion(false, stays, waits);
      test_dropped_completion(true, stays, waits);
    }
  return finish_tests("test_connection_nomem");
}
