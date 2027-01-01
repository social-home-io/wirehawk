// HTTP/1.1 server: pipelining limit (Http1Settings.max_pipelined) and the
// shared request-body queue, over raw sockets.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "server/file_send.hpp"
#include "server/request_head.hpp"
#include "test_h2_common.hpp"
#include "websocket/websocket.hpp"

using namespace wh;
using namespace wh::test;

namespace {

int connect_to(uint16_t port) {
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  // Small receive buffer so the server's writes stall quickly. Set it before
  // connect(): shrinking it afterwards leaves a window scale negotiated for
  // the large buffer, and the transfer then crawls (16 KiB per ~200 ms on CI).
  int small = 16 * 1024;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
  sockaddr_in a{};
  a.sin_family = AF_INET;
  a.sin_port = htons(port);
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

void send_all(int fd, std::string_view s) {
  while (!s.empty()) {
    ssize_t n = ::send(fd, s.data(), s.size(), MSG_NOSIGNAL);
    if (n <= 0) return;
    s.remove_prefix(static_cast<size_t>(n));
  }
}

// Reads until `n` responses with Content-Length bodies were parsed (or EOF /
// timeout); returns their bodies.
std::vector<std::string> read_responses(int fd, size_t n, int timeout_ms = 5000) {
  std::vector<std::string> bodies;
  std::string buf;
  static char tmp[1 << 20];
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (bodies.size() < n && std::chrono::steady_clock::now() < deadline) {
    for (;;) {  // parse what we have
      size_t end = buf.find("\r\n\r\n");
      if (end == std::string::npos) break;
      std::string head = buf.substr(0, end);
      size_t cl = 0;
      for (size_t p = 0; (p = head.find("\r\n", p)) != std::string::npos;) {
        p += 2;
        if (head.compare(p, 16, "Content-Length: ") == 0) cl = std::stoul(head.substr(p + 16));
      }
      if (buf.size() < end + 4 + cl) break;
      bodies.push_back(head.substr(9, 3) + ":" + buf.substr(end + 4, std::min<size_t>(cl, 32)));
      buf.erase(0, end + 4 + cl);
    }
    if (bodies.size() >= n) break;
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 100) <= 0) continue;
    ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) break;
    buf.append(tmp, static_cast<size_t>(r));
  }
  return bodies;
}

// Responses that wait for a client that doesn't read: at most `limit`, and
// only small ones pile up.
void test_pipelining_limit(size_t limit, size_t body_size, int expect_waiting) {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.http1.max_pipelined = limit;
  std::atomic<int> dispatched{0}, written{0};
  const std::string body(body_size, 'x');
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    int i = dispatched++;
    ex->respond(200, {}, Payload::from_string(std::to_string(i) + "." + body), [&](Error e) {
      if (!e) ++written;
    });
  });
  int fd = connect_to(srv.port);
  CHECK(fd >= 0);
  // More than the socket buffers take.
  const int total = static_cast<int>(std::max<size_t>(10, (24u << 20) / body_size));
  std::thread sender([&] {
    std::string reqs;
    for (int i = 0; i < total; ++i) reqs += "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    send_all(fd, reqs);
  });
  int before = -1;
  for (int i = 0; i < 100 && (written.load() != before || dispatched.load() == 0); ++i) {
    before = written.load();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  std::fprintf(stderr, "  max_pipelined=%zu, %zu bytes each: %d of %d dispatched, %d waiting\n", limit, body_size,
               dispatched.load(), total, dispatched.load() - written.load());
  CHECK(dispatched.load() < total);
  CHECK_EQ(dispatched.load() - written.load(), expect_waiting);
  auto bodies = read_responses(fd, static_cast<size_t>(total), 90000);  // slow under sanitizers
  sender.join();
  CHECK_EQ(bodies.size(), static_cast<size_t>(total));
  for (size_t i = 0; i < bodies.size(); ++i)  // in request order
    CHECK(bodies[i].rfind("200:" + std::to_string(i) + ".", 0) == 0);
  ::close(fd);
  srv.stop();
}

void test_pipelined_order() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  std::atomic<int> n{0};
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    // Answer later from another thread, the later requests first.
    int i = n++;
    std::thread([ex, i] {
      std::this_thread::sleep_for(std::chrono::milliseconds(20 - i));
      ex->respond(200, {}, Payload::from_string(ex->head.target), nullptr);
    }).detach();
  });
  int fd = connect_to(srv.port);
  std::string reqs;
  for (int i = 0; i < 16; ++i) reqs += "GET /r" + std::to_string(i) + " HTTP/1.1\r\nHost: x\r\n\r\n";
  send_all(fd, reqs);
  auto bodies = read_responses(fd, 16);
  CHECK_EQ(bodies.size(), size_t(16));
  for (size_t i = 0; i < bodies.size(); ++i) CHECK_EQ(bodies[i], "200:/r" + std::to_string(i));
  ::close(fd);
  srv.stop();
}

void test_streamed_body_limits() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_body_size = 1000;
  cfg.limits.inline_body_limit = 100;
  cfg.timeouts.body_read = 0.3;
  std::mutex mu;
  std::vector<Error> errors;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    read_all(ex, [&, ex](std::string body, Error e) {
      {
        std::lock_guard lk(mu);
        errors.push_back(e);
      }
      if (e.kind == ErrorKind::too_large)
        ex->respond(413, {}, Payload::from_string("mine"), nullptr);
      else if (e.kind == ErrorKind::timeout)
        ex->respond(408, {}, Payload::from_string("mine"), nullptr);
      else if (!e)
        ex->respond(200, {}, Payload::from_string(std::to_string(body.size())), nullptr);
    });
  });
  // Too large (chunked): the reader sees too_large, its answer goes out and
  // the connection closes.
  int fd = connect_to(srv.port);
  std::string req = "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
  for (int i = 0; i < 4; ++i) req += "1f4\r\n" + std::string(500, 'a') + "\r\n";
  req += "0\r\n\r\n";
  send_all(fd, req);
  auto r = read_responses(fd, 1);
  CHECK(r.size() == 1 && r[0] == "413:mine");
  ::close(fd);
  // A stalled upload: the waiting reader times out, and its answer goes out too.
  fd = connect_to(srv.port);
  send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 500\r\n\r\nabc");
  r = read_responses(fd, 1);
  CHECK(r.size() == 1 && r[0] == "408:mine");
  ::close(fd);
  // Within the limits: EOF after the whole body.
  fd = connect_to(srv.port);
  send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 800\r\n\r\n" + std::string(800, 'b'));
  r = read_responses(fd, 1);
  CHECK(r.size() == 1 && r[0] == "200:800");
  ::close(fd);
  srv.stop();
  std::lock_guard lk(mu);
  CHECK_EQ(errors.size(), size_t(3));
  if (errors.size() == 3) {
    CHECK(errors[0].kind == ErrorKind::too_large);
    CHECK(errors[1].kind == ErrorKind::timeout);
    CHECK(!errors[2]);
  }
}

// Reads until `pred(buf)` holds, EOF/error (sets *eof) or the timeout.
std::string recv_until(int fd, const std::function<bool(const std::string&)>& pred, int timeout_ms,
                       bool* eof = nullptr) {
  std::string buf;
  char tmp[65536];
  if (eof) *eof = false;
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred(buf) && std::chrono::steady_clock::now() < deadline) {
    pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, 50) <= 0) continue;
    ssize_t r = ::recv(fd, tmp, sizeof(tmp), 0);
    if (r <= 0) {
      if (eof) *eof = true;
      break;
    }
    buf.append(tmp, static_cast<size_t>(r));
  }
  return buf;
}

std::string recv_to_eof(int fd, int timeout_ms, bool* eof) {
  return recv_until(fd, [](const std::string&) { return false; }, timeout_ms, eof);
}

size_t count_of(const std::string& s, std::string_view needle) {
  size_t n = 0;
  for (size_t p = 0; (p = s.find(needle, p)) != std::string::npos; p += needle.size()) ++n;
  return n;
}

template <class Pred>
bool wait_for(Pred pred, int timeout_ms) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  return true;
}

// collect_body(): another thread sees nothing of the body until it is there, and then all of it.
void test_collected_body() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 20;
  cfg.limits.inline_body_limit = 100;
  std::mutex mu;
  std::vector<std::thread> threads;
  std::atomic<int> started{0}, failed{0};
  auto collect = [](const std::shared_ptr<Exchange>& ex) {
    auto done = std::make_shared<std::promise<Error>>();
    ex->collect_body([done](Error e) { done->set_value(std::move(e)); });
    return done->get_future();
  };
  auto read = [](const std::shared_ptr<Exchange>& ex) {
    auto done = std::make_shared<std::promise<std::pair<std::string, bool>>>();
    ex->read_body(
        [done](Payload p, bool eof, Error e) { done->set_value({e ? "error" : std::string(p.data, p.size), eof}); });
    return done->get_future().get();
  };
  auto app = [&](std::shared_ptr<Exchange> ex) {
    const std::string& target = ex->head.target;
    size_t before = 0;
    CHECK(!ex->body_touched());
    if (target == "/part") before = read(ex).first.size();
    auto end = collect(ex);
    if (target == "/twice") CHECK(collect(ex).get().kind == ErrorKind::invalid);
    CHECK(ex->collecting());  // the client holds the rest back until `started`
    CHECK(ex->body_touched());
    ++started;
    // As the bindings do on a Python thread: ask first, then look at the body.
    while (ex->collecting()) std::this_thread::yield();
    std::string body;
    if (target == "/gone") {
      CHECK(!ex->body_complete);
      CHECK(ex->body.empty());
      CHECK(ex->body_touched());
      CHECK(static_cast<bool>(end.get()));
      ++failed;
      return;
    }
    CHECK(ex->body_complete);
    CHECK_EQ(ex->body_touched(), target == "/part");  // never a part as the whole
    if (target == "/read") {
      body = read(ex).first;
    } else {
      ex->body_taken();
      body = std::move(ex->body);
      ex->body.clear();
    }
    CHECK(!end.get());
    CHECK(ex->body_touched());
    CHECK(read(ex).second);     // once, then the end
    CHECK(!collect(ex).get());  // nothing left to wait for
    ex->respond(200, {}, Payload::from_string(std::to_string(before + body.size())), nullptr);
  };
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    std::lock_guard lk(mu);
    threads.emplace_back(app, std::move(ex));
  });
  int requests = 0;
  auto wait_started = [&] {
    ++requests;
    CHECK(wait_for([&] { return started.load() == requests; }, 30000));
  };
  for (const char* target : {"/take", "/read", "/part", "/twice"}) {
    for (bool chunked : {false, true}) {
      int fd = connect_to(srv.port);
      send_all(fd, std::string("POST ") + target + " HTTP/1.1\r\nHost: x\r\n" +
                       (chunked ? "Transfer-Encoding: chunked" : "Content-Length: 200000") + "\r\n\r\n");
      for (int i = 0; i < 20; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
        std::string part(10000, 'a');
        send_all(fd, chunked ? "2710\r\n" + part + "\r\n" : part);
        if (i == 0) wait_started();
      }
      if (chunked) send_all(fd, "0\r\n\r\n");
      auto r = read_responses(fd, 1, 30000);
      CHECK(r.size() == 1 && r[0] == "200:200000");
      ::close(fd);
    }
  }
  int fd = connect_to(srv.port);
  send_all(fd, "POST /gone HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n" + std::string(50000, 'a'));
  wait_started();
  ::close(fd);
  CHECK(wait_for([&] { return failed.load() == 1; }, 30000));
  // The server stops while one waits.
  fd = connect_to(srv.port);
  send_all(fd, "POST /gone HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\nabc");
  wait_started();
  srv.stop();
  for (auto& t : threads) t.join();
  CHECK_EQ(failed.load(), 2);
  ::close(fd);
}

// A streamed response that pauses longer than the write timeout is not a
// stalled peer: the write deadline only runs while output is pending.
void test_paused_stream_survives_write_timeout() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.timeouts.write = 0.3;
  TestServer srv(engine, cfg, [](std::shared_ptr<Exchange> ex) {
    ex->start_response(200, {}, [ex](Error e) {
      if (e) return;
      ex->write(Payload::from_string("first;"), [ex](Error e2) {
        if (e2) return;
        std::thread([ex] {
          std::this_thread::sleep_for(std::chrono::milliseconds(900));  // 3x the write timeout
          ex->write(Payload::from_string("second;"), nullptr);
          ex->finish({}, nullptr);
        }).detach();
      });
    });
  });
  int fd = connect_to(srv.port);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  std::string out =
      recv_until(fd, [](const std::string& b) { return b.find("\r\n0\r\n\r\n") != std::string::npos; }, 5000);
  CHECK(out.find("first;") != std::string::npos);
  CHECK(out.find("second;") != std::string::npos);
  CHECK(out.find("\r\n0\r\n\r\n") != std::string::npos);
  ::close(fd);
  srv.stop();
}

// Dispatching a pipelined request must not disarm the write timeout of an
// earlier response the peer is not reading.
void test_pipelined_dispatch_keeps_write_timeout() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.timeouts.write = 0.4;
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> held;
  std::atomic<int> written{0};
  std::atomic<bool> holding{false};
  // Small responses (large ones would hold back the next request) until the
  // socket is full; the request dispatched then is never answered.
  TestServer srv(engine, cfg, [&, answered = 0](std::shared_ptr<Exchange> ex) mutable {
    const int before = answered++;
    std::thread([&, ex, before] {
      if (!wait_for([&] { return written.load() == before; }, 100)) {
        std::lock_guard lk(mu);
        held.push_back(ex);
        holding = true;
        return;
      }
      ex->respond(200, {}, Payload::from_string(std::string(60000, 'x')), [&](Error e) {
        if (!e) ++written;
      });
    }).detach();
  });
  int fd = connect_to(srv.port);
  std::string reqs;
  for (int i = 0; i < 400; ++i) reqs += "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
  send_all(fd, reqs);
  CHECK(wait_for([&] { return holding.load(); }, 10000));
  // The client never reads: the write timeout must close the connection.
  bool closed = wait_for([&] { return srv.server->connection_count() == 0; }, 3000);
  if (!closed) std::fprintf(stderr, "  connection still open after the write timeout\n");
  CHECK(closed);
  ::close(fd);
  srv.stop();
  std::lock_guard lk(mu);
  held.clear();
}

// Writes chained from completion callbacks (several in one gathered write)
// must not start a second write while one is in flight.
void test_writes_from_completion_callbacks() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  struct Chain {
    std::shared_ptr<Exchange> ex;
    int issued = 0, done = 0;
    std::string expect;  // in issue order (all on the I/O thread)
  };
  constexpr int kChains = 4, kWrites = 400;
  std::mutex mu;
  std::string expect;
  std::promise<void> finished;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    auto c = std::make_shared<Chain>();
    c->ex = ex;
    auto issue = std::make_shared<std::function<void()>>();
    *issue = [c, issue, &mu, &expect, &finished] {
      if (c->issued == kWrites) return;
      int i = c->issued++;
      std::string chunk = "<" + std::to_string(i) + std::string(static_cast<size_t>(i % 97) + 1, 'a' + i % 26) + ">";
      c->expect += chunk;
      c->ex->write(Payload::from_string(std::move(chunk)), [c, issue, &mu, &expect, &finished](Error e) {
        if (e) return;
        if (++c->done == kWrites) {
          {
            std::lock_guard lk(mu);
            expect = c->expect;
          }
          c->ex->finish({}, nullptr);
          *issue = nullptr;
          finished.set_value();
          return;
        }
        (*issue)();  // synchronously, from inside the completion
      });
    };
    ex->start_response(200, {}, [issue](Error e) {
      if (e) return;
      for (int k = 0; k < kChains; ++k) (*issue)();
    });
  });
  int fd = connect_to(srv.port);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
  bool eof = false;
  std::string out = recv_to_eof(fd, 10000, &eof);
  CHECK(eof);
  CHECK(finished.get_future().wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  // De-chunk.
  std::string body;
  size_t pos = out.find("\r\n\r\n");
  CHECK(pos != std::string::npos);
  if (pos != std::string::npos) {
    pos += 4;
    for (;;) {
      size_t eol = out.find("\r\n", pos);
      if (eol == std::string::npos) break;
      size_t n = std::stoul(out.substr(pos, eol - pos), nullptr, 16);
      if (n == 0) break;
      body += out.substr(eol + 2, n);
      pos = eol + 2 + n + 2;
    }
  }
  std::lock_guard lk(mu);
  CHECK_EQ(body.size(), expect.size());
  CHECK(body == expect);
  ::close(fd);
  srv.stop();
}

// A limit broken by the request (trailers) or a malformed body after the
// handler started its response: the reader fails, and no error head is
// written into the response.
void test_request_error_after_response_started(bool malformed) {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_headers = 4;
  cfg.timeouts.body_read = 5;
  std::promise<Error> got;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    ex->start_response(200, {}, [ex, &got](Error e) {
      if (e) return;
      read_all(ex, [ex, &got](std::string, Error err) {
        got.set_value(err);
        ex->write(Payload::from_string("bye"), nullptr);
        ex->finish({}, nullptr);
      });
    });
  });
  int fd = connect_to(srv.port);
  send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n");
  std::string out = recv_until(fd, [](const std::string& b) { return b.find("\r\n\r\n") != std::string::npos; }, 3000);
  CHECK(out.rfind("HTTP/1.1 200", 0) == 0);
  auto t0 = std::chrono::steady_clock::now();
  if (malformed) {
    send_all(fd, "zz\r\n");
  } else {
    std::string trailers = "0\r\n";
    for (int i = 0; i < 6; ++i) trailers += "x-t" + std::to_string(i) + ": v\r\n";
    send_all(fd, trailers + "\r\n");
  }
  auto f = got.get_future();
  CHECK(f.wait_for(std::chrono::seconds(3)) == std::future_status::ready);
  double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  CHECK(secs < 2.0);  // not the 5 s body timeout
  Error err = f.get();
  CHECK(err.kind == ErrorKind::protocol);
  bool eof = false;
  out += recv_to_eof(fd, 3000, &eof);
  CHECK(eof);  // closed after the response
  CHECK_EQ(count_of(out, "HTTP/1.1"), size_t(1));
  CHECK(out.find("bye") != std::string::npos);
  CHECK(out.find("\r\n0\r\n\r\n") != std::string::npos);
  ::close(fd);
  srv.stop();
}

// Who waits for a write may reuse the memory of what was written.
void test_a_written_body_is_released_first() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  std::promise<bool> released;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    ex->start_response(200, {{"Content-Length", "5"}}, nullptr);
    Payload p = Payload::from_string("hello");
    ex->write(p, [ex, &released, owner = std::weak_ptr<const void>(p.owner)](Error e) {
      released.set_value(!e && owner.expired());
      ex->finish({}, nullptr);
    });
  });
  int fd = connect_to(srv.port);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK_EQ(read_responses(fd, 1).size(), 1u);
  CHECK(released.get_future().get());
  ::close(fd);
}

// A response head that cannot be built and has no callback to report to
// (fire-and-forget respond) must not leave the client waiting forever.
void test_unbuildable_head_without_callback() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  TestServer srv(engine, cfg,
                 [](std::shared_ptr<Exchange> ex) { ex->respond(150, {}, Payload::from_string("x"), nullptr); });
  int fd = connect_to(srv.port);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  bool eof = false;
  std::string out = recv_to_eof(fd, 3000, &eof);
  CHECK(eof);
  CHECK(out.empty());
  ::close(fd);
  srv.stop();
}

// Masked client frame.
std::string ws_frame(uint8_t opcode, std::string_view payload) {
  std::string f;
  f.push_back(static_cast<char>(0x80 | opcode));
  f.push_back(static_cast<char>(0x80 | payload.size()));  // < 126
  const uint8_t key[4] = {1, 2, 3, 4};
  f.append(reinterpret_cast<const char*>(key), 4);
  for (size_t i = 0; i < payload.size(); ++i) f.push_back(static_cast<char>(payload[i] ^ key[i % 4]));
  return f;
}

int ws_connect(uint16_t port, std::string& rest) {
  int fd = connect_to(port);
  send_all(fd,
           "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
  std::string out = recv_until(fd, [](const std::string& b) { return b.find("\r\n\r\n") != std::string::npos; }, 3000);
  CHECK(out.rfind("HTTP/1.1 101", 0) == 0);
  size_t end = out.find("\r\n\r\n");
  rest = end == std::string::npos ? std::string() : out.substr(end + 4);
  return fd;
}

void ws_accept(std::shared_ptr<Exchange> ex, std::function<void(std::shared_ptr<WebSocket>)> then) {
  ex->accept_websocket({{"Sec-WebSocket-Accept", ws::accept_key(header(ex->head.headers, "sec-websocket-key"))}},
                       WsOptions{}, [then](std::shared_ptr<WebSocket> ws, Error e) {
                         if (!e) then(ws);
                       });
}

// An HTTP/1.1 connection upgraded to a WebSocket stays under the server's
// control: a graceful stop sends a 1001 close frame and completes once the
// peer answers (not after the full grace period); a forced stop aborts it.
void test_websocket_shutdown() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  std::promise<WsMessage> received;
  std::mutex mu;
  std::shared_ptr<WebSocket> held;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    ws_accept(ex, [&](std::shared_ptr<WebSocket> ws) {
      {
        std::lock_guard lk(mu);
        held = ws;
      }
      ws->receive([&received](WsMessage m) { received.set_value(std::move(m)); });
    });
  });
  std::string rest;
  int fd = ws_connect(srv.port, rest);
  CHECK(wait_for(
      [&] {
        std::lock_guard lk(mu);
        return held != nullptr;
      },
      2000));
  CHECK_EQ(srv.server->connection_count(), size_t(1));
  auto t0 = std::chrono::steady_clock::now();
  std::promise<void> stopped;
  srv.server->stop(10.0, [&stopped] { stopped.set_value(); });
  // The server's close frame: FIN|close, length 2 + reason, code 1001.
  std::string fr = rest + recv_until(fd, [](const std::string& b) { return b.size() >= 4; }, 3000);
  CHECK(fr.size() >= 4 && static_cast<uint8_t>(fr[0]) == 0x88);
  CHECK(fr.size() >= 4 && static_cast<uint8_t>(fr[2]) == 0x03 && static_cast<uint8_t>(fr[3]) == 0xE9);
  send_all(fd, ws_frame(0x8, std::string("\x03\xE9", 2)));  // answer the close
  auto sf = stopped.get_future();
  CHECK(sf.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  CHECK(secs < 3.0);  // not the 10 s grace period
  auto rf = received.get_future();
  CHECK(rf.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
  if (rf.valid()) CHECK(rf.get().type == WsMessage::close);
  ::close(fd);

  // Forced: the peer never answers; the session is aborted at the end of
  // the grace period and the waiting receive completes.
  auto engine2 = Engine::create(1);
  std::promise<WsMessage> received2;
  std::shared_ptr<WebSocket> held2;
  TestServer srv2(engine2, cfg, [&](std::shared_ptr<Exchange> ex) {
    ws_accept(ex, [&](std::shared_ptr<WebSocket> ws) {
      {
        std::lock_guard lk(mu);
        held2 = ws;
      }
      ws->receive([&received2](WsMessage m) {
        if (m.type == WsMessage::close) received2.set_value(std::move(m));
      });
    });
  });
  fd = ws_connect(srv2.port, rest);
  CHECK(wait_for(
      [&] {
        std::lock_guard lk(mu);
        return held2 != nullptr;
      },
      2000));
  t0 = std::chrono::steady_clock::now();
  srv2.stop(0.3);
  secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  CHECK(secs < 2.0);
  auto rf2 = received2.get_future();
  CHECK(rf2.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
  CHECK(held2->closed());
  CHECK_EQ(srv2.server->connection_count(), size_t(0));
  ::close(fd);
  std::lock_guard lk(mu);
  held.reset();
  held2.reset();
}

// The application may hold an exchange (or WebSocket) after the server and
// its Engine are gone. Exchange calls then fail with `closed` instead of
// touching the freed I/O thread; so do those of a WebSocket, which lets go of
// the Engine when it has ended.
void test_objects_outlive_engine() {
  std::shared_ptr<Exchange> kept;
  std::weak_ptr<Engine> weak_engine;
  {
    auto engine = Engine::create(1);
    weak_engine = engine;
    std::promise<void> got;
    auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, [&](std::shared_ptr<Exchange> ex) {
      kept = ex;
      got.set_value();
    });
    int fd = connect_to(srv->port);
    send_all(fd, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nabc");
    CHECK(got.get_future().wait_for(std::chrono::seconds(3)) == std::future_status::ready);
    srv->stop(0.1);
    srv.reset();
    engine.reset();
    ::close(fd);
  }
  CHECK(wait_for([&] { return weak_engine.expired(); }, 3000));
  CHECK(kept != nullptr);
  if (kept) {
    int calls = 0;
    Error last;
    auto record = [&](Error e) {
      ++calls;
      last = e;
    };
    kept->respond(200, {}, Payload::from_string("late"), record);
    CHECK(calls == 1 && last.kind == ErrorKind::closed);
    kept->start_response(200, {}, record);
    kept->write(Payload::from_string("x"), record);
    kept->finish({}, record);
    CHECK_EQ(calls, 4);
    kept->abort();
    bool read_done = false;
    kept->read_body([&](Payload, bool, Error e) {
      read_done = true;
      last = e;
    });
    CHECK(read_done && last.kind == ErrorKind::closed);
    bool ws_failed = false;
    kept->accept_websocket({}, WsOptions{}, [&](std::shared_ptr<WebSocket> ws, Error e) { ws_failed = !ws && e; });
    CHECK(ws_failed);
    kept.reset();  // destroyed without the engine
  }

  // A WebSocket that the application keeps lets go of the engine, but still answers.
  std::shared_ptr<WebSocket> ws_kept;
  {
    auto engine = Engine::create(1);
    weak_engine = engine;
    std::promise<void> got;
    auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, [&](std::shared_ptr<Exchange> ex) {
      ws_accept(ex, [&](std::shared_ptr<WebSocket> ws) {
        ws_kept = ws;
        got.set_value();
      });
    });
    std::string rest;
    int fd = ws_connect(srv->port, rest);
    CHECK(got.get_future().wait_for(std::chrono::seconds(3)) == std::future_status::ready);
    srv->stop(0.1);
    srv.reset();
    engine.reset();
    ::close(fd);
  }
  CHECK(wait_for([&] { return weak_engine.expired(); }, 3000));
  CHECK(ws_kept && ws_kept->closed());
  if (ws_kept) {
    std::promise<Error> sent;
    ws_kept->send(WsMessage::text, Payload::from_string("late"), [&sent](Error e) { sent.set_value(e); });
    auto f = sent.get_future();
    CHECK(f.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    if (f.valid()) CHECK(static_cast<bool>(f.get()));
    ws_kept.reset();
  }
}

// A connection still sniffing for the h2c preface when stop() runs is never
// served afterwards (stop() could not see it: it is not registered yet).
void test_sniffing_connection_not_served_after_stop() {
  auto engine = Engine::create(1);
  ServerConfig cfg;  // h2c cleartext sniffing is on by default
  std::atomic<int> dispatched{0};
  TestServer srv(engine, cfg, [&dispatched](std::shared_ptr<Exchange> ex) {
    ++dispatched;
    ex->respond(200, {}, Payload::from_string("late"), nullptr);
  });
  int fd = connect_to(srv.port);
  std::this_thread::sleep_for(std::chrono::milliseconds(100));  // accepted, sniff pending
  srv.stop(1.0);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  bool eof = false;
  std::string out = recv_to_eof(fd, 3000, &eof);
  CHECK(eof);
  CHECK(out.find("late") == std::string::npos);
  CHECK_EQ(dispatched.load(), 0);
  ::close(fd);
}

// Python refuses such a listener (ServerConfig); the engine doesn't fall back
// to the disabled HTTP/1 either. With h2c on, only its preface is served.
void test_disabled_http1_is_not_served(bool http2, bool cleartext) {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.http1.enabled = false;
  cfg.http2.enabled = http2;
  cfg.http2.cleartext = cleartext;
  std::atomic<int> dispatched{0};
  TestServer srv(engine, cfg, [&dispatched](std::shared_ptr<Exchange> ex) {
    ++dispatched;
    ex->respond(200, {}, Payload::from_string("fallback"), nullptr);
  });
  int fd = connect_to(srv.port);
  send_all(fd, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  bool eof = false;
  CHECK(recv_to_eof(fd, 3000, &eof).empty());
  CHECK(eof);
  CHECK_EQ(dispatched.load(), 0);
  CHECK_EQ(srv.server->connection_count(), size_t(0));
  ::close(fd);
  srv.stop();
}

// A streamed response finishing short of its Content-Length closes the
// connection: the pipelined next request is not answered on it.
void test_short_content_length_closes() {
  auto engine = Engine::create(1);
  std::mutex mu;
  std::vector<Error> errors;
  TestServer srv(engine, ServerConfig{}, [&](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/next") {
      ex->respond(200, {}, Payload::from_string("next"), nullptr);
      return;
    }
    ex->start_response(200, {{"Content-Length", "10"}}, [&, ex](Error) {
      ex->write(Payload::from_string("0123456789-overrun"), [&, ex](Error e1) {
        {
          std::lock_guard lk(mu);
          errors.push_back(e1);
        }
        ex->write(Payload::from_string("01234"), [&, ex](Error) {
          ex->finish({}, [&](Error e2) {
            std::lock_guard lk(mu);
            errors.push_back(e2);
          });
        });
      });
    });
  });
  int fd = connect_to(srv.port);
  send_all(fd, "GET /short HTTP/1.1\r\nHost: x\r\n\r\nGET /next HTTP/1.1\r\nHost: x\r\n\r\n");
  bool eof = false;
  std::string out = recv_to_eof(fd, 3000, &eof);
  CHECK(eof);
  CHECK(out.find("Content-Length: 10\r\n") != std::string::npos);
  CHECK(out.size() >= 5 && out.compare(out.size() - 5, 5, "01234") == 0);
  CHECK(out.find("overrun") == std::string::npos);
  CHECK(out.find("next") == std::string::npos);
  ::close(fd);
  srv.stop();
  std::lock_guard lk(mu);
  CHECK_EQ(errors.size(), size_t(2));
  if (errors.size() == 2) {
    CHECK(errors[0].kind == ErrorKind::invalid);  // overrun refused
    CHECK(errors[1].kind == ErrorKind::invalid);  // finished short
  }
}

// Content-Length beyond INT64_MAX must not wrap negative and slip past the
// body limits into an uncapped inline buffer (with or without a limit).
void test_huge_content_length() {
  for (uint64_t max_body : {uint64_t(0), uint64_t(1000)}) {
    auto engine = Engine::create(1);
    ServerConfig cfg;
    cfg.limits.max_body_size = max_body;
    std::atomic<int> dispatched{0};
    TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
      ++dispatched;
      ex->respond(200, {}, Payload::from_string("ok"), nullptr);
    });
    for (const char* cl : {"9223372036854775808", "18446744073709551615"}) {
      int fd = connect_to(srv.port);
      CHECK(fd >= 0);
      send_all(
          fd, std::string("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: ") + cl + "\r\n\r\n" + std::string(4096, 'a'));
      bool eof = false;
      std::string out = recv_to_eof(fd, 3000, &eof);
      CHECK(out.rfind("HTTP/1.1 413", 0) == 0);
      CHECK(eof);
      ::close(fd);
    }
    srv.stop();
    CHECK_EQ(dispatched.load(), 0);
  }
}

// A request target is origin-form, or "*" for OPTIONS (RFC 9112 3.2): the
// shared check_request() refuses anything else for every protocol (an HTTP/2
// or HTTP/3 :path of x://h/x with a non-http :scheme passes the libraries).
void test_check_request_target() {
  auto status = [&](std::string method, std::string target, std::string protocol = "") {
    RequestHead h;
    h.method = std::move(method);
    h.target = std::move(target);
    h.authority = "h";
    h.protocol = std::move(protocol);
    return check_request(h, {}).status;
  };
  CHECK_EQ(status("GET", "/"), 0);
  CHECK_EQ(status("GET", "/a?b"), 0);
  CHECK_EQ(status("GET", "//evil/x"), 0);  // origin-form: the path is "//evil/x"
  CHECK_EQ(status("OPTIONS", "*"), 0);
  CHECK_EQ(status("GET", "*"), 400);
  CHECK_EQ(status("OPTIONS", "*x"), 400);
  CHECK_EQ(status("GET", ""), 400);
  CHECK_EQ(status("GET", "x://evil.example/admin/a/b"), 400);
  CHECK_EQ(status("GET", "ftp://evil.example/x"), 400);
  CHECK_EQ(status("GET", "x"), 400);
  CHECK_EQ(status("GET", "?q"), 400);
  CHECK_EQ(status("CONNECT", "h:443"), 405);             // plain CONNECT: not served, whatever its target
  CHECK_EQ(status("CONNECT", "/chat", "websocket"), 0);  // extended CONNECT (RFC 8441)
  CHECK_EQ(status("CONNECT", "*", "websocket"), 400);
  CHECK_EQ(status("GET", "/chat", "websocket"), 400);  // :protocol without CONNECT
}

// allowed_hosts: the name, whatever the port and the letter case (tests/test_allowed_hosts.py has more).
void test_check_request_host() {
  const HostList hosts({"app.example", "*.dev.example", "[::1]"});
  auto status = [&](std::string authority, std::string target = "/") {
    RequestHead h;
    h.method = "GET";
    h.target = std::move(target);
    h.authority = std::move(authority);
    return check_request(h, hosts).status;
  };
  for (const char* ok : {"app.example", "APP.example.:80", "a.b.dev.example", "[::1]", "[::1]:8443", "app.example:"})
    CHECK_EQ(status(ok), 0);
  for (const char* bad : {"",
                          ".",
                          ":",
                          ":80",
                          "[",
                          "]",
                          "[]",
                          "[::1",
                          "[::1]x",
                          "[::1].",
                          "dev.example",
                          ".dev.example",
                          "x.app.example",
                          "app.example:8x",
                          "app.example:80:80",
                          "*.dev.example",
                          "a..dev.example",
                          "a,b.dev.example",
                          "a.*.dev.example",
                          "%61.dev.example"})
    CHECK_EQ(status(bad), 421);
  CHECK_EQ(status(std::string(8000, '.') + "dev.example"), 421);
  CHECK_EQ(status("evil example"), 400);  // no authority at all
  CHECK_EQ(status("evil.example", "x"), 400);
  CHECK(HostList().allows("anything"));
}

// The places of a server's WebSockets: a handshake has one, the session keeps it, and it is given back once.
void test_websocket_places() {
  auto limit = std::make_shared<WebSocketLimit>(2);
  auto count = [&](size_t open, size_t sessions) { return limit->open() == open && limit->sessions() == sessions; };
  auto a = limit->take(), b = limit->take();
  CHECK(a && b && !limit->take() && count(2, 0));
  a->abandon();
  a->abandon();
  CHECK(count(1, 0) && !a->opened());
  CHECK(b->opened());
  b->abandon();  // the session has it
  CHECK(count(1, 0));
  b->started();
  b->abandon();
  CHECK(count(1, 1));
  b->leave();
  b->leave();
  CHECK(count(0, 0));
  a = limit->take();
  CHECK(a->opened());
  a.reset();  // accepting it failed, and nobody said so
  CHECK(count(0, 0));

  // Winners never exceed the limit, whoever takes and leaves at the same time.
  std::atomic<int> held{0}, wrong{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 4; ++i)
    threads.emplace_back([&] {
      for (int n = 0; n < 20000; ++n) {
        auto place = limit->take();
        if (!place) continue;
        if (++held > 2) ++wrong;
        if (place->opened() && n % 2) place->started();
        --held;
        place->leave();
      }
    });
  for (auto& t : threads) t.join();
  CHECK_EQ(wrong.load(), 0);
  CHECK(count(0, 0));
}

// A reserved place through a server: given back by abort(), a failed accept and the end of the session.
void test_websocket_places_of_a_server() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.limits.max_websockets = 1;
  std::shared_ptr<WebSocketLimit> limit;
  std::atomic<int> refused{0}, failed{0};
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    if (ex->head.target != "/unreserved" && !ex->reserve_websocket(limit)) {
      ++refused;
      return ex->abort();
    }
    if (ex->head.target == "/abort") return ex->abort();
    ex->accept_websocket({{"Bad", ex->head.target == "/bad" ? "a\nb" : "ok"}}, WsOptions{},
                         [&, ex](std::shared_ptr<WebSocket>, Error e) {
                           if (e) {
                             ++failed;
                             ex->abort();
                           }
                         });
  });
  limit = srv.server->core()->websockets;
  auto count = [&](size_t open, size_t sessions) {
    return wait_for([&] { return limit->open() == open && limit->sessions() == sessions; }, 3000);
  };
  auto connect = [&](const std::string& target) {
    int fd = connect_to(srv.port);
    send_all(fd, "GET " + target +
                     " HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n");
    return fd;
  };
  auto closed = [&](int fd) {
    const std::string out = recv_until(fd, [](const std::string&) { return false; }, 3000);
    ::close(fd);
    return out.find("101") == std::string::npos;
  };
  CHECK(closed(connect("/abort")) && count(0, 0));
  CHECK(closed(connect("/bad")) && count(0, 0));
  CHECK_EQ(failed.load(), 1);
  for (const char* target : {"/ok", "/unreserved"}) {
    const int fd = connect(target);
    CHECK(count(1, 1));
    CHECK(closed(connect("/ok")));
    CHECK(closed(connect("/unreserved")));
    CHECK(count(1, 1));
    ::close(fd);
    CHECK(count(0, 0));
  }
  CHECK_EQ(refused.load(), 2);
  CHECK_EQ(failed.load(), 3);
}

// HostGroup.IP_ADDRESSES: only what is an address in its plain spelling, which no DNS name can be.
void test_hosts_ip_addresses() {
  HostList hosts({"app.example", std::string(HostList::kIpAddresses)});
  for (const char* ok : {"app.example", "192.0.2.1", "192.0.2.1:80", "192.0.2.1.", "0.0.0.0", "255.255.255.255",
                         "[::1]", "[::1]:8443", "[2001:DB8::1]", "[::ffff:c000:201]", "[::ffff:192.0.2.1]"})
    CHECK(hosts.allows(ok));
  for (const char* bad : {"evil.example",
                          "192.0.2.1.evil.example",
                          "2130706433",
                          "0x7f.1",
                          "0x7f000001",
                          "127.1",
                          "0177.0.0.1",
                          "192.0.2.01",
                          "192.0.2.256",
                          "192.0.2",
                          "192.0.2.1.1",
                          "192.0.2.1..",
                          "192.0.2.1,a",
                          "+1.2.3.4",
                          "::1",
                          "[::1",
                          "[]",
                          "[*]",
                          "[::g]",
                          "[192.0.2.1]",
                          "[fe80::1%25eth0]",
                          "[fe80::1%1]",
                          "[::1].",
                          "[::1]x",
                          "*",
                          ""})
    CHECK(!hosts.allows(bad));
}

// Over HTTP/1: an http(s) absolute-form target is still served (rewritten to
// origin-form first); any other absolute-form or a bare name is a 400.
void test_h1_request_target_forms() {
  auto engine = Engine::create(1);
  std::mutex mu;
  std::vector<std::string> seen;
  TestServer srv(engine, ServerConfig{}, [&](std::shared_ptr<Exchange> ex) {
    {
      std::lock_guard lk(mu);
      seen.push_back(ex->head.method + " " + ex->head.target);
    }
    ex->respond(200, {}, Payload::from_string("ok"), nullptr);
  });
  struct Case {
    const char* line;
    const char* status;
  };
  for (Case c : {Case{"GET /p?q HTTP/1.1", "200"}, Case{"GET http://h/p?q HTTP/1.1", "200"},
                 Case{"GET HTTPS://h?q HTTP/1.1", "200"}, Case{"OPTIONS * HTTP/1.1", "200"},
                 Case{"GET ftp://evil.example/x HTTP/1.1", "400"}, Case{"GET x://evil.example/x HTTP/1.1", "400"},
                 Case{"GET * HTTP/1.1", "400"}}) {
    int fd = connect_to(srv.port);
    CHECK(fd >= 0);
    send_all(fd, std::string(c.line) + "\r\nHost: h\r\nConnection: close\r\n\r\n");
    bool eof = false;
    std::string out = recv_to_eof(fd, 3000, &eof);
    if (out.compare(9, 3, c.status) != 0) std::fprintf(stderr, "  %s -> %s\n", c.line, out.substr(0, 12).c_str());
    CHECK(out.compare(0, 12, std::string("HTTP/1.1 ") + c.status) == 0);
    ::close(fd);
  }
  srv.stop();
  std::lock_guard lk(mu);
  CHECK(seen == (std::vector<std::string>{"GET /p?q", "GET /p?q", "GET /?q", "OPTIONS *"}));
}

// stop() is done only when the port is closed, also if the listener's thread is
// busy while no connection is open; a stopped engine has no thread to wait for.
void test_stop_waits_for_the_listener() {
  auto engine = Engine::create(2);
  TestServer srv(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {});
  std::promise<void> busy;
  engine->at(0).submit([&busy] {
    busy.set_value();
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
  });
  busy.get_future().wait();
  srv.stop(5.0);
  int fd = connect_to(srv.port);
  CHECK(fd < 0);
  if (fd >= 0) ::close(fd);
}

// The threads of a stopped or halted (process exit) engine close nothing: stop()
// must not wait for them. ~Server closes the port, and nothing keeps the engine.
void test_stop_after_the_engine(bool halt) {
  auto engine = Engine::create(2);
  std::weak_ptr<Engine> weak = engine;
  uint16_t port = 0;
  {
    TestServer srv(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {});
    port = srv.port;
    if (halt)
      engine->halt();
    else
      engine->stop();
    std::promise<void> stopped;
    auto done = stopped.get_future();
    srv.server->stop(5.0, [&stopped] { stopped.set_value(); });
    CHECK(done.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
  }
  engine.reset();
  CHECK(weak.expired());
  int late = connect_to(port);
  CHECK(late < 0);
  if (late >= 0) ::close(late);
}

// Parts of one file as a body, sent with sendfile(). Ends like that of any other response.
struct Parts {
  static constexpr size_t kPart = 6 << 20;  // the socket buffers don't take two: a client that doesn't read blocks it
  std::string content = std::string(2 * kPart, '\0');
  int fd;
  std::atomic<int> calls{0}, errors{0};
  std::mutex mu;
  std::shared_ptr<Exchange> last;
  std::weak_ptr<FileBody> file;
  Parts() {
    for (size_t i = 0; i < content.size(); ++i) content[i] = static_cast<char>((i * 2654435761u) >> 13);
    char name[] = "/tmp/wh_h1_partsXXXXXX";
    fd = ::mkstemp(name);
    ::unlink(name);
    CHECK(::write(fd, content.data(), content.size()) == static_cast<ssize_t>(content.size()));
  }
  ~Parts() { ::close(fd); }
  Parts(const Parts&) = delete;
  Parts& operator=(const Parts&) = delete;
  std::string body() const {
    return "<a>" + content.substr(kPart, kPart) + "<b>" + content.substr(7, 1) + "<c>" + content.substr(0, kPart) +
           "<end>";
  }
  // GET /<n>: with a Content-Length that is off by n - 5.
  void operator()(const std::shared_ptr<Exchange>& ex) {
    FileParts parts{{{"<a>", kPart, kPart}, {"<b>", 7, 1}, {"<c>", 0, kPart}}, "<end>"};
    const size_t length = body().size() + std::stoul(ex->head.target.substr(1)) - 5;
    auto f = std::make_shared<FileBody>(::dup(fd), kPart, kPart, size_t{1} << 20);
    {
      std::lock_guard lk(mu);
      last = ex;
      file = f;
    }
    ex->respond_file_parts(206, {{"Content-Length", std::to_string(length)}}, std::move(f), std::move(parts),
                           [this](const Error& e) {
                             if (e) ++errors;
                             ++calls;
                           });
  }
  // The next response on the connection is complete, to the byte.
  bool answered(int fd) const {
    const timeval tv{20, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    std::string got;
    while (got.size() < 4 || got.compare(got.size() - 4, 4, "\r\n\r\n") != 0) {
      char c;
      if (::recv(fd, &c, 1, 0) != 1) return false;
      got += c;
    }
    std::string rest(body().size(), '\0');
    for (size_t n = 0; n < rest.size();) {
      const ssize_t r = ::recv(fd, rest.data() + n, rest.size() - n, 0);
      if (r <= 0) return false;
      n += static_cast<size_t>(r);
    }
    return got.compare(0, 12, "HTTP/1.1 206") == 0 && rest == body();
  }
  bool ended(int n) {
    for (int i = 0; i < 1000; ++i) {
      {
        std::lock_guard lk(mu);
        if (calls == n && file.expired()) return true;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return false;
  }
};

void test_parts_of_a_file() {
  const std::string get = " HTTP/1.1\r\nHost: x\r\n\r\n";
  ServerConfig cfg;
  cfg.timeouts.write = 1;
  Parts parts;
  TestServer s(Engine::create(2), cfg, [&](std::shared_ptr<Exchange> ex) { parts(ex); });
  {  // the connection goes on, also with requests that were waiting
    const int fd = connect_to(s.port);
    send_all(fd, "GET /5" + get + "GET /5" + get);
    CHECK(parts.answered(fd) && parts.answered(fd));
    send_all(fd, "GET /5" + get);
    CHECK(parts.answered(fd));
    CHECK(parts.ended(3) && parts.errors == 0);
    ::close(fd);
  }
  for (const char* wrong : {"GET /9", "GET /0"}) {  // more, or less, than the body has
    const int before = parts.calls;
    const int fd = connect_to(s.port);
    send_all(fd, wrong + get);
    CHECK(read_responses(fd, 2, 20000).size() <= 1);  // until the server closes it
    CHECK(parts.ended(before + 1));
    CHECK_EQ(parts.errors.exchange(0), 1);
    ::close(fd);
  }
  for (const int way : {0, 1, 2}) {  // the client doesn't read, and: leaves, is timed out, or the response is aborted
    const int before = parts.calls;
    const int fd = connect_to(s.port);
    send_all(fd, "GET /5" + get);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK_EQ(parts.calls.load(), before);
    if (way == 0) ::shutdown(fd, SHUT_RDWR);
    if (way == 2) {
      std::lock_guard lk(parts.mu);
      parts.last->abort();
    }
    if (way == 0) ::close(fd);
    CHECK(parts.ended(before + 1));
    CHECK_EQ(parts.errors.exchange(0), 1);
    if (way != 0) ::close(fd);
  }
  {
    std::lock_guard lk(parts.mu);
    parts.last.reset();
  }
  s.stop();
}

}  // namespace

int main() {
  std::fprintf(stderr, "[pipelining limit]\n");
  test_pipelining_limit(1, 4096, 1);
  test_pipelining_limit(3, 4096, 3);
  test_pipelining_limit(12, 4096, 12);
  test_pipelining_limit(16, 30000, 3);  // the third passes 64 KiB
  test_pipelining_limit(16, 8 << 20, 1);
  std::fprintf(stderr, "[pipelined order]\n");
  test_pipelined_order();
  std::fprintf(stderr, "[streamed body limits]\n");
  test_streamed_body_limits();
  std::fprintf(stderr, "[collected body]\n");
  test_collected_body();
  std::fprintf(stderr, "[paused stream vs write timeout]\n");
  test_paused_stream_survives_write_timeout();
  std::fprintf(stderr, "[pipelined dispatch keeps the write timeout]\n");
  test_pipelined_dispatch_keeps_write_timeout();
  std::fprintf(stderr, "[writes from completion callbacks]\n");
  test_writes_from_completion_callbacks();
  std::fprintf(stderr, "[request error after the response started]\n");
  test_request_error_after_response_started(false);
  test_request_error_after_response_started(true);
  std::fprintf(stderr, "[a written body is released before its callback]\n");
  test_a_written_body_is_released_first();
  std::fprintf(stderr, "[unbuildable head without callback]\n");
  test_unbuildable_head_without_callback();
  std::fprintf(stderr, "[parts of a file]\n");
  test_parts_of_a_file();
  std::fprintf(stderr, "[websocket shutdown]\n");
  test_websocket_shutdown();
  std::fprintf(stderr, "[exchange / websocket outlive the engine]\n");
  test_objects_outlive_engine();
  std::fprintf(stderr, "[sniffing connection not served after stop]\n");
  test_sniffing_connection_not_served_after_stop();
  std::fprintf(stderr, "[disabled HTTP/1 is not served]\n");
  test_disabled_http1_is_not_served(true, false);
  test_disabled_http1_is_not_served(false, true);
  test_disabled_http1_is_not_served(true, true);
  std::fprintf(stderr, "[short Content-Length closes the connection]\n");
  test_short_content_length_closes();
  std::fprintf(stderr, "[Content-Length beyond int64]\n");
  test_huge_content_length();
  std::fprintf(stderr, "[request-target forms]\n");
  test_check_request_target();
  test_check_request_host();
  test_hosts_ip_addresses();
  test_h1_request_target_forms();
  std::fprintf(stderr, "[places of WebSockets]\n");
  test_websocket_places();
  test_websocket_places_of_a_server();
  std::fprintf(stderr, "[stop waits for the listener]\n");
  test_stop_waits_for_the_listener();
  test_stop_after_the_engine(false);
  test_stop_after_the_engine(true);
  return finish_tests("test_h1_server");
}
