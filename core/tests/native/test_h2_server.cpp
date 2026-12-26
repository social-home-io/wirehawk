// HTTP/2 server session + client connection, end to end (h2c and TLS).
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

std::string pattern(size_t n) {
  std::string s(n, '\0');
  for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>('a' + (i * 7 + i / 4096) % 26);
  return s;
}

uint64_t checksum(std::string_view s) {
  uint64_t h = 1469598103934665603ull;
  for (unsigned char c : s) h = (h ^ c) * 1099511628211ull;
  return h;
}

struct State {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> parked;
  std::atomic<int> never_done_errors{0};
  std::atomic<int> bad_header_rejected{0};
  std::atomic<int> stream_writes{0};
  std::atomic<int> heads{0};
  std::atomic<int> finishes{0};
};
State g;

void delay(IoThread& io, int ms, std::function<void()> fn) {
  auto t = std::make_shared<asio::steady_timer>(io.context(), std::chrono::milliseconds(ms));
  t->async_wait([t, fn = std::move(fn)](const asio::error_code&) { fn(); });
}

void write_chunks(std::shared_ptr<Exchange> ex, int left, int delay_ms, size_t size) {
  if (left == 0) {
    ex->finish({{"x-trailer", "done"}}, [](Error) {});
    return;
  }
  ex->write(Payload::from_string(std::string(size, 'z')), [ex, left, delay_ms, size](Error e) {
    if (e) return;
    ++g.stream_writes;
    if (delay_ms)
      delay(ex->io(), delay_ms, [ex, left, delay_ms, size] { write_chunks(ex, left - 1, delay_ms, size); });
    else
      write_chunks(ex, left - 1, delay_ms, size);
  });
}

// Slow consumer: one chunk per `ms` milliseconds.
void slow_sum(std::shared_ptr<Exchange> ex, std::shared_ptr<std::string> acc) {
  ex->read_body([ex, acc](Payload p, bool eof, Error err) {
    if (err) {
      ex->respond(500, {}, Payload::from_string(err.message), [](Error) {});
      return;
    }
    if (eof) {
      ex->respond(200, {}, Payload::from_string(std::to_string(acc->size()) + ":" + std::to_string(checksum(*acc))),
                  [](Error) {});
      return;
    }
    acc->append(p.data, p.size);
    delay(ex->io(), 1, [ex, acc] { slow_sum(ex, acc); });
  });
}

void handler(std::shared_ptr<Exchange> ex) {
  const std::string path = ex->head.target.substr(0, ex->head.target.find('?'));
  if (path == "/hello") {
    ex->respond(200, {{"Content-Type", "text/plain"}}, Payload::from_string("hello"), [](Error) {});
  } else if (path == "/finish") {
    // Small callbacks can stay callable after a move on libc++. Stream
    // cleanup must not fail a callback already handed to the write batch.
    ex->start_response(200, {}, [ex](Error error) {
      ++g.heads;
      CHECK(!error);
      if (!error) {
        ex->finish({}, [](Error result) {
          ++g.finishes;
          CHECK(!result);
        });
      }
    });
  } else if (path == "/info") {
    std::string s = ex->head.method + "|" + ex->head.scheme + "|" + ex->head.authority + "|" + ex->http_version() +
                    "|" + header(ex->head.headers, "x-test") + "|" + header(ex->head.headers, "cookie") + "|" +
                    (ex->body_complete ? "inline" : "stream");
    ex->respond(200, {}, Payload::from_string(s), [](Error) {});
  } else if (path == "/echo" || path == "/sum") {
    bool sum = path == "/sum";
    auto mode = std::string(ex->body_complete ? "inline" : "stream");
    read_all(ex, [ex, sum, mode](std::string body, Error err) {
      if (err) {
        ex->respond(err.kind == ErrorKind::too_large ? 413 : 500, {}, Payload::from_string(err.message), [](Error) {});
        return;
      }
      if (sum)
        ex->respond(200, {{"x-mode", mode}},
                    Payload::from_string(std::to_string(body.size()) + ":" + std::to_string(checksum(body))),
                    [](Error) {});
      else
        ex->respond(200, {{"x-mode", mode}}, Payload::from_string(std::move(body)), [](Error) {});
    });
  } else if (path == "/slow-sum") {
    slow_sum(ex, std::make_shared<std::string>());
  } else if (path.rfind("/stream", 0) == 0) {
    int n = 100, delay_ms = 0;
    if (path == "/stream-slow") n = 20, delay_ms = 50;
    ex->start_response(200, {{"content-type", "application/octet-stream"}}, [ex, n, delay_ms](Error e) {
      if (!e) write_chunks(ex, n, delay_ms, 16384);
    });
  } else if (path == "/big") {
    ex->respond(200, {}, Payload::from_string(pattern(8 << 20)), [](Error) {});
  } else if (path == "/never") {
    std::lock_guard lk(g.mu);
    g.parked.push_back(ex);
  } else if (path == "/bad-header") {
    ex->respond(200, {{"x-bad", "a\r\nb"}}, Payload::from_string("x"), [ex](Error e) {
      if (e.kind == ErrorKind::invalid) ++g.bad_header_rejected;
      ex->respond(500, {}, Payload::from_string("fallback"), [](Error) {});
    });
  } else if (path == "/204") {
    ex->respond(204, {{"content-length", "10"}}, Payload::from_string("ignored"), [](Error) {});
  } else if (path == "/1xx") {
    ex->respond(150, {}, Payload::from_string("x"), nullptr);  // cannot be built, nobody to tell
  } else if (path == "/early") {
    // Respond without reading the (large) request body.
    ex->respond(200, {}, Payload::from_string("early"), [](Error) {});
  } else {
    ex->respond(404, {}, Payload::from_string("not found"), [](Error) {});
  }
}

ServerConfig make_config() {
  ServerConfig cfg;
  cfg.alt_svc = "h3=\":4433\"; ma=60";
  return cfg;
}

void basic_suite(IoThread& cio, uint16_t port, std::shared_ptr<TlsContext> ctls) {
  bool tls = ctls != nullptr;
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, port, owner, ctls);
  CHECK(conn != nullptr);
  if (!conn) return;
  CHECK_EQ(std::string(conn->version()), std::string("2"));
  CHECK(conn->multiplexed());

  // GET
  auto r = request_async(cio, conn, make_req(port, "GET", "/hello", tls)).get();
  CHECK(!r.err);
  if (r.resp) {
    CHECK_EQ(r.resp->status, 200);
    CHECK_EQ(r.resp->body, std::string("hello"));
    CHECK_EQ(r.resp->version, std::string("2"));
    CHECK_EQ(header(r.resp->headers, "server"), std::string("wirehawk"));
    CHECK(!header(r.resp->headers, "date").empty());
    CHECK_EQ(header(r.resp->headers, "content-length"), std::string("5"));
    CHECK_EQ(header(r.resp->headers, "content-type"), std::string("text/plain"));
    CHECK_EQ(r.resp->tls != nullptr, tls);
    if (tls && r.resp->tls) CHECK_EQ(r.resp->tls->alpn, std::string("h2"));
  }
  CHECK(on_io(cio, [&] { return conn->capacity(); }) == 128);
  {
    std::lock_guard lk(owner->mu);
    CHECK(!owner->alt.empty() && owner->alt[0] == "h3=\":4433\"; ma=60");
  }

  // HEAD
  r = request_async(cio, conn, make_req(port, "HEAD", "/hello", tls)).get();
  CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body.empty());
  if (r.resp) CHECK_EQ(header(r.resp->headers, "content-length"), std::string("5"));

  // 204 drops body + content-length
  r = request_async(cio, conn, make_req(port, "GET", "/204", tls)).get();
  CHECK(!r.err && r.resp && r.resp->status == 204 && r.resp->body.empty());
  if (r.resp) CHECK(header(r.resp->headers, "content-length").empty());

  // request head mapping
  {
    auto req = make_req(port, "GET", "/info?q=1", tls);
    req.headers = {{"X-Test", "yes"}, {"Cookie", "a=1"}, {"Connection", "keep-alive"}};
    r = request_async(cio, conn, req).get();
    CHECK(!r.err && r.resp);
    if (r.resp) std::fprintf(stderr, "  info: %s\n", r.resp->body.c_str());
    if (r.resp)
      CHECK_EQ(r.resp->body, std::string("GET|") + (tls ? "https" : "http") + "|127.0.0.1:" + std::to_string(port) +
                                 "|2|yes|a=1|inline");
  }

  // small inline body echo
  {
    auto req = make_req(port, "POST", "/echo", tls);
    req.body = Payload::from_string("ping-body");
    req.has_body = true;
    r = request_async(cio, conn, req).get();
    CHECK(!r.err && r.resp && r.resp->body == "ping-body");
    if (r.resp) CHECK_EQ(header(r.resp->headers, "x-mode"), std::string("inline"));
  }

  // large streamed upload
  {
    std::string big = pattern(20 << 20);
    auto req = make_req(port, "POST", "/sum", tls);
    req.body = Payload::from_string(big);
    req.has_body = true;
    r = request_async(cio, conn, req).get();
    CHECK(!r.err && r.resp);
    if (r.resp) {
      CHECK_EQ(r.resp->body, std::to_string(big.size()) + ":" + std::to_string(checksum(big)));
      CHECK_EQ(header(r.resp->headers, "x-mode"), std::string("stream"));
    }
  }

  r = request_async(cio, conn, make_req(port, "GET", "/finish", tls)).get();
  CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body.empty());

  // streaming response
  r = request_async(cio, conn, make_req(port, "GET", "/stream", tls)).get();
  CHECK(!r.err && r.resp && r.resp->body.size() == 100 * 16384);

  // big buffered response
  r = request_async(cio, conn, make_req(port, "GET", "/big", tls)).get();
  CHECK(!r.err && r.resp && r.resp->body == pattern(8 << 20));

  // invalid response header rejected, fallback response delivered
  r = request_async(cio, conn, make_req(port, "GET", "/bad-header", tls)).get();
  CHECK(!r.err && r.resp && r.resp->status == 500 && r.resp->body == "fallback");

  // early response while upload in progress
  {
    auto req = make_req(port, "POST", "/early", tls);
    req.body = Payload::from_string(pattern(8 << 20));
    req.has_body = true;
    r = request_async(cio, conn, req).get();
    CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body == "early");
  }

  // many concurrent streams
  {
    std::vector<std::future<Result>> fs;
    for (int i = 0; i < 500; ++i) fs.push_back(request_async(cio, conn, make_req(port, "GET", "/hello", tls)));
    int ok = 0;
    for (auto& f : fs) {
      auto res = f.get();
      if (!res.err && res.resp && res.resp->body == "hello") ++ok;
    }
    CHECK_EQ(ok, 500);
  }
  // still usable afterwards
  r = request_async(cio, conn, make_req(port, "GET", "/hello", tls)).get();
  CHECK(!r.err && r.resp && r.resp->status == 200);
  CHECK(on_io(cio, [&] { return conn->usable(); }));
  cio.submit([conn] { conn->close(); });
  for (int i = 0; i < 100 && owner->closed.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(owner->closed.load(), 1);
}

void test_backpressure(std::shared_ptr<Engine> engine, IoThread& cio) {
  ServerConfig cfg;
  cfg.limits.body_high_water = 64 * 1024;
  cfg.limits.inline_body_limit = 1024;
  cfg.http2.initial_window_size = 64 * 1024;
  TestServer srv(engine, cfg, handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  std::string body = pattern(4 << 20);
  auto req = make_req(srv.port, "POST", "/slow-sum");
  req.body = Payload::from_string(body);
  req.has_body = true;
  req.read_timeout = 60;
  auto t0 = Clock::now();
  auto r = request_async(cio, conn, req).get();
  double secs = std::chrono::duration<double>(Clock::now() - t0).count();
  CHECK(!r.err && r.resp);
  if (r.resp) CHECK_EQ(r.resp->body, std::to_string(body.size()) + ":" + std::to_string(checksum(body)));
  std::fprintf(stderr, "  slow upload (4MB, 1ms per chunk) took %.2fs\n", secs);
  cio.submit([conn] { conn->close(); });
  srv.stop();
}

void test_limits(std::shared_ptr<Engine> engine, IoThread& cio) {
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 20;
  cfg.limits.max_headers = 16;
  TestServer srv(engine, cfg, handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  // too many headers -> 431
  auto req = make_req(srv.port, "GET", "/hello");
  for (int i = 0; i < 40; ++i) req.headers.emplace_back("x-h" + std::to_string(i), "v");
  auto r = request_async(cio, conn, req).get();
  CHECK(!r.err && r.resp && r.resp->status == 431);
  // declared length too large: the reader fails, the handler answers
  req = make_req(srv.port, "POST", "/sum");
  req.body = Payload::from_string(std::string(2 << 20, 'x'));
  req.has_body = true;
  r = request_async(cio, conn, req).get();
  CHECK(!r.err && r.resp && r.resp->status == 413);
  // connection survives
  r = request_async(cio, conn, make_req(srv.port, "GET", "/hello")).get();
  CHECK(!r.err && r.resp && r.resp->status == 200);
  cio.submit([conn] { conn->close(); });
  srv.stop();
}

void test_timeout_and_reset(std::shared_ptr<Engine> engine, IoThread& cio) {
  TestServer srv(engine, make_config(), handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  auto req = make_req(srv.port, "GET", "/never");
  req.read_timeout = 0.3;
  auto r = request_async(cio, conn, req).get();
  if (r.err.kind != ErrorKind::timeout) std::fprintf(stderr, "  timeout test: kind=%d msg=%s resp=%d\n", (int)r.err.kind, r.err.message.c_str(), r.resp ? r.resp->status : 0);
  CHECK(r.err.kind == ErrorKind::timeout);
  // the client RST the stream: a late response fails cleanly on the server
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  std::shared_ptr<Exchange> parked;
  {
    std::lock_guard lk(g.mu);
    if (!g.parked.empty()) parked = g.parked.back();
    g.parked.clear();
  }
  CHECK(parked != nullptr);
  if (parked) {
    std::promise<Error> p;
    parked->respond(200, {}, Payload::from_string("late"), [&p](Error e) { p.set_value(e); });
    CHECK(p.get_future().get().kind == ErrorKind::closed);
  }
  // connection still fine
  r = request_async(cio, conn, make_req(srv.port, "GET", "/hello")).get();
  CHECK(!r.err && r.resp && r.resp->status == 200);
  cio.submit([conn] { conn->close(); });
  srv.stop();
}

void test_graceful(std::shared_ptr<Engine> engine, IoThread& cio) {
  TestServer srv(engine, make_config(), handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  auto f = request_async(cio, conn, make_req(srv.port, "GET", "/stream-slow"));
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  auto t0 = Clock::now();
  srv.stop(2.0);
  double secs = std::chrono::duration<double>(Clock::now() - t0).count();
  auto r = f.get();
  CHECK(!r.err && r.resp && r.resp->body.size() == 20 * 16384);
  CHECK(secs < 1.5);
  // Server::stop keeps its grace timer (holding the engine) until it fires.
  std::this_thread::sleep_for(std::chrono::milliseconds(2200));
  for (int i = 0; i < 200 && owner->closed.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(owner->closed.load(), 1);
  CHECK(!on_io(cio, [&] { return conn->usable(); }));
  CHECK_EQ(srv.server->connection_count(), size_t(0));
}

void test_force_close(std::shared_ptr<Engine> engine, IoThread& cio) {
  TestServer srv(engine, make_config(), handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  auto f = request_async(cio, conn, make_req(srv.port, "GET", "/never"));
  std::this_thread::sleep_for(std::chrono::milliseconds(100));
  std::shared_ptr<Exchange> parked;
  {
    std::lock_guard lk(g.mu);
    if (!g.parked.empty()) parked = g.parked.back();
    g.parked.clear();
  }
  srv.stop(0.2);
  auto r = f.get();
  CHECK(r.err.kind == ErrorKind::closed);
  CHECK_EQ(srv.server->connection_count(), size_t(0));
  if (parked) {
    std::promise<Error> p;
    parked->respond(200, {}, Payload::from_string("late"), [&p](Error e) { p.set_value(e); });
    CHECK(p.get_future().get().kind == ErrorKind::closed);
    std::promise<Error> p2;
    parked->read_body([&p2](Payload, bool, Error e) { p2.set_value(e); });
    p2.get_future().get();  // must be called (eof for a GET)
  }
  for (int i = 0; i < 200 && owner->closed.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(owner->closed.load(), 1);
}

void test_idle_timeout(std::shared_ptr<Engine> engine, IoThread& cio) {
  ServerConfig cfg;
  cfg.timeouts.keepalive = 0.3;
  TestServer srv(engine, cfg, handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  auto r = request_async(cio, conn, make_req(srv.port, "GET", "/hello")).get();
  CHECK(!r.err && r.resp && r.resp->status == 200);
  for (int i = 0; i < 300 && owner->closed.load() == 0; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(owner->closed.load(), 1);
  // The server half-closes and drops the connection once it has read the client's close.
  for (int j = 0; j < 300 && srv.server->connection_count() != 0; ++j)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(srv.server->connection_count(), size_t(0));
  srv.stop();
}

// Streamed request bodies the application has not read yet are bounded per
// connection by the connection window (not max_concurrent_streams x
// (body_high_water + initial_window_size)), and draining them still works.
void test_connection_buffer_cap(std::shared_ptr<Engine> engine, IoThread& cio) {
  ServerConfig cfg;
  cfg.limits.inline_body_limit = 1024;
  cfg.limits.body_high_water = 1 << 20;
  cfg.http2.initial_window_size = 256 * 1024;
  cfg.http2.connection_window_size = 512 * 1024;
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> parked;
  TestServer srv(engine, cfg, [&](std::shared_ptr<Exchange> ex) {
    std::lock_guard lk(mu);
    parked.push_back(ex);
  });
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  constexpr int kStreams = 8;
  const std::string body = pattern(1 << 20);
  std::vector<std::future<Result>> fs;
  for (int i = 0; i < kStreams; ++i) {
    auto req = make_req(srv.port, "POST", "/park");
    req.body = Payload::from_string(body);
    req.has_body = true;
    req.read_timeout = 30;
    req.write_timeout = 30;
    fs.push_back(request_async(cio, conn, req));
  }
  for (int i = 0; i < 300; ++i) {
    {
      std::lock_guard lk(mu);
      if (parked.size() == kStreams) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(500));  // let the peer send what it may
  std::vector<std::shared_ptr<Exchange>> exs;
  {
    std::lock_guard lk(mu);
    exs = parked;
  }
  CHECK_EQ(exs.size(), size_t(kStreams));
  size_t total = 0;
  for (auto& ex : exs) {
    std::promise<size_t> q;
    ex->io().submit([ex, &q] { q.set_value(ex->body_queued()); });
    total += q.get_future().get();
  }
  std::fprintf(stderr, "  %d unread 1 MiB uploads: %zu KiB buffered (connection window 512 KiB)\n", kStreams,
               total / 1024);
  CHECK(total <= 600 * 1024);
  CHECK(total > 0);
  // Reading the bodies returns the credit: every upload completes.
  for (auto& ex : exs)
    read_all(ex, [ex](std::string b, Error e) {
      ex->respond(e ? 500 : 200, {}, Payload::from_string(e ? e.message : std::to_string(b.size()) + ":" +
                                                                         std::to_string(checksum(b))),
                  nullptr);
    });
  int ok = 0;
  for (auto& f : fs) {
    auto r = f.get();
    if (!r.err && r.resp && r.resp->status == 200 &&
        r.resp->body == std::to_string(body.size()) + ":" + std::to_string(checksum(body)))
      ++ok;
  }
  CHECK_EQ(ok, kStreams);
  cio.submit([conn] { conn->close(); });
  srv.stop();
}

// A response head that cannot be built, with no callback to report to:
// the stream is reset instead of left open until the client gives up.
void test_unbuildable_head(std::shared_ptr<Engine> engine, IoThread& cio) {
  TestServer srv(engine, make_config(), handler);
  auto owner = std::make_shared<Owner>();
  auto conn = connect_h2(cio, srv.port, owner);
  auto req = make_req(srv.port, "GET", "/1xx");
  req.read_timeout = 5;
  auto t0 = Clock::now();
  auto r = request_async(cio, conn, req).get();
  double secs = std::chrono::duration<double>(Clock::now() - t0).count();
  CHECK(r.err && r.err.kind != ErrorKind::timeout && !r.resp);
  CHECK(secs < 2.0);
  r = request_async(cio, conn, make_req(srv.port, "GET", "/hello")).get();  // connection survives
  CHECK(!r.err && r.resp && r.resp->status == 200);
  cio.submit([conn] { conn->close(); });
  srv.stop();
}

}  // namespace

int main(int argc, char** argv) {
  bool skip_tls = argc > 1 && std::string(argv[1]) == "notls";
  auto engine = std::make_shared<Engine>(2);
  auto cengine = std::make_shared<Engine>(1);
  IoThread& cio = cengine->at(0);

  std::fprintf(stderr, "[h2c basic]\n");
  {
    TestServer srv(engine, make_config(), handler);
    basic_suite(cio, srv.port, nullptr);
    srv.stop();
  }
  std::fprintf(stderr, "[tls basic]\n");
  if (!skip_tls) {
    TempCert cert;
    TestServer srv(engine, make_config(), handler, server_tls(cert));
    basic_suite(cio, srv.port, client_tls());
    srv.stop();
  }
  std::fprintf(stderr, "[backpressure]\n");
  test_backpressure(engine, cio);
  std::fprintf(stderr, "[connection buffer cap]\n");
  test_connection_buffer_cap(engine, cio);
  std::fprintf(stderr, "[unbuildable head]\n");
  test_unbuildable_head(engine, cio);
  std::fprintf(stderr, "[limits]\n");
  test_limits(engine, cio);
  std::fprintf(stderr, "[timeout/reset]\n");
  test_timeout_and_reset(engine, cio);
  std::fprintf(stderr, "[graceful]\n");
  test_graceful(engine, cio);
  std::fprintf(stderr, "[force close]\n");
  test_force_close(engine, cio);
  std::fprintf(stderr, "[idle timeout]\n");
  test_idle_timeout(engine, cio);
  CHECK(g.bad_header_rejected.load() == (skip_tls ? 1 : 2));

  cengine->stop();
  engine->stop();
  CHECK_EQ(g.heads.load(), skip_tls ? 1 : 2);
  CHECK_EQ(g.finishes.load(), skip_tls ? 1 : 2);
  return finish_tests("test_h2_server");
}
