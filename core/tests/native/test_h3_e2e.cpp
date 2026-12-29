// HTTP/3 end-to-end test: wirehawk HTTP/3 client against the wirehawk
// HTTP/3 server (same process, separate engines).
//
//   test_h3_e2e            run the functional tests
//   test_h3_e2e bench [s]  also measure small-GET throughput (100 streams)
#include <charconv>
#include <cstring>

#include "http3/h3_config.hpp"
#include "test_h3_common.hpp"

using namespace wh;
using namespace wh::h3test;

namespace {

std::string pattern(size_t n) {
  std::string s(n, '\0');
  for (size_t i = 0; i < n; ++i) s[i] = static_cast<char>('a' + (i * 7 + i / 1000) % 26);
  return s;
}

size_t query_num(const std::string& target, const char* key, size_t def) {
  auto p = target.find(std::string(key) + "=");
  if (p == std::string::npos) return def;
  size_t v = def;
  std::from_chars(target.data() + p + std::strlen(key) + 1, target.data() + target.size(), v);
  return v;
}

std::atomic<int> g_echo_inline{0}, g_echo_streamed{0}, g_dispatched{0};

void echo(std::shared_ptr<Exchange> ex) {
  bool inl = ex->body_complete;
  (inl ? g_echo_inline : g_echo_streamed)++;
  auto acc = std::make_shared<std::string>();
  auto step = std::make_shared<std::function<void()>>();
  *step = [ex, acc, step, inl] {
    ex->read_body([ex, acc, step, inl](Payload p, bool eof, Error e) {
      if (e) {
        ex->respond(500, {}, Payload::from_string(e.message), nullptr);
        *step = nullptr;
        return;
      }
      if (eof) {
        size_t n = acc->size();
        ex->respond(200, {{"x-inline", inl ? "1" : "0"}, {"x-len", std::to_string(n)}},
                    Payload::from_string(std::move(*acc)), [](Error) {});
        *step = nullptr;
        return;
      }
      acc->append(p.data, p.size);
      (*step)();
    });
  };
  (*step)();
}

void stream_response(std::shared_ptr<Exchange> ex, size_t n, size_t size) {
  auto i = std::make_shared<size_t>(0);
  auto chunk = std::make_shared<std::string>(pattern(size));
  auto step = std::make_shared<std::function<void(Error)>>();
  *step = [ex, i, n, chunk, step](Error e) {
    if (e) {
      *step = nullptr;
      return;
    }
    if (*i == n) {
      ex->finish({{"x-trailer", "done"}}, [step](Error) { *step = nullptr; });
      return;
    }
    ++*i;
    ex->write(Payload::from_string(*chunk), *step);
  };
  ex->start_response(200, {{"content-type", "application/octet-stream"}}, *step);
}

void handler(std::shared_ptr<Exchange> ex, IoThread* io) {
  ++g_dispatched;
  const auto& h = ex->head;
  std::string path = h.target.substr(0, h.target.find('?'));
  if (path == "/hello") {
    ex->respond(200, {{"Content-Type", "text/plain"}, {"X-Version", ex->http_version()}}, Payload::from_string("hello"),
                nullptr);
  } else if (path == "/echo") {
    echo(ex);
  } else if (path == "/stream") {
    stream_response(ex, query_num(h.target, "n", 10), query_num(h.target, "size", 1000));
  } else if (path == "/big") {
    ex->respond(200, {}, Payload::from_string(pattern(query_num(h.target, "size", 1 << 20))), nullptr);
  } else if (path == "/slow") {
    auto t =
        std::make_shared<asio::steady_timer>(io->context(), std::chrono::milliseconds(query_num(h.target, "ms", 1000)));
    t->async_wait([ex, t](const asio::error_code&) { ex->respond(200, {}, Payload::from_string("slow"), nullptr); });
  } else if (path == "/info") {
    std::string body = h.method + " " + h.target + " " + h.scheme + " " + h.authority + " v" +
                       std::to_string(h.version_major) + " peer=" + ex->peer.address +
                       " alpn=" + (ex->peer.tls ? ex->peer.tls->alpn : "-") + " x-test=" + header(h.headers, "x-test");
    ex->respond(200, {}, Payload::from_string(body), nullptr);
  } else if (path == "/badheader") {
    ex->respond(200, {{"x-bad", "a\r\nb"}}, Payload::from_string("x"), [ex](Error e) {
      // invalid header must be rejected; then send a proper response
      ex->respond(e ? 299 : 500, {}, Payload::from_string(e ? "rejected" : "accepted"), nullptr);
    });
  } else if (path == "/1xx") {
    ex->respond(150, {}, Payload::from_string("x"), nullptr);  // cannot be built, nobody to tell
  } else if (path == "/nocontent") {
    ex->respond(204, {}, Payload::from_string("ignored"), nullptr);
  } else {
    ex->respond(404, {}, Payload::from_string("not found"), nullptr);
  }
}

}  // namespace

int main(int argc, char** argv) {
  bool bench = argc > 1 && std::string(argv[1]) == "bench";
  double bench_secs = argc > 2 ? std::atof(argv[2]) : 3.0;
  TempCert cert;
  auto server_engine = std::make_shared<Engine>(1);
  auto client_engine = std::make_shared<Engine>(1);
  IoThread& sio = server_engine->at(0);
  IoThread& cio = client_engine->at(0);

  ServerConfig cfg;
  cfg.http3.max_streams_bidi = 100;
  cfg.limits.inline_body_limit = 64 * 1024;
  cfg.limits.max_body_size = 64ull * 1024 * 1024;
  auto server = std::make_unique<TestServer>(
      server_engine, cfg, [&sio](std::shared_ptr<Exchange> ex) { handler(ex, &sio); }, server_quic_tls(cert));
  uint16_t port = server->port;
  H3CHECK(port != 0);
  auto owner = std::make_shared<Owner>();
  auto ctls = client_quic_tls(cert.cert_pem());

  // ---- connect with full verification (CA + hostname 127.0.0.1)
  auto cr = connect(cio, port, ctls, owner);
  if (cr.err) std::fprintf(stderr, "connect: %s\n", cr.err.message.c_str());
  H3CHECK(!cr.err && cr.conn);
  if (!cr.conn) return finish("test_h3_e2e");
  auto conn = cr.conn;
  H3CHECK(std::string(conn->version()) == "3");
  H3CHECK(on_io(cio, [&] { return conn->usable(); }));
  H3CHECK(on_io(cio, [&] { return conn->capacity(); }) == 100);

  // ---- simple GET
  {
    auto r = request_async(cio, conn, make_req(port, "GET", "/hello")).get();
    H3CHECK(!r.err && r.resp);
    if (r.resp) {
      H3CHECK(r.resp->status == 200);
      H3CHECK(r.resp->body == "hello");
      H3CHECK(r.resp->version == "3");
      H3CHECK(header(r.resp->headers, "x-version") == "3");
      H3CHECK(header(r.resp->headers, "content-type") == "text/plain");
      H3CHECK(header(r.resp->headers, "content-length") == "5");
      H3CHECK(header(r.resp->headers, "server") == "wirehawk");
      H3CHECK(!header(r.resp->headers, "date").empty());
      H3CHECK(r.resp->tls && r.resp->tls->alpn == "h3");
      H3CHECK(r.resp->remote_address == "127.0.0.1");
    }
  }
  // ---- request head mapping
  {
    auto req = make_req(port, "GET", "/info?q=1");
    req.headers = {{"X-Test", "abc"}, {"Connection", "keep-alive"}};
    auto r = request_async(cio, conn, req).get();
    H3CHECK(!r.err && r.resp);
    if (r.resp) {
      std::string want =
          "GET /info?q=1 https 127.0.0.1:" + std::to_string(port) + " v3 peer=127.0.0.1 alpn=h3 x-test=abc";
      if (r.resp->body != want) std::fprintf(stderr, "info: %s\n", r.resp->body.c_str());
      H3CHECK(r.resp->body == want);
    }
  }
  // ---- HEAD and 204: no body
  {
    auto r = request_async(cio, conn, make_req(port, "HEAD", "/hello")).get();
    H3CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body.empty());
    if (r.resp) H3CHECK(header(r.resp->headers, "content-length") == "5");
    auto r2 = request_async(cio, conn, make_req(port, "GET", "/nocontent")).get();
    H3CHECK(!r2.err && r2.resp && r2.resp->status == 204 && r2.resp->body.empty());
  }
  // ---- invalid response header rejected
  {
    auto r = request_async(cio, conn, make_req(port, "GET", "/badheader")).get();
    H3CHECK(!r.err && r.resp && r.resp->status == 299);
  }
  // ---- unbuildable head without a callback: the stream is reset, not left open
  {
    auto req = make_req(port, "GET", "/1xx");
    req.read_timeout = 5;
    auto t0 = Clock::now();
    auto r = request_async(cio, conn, req).get();
    double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    H3CHECK(r.err && r.err.kind != ErrorKind::timeout && !r.resp);
    H3CHECK(secs < 2.0);
  }
  // ---- 404
  {
    auto r = request_async(cio, conn, make_req(port, "GET", "/nope")).get();
    H3CHECK(!r.err && r.resp && r.resp->status == 404);
  }
  // ---- many concurrent streams (more than the peer's stream limit)
  {
    std::vector<std::future<Result>> fs;
    for (int i = 0; i < 300; ++i) fs.push_back(request_async(cio, conn, make_req(port, "GET", "/hello")));
    int ok = 0;
    for (auto& f : fs) {
      auto r = f.get();
      if (!r.err && r.resp && r.resp->status == 200 && r.resp->body == "hello")
        ++ok;
      else if (r.err && ok < 1000) {
        static int once = 0;
        if (!once++) std::fprintf(stderr, "concurrent: %s\n", r.err.message.c_str());
      }
    }
    if (ok != 300) std::fprintf(stderr, "concurrent ok=%d\n", ok);
    H3CHECK(ok == 300);
  }
  // ---- small inline upload and large streamed upload (flow control)
  {
    auto req = make_req(port, "POST", "/echo");
    req.body = Payload::from_string(pattern(1000));
    req.has_body = true;
    auto r = request_async(cio, conn, req).get();
    H3CHECK(!r.err && r.resp && r.resp->status == 200 && r.resp->body == pattern(1000));
    if (r.resp) H3CHECK(header(r.resp->headers, "x-inline") == "1");

    auto big = make_req(port, "POST", "/echo");
    std::string data = pattern(20 * 1024 * 1024 + 123);
    big.body = Payload::from_string(data);
    big.has_body = true;
    auto t0 = Clock::now();
    auto r2 = request_async(cio, conn, big).get();
    double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    if (r2.err) std::fprintf(stderr, "big echo: %s\n", r2.err.message.c_str());
    H3CHECK(!r2.err && r2.resp && r2.resp->status == 200);
    if (r2.resp) {
      H3CHECK(header(r2.resp->headers, "x-inline") == "0");
      H3CHECK(r2.resp->body.size() == data.size());
      H3CHECK(r2.resp->body == data);
    }
    std::fprintf(stderr, "20 MiB echo (up+down) in %.2fs (%.0f MiB/s each way)\n", secs, 20.0 / secs);
  }
  // ---- concurrent uploads
  {
    std::vector<std::future<Result>> fs;
    for (int i = 0; i < 8; ++i) {
      auto req = make_req(port, "POST", "/echo");
      req.body = Payload::from_string(pattern(512 * 1024 + i));
      req.has_body = true;
      fs.push_back(request_async(cio, conn, req));
    }
    int ok = 0;
    for (int i = 0; i < 8; ++i) {
      auto r = fs[i].get();
      if (!r.err && r.resp && r.resp->body == pattern(512 * 1024 + i)) ++ok;
    }
    H3CHECK(ok == 8);
  }
  // ---- large download
  {
    auto r = request_async(cio, conn, make_req(port, "GET", "/big?size=33554432")).get();
    H3CHECK(!r.err && r.resp && r.resp->body.size() == 33554432u);
    if (r.resp) H3CHECK(r.resp->body == pattern(33554432));
  }
  // ---- streaming response (chunked writes + trailers), buffered client
  {
    auto r = request_async(cio, conn, make_req(port, "GET", "/stream?n=50&size=10000")).get();
    H3CHECK(!r.err && r.resp && r.resp->body.size() == 500000u);
    if (r.resp) H3CHECK(header(r.resp->headers, "content-length").empty());
  }
  // ---- streaming client with slow consumer (client-side backpressure)
  {
    auto req = make_req(port, "GET", "/stream?n=400&size=65536");  // 25 MiB
    req.stream = true;
    auto r = request_async(cio, conn, req).get();
    H3CHECK(!r.err && r.resp && r.resp->stream);
    if (r.resp && r.resp->stream) {
      std::string out;
      std::this_thread::sleep_for(std::chrono::milliseconds(300));  // let buffers fill
      Error e = read_all(r.resp->stream, out);
      H3CHECK(!e);
      H3CHECK(out.size() == 400u * 65536u);
    }
  }
  // ---- cancel a streaming response midway; connection stays usable
  {
    auto req = make_req(port, "GET", "/stream?n=1000&size=65536");
    req.stream = true;
    auto r = request_async(cio, conn, req).get();
    H3CHECK(!r.err && r.resp && r.resp->stream);
    if (r.resp && r.resp->stream) {
      std::promise<void> p;
      r.resp->stream->read([&p](Payload, bool, Error) { p.set_value(); });
      p.get_future().wait();
      r.resp->stream->cancel();
    }
    auto r2 = request_async(cio, conn, make_req(port, "GET", "/hello")).get();
    H3CHECK(!r2.err && r2.resp && r2.resp->status == 200);
  }
  // ---- read timeout
  {
    auto req = make_req(port, "GET", "/slow?ms=1500");
    req.read_timeout = 0.3;
    auto t0 = Clock::now();
    auto r = request_async(cio, conn, req).get();
    double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    H3CHECK(r.err.kind == ErrorKind::timeout);
    H3CHECK(secs < 1.0);
    auto r2 = request_async(cio, conn, make_req(port, "GET", "/hello")).get();
    H3CHECK(!r2.err && r2.resp && r2.resp->status == 200);
  }

  // ---- benchmark: 100 concurrent small GETs
  if (bench) {
    struct Bench {
      std::atomic<long> done{0};
      std::atomic<long> errors{0};
      std::atomic<bool> stop{false};
      std::atomic<int> inflight{0};
      std::promise<void> finished;
    };
    auto b = std::make_shared<Bench>();
    auto fire = std::make_shared<std::function<void()>>();
    ClientRequest base = make_req(port, "GET", "/hello");
    *fire = [&cio, conn, b, fire, base] {
      ++b->inflight;
      auto pr = std::make_shared<PendingRequest>(cio, ClientRequest(base),
                                                 [b, fire](std::shared_ptr<ClientResponse> r, Error e) {
                                                   if (e || !r || r->status != 200)
                                                     ++b->errors;
                                                   else
                                                     ++b->done;
                                                   --b->inflight;
                                                   if (!b->stop.load())
                                                     (*fire)();
                                                   else if (b->inflight.load() == 0)
                                                     b->finished.set_value();
                                                 });
      conn->submit(pr);
    };
    auto t0 = Clock::now();
    cio.submit([fire] {
      for (int i = 0; i < 100; ++i) (*fire)();
    });
    std::this_thread::sleep_for(std::chrono::duration<double>(bench_secs));
    b->stop = true;
    b->finished.get_future().wait();
    double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    std::fprintf(stderr, "bench: %ld requests in %.2fs = %.0f req/s (errors %ld)\n", b->done.load(), secs,
                 b->done.load() / secs, b->errors.load());
    std::fprintf(stderr, "bench: server dispatched %d requests in total\n", g_dispatched.load());
    *fire = nullptr;
    H3CHECK(b->errors.load() == 0);
  }

  // ---- Retry: with threshold 0 every new connection is validated via Retry
  {
    h3::set_retry_threshold(0);
    auto o2 = std::make_shared<Owner>();
    auto c2 = connect(cio, port, ctls, o2);
    if (c2.err) std::fprintf(stderr, "retry connect: %s\n", c2.err.message.c_str());
    H3CHECK(!c2.err && c2.conn);
    if (c2.conn) {
      auto r = request_async(cio, c2.conn, make_req(port, "GET", "/hello")).get();
      H3CHECK(!r.err && r.resp && r.resp->body == "hello");
      c2.conn->close();
    }
    h3::set_retry_threshold(128);
  }

  // ---- TLS failures: unknown CA, pin mismatch; matching pin succeeds
  {
    TempCert other;
    auto c2 = connect(cio, port, client_quic_tls(other.cert_pem()), std::make_shared<Owner>());
    H3CHECK(c2.err && c2.err.kind == ErrorKind::tls && !c2.conn);
    std::fprintf(stderr, "unknown CA -> %s\n", c2.err.message.c_str());

    auto c3 = connect(cio, port, client_quic_tls(cert.cert_pem(), {"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}),
                      std::make_shared<Owner>());
    H3CHECK(c3.err && c3.err.kind == ErrorKind::tls && !c3.conn);
    std::fprintf(stderr, "pin mismatch -> %s\n", c3.err.message.c_str());

    std::string cmd = "openssl x509 -in " + cert.cert +
                      " -pubkey -noout | openssl pkey -pubin -outform der | "
                      "openssl dgst -sha256 -binary | base64";
    std::string pin;
    if (FILE* f = popen(cmd.c_str(), "r")) {
      char buf[128];
      while (fgets(buf, sizeof buf, f)) pin += buf;
      pclose(f);
    }
    while (!pin.empty() && (pin.back() == '\n' || pin.back() == '\r')) pin.pop_back();
    auto c4 = connect(cio, port, client_quic_tls(cert.cert_pem(), {pin}), std::make_shared<Owner>());
    if (c4.err) std::fprintf(stderr, "pinned connect: %s\n", c4.err.message.c_str());
    H3CHECK(!c4.err && c4.conn);
    if (c4.conn) c4.conn->close();
  }

  // ---- set_tls: new connections get the new certificate, open ones and
  // handshakes in progress keep the context they started with
  {
    TempCert renewed;
    auto rtls = client_quic_tls(renewed.cert_pem());
    H3CHECK(!server->server->set_tls({{nullptr, server_quic_tls(renewed)}}));
    auto c2 = connect(cio, port, rtls, std::make_shared<Owner>());
    H3CHECK(!c2.err && c2.conn);
    if (c2.conn) c2.conn->close();
    auto c3 = connect(cio, port, ctls, std::make_shared<Owner>());
    H3CHECK(c3.err && c3.err.kind == ErrorKind::tls && !c3.conn);
    auto r = request_async(cio, conn, make_req(port, "GET", "/hello")).get();
    H3CHECK(!r.err && r.resp && r.resp->body == "hello");

    // Refused as a whole: wrong number of listeners, TLS removed or added.
    H3CHECK(server->server->set_tls({}));
    H3CHECK(server->server->set_tls({{nullptr, nullptr}}));
    H3CHECK(server->server->set_tls({{server_quic_tls(cert), server_quic_tls(cert)}}));

    // Replaced contexts are freed while handshakes that use them are running.
    std::atomic<bool> stop{false};
    std::thread swapper([&] {
      while (!stop.load()) H3CHECK(!server->server->set_tls({{nullptr, server_quic_tls(renewed)}}));
    });
    int ok = 0;
    for (int i = 0; i < 100; ++i) {
      auto c = connect(cio, port, rtls, std::make_shared<Owner>());
      if (!c.err && c.conn) {
        ++ok;
        c.conn->close();
      }
    }
    stop = true;
    swapper.join();
    H3CHECK(ok == 100);
  }

  // ---- graceful stop: in-flight request completes, connection then closes
  {
    auto slow = request_async(cio, conn, make_req(port, "GET", "/slow?ms=400"));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto t0 = Clock::now();
    server->stop(5.0);
    double secs = std::chrono::duration<double>(Clock::now() - t0).count();
    auto r = slow.get();
    if (r.err) std::fprintf(stderr, "slow during stop: %s\n", r.err.message.c_str());
    H3CHECK(!r.err && r.resp && r.resp->body == "slow");
    H3CHECK(secs < 3.0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    H3CHECK(!on_io(cio, [&] { return conn->usable(); }));
    H3CHECK(owner->closed.load() == 1);
    // the listener socket is closed: a new connection must fail
    auto cr2 = connect(cio, port, ctls, std::make_shared<Owner>(), "127.0.0.1", 1.0);
    H3CHECK(cr2.err && !cr2.conn);
  }
  // ---- stop() is done only when the UDP port is free, also if the listener's thread is busy
  {
    auto engine = Engine::create(2);
    TestServer srv(engine, ServerConfig{}, [](std::shared_ptr<Exchange>) {}, server_quic_tls(cert));
    std::promise<void> busy;
    engine->at(0).submit([&busy] {
      busy.set_value();
      std::this_thread::sleep_for(std::chrono::milliseconds(300));
    });
    busy.get_future().wait();
    srv.stop(5.0);
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(srv.port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    H3CHECK(::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    ::close(fd);
  }
  // ---- Engine::stop() with an HTTP/3 connection whose request the application holds: the server's
  // books are right at once, and the engine goes with its last reference (see test_engine_stop.cpp)
  for (const bool late : {false, true}) {
    auto engine = Engine::create(2);
    std::weak_ptr<Engine> weak = engine;
    auto kept = std::make_shared<std::pair<std::mutex, std::vector<std::shared_ptr<Exchange>>>>();
    auto srv = std::make_unique<TestServer>(
        engine, ServerConfig{},
        [kept](std::shared_ptr<Exchange> ex) {
          std::lock_guard lk(kept->first);
          kept->second.push_back(std::move(ex));
        },
        server_quic_tls(cert));
    auto held = [&] {
      std::lock_guard lk(kept->first);
      return kept->second.size();
    };
    auto let_go = [&] {
      std::vector<std::shared_ptr<Exchange>> gone;
      std::lock_guard lk(kept->first);
      gone.swap(kept->second);
    };
    auto c = connect(cio, srv->port, ctls, std::make_shared<Owner>());
    H3CHECK(!c.err && c.conn);
    if (c.conn) {
      auto answer = request_async(cio, c.conn, make_req(srv->port, "GET", "/held"));
      for (int i = 0; i < 5000 && held() != 1; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
      H3CHECK(held() == 1);
      H3CHECK(srv->server->connection_count() == 1);
      engine->stop();
      H3CHECK(srv->server->connection_count() == 0);
      if (!late) let_go();
      srv.reset();
      let_go();
      engine.reset();
      H3CHECK(weak.expired());
      on_io(cio, [&] {
        c.conn->close();
        return 0;
      });
      H3CHECK(answer.wait_for(std::chrono::seconds(10)) == std::future_status::ready);
    }
    if (engine) engine->stop();
  }
  conn.reset();
  server.reset();
  client_engine->stop();
  server_engine->stop();
  return finish("test_h3_e2e");
}
