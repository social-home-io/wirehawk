// Shared helpers for the HTTP/2 native tests (header only; not a test).
#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <unistd.h>

#include "client/conn.hpp"
#include "http2/client_conn.hpp"
#include "net/transport.hpp"
#include "server/server.hpp"

namespace wh::test {

inline std::atomic<int> g_failures{0};
inline std::atomic<int> g_checks{0};

#define CHECK(cond)                                                                 \
  do {                                                                              \
    ++::wh::test::g_checks;                                                         \
    if (!(cond)) {                                                                  \
      ++::wh::test::g_failures;                                                     \
      std::fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                               \
  } while (0)

#define CHECK_EQ(a, b)                                                                     \
  do {                                                                                     \
    ++::wh::test::g_checks;                                                                \
    auto _va = (a);                                                                        \
    auto _vb = (b);                                                                        \
    if (!(_va == _vb)) {                                                                   \
      ++::wh::test::g_failures;                                                            \
      std::fprintf(stderr, "CHECK_EQ FAILED %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
    }                                                                                      \
  } while (0)

inline int finish_tests(const char* name) {
  std::fprintf(stderr, "%s: %d checks, %d failures\n", name, g_checks.load(), g_failures.load());
  return g_failures.load() == 0 ? 0 : 1;
}

inline std::string header(const Headers& hs, std::string_view name) {
  for (auto& [k, v] : hs)
    if (iequals(k, name)) return v;
  return {};
}

// Throwaway self-signed certificate for 127.0.0.1 / localhost.
struct TempCert {
  std::filesystem::path dir;
  std::string cert, key;
  TempCert() {
    dir = std::filesystem::temp_directory_path() /
          ("wh_h2_" + std::to_string(::getpid()) + "_" + std::to_string(std::rand()));
    std::filesystem::create_directories(dir);
    cert = (dir / "cert.pem").string();
    key = (dir / "key.pem").string();
    std::string cmd = "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 "
                      "-subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 "
                      "-keyout " + key + " -out " + cert + " >/dev/null 2>&1";
    if (std::system(cmd.c_str()) != 0) std::fprintf(stderr, "openssl failed\n");
  }
  ~TempCert() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

inline std::shared_ptr<TlsContext> server_tls(const TempCert& c) {
  TlsOptions o;
  o.server = true;
  o.cert_file = c.cert;
  o.key_file = c.key;
  o.alpn = {"h2", "http/1.1"};
  Error err;
  auto ctx = TlsContext::create(o, err);
  if (err) std::fprintf(stderr, "server tls: %s\n", err.message.c_str());
  return ctx;
}

inline std::shared_ptr<TlsContext> client_tls(std::vector<std::string> alpn = {"h2"}) {
  TlsOptions o;
  o.verify = false;
  o.check_hostname = false;
  o.use_system_store = false;
  o.alpn = std::move(alpn);
  Error err;
  auto ctx = TlsContext::create(o, err);
  if (err) std::fprintf(stderr, "client tls: %s\n", err.message.c_str());
  return ctx;
}

struct TestServer {
  std::shared_ptr<Engine> engine;
  std::unique_ptr<Server> server;
  uint16_t port = 0;
  TestServer(std::shared_ptr<Engine> e, ServerConfig cfg, RequestHandler h, std::shared_ptr<TlsContext> tls = nullptr)
      : engine(std::move(e)) {
    server = std::make_unique<Server>(engine, std::move(cfg), std::move(h));
    ListenSpec spec;
    spec.tls = std::move(tls);
    Error err = server->listen(spec, port);
    if (err) std::fprintf(stderr, "listen: %s\n", err.message.c_str());
    server->start();
  }
  void stop(double grace = 1.0) {
    std::promise<void> p;
    server->stop(grace, [&p] { p.set_value(); });
    p.get_future().wait();
  }
};

// Minimal ConnOwner recording notifications.
struct Owner : ConnOwner {
  std::atomic<int> available{0}, closed{0};
  std::mutex mu;
  std::vector<std::string> alt;
  void conn_available(ClientConn*) override { ++available; }
  void conn_closed(ClientConn*) override { ++closed; }
  void alt_svc(const Origin&, const std::string& v) override {
    std::lock_guard lk(mu);
    alt.push_back(v);
  }
};

// Connect (TCP, optional TLS) and create an HTTP/2 client connection.
inline std::shared_ptr<ClientConn> connect_h2(IoThread& io, uint16_t port, std::shared_ptr<ConnOwner> owner,
                                              std::shared_ptr<TlsContext> tls = nullptr,
                                              ClientConnLimits limits = {}) {
  std::promise<std::shared_ptr<ClientConn>> p;
  io.submit([&] {
    tcp::socket sock(io.context());
    asio::error_code ec;
    sock.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), port), ec);
    if (ec) {
      p.set_value(nullptr);
      return;
    }
    sock.set_option(tcp::no_delay(true), ec);
    Origin o;
    o.scheme = tls ? "https" : "http";
    o.host = "127.0.0.1";
    o.port = port;
    if (!tls) {
      auto t = std::make_shared<TcpTransport>(io, std::move(sock));
      p.set_value(make_h2_client_conn(t, nullptr, o, limits, owner));
      return;
    }
    auto t = std::make_shared<TlsTransport>(io, std::move(sock), tls);
    Error err;
    tls->prepare_client(t->ssl(), "localhost", err);
    t->handshake(asio::ssl::stream_base::client, [&p, t, o, limits, owner](const asio::error_code& e) {
      if (e) {
        std::fprintf(stderr, "client handshake: %s\n", e.message().c_str());
        p.set_value(nullptr);
        return;
      }
      auto info = std::make_shared<TlsInfo>(TlsContext::info(t->ssl()));
      if (info->alpn != "h2") std::fprintf(stderr, "alpn=%s\n", info->alpn.c_str());
      p.set_value(make_h2_client_conn(t, info, o, limits, owner));
    });
  });
  return p.get_future().get();
}

struct Result {
  std::shared_ptr<ClientResponse> resp;
  Error err;
};

// Run `f` on `io` and return its result: connection state (usable(), ...)
// belongs to the I/O thread, reading it elsewhere is a data race.
template <class F>
auto on_io(IoThread& io, F f) -> decltype(f()) {
  std::promise<decltype(f())> p;
  io.submit([&p, &f] { p.set_value(f()); });
  return p.get_future().get();
}

// Issue one request over `conn` and wait for the (buffered) response.
inline std::future<Result> request_async(IoThread& io, std::shared_ptr<ClientConn> conn, ClientRequest req) {
  auto p = std::make_shared<std::promise<Result>>();
  auto f = p->get_future();
  io.submit([&io, conn, req = std::move(req), p]() mutable {
    auto pr = std::make_shared<PendingRequest>(io, std::move(req), [p](std::shared_ptr<ClientResponse> r, Error e) {
      p->set_value(Result{std::move(r), std::move(e)});
    });
    conn->submit(pr);
  });
  return f;
}

inline ClientRequest make_req(uint16_t port, std::string method, std::string target, bool tls = false) {
  ClientRequest r;
  r.method = std::move(method);
  r.origin.scheme = tls ? "https" : "http";
  r.origin.host = "127.0.0.1";
  r.origin.port = port;
  r.target = std::move(target);
  r.read_timeout = 10;
  return r;
}

// Read a whole streaming request body on the exchange's I/O thread.
inline void read_all(std::shared_ptr<Exchange> ex, std::function<void(std::string, Error)> done) {
  auto acc = std::make_shared<std::string>();
  auto step = std::make_shared<std::function<void()>>();
  *step = [ex, acc, step, done] {
    ex->read_body([ex, acc, step, done](Payload p, bool eof, Error err) {
      if (err) {
        done(std::move(*acc), err);
        *step = nullptr;
        return;
      }
      if (eof) {
        done(std::move(*acc), {});
        *step = nullptr;
        return;
      }
      acc->append(p.data, p.size);
      (*step)();
    });
  };
  (*step)();
}

inline std::string run_cmd(const std::string& cmd, int* status = nullptr) {
  std::string out;
  FILE* f = ::popen(cmd.c_str(), "r");
  if (!f) return out;
  char buf[4096];
  size_t n;
  while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) out.append(buf, n);
  int st = ::pclose(f);
  if (status) *status = st;
  return out;
}

}  // namespace wh::test
