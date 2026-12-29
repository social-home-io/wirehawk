// Shared helpers for the HTTP/3 native tests (header only; not a test).
#pragma once

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <future>
#include <mutex>
#include <string>
#include <thread>

#include <unistd.h>

#include "client/conn.hpp"
#include "http3/client_conn.hpp"
#include "http3/h3_config.hpp"
#include "http3/server.hpp"
#include "server/server.hpp"

namespace wh::h3test {

inline std::atomic<int> g_failures{0};
inline std::atomic<int> g_checks{0};

#define H3CHECK(cond)                                                              \
  do {                                                                             \
    ++::wh::h3test::g_checks;                                                      \
    if (!(cond)) {                                                                 \
      ++::wh::h3test::g_failures;                                                  \
      std::fprintf(stderr, "CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                              \
  } while (0)

inline int finish(const char* name) {
  std::fprintf(stderr, "%s: %d checks, %d failures\n", name, g_checks.load(), g_failures.load());
  return g_failures.load() == 0 ? 0 : 1;
}

inline std::string header(const Headers& hs, std::string_view name) {
  for (auto& [k, v] : hs)
    if (iequals(k, name)) return v;
  return {};
}

struct TempCert {
  std::filesystem::path dir;
  std::string cert, key;
  explicit TempCert(const char* cn = "localhost") {
    dir = std::filesystem::temp_directory_path() /
          ("wh_h3_" + std::to_string(::getpid()) + "_" + std::to_string(std::rand()));
    std::filesystem::create_directories(dir);
    cert = (dir / "cert.pem").string();
    key = (dir / "key.pem").string();
    std::string cmd = std::string(
                          "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 "
                          "-subj /CN=") +
                      cn + " -addext subjectAltName=DNS:" + cn + ",IP:127.0.0.1 -keyout " + key + " -out " + cert +
                      " >/dev/null 2>&1";
    if (std::system(cmd.c_str()) != 0) std::fprintf(stderr, "openssl failed\n");
  }
  ~TempCert() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
  std::string cert_pem() const {
    FILE* f = std::fopen(cert.c_str(), "rb");
    std::string s;
    char buf[4096];
    size_t n;
    while (f && (n = std::fread(buf, 1, sizeof(buf), f)) > 0) s.append(buf, n);
    if (f) std::fclose(f);
    return s;
  }
};

inline std::shared_ptr<TlsContext> server_quic_tls(const TempCert& c) {
  TlsOptions o;
  o.server = true;
  o.quic = true;
  o.cert_file = c.cert;
  o.key_file = c.key;
  o.alpn = {"h3"};
  Error err;
  auto ctx = TlsContext::create(o, err);
  if (err) std::fprintf(stderr, "server tls: %s\n", err.message.c_str());
  return ctx;
}

// verify=true trusts exactly `ca_pem`.
inline std::shared_ptr<TlsContext> client_quic_tls(const std::string& ca_pem = {}, std::vector<std::string> pins = {}) {
  TlsOptions o;
  o.quic = true;
  o.verify = !ca_pem.empty();
  o.check_hostname = !ca_pem.empty();
  o.use_system_store = false;
  o.ca_data = ca_pem;
  o.pins_sha256 = std::move(pins);
  o.alpn = {"h3"};
  Error err;
  auto ctx = TlsContext::create(o, err);
  if (err) std::fprintf(stderr, "client tls: %s\n", err.message.c_str());
  return ctx;
}

struct TestServer {
  std::shared_ptr<Engine> engine;
  std::unique_ptr<Server> server;
  uint16_t port = 0;
  TestServer(std::shared_ptr<Engine> e, ServerConfig cfg, RequestHandler h, std::shared_ptr<TlsContext> quic_tls,
             const char* host = "127.0.0.1")
      : engine(std::move(e)) {
    cfg.http3.enabled = true;
    server = std::make_unique<Server>(engine, std::move(cfg), std::move(h));
    ListenSpec spec;
    spec.addresses = {host};
    spec.http3 = true;
    spec.quic_tls = std::move(quic_tls);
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

struct Owner : ConnOwner {
  std::atomic<int> available{0}, closed{0}, retried{0};
  void conn_available(ClientConn*) override { ++available; }
  void conn_closed(ClientConn*) override { ++closed; }
  void alt_svc(const Origin&, const std::string&) override {}
  bool retry(std::shared_ptr<PendingRequest>) override {
    ++retried;
    return false;
  }
};

struct ConnResult {
  std::shared_ptr<ClientConn> conn;
  Error err;
};

inline ConnResult connect(IoThread& io, uint16_t port, std::shared_ptr<TlsContext> tls,
                          std::shared_ptr<ConnOwner> owner, const char* host = "127.0.0.1", double timeout = 5.0,
                          ClientConnLimits limits = {}) {
  std::promise<ConnResult> p;
  Origin o;
  o.scheme = "https";
  o.host = host;
  o.port = port;
  connect_h3(io, o, port, std::move(tls), limits, timeout, owner, DnsUse{},
             [&p](std::shared_ptr<ClientConn> c, Error e) { p.set_value(ConnResult{std::move(c), std::move(e)}); });
  return p.get_future().get();
}

// Run `f` on `io` and return its result: connection state (usable(), ...)
// belongs to the I/O thread, reading it elsewhere is a data race.
template <class F>
auto on_io(IoThread& io, F f) -> decltype(f()) {
  std::promise<decltype(f())> p;
  io.submit([&p, &f] { p.set_value(f()); });
  return p.get_future().get();
}

struct Result {
  std::shared_ptr<ClientResponse> resp;
  Error err;
};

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

inline ClientRequest make_req(uint16_t port, std::string method, std::string target, const char* host = "127.0.0.1") {
  ClientRequest r;
  r.method = std::move(method);
  r.origin.scheme = "https";
  r.origin.host = host;
  r.origin.port = port;
  r.target = std::move(target);
  r.decompress = false;
  r.version = 3;
  return r;
}

// Read a streaming body to the end from the calling thread, optionally slowly.
inline Error read_all(std::shared_ptr<ResponseBody> body, std::string& out, int delay_ms = 0) {
  for (;;) {
    std::promise<std::tuple<Payload, bool, Error>> p;
    body->read([&p](Payload pl, bool eof, Error err) { p.set_value({std::move(pl), eof, std::move(err)}); });
    auto [pl, eof, err] = p.get_future().get();
    if (err) return err;
    if (eof) return {};
    out.append(pl.data, pl.size);
    if (delay_ms) std::this_thread::sleep_for(std::chrono::milliseconds(delay_ms));
  }
}

}  // namespace wh::h3test
