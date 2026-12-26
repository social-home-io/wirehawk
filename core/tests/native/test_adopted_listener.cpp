// Adopted listeners: they have no socket of their own and are handed connected
// stream sockets with a declared peer address. The server owns a descriptor
// exactly when adopt() says so and closes it once, TLS is ended as on TCP, the
// limits count the declared address, and a listener's close takes its
// connections with it wherever they are.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <csignal>
#include <future>
#include <mutex>
#include <random>
#include <thread>
#include <vector>

#include "test_h2_common.hpp"

// Without the flag (an older macOS SDK) main() ignores the signal instead.
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

using namespace wh;
using namespace wh::test;

namespace {

template <class Pred>
bool wait_for(Pred pred, int timeout_ms = 5000) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!pred()) {
    if (std::chrono::steady_clock::now() >= deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(5));
  }
  return true;
}

bool is_open(int fd) { return ::fcntl(fd, F_GETFD) != -1; }

const tcp::endpoint kPeer(asio::ip::make_address("203.0.113.7"), 0);

tcp::endpoint peer_of(const char* address, uint16_t port = 0) { return {asio::ip::make_address(address), port}; }

// The application's end of a connection. `theirs` is what adopt() is given: it
// is closed here only if the server did not take it.
struct Pair {
  int fd = -1, theirs = -1;
  Pair() {
    int fds[2];
    CHECK(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    fd = fds[0];
    theirs = fds[1];
    timeval tv{5, 0};  // no test hangs on a read or a write
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  }
  // Adopted and served.
  Pair(Server& server, uint32_t id, const tcp::endpoint& peer = kPeer) : Pair() {
    CHECK(give(server, id, peer) == Adopted::taken);
  }
  // Adopted and refused for `why`: the server's all the same, and closed by it.
  Pair(Server& server, uint32_t id, const tcp::endpoint& peer, Adopted why) : Pair() {
    CHECK(why != Adopted::taken && took_descriptor(why));
    CHECK(give(server, id, peer) == why);
    CHECK(theirs == -1);
  }
  ~Pair() {
    close();
    if (theirs >= 0) ::close(theirs);
  }
  Pair(const Pair&) = delete;
  Pair& operator=(const Pair&) = delete;
  Adopted give(Server& server, uint32_t id, const tcp::endpoint& peer = kPeer) {
    const Adopted result = server.adopt(id, theirs, peer);
    if (took_descriptor(result)) theirs = -1;
    return result;
  }
  void close() {
    if (fd >= 0) ::close(std::exchange(fd, -1));
  }
  // The server closed the connection, after whatever it still had to send.
  bool closed(int timeout_ms = 5000) const {
    for (;;) {
      pollfd p{fd, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, timeout_ms) <= 0) return false;
      if (::recv(fd, buf, sizeof(buf), 0) <= 0) return true;
    }
  }
  void send(std::string_view data) const {
    CHECK(::send(fd, data.data(), data.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(data.size()));
  }
  // The body of the answer to one request.
  std::string get(const char* target = "/") const {
    const std::string got = response(target);
    auto body = body_of(got);
    return body.first ? body.second : got;  // or what went wrong
  }
  // The whole answer to one request.
  std::string response(const char* target = "/") const {
    send(std::string("GET ") + target + " HTTP/1.1\r\nHost: x\r\n\r\n");
    std::string got;
    for (;;) {
      if (body_of(got).first) return got;
      pollfd p{fd, POLLIN, 0};
      char buf[4096];
      if (::poll(&p, 1, 5000) <= 0) return "<timeout>";
      ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) return "<closed>";
      got.append(buf, static_cast<size_t>(n));
    }
  }
  static std::pair<bool, std::string> body_of(const std::string& got) {
    auto head = got.find("\r\n\r\n");
    if (head == std::string::npos) return {false, {}};
    auto cl = got.find("Content-Length: ");
    size_t n = cl == std::string::npos ? 0 : std::stoul(got.substr(cl + 16));
    if (got.size() < head + 4 + n) return {false, {}};
    return {true, got.substr(head + 4, n)};
  }
};

// A TLS client on the application's end of a pair (blocking, bounded by the pair's timeouts).
struct TlsClient {
  std::shared_ptr<TlsContext> ctx;
  SSL* ssl = nullptr;
  bool connected = false;
  TlsClient(const Pair& pair, std::vector<std::string> alpn) {
    TlsOptions o;
    o.verify = false;
    o.check_hostname = false;
    o.use_system_store = false;
    o.alpn = std::move(alpn);
    Error err;
    ctx = TlsContext::create(o, err);
    CHECK(!err);
    ssl = SSL_new(ctx->native());
    SSL_set_fd(ssl, pair.fd);
    SSL_set_tlsext_host_name(ssl, "localhost");
    connected = SSL_connect(ssl) == 1;
  }
  ~TlsClient() { SSL_free(ssl); }
  TlsClient(const TlsClient&) = delete;
  TlsClient& operator=(const TlsClient&) = delete;
  std::string alpn() const {
    const unsigned char* data = nullptr;
    unsigned len = 0;
    SSL_get0_alpn_selected(ssl, &data, &len);
    return {reinterpret_cast<const char*>(data), len};
  }
  // SHA-256 of the certificate the server showed.
  std::string certificate() const {
    X509* cert = SSL_get_peer_certificate(ssl);
    if (!cert) return {};
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    X509_digest(cert, EVP_sha256(), md, &n);
    X509_free(cert);
    return {reinterpret_cast<const char*>(md), n};
  }
  std::string get(const char* target = "/") const {
    const std::string request = std::string("GET ") + target + " HTTP/1.1\r\nHost: x\r\n\r\n";
    if (SSL_write(ssl, request.data(), static_cast<int>(request.size())) <= 0) return "<write failed>";
    std::string got;
    for (;;) {
      if (auto body = Pair::body_of(got); body.first) return body.second;
      char buf[4096];
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) return "<closed>";
      got.append(buf, static_cast<size_t>(n));
    }
  }
};

// Answers with what the exchange says about its connection.
void who(std::shared_ptr<Exchange> ex) {
  ex->respond(200, {},
              Payload::from_string(std::to_string(ex->peer.listener) + " " + ex->peer.address + " " +
                                   std::to_string(ex->peer.port) + (ex->peer.tls ? " " + ex->peer.tls->alpn : "") +
                                   (ex->peer.local_address.empty() ? "" : " local=" + ex->peer.local_address)),
              nullptr);
}

std::string seen(uint32_t id, const char* address = "203.0.113.7") {
  return std::to_string(id) + " " + address + " 0";
}

struct Held {
  std::mutex mu;
  std::vector<std::shared_ptr<Exchange>> exchanges;
  void take(std::shared_ptr<Exchange> ex) {
    std::lock_guard lk(mu);
    exchanges.push_back(std::move(ex));
  }
  size_t size() {
    std::lock_guard lk(mu);
    return exchanges.size();
  }
  void answer() {
    std::lock_guard lk(mu);
    for (auto& ex : exchanges) ex->respond(200, {}, Payload::from_string("late"), nullptr);
    exchanges.clear();
  }
};

uint32_t open_adopted(Server& server, std::shared_ptr<TlsContext> tls = nullptr,
                      std::shared_ptr<const void> tag = nullptr) {
  AdoptedListenSpec spec;
  spec.tls = std::move(tls);
  spec.tag = std::move(tag);
  uint32_t id = 0;
  CHECK(!server.open_adopted(spec, id));
  CHECK(id != 0);
  return id;
}

void close_and_wait(Server& server, uint32_t id, double grace, bool expect = true) {
  std::promise<void> p;
  CHECK(server.close_adopted(id, grace, [&p] { p.set_value(); }) == expect);
  CHECK(p.get_future().wait_for(std::chrono::seconds(10)) == std::future_status::ready);
}

ServerConfig slow_config() {
  ServerConfig cfg;
  CHECK(cfg.http2.enabled && cfg.http2.cleartext);
  cfg.timeouts.request_header = 30.0;  // far beyond what a test waits
  cfg.timeouts.tls_handshake = 30.0;
  return cfg;
}

// Blocks I/O thread `index` until released (or destroyed).
struct Blocked {
  std::promise<void> release;
  Blocked(Engine& engine, unsigned index) {
    std::promise<void> blocked;
    auto released = release.get_future().share();
    engine.at(index).submit([released, &blocked] {
      blocked.set_value();
      released.wait();
    });
    blocked.get_future().wait();
  }
  void go() { release.set_value(); }
};

void test_adopted_on_a_running_server() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  const uint32_t first = open_adopted(*srv.server), second = open_adopted(*srv.server);
  CHECK(first != second);
  CHECK_EQ(srv.server->core()->listener_count(), size_t{2});

  Pair a(*srv.server, first), b(*srv.server, second, peer_of("2001:db8::9"));
  CHECK_EQ(a.get(), seen(first));
  CHECK_EQ(b.get(), seen(second, "2001:db8::9"));
  CHECK_EQ(a.get(), seen(first));  // keep-alive
  CHECK(wait_for([&] { return srv.server->core()->connection_count(first) == 1; }));
  CHECK_EQ(srv.server->core()->connection_count(second), size_t{1});
  CHECK_EQ(srv.server->core()->connection_count(), size_t{2});
  // An IPv4-mapped address stays what was declared, as a dual-stack socket reports it.
  CHECK_EQ(Pair(*srv.server, first, peer_of("::ffff:192.0.2.1")).get(), seen(first, "::ffff:192.0.2.1"));
  // TCP is untouched, and listener 0.
  const std::string tcp = run_cmd("curl -s --max-time 5 http://127.0.0.1:" + std::to_string(srv.port) + "/");
  CHECK(tcp.rfind("0 127.0.0.1 ", 0) == 0);

  // Closing one: its (idle) connection goes, the other and the server stay.
  close_and_wait(*srv.server, first, 5.0);
  CHECK(a.closed());
  CHECK_EQ(srv.server->core()->connection_count(first), size_t{0});
  CHECK_EQ(srv.server->core()->listener_count(), size_t{1});
  CHECK_EQ(b.get(), seen(second, "2001:db8::9"));
  close_and_wait(*srv.server, first, 5.0, /*expect=*/false);  // closed already

  const uint32_t third = open_adopted(*srv.server);
  CHECK(third != first && third != second);
  CHECK_EQ(Pair(*srv.server, third).get(), seen(third));

  srv.stop();
  CHECK(b.closed());
  AdoptedListenSpec spec;
  uint32_t late = 0;
  CHECK(srv.server->open_adopted(spec, late).kind == ErrorKind::closed);
}

// Before start(), and beside a Unix listener: the ids are from the same numbers.
void test_adopted_before_start_and_other_families() {
  auto engine = Engine::create(1);
  auto server = std::make_unique<Server>(engine, ServerConfig{}, who);
  uint16_t port = 0;
  CHECK(!server->listen(ListenSpec{}, port));
  const uint32_t id = open_adopted(*server);
  Pair early(*server, id);  // queued for its I/O thread like every other
  server->start();
  CHECK_EQ(early.get(), seen(id));

  // A connected TCP socket is adopted as well: the declared address is the
  // peer, not the socket's own, and the listener has no local address.
  for (int family : {AF_INET, AF_INET6}) {
    const int listening = ::socket(family, SOCK_STREAM, 0);
    sockaddr_storage addr{};
    socklen_t len = 0;
    if (family == AF_INET) {
      auto* a = reinterpret_cast<sockaddr_in*>(&addr);
      a->sin_family = AF_INET;
      a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      len = sizeof(sockaddr_in);
    } else {
      auto* a = reinterpret_cast<sockaddr_in6*>(&addr);
      a->sin6_family = AF_INET6;
      a->sin6_addr = in6addr_loopback;
      len = sizeof(sockaddr_in6);
    }
    if (listening < 0 || ::bind(listening, reinterpret_cast<sockaddr*>(&addr), len) != 0) {
      CHECK(family == AF_INET6);  // a machine without IPv6
      if (listening >= 0) ::close(listening);
      continue;
    }
    CHECK(::listen(listening, 1) == 0);
    CHECK(::getsockname(listening, reinterpret_cast<sockaddr*>(&addr), &len) == 0);
    Pair tcp;
    ::close(std::exchange(tcp.fd, ::socket(family, SOCK_STREAM, 0)));
    ::close(tcp.theirs);
    CHECK(::connect(tcp.fd, reinterpret_cast<sockaddr*>(&addr), len) == 0);
    tcp.theirs = ::accept(listening, nullptr, nullptr);
    ::close(listening);
    CHECK(tcp.give(*server, id) == Adopted::taken);
    CHECK_EQ(tcp.get(), seen(id));
  }
  std::promise<void> p;
  server->stop(1.0, [&p] { p.set_value(); });
  p.get_future().wait();
}

// The descriptor is the caller's until adopt() says "taken", and never afterwards.
void test_ownership_of_the_descriptor() {
  auto engine = Engine::create(2);
  ServerConfig cfg;
  cfg.limits.max_connections = 2;
  cfg.limits.max_connections_per_client = 1;
  TestServer srv(engine, cfg, who);
  const uint32_t id = open_adopted(*srv.server);

  Pair unknown;
  CHECK(unknown.give(*srv.server, 9999) == Adopted::no_listener);
  CHECK(unknown.give(*srv.server, 0) == Adopted::no_listener);
  CHECK(is_open(unknown.theirs));
  CHECK(unknown.give(*srv.server, id) == Adopted::taken);  // and then the very same one is served
  CHECK_EQ(unknown.get(), seen(id));

  // Refused by a limit: the server's, and closed at once as an accepted connection is. Each for its own reason.
  Pair same(*srv.server, id, kPeer, Adopted::client_limit);  // the second of this client
  CHECK(same.closed());
  Pair other(*srv.server, id, peer_of("203.0.113.8"));
  CHECK_EQ(other.get(), seen(id, "203.0.113.8"));
  Pair mapped(*srv.server, id, peer_of("::ffff:203.0.113.8"), Adopted::client_limit);  // the same client as IPv4
  CHECK(mapped.closed());
  Pair third(*srv.server, id, peer_of("203.0.113.9"), Adopted::connection_limit);
  CHECK(third.closed());
  CHECK(srv.server->core()->connections->full());
  // No address: nothing to count the client by, and never served. Said before a limit is.
  Pair nobody(*srv.server, id, tcp::endpoint(asio::ip::address_v6::any(), 0), Adopted::address);
  CHECK(nobody.closed());
  unknown.close();
  other.close();
  CHECK(wait_for([&] { return !srv.server->core()->connections->full() && srv.server->connection_count() == 0; }));
  CHECK_EQ(Pair(*srv.server, id).get(), seen(id));

  close_and_wait(*srv.server, id, 1.0);
  Pair late;
  CHECK(late.give(*srv.server, id) == Adopted::no_listener);
  CHECK(is_open(late.theirs));
  const uint32_t again = open_adopted(*srv.server);
  srv.stop();
  CHECK(late.give(*srv.server, again) == Adopted::stopped);
  CHECK(late.give(*srv.server, id) == Adopted::stopped);
  CHECK(late.give(*srv.server, 9999) == Adopted::stopped);
  CHECK(is_open(late.theirs));
  CHECK(wait_for([&] { return !srv.server->core()->connections->full(); }));
}

// Why a connection is not served: each cause has its own answer, and only the
// three that mean "no listener took it" leave the descriptor with the caller.
void test_refusals_tell_their_cause() {
  CHECK(took_descriptor(Adopted::taken));
  CHECK(took_descriptor(Adopted::connection_limit) && took_descriptor(Adopted::client_limit));
  CHECK(took_descriptor(Adopted::address) && took_descriptor(Adopted::loop_stopped));
  CHECK(!took_descriptor(Adopted::no_listener) && !took_descriptor(Adopted::draining));
  CHECK(!took_descriptor(Adopted::stopped));

  auto engine = Engine::create(2);
  Held held;
  TestServer srv(engine, {}, [&](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/hold") return held.take(std::move(ex));
    who(std::move(ex));
  });
  const uint32_t id = open_adopted(*srv.server);
  // The address a peer cannot have, in each of its forms; there is room for every one of them.
  for (const char* none : {"0.0.0.0", "::", "::ffff:0.0.0.0"}) {
    Pair nobody(*srv.server, id, peer_of(none), Adopted::address);
    CHECK(nobody.closed());
  }
  CHECK_EQ(srv.server->connection_count(), size_t{0});
  // The declared port is the peer's, and an IPv4-mapped address stays what was declared.
  CHECK_EQ(Pair(*srv.server, id, peer_of("203.0.113.7", 4711)).get(), std::to_string(id) + " 203.0.113.7 4711");
  CHECK_EQ(Pair(*srv.server, id, peer_of("::ffff:203.0.113.7", 65535)).get(),
           std::to_string(id) + " ::ffff:203.0.113.7 65535");
#if defined(ASIO_HAS_LOCAL_SOCKETS)
  {  // A Unix listener's id is none of an adopted listener, open or closing.
    UnixListenSpec spec;
    spec.path = (std::filesystem::temp_directory_path() / ("wh_ad_" + std::to_string(::getpid()) + ".sock")).string();
    uint32_t unix_id = 0;
    CHECK(!srv.server->listen_unix(spec, unix_id));
    Pair pair;
    CHECK(pair.give(*srv.server, unix_id) == Adopted::no_listener);
    std::promise<void> p;
    CHECK(srv.server->close_unix(unix_id, 1.0, [&p] { p.set_value(); }));
    p.get_future().wait();
    CHECK(pair.give(*srv.server, unix_id) == Adopted::no_listener);
    CHECK(is_open(pair.theirs));
  }
#endif
  // Closing: for as long as a connection keeps the listener, then gone.
  Pair busy(*srv.server, id);
  busy.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held.size() == 1; }));
  std::promise<void> p;
  CHECK(srv.server->close_adopted(id, 30.0, [&p] { p.set_value(); }));
  Pair late;
  CHECK(late.give(*srv.server, id) == Adopted::draining);
  CHECK(late.give(*srv.server, id, peer_of("0.0.0.0")) == Adopted::draining);  // the listener answers first
  CHECK(is_open(late.theirs));
  held.answer();
  CHECK(p.get_future().wait_for(std::chrono::seconds(10)) == std::future_status::ready);
  CHECK(late.give(*srv.server, id) == Adopted::no_listener);
  CHECK(is_open(late.theirs));
  srv.stop();
}

// Many threads hand sockets over while the listener closes: each one is either
// the server's (and closed by it, once) or still the caller's (and open).
// The close begins when a share of the first half is handed over, a larger
// one in each round, and the second half waits until it has returned: some
// are refused however the threads are scheduled.
void test_adopt_races_with_close_and_stop() {
  for (bool stop_server : {false, true}) {
    for (int round = 0; round < 10; ++round) {
      auto engine = Engine::create(2);
      TempCert cert;
      TestServer srv(engine, slow_config(), who);
      const uint32_t id = open_adopted(*srv.server, round % 2 ? server_tls(cert) : nullptr);
      std::mutex mu;
      std::vector<std::unique_ptr<Pair>> taken, refused;
      std::atomic<bool> go{false}, over{false};
      std::atomic<int> given{0};
      std::vector<std::thread> threads;
      for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&] {
          while (!go.load()) std::this_thread::yield();
          int failed = 0;
          for (int i = 0; i < 200 && failed < 3; ++i) {
            while (i == 100 && !over.load()) std::this_thread::sleep_for(std::chrono::microseconds(100));
            given.fetch_add(1);
            auto pair = std::make_unique<Pair>();
            const Adopted result = pair->give(*srv.server, id);
            const bool mine = took_descriptor(result);
            // The listener was there or it was not: nothing else is in the way here.
            CHECK(result == Adopted::taken || result == Adopted::loop_stopped ||
                  result == (stop_server ? Adopted::stopped : Adopted::draining) ||
                  (!stop_server && result == Adopted::no_listener));
            failed += !mine;
            std::lock_guard lk(mu);
            (mine ? taken : refused).push_back(std::move(pair));
          }
        });
      }
      go.store(true);
      while (given.load() < 40 * round) std::this_thread::yield();  // of the 400 that do not wait
      if (stop_server)
        srv.stop(0.5);
      else
        close_and_wait(*srv.server, id, 0.5);
      over.store(true);
      for (auto& t : threads) t.join();
      CHECK(!refused.empty());
      for (auto& pair : refused) CHECK(is_open(pair->theirs));
      for (auto& pair : taken) CHECK(pair->closed(3000));
      if (!stop_server) {
        CHECK_EQ(srv.server->core()->listener_count(), size_t{0});
        srv.stop();
      }
      CHECK(wait_for([&] { return !srv.server->core()->connections->full() && srv.server->connection_count() == 0; }));
    }
  }
}

void test_tls_is_ended_on_adopted_sockets() {
  auto engine = Engine::create(2);
  TempCert cert;
  ServerConfig cfg;
  cfg.timeouts.tls_handshake = 0.3;
  TestServer srv(engine, cfg, who);
  const uint32_t secure = open_adopted(*srv.server, server_tls(cert)), plain = open_adopted(*srv.server);

  {
    Pair pair(*srv.server, secure);
    TlsClient tls(pair, {"http/1.1"});
    CHECK(tls.connected);
    CHECK_EQ(tls.alpn(), std::string("http/1.1"));
    CHECK_EQ(tls.get(), seen(secure) + " http/1.1");
    CHECK_EQ(tls.get(), seen(secure) + " http/1.1");
  }
  {
    // HTTP/2 by ALPN: the server's SETTINGS answer the preface.
    Pair pair(*srv.server, secure);
    TlsClient tls(pair, {"h2", "http/1.1"});
    CHECK(tls.connected);
    CHECK_EQ(tls.alpn(), std::string("h2"));
    const std::string preface = std::string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") + std::string("\0\0\0\4\0\0\0\0\0", 9);
    CHECK(SSL_write(tls.ssl, preface.data(), static_cast<int>(preface.size())) > 0);
    char frame[9] = {};
    CHECK(SSL_read(tls.ssl, frame, sizeof(frame)) == 9);
    CHECK_EQ(int{frame[3]}, 4);
  }
  CHECK_EQ(Pair(*srv.server, plain).get(), seen(plain));  // no TLS on the other listener

  // The handshake has its timeout: for a silent peer, and for one that stops in the middle.
  Pair silent(*srv.server, secure), half(*srv.server, secure);
  half.send(std::string_view("\x16\x03\x01\x02\x00\x01\x00", 7));
  auto started = std::chrono::steady_clock::now();
  CHECK(silent.closed(3000));
  CHECK(half.closed(3000));
  auto took = std::chrono::steady_clock::now() - started;
  CHECK(took >= std::chrono::milliseconds(200) && took < std::chrono::seconds(3));
  // Not TLS at all, and a peer that leaves in the middle of the handshake.
  Pair garbage(*srv.server, secure);
  garbage.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(garbage.closed(3000));
  {
    Pair gone(*srv.server, secure);
    gone.send(std::string_view("\x16\x03\x01\x02\x00\x01\x00", 7));
  }
  CHECK(wait_for([&] { return srv.server->connection_count() == 0; }));
  Pair after(*srv.server, secure);
  TlsClient tls(after, {"http/1.1"});
  CHECK_EQ(tls.get(), seen(secure) + " http/1.1");
  srv.stop();
}

void test_set_tls_covers_adopted_listeners() {
  auto engine = Engine::create(1);
  TempCert first, second;
  TestServer srv(engine, {}, who);  // one plaintext TCP listener
  const uint32_t secure = open_adopted(*srv.server, server_tls(first)), plain = open_adopted(*srv.server);
  auto shown = [&] {
    Pair pair(*srv.server, secure);
    TlsClient tls(pair, {"http/1.1"});
    CHECK(tls.connected);
    return tls.certificate();
  };
  const std::string before = shown();
  CHECK(!before.empty());
  Pair open(*srv.server, secure);
  TlsClient kept(open, {"http/1.1"});
  CHECK(kept.connected);

  CHECK(!srv.server->set_tls({ListenerTls{}}, {{secure, server_tls(second)}}));
  const std::string after = shown();
  CHECK(!after.empty() && after != before);
  CHECK_EQ(kept.get(), seen(secure) + " http/1.1");  // an open connection carries on with its own
  CHECK(kept.certificate() == before);

  // TLS is not turned on or off, and nothing changes when anything is refused.
  CHECK(srv.server->set_tls({ListenerTls{}}, {{secure, server_tls(first)}, {plain, server_tls(first)}}).kind ==
        ErrorKind::invalid);
  CHECK(srv.server->set_tls({ListenerTls{}}, {{secure, nullptr}}).kind == ErrorKind::invalid);
  CHECK(srv.server->set_tls({ListenerTls{server_tls(first), nullptr}}, {{secure, server_tls(first)}}).kind ==
        ErrorKind::invalid);
  CHECK(srv.server->set_tls({}, {{secure, server_tls(first)}}).kind == ErrorKind::invalid);
  CHECK(shown() == after);
  // A plaintext listener may be named, and one that is closed meanwhile is skipped.
  CHECK(!srv.server->set_tls({ListenerTls{}}, {{plain, nullptr}, {9999, server_tls(first)}}));
  CHECK(!srv.server->set_tls({ListenerTls{}}));  // nothing for the adopted ones: they keep theirs
  CHECK(shown() == after);
  // Whether a listener ends TLS, for whoever has its id and the core.
  ServerCore& core = *srv.server->core();
  CHECK(core.ends_tls(secure) == std::optional<bool>(true));
  CHECK(core.ends_tls(plain) == std::optional<bool>(false));
  CHECK(!core.ends_tls(9999) && !core.ends_tls(0));
  close_and_wait(*srv.server, secure, 1.0);
  CHECK(!core.ends_tls(secure));
  CHECK_EQ(Pair(*srv.server, plain).get(), seen(plain));
  srv.stop();
}

void test_grace_and_force_close() {
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });

  // Answered within the grace period: the close waits for it.
  uint32_t id = open_adopted(*srv.server);
  {
    Pair c(*srv.server, id);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(wait_for([&] { return held->size() == 1; }));
    std::promise<void> done;
    auto finished = done.get_future();
    CHECK(srv.server->close_adopted(id, 5.0, [&done] { done.set_value(); }));
    Pair late;
    CHECK(late.give(*srv.server, id) == Adopted::draining);  // at once
    CHECK(finished.wait_for(std::chrono::milliseconds(200)) == std::future_status::timeout);
    held->answer();
    CHECK(finished.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
    CHECK(c.closed());
  }

  // Not answered: force-closed when the grace period is over.
  id = open_adopted(*srv.server);
  {
    Pair c(*srv.server, id);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(wait_for([&] { return held->size() == 1; }));
    auto started = std::chrono::steady_clock::now();
    close_and_wait(*srv.server, id, 0.2);
    auto took = std::chrono::steady_clock::now() - started;
    CHECK(took >= std::chrono::milliseconds(200) && took < std::chrono::seconds(5));
    CHECK(c.closed());
    held->answer();  // too late: goes nowhere
  }
  srv.stop();
}

// Connections without a request yet have nothing a grace period would be for:
// in the TLS handshake, in the preface sniff, or still waiting for their thread.
void test_close_ends_the_connections_without_a_request() {
  TempCert cert;
  for (bool secure : {false, true}) {
    auto engine = Engine::create(2);
    TestServer srv(engine, slow_config(), who);
    auto tls = secure ? server_tls(cert) : nullptr;
    const uint32_t first = open_adopted(*srv.server, tls), second = open_adopted(*srv.server, tls);

    Pair silent(*srv.server, first), half(*srv.server, first), other(*srv.server, second);
    half.send(secure ? std::string_view("\x16\x03\x01\x02\x00\x01\x00", 7) : std::string_view("PRI * HTTP/2.0\r\n"));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK_EQ(srv.server->core()->connection_count(first), size_t{0});  // not registered yet

    auto started = std::chrono::steady_clock::now();
    close_and_wait(*srv.server, first, 5.0);
    CHECK(std::chrono::steady_clock::now() - started < std::chrono::seconds(2));  // nothing of it waits for the grace
    CHECK(silent.closed(2000));
    CHECK(half.closed(2000));
    CHECK(!other.closed(300));  // the other listener's are not its business
    CHECK_EQ(srv.server->core()->listener_count(), size_t{1});

    // The server's stop ends those of the listeners that are left, too.
    srv.stop();
    CHECK(other.closed(2000));
  }

  // Handed over, but its I/O thread has not come to it when the listener
  // closes: the close waits for it, and it is closed instead of served.
  for (bool secure : {false, true}) {
    auto engine = Engine::create(2);
    TestServer srv(engine, slow_config(), who);
    const uint32_t id = open_adopted(*srv.server, secure ? server_tls(cert) : nullptr);
    Blocked busy(*engine, 1);
    // The threads take turns, and the TCP listener's accept takes one turn at some moment: of three, one
    // or two go to thread 1.
    Pair one(*srv.server, id), two(*srv.server, id), three(*srv.server, id);
    std::promise<void> done;
    auto finished = done.get_future();
    CHECK(srv.server->close_adopted(id, 5.0, [&done] { done.set_value(); }));
    CHECK(finished.wait_for(std::chrono::milliseconds(300)) == std::future_status::timeout);
    busy.go();
    CHECK(finished.wait_for(std::chrono::seconds(2)) == std::future_status::ready);
    CHECK(one.closed(2000));
    CHECK(two.closed(2000));
    CHECK(three.closed(2000));
    CHECK_EQ(srv.server->core()->connection_count(), size_t{0});
    srv.stop();
  }

  // The grace period is the limit for that one, too.
  auto engine = Engine::create(2);
  TestServer srv(engine, slow_config(), who);
  const uint32_t id = open_adopted(*srv.server);
  Blocked busy(*engine, 1);
  Pair one(*srv.server, id), two(*srv.server, id), three(*srv.server, id);
  auto started = std::chrono::steady_clock::now();
  close_and_wait(*srv.server, id, 0.3);
  auto took = std::chrono::steady_clock::now() - started;
  CHECK(took >= std::chrono::milliseconds(300) && took < std::chrono::seconds(3));
  busy.go();
  CHECK(one.closed(2000));
  CHECK(two.closed(2000));
  CHECK(three.closed(2000));
  srv.stop();
}

// The tag is the listener's identity for the application: every exchange has
// its own listener's, and nothing keeps it once they are gone.
void test_tag_and_nothing_kept() {
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, slow_config(), [held](std::shared_ptr<Exchange> ex) {
    if (ex->head.target == "/hold")
      held->take(std::move(ex));
    else
      who(std::move(ex));
  });
  auto& core = *srv.server->core();
  auto tag = std::make_shared<const int>(1);
  std::weak_ptr<const int> weak = tag;
  uint32_t id = open_adopted(*srv.server, nullptr, tag);
  Pair busy(*srv.server, id);
  busy.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(wait_for([&] { return held->size() == 1; }));
  {
    std::lock_guard lk(held->mu);
    CHECK(held->exchanges[0]->peer.listener_tag == tag);
    CHECK_EQ(held->exchanges[0]->peer.listener, id);
  }
  tag.reset();
  // The grace period ends first: the connection is still registered then, and
  // leaves later without bringing the listener back.
  close_and_wait(*srv.server, id, 0.1);
  CHECK_EQ(core.listener_count(), size_t{0});
  CHECK_EQ(core.connection_count(id), size_t{0});
  CHECK(busy.closed(2000));
  CHECK(!weak.expired());  // its exchange has it, though listener and connection are gone
  held->answer();
  CHECK(wait_for([&] { return weak.expired(); }));
  CHECK(wait_for([&] { return core.connection_count() == 0; }));

  uint32_t last = id;
  for (int i = 0; i < 20; ++i) {
    id = open_adopted(*srv.server);
    CHECK(id > last);
    last = id;
    CHECK_EQ(core.listener_count(), size_t{1});
    Pair used(*srv.server, id), silent(*srv.server, id);
    CHECK_EQ(used.get(), seen(id));
    close_and_wait(*srv.server, id, 5.0);
    CHECK_EQ(core.listener_count(), size_t{0});
    CHECK(used.closed(2000));
    CHECK(silent.closed(2000));
  }
  srv.stop();
}

// The server is dropped while it runs, and its engine with it. A socket that
// is handed over when no thread runs any more is the server's all the same,
// and closed with the task that is refused. (Connections that are open at
// that moment are another matter, and the same for every listener: stop()
// is what closes them.)
// The client of an adopted connection reached a relay, not this server's
// ports: the HTTP/3 listener is advertised on TCP only.
void test_http3_is_advertised_on_tcp_only() {
  auto engine = Engine::create(1);
  ServerConfig cfg;
  cfg.alt_svc = "h3=\":4433\"; ma=60";
  TestServer srv(engine, cfg, who);
  const uint32_t id = open_adopted(*srv.server);
  Pair a(*srv.server, id);
  for (int i = 0; i < 2; i++) {  // kept alive
    const std::string adopted = a.response();
    CHECK(adopted.rfind("HTTP/1.1 200", 0) == 0);
    CHECK(adopted.find("Alt-Svc") == std::string::npos);
    const std::string tcp = run_cmd("curl -si --max-time 5 http://127.0.0.1:" + std::to_string(srv.port) + "/");
    CHECK(tcp.find("Alt-Svc: h3=\":4433\"; ma=60\r\n") != std::string::npos);
  }
  srv.stop();
}

void test_dropped_while_sockets_are_handed_over() {
  TempCert cert;
  for (int variant = 0; variant < 4; ++variant) {
    auto engine = Engine::create(2);
    ServerConfig cfg = slow_config();
    cfg.limits.max_connections = 1;  // full() tells whether any is left, registered or not
    TestServer srv(engine, cfg, who);
    const uint32_t id =
        open_adopted(*srv.server, variant % 2 ? server_tls(cert) : nullptr, std::make_shared<const int>(1));
    if (variant < 2) {
      Pair served(*srv.server, id);
      if (variant == 0) CHECK_EQ(served.get(), seen(id));
    }
    CHECK(wait_for([&] { return srv.server->connection_count() == 0 && !srv.server->core()->connections->full(); }));
    engine->stop();  // nothing runs any more
    std::vector<std::unique_ptr<Pair>> pairs;
    // Taken and closed, and each said to have met a loop that no longer runs.
    for (int i = 0; i < 3; ++i)
      pairs.push_back(std::make_unique<Pair>(*srv.server, id, kPeer, Adopted::loop_stopped));
    for (auto& pair : pairs) CHECK(pair->closed(2000));
    srv.server.reset();
    srv.engine.reset();
    engine.reset();
  }
}


// ------------------------------------------------- one drain, and who joins it
// What waits for a close or a stop.
struct Waiter {
  std::promise<void> promise;
  std::future<void> future = promise.get_future();
  std::atomic<int> calls{0};
  std::function<void()> done() {
    return [this] {
      if (calls.fetch_add(1) == 0) promise.set_value();
    };
  }
  bool ready(int ms = 5000) { return future.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
};

// An owner of a listener without a connection, as a tunnel that waits for its first one.
struct Tunnel {
  std::atomic<int> drains{0}, forces{0};
  std::atomic<Forced> why{Forced::deadline};  // of the last `force`
  std::mutex mu;
  Clock::time_point deadline{};  // of the last `drain`
  std::shared_ptr<ListenerHold> hold;
  bool leave_on_drain = false;
  Owned owned = Owned::closed;  // what own() said
  // `gone` is destroyed with the owner's callbacks.
  explicit Tunnel(ServerCore& core, uint32_t id, bool leave = false, std::shared_ptr<void> gone = nullptr)
      : leave_on_drain(leave) {
    ListenerOwner owner;
    owner.drain = [this](Clock::time_point at) {
      std::shared_ptr<ListenerHold> gone;
      std::lock_guard lk(mu);
      deadline = at;
      ++drains;
      if (leave_on_drain) gone = std::move(hold);
    };
    owner.force = [this, gone = std::move(gone)](Forced reason) {
      why = reason;
      ++forces;
    };
    std::shared_ptr<ListenerHold> h;
    owned = core.own(id, std::move(owner), h);
    CHECK((owned == Owned::taken) == (h != nullptr));
    std::lock_guard lk(mu);
    hold = std::move(h);
  }
  Clock::time_point told() {
    std::lock_guard lk(mu);
    return deadline;
  }
  bool owns() {
    std::lock_guard lk(mu);
    return hold != nullptr;
  }
  void leave() {
    std::shared_ptr<ListenerHold> gone;
    std::lock_guard lk(mu);
    gone = std::move(hold);
  }
};

using Ms = std::chrono::milliseconds;

// A request that waits for its answer on a connection of the listener.
struct Waiting {
  Pair pair;
  Waiting(Server& server, uint32_t id, Held& held) : pair(server, id) {
    const size_t before = held.size();
    pair.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(wait_for([&] { return held.size() == before + 1; }));
  }
};

void test_a_close_is_joined() {
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });

  // The second close of a listener waits with the first, for the same thing.
  uint32_t id = open_adopted(*srv.server);
  {
    Waiting c(*srv.server, id, *held);
    Waiter first, second;
    CHECK(srv.server->close_adopted(id, 5.0, first.done()));
    CHECK(!srv.server->close_adopted(id, 30.0, second.done()));  // not open any more, and not done
    CHECK(!first.ready(200) && !second.ready(0));
    held->answer();
    CHECK(first.ready() && second.ready());
    CHECK(c.pair.closed());
    CHECK_EQ(first.calls.load(), 1);
    CHECK_EQ(second.calls.load(), 1);
    Waiter late;
    CHECK(!srv.server->close_adopted(id, 30.0, late.done()));
    CHECK(late.ready(0));  // on this thread: nothing is left of it
  }

  // Less patience in the second close ends it sooner; more does not make it longer.
  for (bool sooner : {true, false}) {
    id = open_adopted(*srv.server);
    Waiting c(*srv.server, id, *held);
    Waiter first, second;
    const auto started = Clock::now();
    CHECK(srv.server->close_adopted(id, sooner ? 30.0 : 0.3, first.done()));
    CHECK(!srv.server->close_adopted(id, sooner ? 0.3 : 30.0, second.done()));
    CHECK(first.ready() && second.ready());
    const auto took = Clock::now() - started;
    CHECK(took >= Ms(300) && took < std::chrono::seconds(5));
    CHECK(c.pair.closed());
    CHECK_EQ(srv.server->core()->listener_count(), size_t{0});
    held->answer();  // too late: goes nowhere
  }
  srv.stop();
}

void test_close_and_stop_overlap() {
  // The stop comes while a listener closes: it joins that drain, with its own deadline if that is sooner.
  {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server);
    Waiting c(*srv.server, id, *held);
    Waiter closed, stopped;
    const auto started = Clock::now();
    CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
    CHECK(!closed.ready(100));
    srv.server->stop(0.3, stopped.done());
    CHECK(closed.ready() && stopped.ready());
    const auto took = Clock::now() - started;
    CHECK(took >= Ms(400) && took < std::chrono::seconds(5));
    CHECK(c.pair.closed());
    CHECK_EQ(srv.server->core()->listener_count(), size_t{0});
    held->answer();
  }
  // The same with a close that has less patience than the stop: the stop does not make it longer.
  {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server);
    Waiting c(*srv.server, id, *held);
    Waiter closed, stopped;
    const auto started = Clock::now();
    CHECK(srv.server->close_adopted(id, 0.3, closed.done()));
    srv.server->stop(30.0, stopped.done());
    CHECK(closed.ready() && stopped.ready());  // it was the only connection
    CHECK(Clock::now() - started < std::chrono::seconds(5));
    held->answer();
  }
  // The close comes while the server stops: the listener is not open any more, and its drain is
  // joined all the same. Its deadline is for its own connections only.
  {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server), other = open_adopted(*srv.server);
    Waiting c(*srv.server, id, *held), d(*srv.server, other, *held);
    Waiter closed, stopped;
    srv.server->stop(30.0, stopped.done());
    CHECK(!stopped.ready(100));
    const auto started = Clock::now();
    CHECK(!srv.server->close_adopted(id, 0.3, closed.done()));
    CHECK(closed.ready());
    const auto took = Clock::now() - started;
    CHECK(took >= Ms(300) && took < std::chrono::seconds(5));
    CHECK(c.pair.closed());
    CHECK(!stopped.ready(200));  // the other listener's connection has the server's patience
    CHECK(!d.pair.closed(0));
    held->answer();
    CHECK(stopped.ready());
    // Both are complete: whoever comes now is told so at once.
    Waiter late, again;
    CHECK(!srv.server->close_adopted(other, 30.0, late.done()));
    CHECK(late.ready(0));
    srv.server->stop(30.0, again.done());
    CHECK(again.ready(0));
  }
  // Stopped twice: one drain, the sooner deadline.
  {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server);
    Waiting c(*srv.server, id, *held);
    const std::string tcp = "curl -s --max-time 10 -o /dev/null http://127.0.0.1:" + std::to_string(srv.port) + "/";
    std::thread client([&] { run_cmd(tcp); });  // and one of the TCP listener, which no listener's drain covers
    CHECK(wait_for([&] { return held->size() == 2; }));
    Waiter first, second;
    const auto started = Clock::now();
    srv.server->stop(30.0, first.done());
    CHECK(!first.ready(100));
    srv.server->stop(0.3, second.done());
    CHECK(first.ready() && second.ready());
    const auto took = Clock::now() - started;
    CHECK(took >= Ms(400) && took < std::chrono::seconds(5));
    CHECK_EQ(first.calls.load(), 1);
    CHECK_EQ(second.calls.load(), 1);
    CHECK_EQ(srv.server->connection_count(), size_t{0});
    CHECK(c.pair.closed());
    client.join();
    held->answer();
  }
}

void test_an_owner_without_a_connection() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();

  // Told once that the listener drains, and by when; then that the patience is over. The close is
  // done when it lets go, and not a moment before.
  {
    const uint32_t id = open_adopted(*srv.server);
    Tunnel tunnel(core, id);
    CHECK(tunnel.owns());
    Waiter closed, joined;
    const auto started = Clock::now();
    CHECK(srv.server->close_adopted(id, 0.3, closed.done()));
    CHECK_EQ(tunnel.drains.load(), 1);  // on this thread
    {
      std::lock_guard lk(tunnel.mu);
      CHECK(tunnel.deadline >= started + Ms(300) && tunnel.deadline <= Clock::now() + Ms(300));
    }
    CHECK_EQ(tunnel.forces.load(), 0);
    Pair late;
    CHECK(late.give(*srv.server, id) == Adopted::draining);
    Tunnel second(core, id);
    CHECK(!second.owns());  // nobody comes to a listener that drains
    CHECK(second.owned == Owned::closed);
    CHECK(wait_for([&] { return tunnel.forces.load() == 1; }));
    CHECK(Clock::now() - started >= Ms(300));
    CHECK(!srv.server->close_adopted(id, 0.0, joined.done()));
    CHECK(!closed.ready(300) && !joined.ready(0));  // no guess: it has not let go
    CHECK_EQ(core.listener_count(), size_t{1});
    tunnel.leave();
    CHECK(closed.ready(0) && joined.ready(0));  // on this thread
    CHECK_EQ(core.listener_count(), size_t{0});
    CHECK_EQ(tunnel.drains.load(), 1);
    CHECK_EQ(tunnel.forces.load(), 1);
    CHECK_EQ(second.drains.load() + second.forces.load(), 0);
  }
  // It lets go when it hears of the drain: done at once, and it is told nothing more. A second close
  // with less patience tells those that are left the new deadline; one with more tells nobody.
  {
    const uint32_t id = open_adopted(*srv.server);
    Tunnel quick(core, id, true), slow(core, id);
    Waiter closed, sooner;
    CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
    CHECK(!quick.owns());
    CHECK(!closed.ready(100));
    const auto first = slow.told();
    const auto started = Clock::now();
    CHECK(!srv.server->close_adopted(id, 0.2, sooner.done()));
    CHECK_EQ(slow.drains.load(), 2);  // on this thread
    CHECK(slow.told() < first && slow.told() >= started + Ms(200) && slow.told() <= Clock::now() + Ms(200));
    Waiter later;
    CHECK(!srv.server->close_adopted(id, 20.0, later.done()));
    CHECK_EQ(slow.drains.load(), 2);
    CHECK(wait_for([&] { return slow.forces.load() == 1; }));
    CHECK(slow.why.load() == Forced::deadline);
    CHECK(Clock::now() - started >= Ms(200));
    CHECK_EQ(slow.drains.load(), 2);
    slow.leave();
    CHECK(closed.ready(0) && sooner.ready(0) && later.ready(0));
    CHECK_EQ(quick.drains.load(), 1);
    CHECK_EQ(quick.forces.load(), 0);
  }
  // Gone before the close: nothing of it is called.
  {
    const uint32_t id = open_adopted(*srv.server);
    Tunnel tunnel(core, id);
    tunnel.leave();
    close_and_wait(*srv.server, id, 5.0);
    CHECK_EQ(tunnel.drains.load() + tunnel.forces.load(), 0);
    Tunnel late(core, id), never(core, 4242), none(core, 0);
    CHECK(!late.owns() && !never.owns() && !none.owns());
    CHECK(late.owned == Owned::closed && never.owned == Owned::closed && none.owned == Owned::closed);
  }
  // The server's stop is the drain of every listener: it waits for the owner of an open one as
  // well, and one whose listener drains already hears the server's deadline if that is sooner.
  {
    const uint32_t id = open_adopted(*srv.server), closing = open_adopted(*srv.server);
    Tunnel tunnel(core, id), patient(core, closing);
    Waiter closed, stopped;
    CHECK(srv.server->close_adopted(closing, 30.0, closed.done()));
    CHECK_EQ(patient.drains.load(), 1);
    const auto started = Clock::now();
    srv.server->stop(0.2, stopped.done());
    CHECK_EQ(tunnel.drains.load(), 1);
    CHECK_EQ(patient.drains.load(), 2);
    CHECK(patient.told() == tunnel.told() && patient.told() <= Clock::now() + Ms(200));
    Tunnel late(core, id);
    CHECK(late.owned == Owned::stopped);  // the server's answer comes before the listener's
    CHECK(wait_for([&] { return tunnel.forces.load() == 1 && patient.forces.load() == 1; }));
    CHECK(Clock::now() - started >= Ms(200));
    CHECK(tunnel.why.load() == Forced::deadline && patient.why.load() == Forced::deadline);
    CHECK(!stopped.ready(200) && !closed.ready(0));
    patient.leave();
    CHECK(closed.ready(0) && !stopped.ready(0));
    tunnel.leave();
    CHECK(stopped.ready(0));
    CHECK_EQ(core.listener_count(), size_t{0});
    Tunnel after(core, id);
    CHECK(after.owned == Owned::stopped);
    CHECK_EQ(late.drains.load() + late.forces.load() + after.drains.load() + after.forces.load(), 0);
  }
}

// An I/O thread that is stuck closes nothing. The deadline is the limit all the same for what it was
// handed and for its connections; an owner is waited for, because its code can still run.
void test_a_stuck_thread() {
  // Registered connections on both threads, requests unanswered; then one thread stops running.
  for (bool stop : {false, true}) {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server);
    std::vector<std::unique_ptr<Waiting>> conns;
    for (int i = 0; i < 4; ++i) conns.push_back(std::make_unique<Waiting>(*srv.server, id, *held));
    Blocked busy(*engine, 1);
    Waiter done;
    const auto started = Clock::now();
    if (stop)
      srv.server->stop(0.3, done.done());
    else
      CHECK(srv.server->close_adopted(id, 0.3, done.done()));
    CHECK(done.ready());
    const auto took = Clock::now() - started;
    CHECK(took >= Ms(300) && took < std::chrono::seconds(3));
    CHECK(srv.server->connection_count() > 0);  // the stuck thread's, which nobody could close
    busy.go();
    for (auto& c : conns) CHECK(c->pair.closed(2000));
    CHECK(wait_for([&] { return srv.server->connection_count() == 0; }));
    held->answer();  // too late: goes nowhere
    if (!stop) srv.stop();
  }
  // Handed to the stuck thread and never served, and an owner besides: the close waits for the owner
  // beyond the deadline, and for nothing else.
  auto engine = Engine::create(2);
  TestServer srv(engine, slow_config(), who);
  const uint32_t id = open_adopted(*srv.server);
  Blocked busy(*engine, 1);
  Pair one(*srv.server, id), two(*srv.server, id), three(*srv.server, id);
  Tunnel tunnel(*srv.server->core(), id);
  Waiter closed;
  CHECK(srv.server->close_adopted(id, 0.3, closed.done()));
  CHECK(wait_for([&] { return tunnel.forces.load() == 1; }));
  CHECK(!closed.ready(500));
  CHECK_EQ(srv.server->core()->listener_count(), size_t{1});
  tunnel.leave();
  CHECK(closed.ready(0));  // on this thread, with the other one still stuck
  CHECK_EQ(srv.server->core()->listener_count(), size_t{0});
  busy.go();
  CHECK(one.closed(2000));
  CHECK(two.closed(2000));
  CHECK(three.closed(2000));
  srv.stop();
}

// What an owner's callbacks or a listener's tag keep is the application's: it is destroyed without
// a lock of the server, so its destructor may ask the server anything.
struct Reenters {
  ServerCore& core;
  std::atomic<int>& gone;
  ~Reenters() {
    (void)core.listener_count();
    ++gone;
  }
};

void test_nothing_of_the_application_is_destroyed_under_the_lock() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  std::atomic<int> gone{0};
  auto probe = [&] { return std::shared_ptr<Reenters>(new Reenters{core, gone}); };
  {  // The owner lets go.
    const uint32_t id = open_adopted(*srv.server);
    Tunnel tunnel(core, id, false, probe());
    CHECK(tunnel.owns());
    tunnel.leave();
    CHECK_EQ(gone.load(), 1);
    // One that is refused.
    close_and_wait(*srv.server, id, 1.0);
    Tunnel late(core, id, false, probe());
    CHECK(!late.owns());
    CHECK_EQ(gone.load(), 2);
  }
  {  // The tag of a listener whose close is done.
    gone = 0;
    const uint32_t id = open_adopted(*srv.server, nullptr, probe());
    close_and_wait(*srv.server, id, 1.0);
    CHECK_EQ(gone.load(), 1);
  }
  {  // An owner that heard `force` and stays, and its listener, when the engine stops.
    gone = 0;
    const uint32_t id = open_adopted(*srv.server, nullptr, probe());
    Tunnel tunnel(core, id, false, probe());
    Waiter closed;
    CHECK(srv.server->close_adopted(id, 0.05, closed.done()));
    CHECK(wait_for([&] { return tunnel.forces.load() == 1; }));
    engine->stop();
    CHECK(closed.ready(0));
    CHECK_EQ(gone.load(), 2);
    tunnel.leave();
  }
}

// A listener that came while the server drains would have no part in that drain.
void test_no_listener_opens_once_the_server_drains() {
  auto engine = Engine::create(2);
  auto held = std::make_shared<Held>();
  TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server);
  Waiting conn(*srv.server, id, *held);
  Waiter stopped, joined;
  srv.server->stop(30.0, stopped.done());
  CHECK(!stopped.ready(50));
  uint32_t late = 0;
  CHECK(srv.server->open_adopted({}, late).kind == ErrorKind::closed);
  CHECK(!core.open_listener(4242, ListenerKind::adopted));
  CHECK(!core.open_listener(4243, ListenerKind::unix_socket));
  CHECK_EQ(core.listener_count(), size_t{1});
  Pair pair;
  CHECK(core.adopt(4242, pair.theirs, kPeer) == Adopted::stopped);
  srv.server->stop(0.0, joined.done());  // the forced end comes to every listener there is
  CHECK(stopped.ready() && joined.ready());
  CHECK(!core.open_listener(4244, ListenerKind::adopted));
  CHECK_EQ(core.listener_count(), size_t{0});
  held->answer();
}

// A second stop joins the drain of the first, and that waits for the listening sockets.
void test_a_joined_stop_waits_for_the_sockets() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  auto busy = std::make_unique<Blocked>(*engine, 0);  // the thread of the TCP listener
  Waiter first, second;
  srv.server->stop(0.0, first.done());
  srv.server->stop(0.0, second.done());
  CHECK(!first.ready(300) && !second.ready(0));
  busy->go();
  CHECK(first.ready() && second.ready());
}

// The deadline is kept by every thread: the one that is stuck may be any of them.
void test_the_deadline_with_the_first_thread_stuck() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  const uint32_t id = open_adopted(*srv.server);
  Tunnel tunnel(*srv.server->core(), id);
  Blocked busy(*engine, 0);
  Waiter closed;
  const auto started = Clock::now();
  CHECK(srv.server->close_adopted(id, 0.2, closed.done()));
  CHECK(wait_for([&] { return tunnel.forces.load() == 1; }, 3000));
  CHECK(Clock::now() - started >= Ms(200));
  CHECK(tunnel.why.load() == Forced::deadline);
  tunnel.leave();
  CHECK(closed.ready(0));
  busy.go();
  srv.stop();
}

// An engine stops its threads one after the other. While one of them runs, what it serves is in
// use: no drain is reported and no owner told before the last one has stopped.
void test_the_engine_stops_thread_by_thread() {
  auto engine = Engine::create(3);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server), open = open_adopted(*srv.server);
  Tunnel tunnel(core, id), idle(core, open);
  Waiter closed;
  CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
  auto busy = std::make_unique<Blocked>(*engine, 2);
  std::thread stopper([&] { engine->stop(); });
  CHECK(wait_for([&] { return engine->at(0).stopped() && engine->at(1).stopped(); }));
  CHECK(!closed.ready(200));
  CHECK_EQ(tunnel.forces.load() + idle.forces.load(), 0);
  // Every thread was told to stop, and the last one has yet to end: nobody new is taken, while
  // those that are there hear of it only when it has ended.
  Tunnel late(core, open);
  CHECK(late.owned == Owned::engine_stopped);
  CHECK_EQ(tunnel.forces.load() + idle.forces.load(), 0);
  busy->go();
  stopper.join();
  CHECK(closed.ready(0));
  for (Tunnel* t : {&tunnel, &idle}) {
    CHECK_EQ(t->forces.load(), 1);
    CHECK(t->why.load() == Forced::engine_stopped);
    t->leave();
  }
  CHECK_EQ(late.drains.load() + late.forces.load(), 0);
  // Stopped before anybody asked: the first one hears it from own().
  auto other = Engine::create(2);
  TestServer second(other, {}, who);
  const uint32_t unheard = open_adopted(*second.server);
  other->stop();
  Tunnel never(*second.server->core(), unheard);
  CHECK(never.owned == Owned::engine_stopped);
  CHECK_EQ(never.drains.load() + never.forces.load(), 0);
}

// Two stops and a listener that opens, all at the same moment: both stops report, and no listener
// is left that the drain did not know.
void test_stops_race_with_a_listener_that_opens() {
  for (int round = 0; round < 20; ++round) {
    auto engine = Engine::create(2);
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    const uint32_t id = open_adopted(*srv.server);
    Waiting conn(*srv.server, id, *held);
    std::promise<void> gate;
    const auto go = gate.get_future().share();
    Waiter first, second;
    std::vector<std::thread> actors;
    for (Waiter* w : {&first, &second})
      actors.emplace_back([&, w] {
        go.wait();
        srv.server->stop(0.02, w->done());
      });
    actors.emplace_back([&] {
      go.wait();
      for (int k = 0; k < 20; ++k) {
        uint32_t late = 0;
        (void)srv.server->open_adopted({}, late);
      }
    });
    gate.set_value();
    for (auto& a : actors) a.join();
    CHECK(first.ready() && second.ready());
    CHECK_EQ(srv.server->core()->listener_count(), size_t{0});
    held->answer();
  }
}

// Closes, stops, owners and connections in an order that a seed picks: every close and stop
// reports once the owners have let go, an owner hears `force` once at most, and one that was
// refused hears nothing.
void test_drains_in_any_order() {
  std::mt19937 rng(20261225);
  auto pick = [&](int n) { return static_cast<int>(rng() % static_cast<unsigned>(n)); };
  for (int round = 0; round < 30; ++round) {
    auto engine = Engine::create(1 + static_cast<unsigned>(pick(3)));
    auto held = std::make_shared<Held>();
    TestServer srv(engine, {}, [held](std::shared_ptr<Exchange> ex) { held->take(std::move(ex)); });
    Server& server = *srv.server;
    ServerCore& core = *server.core();
    const uint32_t ids[2] = {open_adopted(server), open_adopted(server)};
    std::vector<std::unique_ptr<Waiting>> conns;
    for (int i = pick(4); i > 0; --i) conns.push_back(std::make_unique<Waiting>(server, ids[pick(2)], *held));
    // Some let go when they hear of the drain, some at the forced end.
    std::vector<std::unique_ptr<Tunnel>> tunnels;
    std::mutex tunnels_mu;
    for (int i = pick(4); i > 0; --i) tunnels.push_back(std::make_unique<Tunnel>(core, ids[pick(2)], pick(2) == 0));
    const double grace[3] = {0.01 * pick(6), 0.01 * pick(6), 0.01 * pick(6)};
    const bool stop = pick(4) != 0, again = pick(2) == 0;
    const int late[3] = {pick(2), pick(2), pick(2)};
    Waiter closed, joined, other, stopped, rejoined;
    std::promise<void> gate;
    const auto go = gate.get_future().share();
    std::vector<std::thread> actors;
    actors.emplace_back([&] {
      go.wait();
      server.close_adopted(ids[0], grace[0], closed.done());
    });
    actors.emplace_back([&] {
      go.wait();
      server.close_adopted(ids[0], grace[1], joined.done());
      server.close_adopted(ids[1], grace[1], other.done());
    });
    if (stop)
      actors.emplace_back([&] {
        go.wait();
        server.stop(grace[2], stopped.done());
        if (again) server.stop(grace[2] / 2, rejoined.done());
      });
    actors.emplace_back([&] {
      go.wait();
      for (int k = 0; k < 3; ++k) {
        auto t = std::make_unique<Tunnel>(core, ids[late[k]], k != 1);
        std::lock_guard lk(tunnels_mu);
        tunnels.push_back(std::move(t));
      }
    });
    gate.set_value();
    for (auto& a : actors) a.join();
    // Both listeners are closed: whoever still owns one hears `force` when the patience is over.
    for (auto& t : tunnels) {
      CHECK(wait_for([&] { return !t->owns() || t->forces.load() == 1; }));
      t->leave();
    }
    CHECK(closed.ready() && joined.ready() && other.ready());
    if (stop) CHECK(stopped.ready());
    if (stop && again) CHECK(rejoined.ready());
    CHECK_EQ(core.listener_count(), size_t{0});
    for (auto& t : tunnels) {
      CHECK(t->forces.load() <= 1);
      if (t->owned != Owned::taken) CHECK_EQ(t->drains.load() + t->forces.load(), 0);
    }
    for (Waiter* w : {&closed, &joined, &other, &stopped, &rejoined}) CHECK(w->calls.load() <= 1);
    if (!stop) srv.stop();
    held->answer();
  }
}

// A halt is terminal: the threads are joined and nothing that was pending is run or reported. A
// close or stop that comes then is complete at once, as is one that it joins, and no owner is called.
void test_a_halted_engine_completes_what_is_asked_of_it() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server), open = open_adopted(*srv.server);
  Tunnel tunnel(core, id), idle(core, open);
  Waiter closed, joined, stopped;
  CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
  CHECK_EQ(tunnel.drains.load(), 1);
  engine->halt();
  CHECK(!closed.ready(100));  // nobody asked since
  CHECK(!srv.server->close_adopted(id, 30.0, joined.done()));
  CHECK(closed.ready(0) && joined.ready(0));
  Tunnel refused(core, open);
  CHECK(refused.owned == Owned::engine_stopped);
  srv.server->stop(30.0, stopped.done());
  CHECK(stopped.ready(0));
  CHECK_EQ(core.listener_count(), size_t{0});
  CHECK_EQ(tunnel.forces.load() + idle.forces.load() + idle.drains.load(), 0);
  Tunnel late(core, open);
  CHECK(late.owned == Owned::stopped);  // the server is stopped as well
  tunnel.leave();
  idle.leave();
}

// Engine::stop() tells each thread to stop and then waits for it. While the last one still runs, an
// owner may run on it: a close that comes then, or joins one that runs, is not complete before that
// thread has stopped, and every owner is told so then.
void test_a_drain_while_the_engine_stops_waits_for_its_last_thread() {
  for (const bool joins : {false, true}) {
    auto engine = Engine::create(2);
    TestServer srv(engine, {}, who);
    ServerCore& core = *srv.server->core();
    const uint32_t id = open_adopted(*srv.server), other = open_adopted(*srv.server);
    Tunnel tunnel(core, id), idle(core, other);
    Waiter first, closed;
    if (joins) CHECK(srv.server->close_adopted(id, 30.0, first.done()));
    std::promise<void> go;
    std::atomic<bool> held{false};
    engine->at(1).submit([&, wait = go.get_future().share()] {  // the last one that stop() waits for
      held = true;
      wait.wait();
    });
    CHECK(wait_for([&] { return held.load(); }));
    std::thread stopper([&] { engine->stop(); });
    CHECK(wait_for([&] { return engine->at(1).stopped(); }));
    CHECK_EQ(srv.server->close_adopted(id, 30.0, closed.done()), !joins);
    CHECK(!closed.ready(100));  // the thread runs, and no owner has heard of an end
    CHECK_EQ(first.calls.load(), 0);
    CHECK_EQ(tunnel.drains.load(), 1);
    CHECK_EQ(tunnel.forces.load() + idle.forces.load(), 0);
    go.set_value();
    stopper.join();
    CHECK(closed.ready(0));
    CHECK_EQ(first.calls.load(), joins ? 1 : 0);
    CHECK_EQ(tunnel.forces.load(), 1);
    CHECK_EQ(idle.forces.load(), 1);
    CHECK(tunnel.why.load() == Forced::engine_stopped && idle.why.load() == Forced::engine_stopped);
    Tunnel late(core, other);
    CHECK(late.owned == Owned::engine_stopped);
    tunnel.leave();
    idle.leave();
  }
}

// A halt is silent for good: a stop() of the engine that follows it drops what the threads kept,
// and still tells no owner anything. A close that was pending at the halt is complete with it.
void test_a_stop_after_a_halt_calls_no_owner() {
  for (const bool pending : {false, true}) {
    auto engine = Engine::create(2);
    TestServer srv(engine, {}, who);
    ServerCore& core = *srv.server->core();
    const uint32_t id = open_adopted(*srv.server), other = open_adopted(*srv.server);
    Tunnel tunnel(core, id), idle(core, other);
    Waiter before, after;
    if (pending) CHECK(srv.server->close_adopted(id, 30.0, before.done()));
    engine->halt();
    CHECK(engine->halted());
    engine->stop();
    CHECK_EQ(tunnel.forces.load() + idle.forces.load() + idle.drains.load(), 0);
    CHECK_EQ(tunnel.drains.load(), pending ? 1 : 0);
    CHECK_EQ(before.calls.load(), pending ? 1 : 0);
    srv.server->close_adopted(other, 30.0, after.done());
    CHECK(after.ready(0));
    CHECK_EQ(tunnel.forces.load() + idle.forces.load() + idle.drains.load(), 0);
    tunnel.leave();
    idle.leave();
  }
}

// The halt has begun and waits for a thread: a drain that begins then is complete at once, as one
// that begins after the halt. No thread ever says that it stopped after a halt, so a drain that
// waited for that would wait until a later stop() of the engine.
void test_a_drain_during_a_halt_is_complete_at_once() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t id = open_adopted(*srv.server), other = open_adopted(*srv.server);
  Tunnel tunnel(core, id), idle(core, other);
  Blocked busy(*engine, 1);
  std::thread halter([&] { engine->halt(); });
  CHECK(wait_for([&] { return engine->at(1).stopped(); }));
  CHECK(!engine->halted());
  Waiter closed, stopped;
  CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
  CHECK(closed.ready(0));
  srv.server->stop(30.0, stopped.done());
  CHECK(stopped.ready(0));
  Tunnel late(core, other);
  CHECK(late.owned != Owned::taken);
  busy.go();
  halter.join();
  engine->stop();
  CHECK_EQ(closed.calls.load() + stopped.calls.load(), 2);
  CHECK_EQ(tunnel.forces.load() + tunnel.drains.load() + idle.forces.load() + idle.drains.load(), 0);
  tunnel.leave();
  idle.leave();
}

// A fork() child has the objects and none of the threads; the owners' code belongs to the parent.
// Everything is complete at once there, and nobody is called.
void test_a_fork_child_calls_no_owner() {
  auto engine = Engine::create(2);
  TestServer srv(engine, {}, who);
  ServerCore& core = *srv.server->core();
  const uint32_t one = open_adopted(*srv.server), two = open_adopted(*srv.server);
  Tunnel a(core, one), b(core, two);
  std::fflush(nullptr);
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::alarm(30);  // a child that hangs must not hang the test
    int code = 0;
    Waiter closed;
    // Nothing of it is this process's to close: not found, and `done` at once.
    if (srv.server->close_adopted(one, 30.0, closed.done()) || closed.calls.load() != 1) code |= 1;
    std::shared_ptr<ListenerHold> hold;
    if (core.own(two, ListenerOwner{}, hold) != Owned::engine_stopped || hold) code |= 2;
    // No stop() here: it hands the listening socket to its thread, whose queue lock a thread of
    // the parent may have held at the fork (what ~Server avoids in a child).
    srv.server.reset();
    if (a.drains.load() + a.forces.load() + b.drains.load() + b.forces.load() != 0) code |= 8;
    std::_Exit(code);
  }
  int status = 0;
  CHECK(::waitpid(pid, &status, 0) == pid);
  CHECK(WIFEXITED(status));
  CHECK_EQ(WEXITSTATUS(status), 0);
  CHECK_EQ(a.drains.load() + a.forces.load() + b.drains.load() + b.forces.load(), 0);
  a.leave();
  b.leave();
  srv.stop();
}

// Whoever opens connections has the core and the listener's id, not the Server, which another
// thread may stop or destroy meanwhile: each connection is served or refused, with the cause.
void test_admission_without_the_server() {
  for (int round = 0; round < 20; ++round) {
    auto engine = Engine::create(2);
    auto srv = std::make_unique<TestServer>(engine, ServerConfig{}, who);
    const std::shared_ptr<ServerCore> core = srv->server->core();
    const uint32_t id = open_adopted(*srv->server);
    {
      Pair pair;
      CHECK(core->adopt(id, pair.theirs, kPeer) == Adopted::taken);
      pair.theirs = -1;
      CHECK_EQ(pair.get(), std::to_string(id) + " 203.0.113.7 0");
    }
    std::atomic<bool> go{false}, over{false};
    std::atomic<int> taken{0}, refused{0}, wrong{0};
    std::vector<std::thread> feeders;
    for (int t = 0; t < 2; ++t)
      feeders.emplace_back([&] {
        while (!go.load()) std::this_thread::yield();
        while (!over.load()) {
          Pair pair;
          const Adopted result = core->adopt(id, pair.theirs, kPeer);
          if (took_descriptor(result)) pair.theirs = -1;
          if (result == Adopted::taken)
            ++taken;
          else if (result == Adopted::stopped)
            ++refused;
          else
            ++wrong;
        }
      });
    go = true;
    CHECK(wait_for([&] { return taken.load() >= 4; }));
    if (round % 2) srv->stop(0.0);
    srv->server.reset();
    CHECK(wait_for([&] { return refused.load() >= 4; }));
    over = true;
    for (auto& f : feeders) f.join();
    CHECK_EQ(wrong.load(), 0);
    CHECK(core->adopt(id, -1, kPeer) == Adopted::stopped);
    // Their peers are gone: so is every connection that was taken, and with the last one all
    // that kept the core.
    CHECK(wait_for([&] { return core.use_count() == 1; }));
    engine->stop();
  }
}

void test_owners_when_the_server_or_the_engine_goes() {
  // The server is destroyed without a stop: nobody drains, and the owner must not wait for it.
  {
    auto engine = Engine::create(2);
    TestServer srv(engine, {}, who);
    const uint32_t id = open_adopted(*srv.server);
    const auto core = srv.server->core();
    Tunnel tunnel(*core, id);
    srv.server.reset();
    CHECK_EQ(tunnel.forces.load(), 1);  // on this thread
    CHECK(tunnel.why.load() == Forced::server_destroyed);
    CHECK_EQ(tunnel.drains.load(), 0);
    // Whoever still has the core is answered as by a stopped server, and never called.
    Tunnel late(*core, id);
    CHECK(late.owned == Owned::stopped);
    Pair pair;
    CHECK(core->adopt(id, pair.theirs, kPeer) == Adopted::stopped);
    CHECK(is_open(pair.theirs));
    std::shared_ptr<MemoryTransport> t;
    CHECK(core->adopt_memory(id, kPeer, nullptr, nullptr, t) == Adopted::stopped);
    CHECK(!core->open_listener(4242, ListenerKind::adopted));
    tunnel.leave();
    CHECK_EQ(late.drains.load() + late.forces.load(), 0);
  }
  // The engine stops in the middle of a drain: nothing makes progress any more, so the drain is
  // complete, on the thread that stopped it, and the owner hears that it is over.
  {
    auto engine = Engine::create(2);
    TestServer srv(engine, {}, who);
    const uint32_t id = open_adopted(*srv.server), idle = open_adopted(*srv.server);
    Tunnel tunnel(*srv.server->core(), id), other(*srv.server->core(), idle);
    Waiter closed, stopped;
    CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
    srv.server->stop(30.0, stopped.done());
    CHECK(!closed.ready(100) && !stopped.ready(0));
    engine->stop();
    CHECK(closed.ready(0) && stopped.ready(0));
    CHECK_EQ(tunnel.drains.load(), 1);
    CHECK_EQ(tunnel.forces.load(), 1);
    CHECK_EQ(other.drains.load(), 1);
    CHECK_EQ(other.forces.load(), 1);
    CHECK(tunnel.why.load() == Forced::engine_stopped && other.why.load() == Forced::engine_stopped);
    // And whatever is asked of it afterwards is answered at once.
    Waiter late, again;
    CHECK(!srv.server->close_adopted(id, 30.0, late.done()));
    srv.server->stop(30.0, again.done());
    CHECK(late.ready(0) && again.ready(0));
    Tunnel nobody(*srv.server->core(), idle);
    CHECK(!nobody.owns());
    CHECK(nobody.owned == Owned::stopped);  // the server stops as well, and its answer comes first
    tunnel.leave();
    other.leave();
  }
  // It stops while nothing drains: the owner hears it, and a close that comes later is done at once.
  {
    auto engine = Engine::create(2);
    TestServer srv(engine, {}, who);
    const uint32_t id = open_adopted(*srv.server);
    Tunnel tunnel(*srv.server->core(), id);
    engine->stop();
    CHECK_EQ(tunnel.forces.load(), 1);
    CHECK(tunnel.why.load() == Forced::engine_stopped);
    CHECK_EQ(tunnel.drains.load(), 0);
    Tunnel late(*srv.server->core(), id);
    CHECK(late.owned == Owned::engine_stopped);
    Waiter closed;
    CHECK(srv.server->close_adopted(id, 30.0, closed.done()));
    CHECK(closed.ready(0));
    CHECK_EQ(tunnel.drains.load(), 0);  // it knows that it is over
    CHECK_EQ(tunnel.forces.load(), 1);
    tunnel.leave();
  }
}

}  // namespace

int main() {
  ::signal(SIGPIPE, SIG_IGN);  // a test writes to sockets whose peer may be gone
  std::fprintf(stderr, "[adopted on a running server]\n");
  test_adopted_on_a_running_server();
  std::fprintf(stderr, "[adopted before start, and other socket families]\n");
  test_adopted_before_start_and_other_families();
  std::fprintf(stderr, "[ownership of the descriptor]\n");
  test_ownership_of_the_descriptor();
  std::fprintf(stderr, "[refusals tell their cause]\n");
  test_refusals_tell_their_cause();
  std::fprintf(stderr, "[adopt races with close and stop]\n");
  test_adopt_races_with_close_and_stop();
  std::fprintf(stderr, "[tls is ended on adopted sockets]\n");
  test_tls_is_ended_on_adopted_sockets();
  std::fprintf(stderr, "[set_tls covers adopted listeners]\n");
  test_set_tls_covers_adopted_listeners();
  std::fprintf(stderr, "[grace and force close]\n");
  test_grace_and_force_close();
  std::fprintf(stderr, "[close ends the connections without a request]\n");
  test_close_ends_the_connections_without_a_request();
  std::fprintf(stderr, "[tag, and nothing kept of a closed listener]\n");
  test_tag_and_nothing_kept();
  std::fprintf(stderr, "[http3 is advertised on tcp only]\n");
  test_http3_is_advertised_on_tcp_only();
  std::fprintf(stderr, "[a close is joined]\n");
  test_a_close_is_joined();
  std::fprintf(stderr, "[close and stop overlap]\n");
  test_close_and_stop_overlap();
  std::fprintf(stderr, "[an owner without a connection]\n");
  test_an_owner_without_a_connection();
  std::fprintf(stderr, "[a stuck thread]\n");
  test_a_stuck_thread();
  std::fprintf(stderr, "[owners when the server or the engine goes]\n");
  test_owners_when_the_server_or_the_engine_goes();
  std::fprintf(stderr, "[nothing of the application is destroyed under the lock]\n");
  test_nothing_of_the_application_is_destroyed_under_the_lock();
  std::fprintf(stderr, "[no listener opens once the server drains]\n");
  test_no_listener_opens_once_the_server_drains();
  std::fprintf(stderr, "[a joined stop waits for the sockets]\n");
  test_a_joined_stop_waits_for_the_sockets();
  std::fprintf(stderr, "[the deadline with the first thread stuck]\n");
  test_the_deadline_with_the_first_thread_stuck();
  std::fprintf(stderr, "[the engine stops thread by thread]\n");
  test_the_engine_stops_thread_by_thread();
  std::fprintf(stderr, "[stops race with a listener that opens]\n");
  test_stops_race_with_a_listener_that_opens();
  std::fprintf(stderr, "[drains in any order]\n");
  test_drains_in_any_order();
  std::fprintf(stderr, "[a halted engine completes what is asked of it]\n");
  test_a_halted_engine_completes_what_is_asked_of_it();
  std::fprintf(stderr, "[a drain while the engine stops waits for its last thread]\n");
  test_a_drain_while_the_engine_stops_waits_for_its_last_thread();
  std::fprintf(stderr, "[a stop after a halt calls no owner]\n");
  test_a_stop_after_a_halt_calls_no_owner();
  std::fprintf(stderr, "[a fork child calls no owner]\n");
  test_a_drain_during_a_halt_is_complete_at_once();
  test_a_fork_child_calls_no_owner();
  std::fprintf(stderr, "[admission without the server]\n");
  test_admission_without_the_server();
  std::fprintf(stderr, "[dropped while sockets are handed over]\n");
  test_dropped_while_sockets_are_handed_over();
  return finish_tests("test_adopted_listener");
}
