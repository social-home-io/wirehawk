// Connections without a socket (Server::adopt_memory, MemoryTransport), served
// on an engine thread and on a manual loop that the test's own thread serves:
// plain and TLS, output and input flow control, the peer going away, the
// listener, the loop and the engine ending, the timers of a manual loop, and
// nothing left behind.
#include <sys/mman.h>

#include <atomic>
#include <climits>
#include <mutex>
#include <thread>
#include <vector>

#include "net/deadline.hpp"
#include "test_alloc_fail.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

const tcp::endpoint kPeer(asio::ip::make_address("203.0.113.7"), 0);
const std::string kBig = [] {
  std::string s(4 * 1024 * 1024, '\0');
  for (size_t i = 0; i < s.size(); ++i) s[i] = static_cast<char>((i * 31 + i / 251) & 0xff);
  return s;
}();

// What the application's end saw. Shared with the transport's Peer, which the transport owns.
struct Seen {
  std::mutex mu;
  std::string out;
  int closed = 0, resets = 0, abandoned = 0;
  int not_wanted = 0, wanted_again = 0;
  int after_end = 0;  // calls after closed(), or after lost()
  bool ended = false;
  size_t pause_at = 0;  // pause_output(true) from inside output() once this much arrived
  bool paused = false;
  size_t max_piece = 0;          // the largest output() call
  std::function<void()> inside;  // runs inside every output(); set before the first
  MemoryTransport* t = nullptr;
  std::string take() {
    std::lock_guard lk(mu);
    return std::exchange(out, {});
  }
  size_t size() {
    std::lock_guard lk(mu);
    return out.size();
  }
};

struct TestPeer final : MemoryTransport::Peer {
  explicit TestPeer(std::shared_ptr<Seen> s) : seen(std::move(s)) {}
  std::shared_ptr<Seen> seen;
  void output(std::string_view data) override {
    MemoryTransport* pause = nullptr;
    {
      std::lock_guard lk(seen->mu);
      if (seen->ended) ++seen->after_end;
      seen->out.append(data);
      seen->max_piece = std::max(seen->max_piece, data.size());
      if (seen->pause_at && seen->out.size() >= seen->pause_at && !seen->paused) {
        seen->paused = true;
        pause = seen->t;
      }
    }
    if (pause) pause->pause_output(true);  // on the transport's thread, as the contract allows
    if (seen->inside) seen->inside();
  }
  void input_wanted(bool wanted) override {
    std::lock_guard lk(seen->mu);
    if (seen->ended) ++seen->after_end;
    ++(wanted ? seen->wanted_again : seen->not_wanted);
  }
  void closed(bool reset) override {
    std::lock_guard lk(seen->mu);
    if (seen->ended) ++seen->after_end;
    seen->ended = true;
    ++seen->closed;
    if (reset) ++seen->resets;
  }
  void abandoned() override {
    std::lock_guard lk(seen->mu);
    if (seen->ended) ++seen->after_end;
    seen->ended = true;
    ++seen->abandoned;
  }
};

// One server and the thread that serves its memory connections: an engine
// thread, or a manual loop that this (the test's) thread serves.
struct Rig {
  std::shared_ptr<Engine> engine = Engine::create(2);
  std::unique_ptr<TestServer> srv;
  IoThread* loop = nullptr;  // manual
  std::atomic<int> wakes{0};
  uint32_t id = 0;
  Rig(bool manual, RequestHandler h, std::shared_ptr<TlsContext> tls = nullptr, ServerConfig cfg = {}) {
    srv = std::make_unique<TestServer>(engine, std::move(cfg), std::move(h));
    if (manual) {
      loop = &engine->add_manual([this] { ++wakes; });
    }
    AdoptedListenSpec spec;
    spec.tls = std::move(tls);
    CHECK(!srv->server->open_adopted(spec, id));
  }
  void pump() {
    if (!loop || !loop->enter()) return;
    loop->pump();
    loop->leave();
  }
  template <class Pred>
  bool wait(Pred pred, int timeout_ms = 10000) {
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
      pump();
      if (pred()) return true;
      if (std::chrono::steady_clock::now() >= deadline) return false;
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }
  bool idle() {
    return wait([&] { return srv->server->connection_count() == 0; });
  }
};

struct Conn {
  Rig& rig;
  std::shared_ptr<Seen> seen = std::make_shared<Seen>();
  std::shared_ptr<MemoryTransport> t;
  Adopted result;
  SSL* ssl = nullptr;
  std::shared_ptr<TlsContext> ctx;
  BIO* in = nullptr;
  BIO* out = nullptr;
  std::string plain;  // decrypted, or the output itself

  explicit Conn(Rig& r, const tcp::endpoint& peer = kPeer) : rig(r) {
    result = rig.srv->server->adopt_memory(rig.id, peer, std::make_unique<TestPeer>(seen), rig.loop, t);
    if (t) {
      std::lock_guard lk(seen->mu);
      seen->t = t.get();
    }
    rig.pump();
  }
  ~Conn() {
    if (ssl) SSL_free(ssl);
  }
  Conn(const Conn&) = delete;
  Conn& operator=(const Conn&) = delete;

  // Run `f` on the transport's thread, and wait for it.
  template <class F>
  void on_io(F f) {
    if (rig.loop) {
      if (!rig.loop->enter()) return;  // stopped
      f();
      rig.loop->pump();
      rig.loop->leave();
      return;
    }
    std::promise<void> done;
    t->io().submit([&] {
      f();
      done.set_value();
    });
    done.get_future().wait();
  }
  void feed(std::string data) {
    on_io([&] { t->feed(data); });
  }
  void lose() {
    on_io([&] { t->lost(); });
  }
  bool start_tls(std::vector<std::string> alpn = {"http/1.1"}) {
    make_ssl(std::move(alpn));
    return rig.wait([&] {
      const int r = SSL_do_handshake(ssl);
      flush();
      if (r == 1) return true;
      absorb();
      return false;
    });
  }
  void make_ssl(std::vector<std::string> alpn = {"http/1.1"}) {
    TlsOptions o;
    o.verify = false;
    o.check_hostname = false;
    o.use_system_store = false;
    o.alpn = std::move(alpn);
    Error err;
    ctx = TlsContext::create(o, err);
    CHECK(!err);
    ssl = SSL_new(ctx->native());
    in = BIO_new(BIO_s_mem());
    out = BIO_new(BIO_s_mem());
    BIO_set_mem_eof_return(in, -1);
    SSL_set_bio(ssl, in, out);
    SSL_set_connect_state(ssl);
  }
  void flush() {
    char* p = nullptr;
    const long n = BIO_get_mem_data(out, &p);
    if (n > 0) {
      std::string data(p, static_cast<size_t>(n));
      (void)BIO_reset(out);
      feed(std::move(data));
    }
  }
  // Moves what the server wrote to `plain`.
  void absorb() {
    std::string got = seen->take();
    if (!ssl) {
      plain += got;
      return;
    }
    if (!got.empty()) BIO_write(in, got.data(), static_cast<int>(got.size()));
    if (!SSL_is_init_finished(ssl)) return;
    char buf[16384];
    for (;;) {
      const int n = SSL_read(ssl, buf, sizeof(buf));
      if (n <= 0) break;
      plain.append(buf, static_cast<size_t>(n));
    }
    flush();
  }
  // To the client's TLS engine only: its records stay in `out`.
  void send_to_engine(std::string_view data) {
    while (!data.empty()) {
      const int n = SSL_write(ssl, data.data(), static_cast<int>(std::min<size_t>(data.size(), 16384)));
      CHECK(n > 0);
      if (n <= 0) return;
      data.remove_prefix(static_cast<size_t>(n));
    }
  }
  void send(std::string_view data) {
    if (!ssl) return feed(std::string(data));
    while (!data.empty()) {
      const int n = SSL_write(ssl, data.data(), static_cast<int>(std::min<size_t>(data.size(), 16384)));
      CHECK(n > 0);
      if (n <= 0) return;
      data.remove_prefix(static_cast<size_t>(n));
      flush();
    }
  }
  // The body of the next response, or what went wrong.
  std::string body(int timeout_ms = 10000) {
    std::string result = "<timeout>";
    rig.wait(
        [&] {
          absorb();
          auto head = plain.find("\r\n\r\n");
          if (head == std::string::npos) return false;
          auto cl = plain.find("Content-Length: ");
          const size_t n = cl == std::string::npos || cl > head ? 0 : std::stoul(plain.substr(cl + 16));
          if (plain.size() < head + 4 + n) return false;
          result = plain.substr(head + 4, n);
          plain.erase(0, head + 4 + n);
          return true;
        },
        timeout_ms);
    return result;
  }
  std::string get(const char* target = "/") {
    send(std::string("GET ") + target + " HTTP/1.1\r\nHost: x\r\n\r\n");
    return body();
  }
  bool closed() {
    return rig.wait([&] {
      std::lock_guard lk(seen->mu);
      return seen->closed == 1;
    });
  }
};

void who(std::shared_ptr<Exchange> ex) {
  if (ex->head.target == "/big") return ex->respond(200, {}, Payload::from_string(std::string(kBig)), nullptr);
  ex->respond(200, {},
              Payload::from_string(std::to_string(ex->peer.listener) + " " + ex->peer.address + " " +
                                   std::to_string(ex->peer.port) + (ex->peer.tls ? " " + ex->peer.tls->alpn : "") +
                                   (ex->peer.local_address.empty() ? "" : " local=" + ex->peer.local_address)),
              nullptr);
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
  void drop() {
    std::lock_guard lk(mu);
    for (auto& ex : exchanges) ex->abort();
    exchanges.clear();
  }
};

void test_plain_and_tls(bool manual) {
  TempCert cert;
  {
    Rig rig(manual, who);
    Conn c(rig);
    CHECK(c.result == Adopted::taken);
    CHECK(c.t != nullptr);
    const std::string expect = std::to_string(rig.id) + " 203.0.113.7 0";
    CHECK_EQ(c.get(), expect);
    CHECK_EQ(c.get(), expect);  // keep-alive
    // In small pieces, and two requests at once.
    for (char ch : std::string("GET / HTTP/1.1\r\nHost: x\r\n\r\n")) c.feed(std::string(1, ch));
    CHECK_EQ(c.body(), expect);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK_EQ(c.body(), expect);
    CHECK_EQ(c.body(), expect);
    CHECK_EQ(rig.srv->server->connection_count(), size_t{1});
    c.lose();
    CHECK(rig.idle());
    CHECK_EQ(c.seen->closed, 0);  // nothing is said to a peer that is gone
    CHECK_EQ(c.seen->after_end, 0);
    rig.srv->stop(0);
  }
  {
    Rig rig(manual, who, server_tls(cert));
    Conn c(rig);
    CHECK(c.start_tls());
    CHECK_EQ(c.get(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
    CHECK(c.get("/big") == kBig);
    // The server closes: close_notify reaches the peer before closed().
    Conn d(rig);
    CHECK(d.start_tls());
    d.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    CHECK_EQ(d.body(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
    CHECK(d.closed());
    d.absorb();
    CHECK((SSL_get_shutdown(d.ssl) & SSL_RECEIVED_SHUTDOWN) != 0);
    // A handshake that is no TLS ends the connection.
    Conn bad(rig);
    bad.feed("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(bad.closed());
    c.lose();
    d.lose();
    bad.lose();
    CHECK(rig.idle());
    rig.srv->stop(0);
  }
}

void test_output_stops_while_paused(bool manual, bool tls) {
  TempCert cert;
  Rig rig(manual, who, tls ? server_tls(cert) : nullptr);
  Conn c(rig);
  if (tls) CHECK(c.start_tls());
  std::string got;
  int stalls = 0;
  {
    std::lock_guard lk(c.seen->mu);
    c.seen->pause_at = 1;
  }
  c.send("GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
  const bool done = rig.wait([&] {
    bool paused;
    size_t before;
    {
      std::lock_guard lk(c.seen->mu);
      paused = c.seen->paused;
      before = c.seen->out.size();
    }
    if (paused) {
      // Nothing more comes while it is paused: the write waits where it stopped.
      for (int i = 0; i < 3; ++i) {
        rig.pump();
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
      }
      CHECK_EQ(c.seen->size(), before);
      CHECK(before <= MemoryTransport::kOutputChunk + 32 * 1024);  // one part, about
      ++stalls;
      c.absorb();
      {
        std::lock_guard lk(c.seen->mu);
        c.seen->paused = false;
        c.seen->pause_at = 200 * 1024;
      }
      c.on_io([&] { c.t->pause_output(false); });
    }
    c.absorb();
    return c.plain.size() >= kBig.size() + 20;
  });
  CHECK(done);
  auto head = c.plain.find("\r\n\r\n");
  CHECK(head != std::string::npos);
  CHECK(c.plain.substr(head + 4) == kBig);
  CHECK(stalls >= 10);
  // Paused for good in the middle of a response, then the listener closes: the write ends, nothing hangs.
  {
    std::lock_guard lk(c.seen->mu);
    c.seen->paused = false;
    c.seen->pause_at = 1;
  }
  c.on_io([&] { c.t->pause_output(false); });  // it may have paused at the very end
  c.plain.clear();
  c.send("GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(rig.wait([&] {
    std::lock_guard lk(c.seen->mu);
    return c.seen->paused;
  }));
  std::promise<void> p;
  CHECK(rig.srv->server->close_adopted(rig.id, 0, [&p] { p.set_value(); }));
  auto closed = p.get_future();
  CHECK(rig.wait([&] { return closed.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
  CHECK(c.closed());
  CHECK(rig.idle());
  CHECK_EQ(c.seen->after_end, 0);
  CHECK(c.seen->max_piece <= MemoryTransport::kOutputChunk);
  Conn late(rig);
  CHECK(late.result == Adopted::no_listener);
  CHECK(late.t == nullptr);
  rig.srv->stop(0);
}

// A certificate so large that the server's handshake flight is more than one output() call may carry.
struct BigCert : TempCert {
  BigCert() {
    std::string names;
    for (int i = 0; i < 1300; ++i)
      names += (i ? ",DNS:" : "DNS:") + std::string(50, static_cast<char>('a' + i % 26)) + std::to_string(i) + ".test";
    const std::string conf = (dir / "san.cnf").string();
    if (FILE* f = std::fopen(conf.c_str(), "w")) {
      std::fprintf(f,
                   "[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n[dn]\nCN=localhost\n[ext]\n"
                   "subjectAltName=%s\n",
                   names.c_str());
      std::fclose(f);
    }
    const std::string cmd =
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 "
        "-config " +
        conf + " -keyout " + key + " -out " + cert + " >/dev/null 2>&1";
    if (std::system(cmd.c_str()) != 0) std::fprintf(stderr, "openssl failed\n");
  }
};

// TLS has output of its own: the handshake, the answer to a KeyUpdate, an
// alert, close_notify. None of it leaves while the peer takes no output, and
// no output() call carries more than kOutputChunk, whatever it is made of.
void test_tls_output_waits_while_paused(bool manual) {
  const auto quiet = [](Rig& rig, Conn& c) {
    const size_t before = c.seen->size();
    for (int i = 0; i < 5; ++i) {
      rig.pump();
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return c.seen->size() == before;
  };
  const auto pause = [](Conn& c, bool paused) { c.on_io([&] { c.t->pause_output(paused); }); };
  const auto handshake = [](Rig& rig, Conn& c) {
    return rig.wait([&] {
      const int r = SSL_do_handshake(c.ssl);
      c.flush();
      if (r == 1) return true;
      c.absorb();
      return false;
    });
  };
  {
    // Paused before the first byte: the server's flight waits, and goes out when the peer takes output again.
    BigCert cert;
    Rig rig(manual, who, server_tls(cert));
    Conn c(rig);
    pause(c, true);
    c.make_ssl();
    SSL_set_max_cert_list(c.ssl, 1024 * 1024);
    CHECK(SSL_do_handshake(c.ssl) != 1);
    c.flush();  // ClientHello
    CHECK(quiet(rig, c));
    CHECK_EQ(c.seen->size(), size_t{0});
    pause(c, false);
    CHECK(handshake(rig, c));
    CHECK_EQ(c.get(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
    {
      std::lock_guard lk(c.seen->mu);
      CHECK(c.seen->max_piece <= MemoryTransport::kOutputChunk);
      CHECK(c.seen->max_piece > 16 * 1024);  // the flight was that large: several records in a call
    }
    // The answer to a KeyUpdate, and the response behind it.
    pause(c, true);
    CHECK(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED) == 1);
    c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(quiet(rig, c));
    CHECK_EQ(c.seen->size(), size_t{0});
    pause(c, false);
    CHECK_EQ(c.body(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
    // close_notify: the server closes after this response, and says so when the peer takes output.
    pause(c, true);
    c.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    CHECK(quiet(rig, c));
    CHECK_EQ(c.seen->size(), size_t{0});
    CHECK_EQ(c.seen->closed, 0);
    pause(c, false);
    CHECK_EQ(c.body(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
    CHECK(c.closed());
    c.absorb();
    CHECK((SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN) != 0);
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
    rig.srv->stop(0);
  }
  {
    // Paused in the handshake, then the listener closes: what waited is handed over in parts, then closed().
    BigCert cert;
    Rig rig(manual, who, server_tls(cert));
    Conn c(rig);
    pause(c, true);
    c.make_ssl();
    CHECK(SSL_do_handshake(c.ssl) != 1);
    c.flush();
    CHECK(quiet(rig, c));
    std::promise<void> p;
    CHECK(rig.srv->server->close_adopted(rig.id, 0, [&p] { p.set_value(); }));
    auto closed = p.get_future();
    CHECK(rig.wait([&] { return closed.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
    CHECK(c.closed());
    {
      std::lock_guard lk(c.seen->mu);
      CHECK(c.seen->out.size() > MemoryTransport::kOutputChunk);
      CHECK(c.seen->max_piece <= MemoryTransport::kOutputChunk);
    }
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
    rig.srv->stop(0);
  }
  {
    // A peer that asks for a new key with every byte it sends, and takes no
    // output: nothing leaves, and what waits does not grow with what it sends.
    TempCert cert;
    Held held;
    Rig rig(manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, server_tls(cert));
    Conn c(rig);
    CHECK(c.start_tls());
    c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n");
    CHECK(rig.wait([&] { return held.size() == 1; }));
    c.absorb();
    pause(c, true);
    for (int i = 0; i < 4000; ++i) {
      CHECK(SSL_key_update(c.ssl, SSL_KEY_UPDATE_REQUESTED) == 1);
      c.send("x");
    }
    CHECK(quiet(rig, c));
    CHECK_EQ(c.seen->size(), size_t{0});
    size_t handed = 0;
    c.on_io([&] {
      c.t->pause_output(false);
      handed = c.seen->size();
    });
    CHECK(handed <= 1024);
    CHECK_EQ(c.seen->closed, 0);  // 4000 answers were not owed: the connection is as it was
    held.drop();
    c.lose();
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
    rig.srv->stop(0);
  }
}

// One feed() of more than a TLS engine takes at once is not cut short without a word.
void test_tls_feed_beyond_int_max(bool manual) {
  TempCert cert;
  Rig rig(manual, who, server_tls(cert));
  Conn c(rig);
  CHECK(c.start_tls());
  CHECK_EQ(c.get(), std::to_string(rig.id) + " 203.0.113.7 0 http/1.1");
  c.absorb();
  (void)c.seen->take();
  // Pages that are never read cost no memory.
  const size_t size = size_t{INT_MAX} + 4097;
  void* big = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  CHECK(big != MAP_FAILED);
  if (big == MAP_FAILED) return;
  c.on_io([&] { c.t->feed(std::string_view(static_cast<const char*>(big), size)); });
  ::munmap(big, size);
  // Nothing of it was taken: the connection ends, and not with the alert that the first 2 GiB of it would earn.
  CHECK(c.closed());
  CHECK_EQ(c.seen->size(), size_t{0});
  CHECK(rig.idle());
  CHECK_EQ(c.seen->after_end, 0);
  rig.srv->stop(0);
}

void test_input_is_bounded(bool manual, bool tls) {
  TempCert cert;
  Held held;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Rig rig(
      manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, tls ? server_tls(cert) : nullptr, cfg);
  Conn c(rig);
  if (tls) CHECK(c.start_tls());
  c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(64 * kBig.size()) + "\r\n\r\n");
  CHECK(rig.wait([&] { return held.size() == 1; }));
  // Nobody reads the body: the connection takes what it has room for and no more, and the
  // transport says "enough" long before all of it was fed. Fed as an application feeds, while the
  // transport wants it. The connection reads some tasks behind the feed, so "enough" may be said
  // while it has room left and be taken back when it has caught up: over when it stands.
  auto enough = [&] {
    std::lock_guard lk(c.seen->mu);
    return c.seen->not_wanted > c.seen->wanted_again;
  };
  size_t fed = 0;
  while (fed < 64 * 256 * 1024) {
    if (enough() && !rig.wait([&] { return !enough(); }, 100)) break;
    c.send(std::string_view(kBig).substr(0, 256 * 1024));
    fed += 256 * 1024;
  }
  {
    std::lock_guard lk(c.seen->mu);
    CHECK(c.seen->not_wanted >= 1);
    CHECK(c.seen->not_wanted - c.seen->wanted_again <= 1);
  }
  CHECK(fed <= 8 * 1024 * 1024);
  held.drop();
  c.lose();
  CHECK(rig.idle());
  CHECK_EQ(c.seen->after_end, 0);
  rig.srv->stop(0);
}

void test_churn_limits_and_stop(bool manual) {
  ServerConfig cfg;
  cfg.limits.max_connections = 8;
  Held held;
  Rig rig(
      manual,
      [&](std::shared_ptr<Exchange> ex) {
        if (ex->head.target == "/hold") return held.take(std::move(ex));
        who(std::move(ex));
      },
      nullptr, cfg);
  for (int round = 0; round < 60; ++round) {
    std::vector<std::unique_ptr<Conn>> conns;
    for (int i = 0; i < 8; ++i) conns.push_back(std::make_unique<Conn>(rig));
    Conn refused(rig);  // the ninth: a limit, no connection, and nothing of its Peer was called
    CHECK(refused.result == Adopted::connection_limit);
    CHECK(refused.t == nullptr);
    CHECK_EQ(refused.seen->closed + refused.seen->abandoned + refused.seen->not_wanted, 0);
    for (size_t i = 0; i < conns.size(); ++i) {
      auto& c = *conns[i];
      CHECK(c.t != nullptr);
      if (i % 4 == 0) {
        CHECK_EQ(c.get(), std::to_string(rig.id) + " 203.0.113.7 0");
      } else if (i % 4 == 1) {
        c.send("GET / HTTP/1.1\r\nHo");  // gone in the middle of a head
      } else if (i % 4 == 2) {
        c.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        CHECK(c.closed());
      }
      c.lose();
    }
    CHECK(rig.idle());
  }
  // Stopped with connections in every state: each hears closed() once, or nothing after lost().
  std::vector<std::unique_ptr<Conn>> left;
  for (int i = 0; i < 6; ++i) left.push_back(std::make_unique<Conn>(rig));
  left[0]->send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  left[1]->send("GET / HTTP/1.1\r\nHo");
  CHECK_EQ(left[2]->get(), std::to_string(rig.id) + " 203.0.113.7 0");
  CHECK(rig.wait([&] { return held.size() == 1; }));
  std::promise<void> p;
  rig.srv->server->stop(0, [&p] { p.set_value(); });
  auto stopped = p.get_future();
  CHECK(rig.wait([&] { return stopped.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
  for (auto& c : left) {
    CHECK(c->closed());
    c->lose();
    CHECK_EQ(c->seen->after_end, 0);
  }
  held.drop();
  rig.pump();
}

// A connection in memory is refused for the same reasons as a socket, each told apart, with nothing of
// its Peer called; and it has the port that was declared.
void test_refusals_and_the_declared_port(bool manual) {
  ServerConfig cfg;
  cfg.limits.max_connections = 3;
  cfg.limits.max_connections_per_client = 2;
  Held held;
  Rig rig(
      manual,
      [&](std::shared_ptr<Exchange> ex) {
        if (ex->head.target == "/hold") return held.take(std::move(ex));
        who(std::move(ex));
      },
      nullptr, cfg);
  const auto quiet = [](Conn& c) {
    std::lock_guard lk(c.seen->mu);
    return c.t == nullptr && c.seen->closed + c.seen->abandoned + c.seen->not_wanted == 0 && c.seen->out.empty();
  };
  const auto at = [](const char* address, uint16_t port = 0) {
    return tcp::endpoint(asio::ip::make_address(address), port);
  };
  Conn a(rig, at("203.0.113.7", 4711));
  CHECK(a.result == Adopted::taken);
  CHECK_EQ(a.get(), std::to_string(rig.id) + " 203.0.113.7 4711");
  Conn b(rig, at("::ffff:203.0.113.7", 65535));  // the same client, under the name it was declared with
  CHECK_EQ(b.get(), std::to_string(rig.id) + " ::ffff:203.0.113.7 65535");
  Conn third(rig, at("203.0.113.7"));
  CHECK(third.result == Adopted::client_limit);
  CHECK(quiet(third));
  for (const char* none : {"0.0.0.0", "::", "::ffff:0.0.0.0"}) {
    Conn nobody(rig, at(none));
    CHECK(nobody.result == Adopted::address);
    CHECK(quiet(nobody));
  }
  Conn c(rig, at("203.0.113.8"));
  CHECK(c.result == Adopted::taken);
  Conn full(rig, at("203.0.113.9"));
  CHECK(full.result == Adopted::connection_limit);
  CHECK(quiet(full));
  Conn unknown(rig);
  unknown.result =
      rig.srv->server->adopt_memory(9999, kPeer, std::make_unique<TestPeer>(unknown.seen), rig.loop, unknown.t);
  CHECK(unknown.result == Adopted::no_listener);
  // The listener closes while a request is held: closing, then gone; then the server stops.
  a.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK(rig.wait([&] { return held.size() == 1; }));
  std::promise<void> p;
  CHECK(rig.srv->server->close_adopted(rig.id, 30.0, [&p] { p.set_value(); }));
  Conn late(rig);
  CHECK(late.result == Adopted::draining);
  CHECK(quiet(late));
  held.drop();
  auto closed = p.get_future();
  CHECK(rig.wait([&] { return closed.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
  Conn gone(rig);
  CHECK(gone.result == Adopted::no_listener);
  std::promise<void> s;
  rig.srv->server->stop(0, [&s] { s.set_value(); });
  auto stopped = s.get_future();
  CHECK(rig.wait([&] { return stopped.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
  Conn after(rig);
  CHECK(after.result == Adopted::stopped);
  CHECK(quiet(after));
  for (Conn* x : {&a, &b, &c}) {
    x->lose();
    CHECK_EQ(x->seen->after_end, 0);
  }
  rig.pump();
}

// The owner of a manual loop does not serve it any more: what lives there cannot let go. A close and a
// stop wait for it until their patience is over, and are done then without it.
void test_a_loop_that_nobody_serves() {
  Rig rig(true, who);
  Conn served(rig);
  CHECK_EQ(served.get(), std::to_string(rig.id) + " 203.0.113.7 0");  // registered
  Conn waiting(rig);                                                  // adopted, and its loop never comes to it
  CHECK(waiting.result == Adopted::taken);
  AdoptedListenSpec spec;
  uint32_t other = 0;  // one that stays open
  CHECK(!rig.srv->server->open_adopted(spec, other));

  std::promise<void> p;
  auto started = std::chrono::steady_clock::now();
  CHECK(rig.srv->server->close_adopted(rig.id, 0.3, [&p] { p.set_value(); }));
  auto closed = p.get_future();
  CHECK(closed.wait_for(std::chrono::seconds(5)) == std::future_status::ready);  // nobody pumps
  auto took = std::chrono::steady_clock::now() - started;
  CHECK(took >= std::chrono::milliseconds(300) && took < std::chrono::seconds(3));
  CHECK_EQ(rig.srv->server->core()->listener_count(), size_t{1});

  std::promise<void> s;
  started = std::chrono::steady_clock::now();
  rig.srv->server->stop(0.3, [&s] { s.set_value(); });
  auto stopped = s.get_future();
  CHECK(stopped.wait_for(std::chrono::seconds(5)) == std::future_status::ready);
  took = std::chrono::steady_clock::now() - started;
  CHECK(took >= std::chrono::milliseconds(300) && took < std::chrono::seconds(3));
  CHECK_EQ(rig.srv->server->core()->listener_count(), size_t{0});

  // Served after all: everything that waited in its queue ends as it was told to.
  rig.pump();
  for (Conn* c : {&served, &waiting}) CHECK(c->closed());
  CHECK(rig.idle());
}

// The engine goes while connections and tasks of a manual loop are left, also from inside a pump().
void test_engine_dropped() {
  for (int variant = 0; variant < 3; ++variant) {
    auto rig = std::make_unique<Rig>(true, who);
    std::vector<std::unique_ptr<Conn>> conns;
    for (int i = 0; i < 4; ++i) conns.push_back(std::make_unique<Conn>(*rig));
    CHECK_EQ(conns[0]->get(), std::to_string(rig->id) + " 203.0.113.7 0");
    IoThread* loop = rig->loop;
    // The engine is stopped before it is let go, as everywhere: what waits on its loops is dropped then.
    if (variant == 0) {
      rig->srv->stop(0);  // its close of the connections waits for a pump() that never comes
      rig->engine->stop();
    } else if (variant == 1) {
      // Tasks that never run are dropped with the loop.
      for (auto& c : conns) loop->submit([t = c->t] { t->feed("GET / HTTP/1.1\r\n"); });
      rig->engine->stop();
    } else {
      // stop() from inside pump(): it ends at once, and leave() drops what waits.
      std::weak_ptr<Engine> weak = rig->engine;
      loop->submit([weak] {
        if (auto e = weak.lock()) e->stop();
      });
      loop->submit([t = conns[1]->t] { t->feed("GET / HTTP/1.1\r\n"); });
      rig->pump();
      CHECK(!loop->enter());  // stopped
    }
    // Each open connection was told once, and nothing after it.
    for (auto& c : conns) {
      std::lock_guard lk(c->seen->mu);
      CHECK_EQ(c->seen->abandoned + c->seen->closed, 1);
      CHECK_EQ(c->seen->after_end, 0);
    }
    // A read or a write that begins now is not kept: its callback goes at once,
    // and with it what it holds.
    auto held = std::make_shared<int>(0);
    char buf[8];
    conns[0]->t->read_some(asio::buffer(buf), [held](const asio::error_code&, size_t) {});
    conns[0]->t->write({asio::buffer(buf)}, [held](const asio::error_code&, size_t) {});
    CHECK_EQ(held.use_count(), 1L);
    // So is a task, and a transport that is made for the stopped loop comes to nothing.
    loop->submit([held] {});
    CHECK_EQ(held.use_count(), 1L);
    CHECK(!loop->try_submit([held] {}));
    Conn late(*rig);
    CHECK(late.t == nullptr);
    // A transport may outlive its loop and its engine (the bindings keep one
    // for as long as the application keeps its stream): it has nothing of
    // them to let go of. What the stopped loop still holds goes with the engine.
    std::vector<std::weak_ptr<MemoryTransport>> weak;
    for (auto& c : conns) weak.push_back(c->t);
    auto outlives = std::move(conns[3]->t);
    conns.clear();
    rig->srv.reset();
    rig.reset();
    CHECK(Engine::wait_deferred_deletes(std::chrono::seconds(10)));
    for (size_t i = 0; i < 3; ++i) CHECK(weak[i].expired());
    CHECK(!weak[3].expired());
    outlives.reset();
    CHECK(weak[3].expired());
  }
}

// The same for a transport whose TLS handshake was still going on: what the server had put on it for
// the handshake (its deadline, what to do without memory) must not need the loop any more.
void test_engine_dropped_in_the_handshake() {
  const TempCert cert;
  for (const bool manual : {false, true}) {
    auto rig = std::make_unique<Rig>(manual, who, server_tls(cert));
    auto c = std::make_unique<Conn>(*rig);
    c->make_ssl();
    (void)SSL_do_handshake(c->ssl);
    c->flush();
    CHECK(rig->wait([&] {
      std::lock_guard lk(c->seen->mu);
      return !c->seen->out.empty();  // the server has answered, and waits for the client
    }));
    auto outlives = std::move(c->t);
    c.reset();
    rig->srv->stop(0);
    rig->engine->stop();
    rig->srv.reset();
    rig.reset();
    CHECK(Engine::wait_deferred_deletes(std::chrono::seconds(10)));
    std::weak_ptr<MemoryTransport> weak = outlives;
    outlives.reset();
    CHECK(weak.expired());
  }
}

// A manual loop ends while its server and engine go on: its connections are
// lost first, what that leaves is served, and then nothing of it is left in
// the server.
void test_loop_retired() {
  Held held;
  ServerConfig cfg;
  cfg.limits.max_connections = 4;
  Rig rig(
      true,
      [&](std::shared_ptr<Exchange> ex) {
        if (ex->head.target == "/hold") return held.take(std::move(ex));
        who(std::move(ex));
      },
      nullptr, cfg);
  std::vector<std::unique_ptr<Conn>> conns;
  for (int i = 0; i < 4; ++i) conns.push_back(std::make_unique<Conn>(rig));
  CHECK_EQ(conns[0]->get(), std::to_string(rig.id) + " 203.0.113.7 0");
  conns[1]->send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  conns[2]->send("GET / HTTP/1.1\r\nHo");
  CHECK(rig.wait([&] { return held.size() == 1; }));
  CHECK_EQ(rig.srv->server->connection_count(), size_t{3});  // the fourth has sent nothing: plain or h2c?
  // From another thread, which waits for the one that serves the loop.
  CHECK(rig.loop->enter());
  std::atomic<bool> retired{false};
  std::thread other([&] {
    CHECK(!rig.loop->enter());  // served by the main thread
    CHECK(rig.loop->enter_wait());
    for (auto& c : conns) c->t->lost();
    for (int i = 0; i < 8 && (i == 0 || rig.loop->has_tasks()); ++i) rig.loop->pump();
    CHECK_EQ(rig.srv->server->connection_count(), size_t{1});  // the one whose exchange the handler holds
    rig.srv->server->core()->forsake(*rig.loop);
    for (int i = 0; i < 8 && (i == 0 || rig.loop->has_tasks()); ++i) rig.loop->pump();
    rig.loop->stop();
    rig.loop->leave();
    retired = true;
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(30));
  CHECK(!retired.load());
  rig.loop->leave();
  other.join();
  CHECK(retired.load());
  CHECK(!rig.loop->enter());
  CHECK(!rig.loop->enter_wait());
  CHECK_EQ(rig.srv->server->connection_count(), size_t{0});
  for (auto& c : conns) {
    std::lock_guard lk(c->seen->mu);
    CHECK_EQ(c->seen->closed + c->seen->abandoned, 0);  // lost() came first: nothing is said
    CHECK_EQ(c->seen->after_end, 0);
  }
  held.drop();  // an exchange that outlived its loop: its end is not kept
  {             // The loop is gone, the listener is not: that is what a connection for it is told, and it took no slot.
    std::shared_ptr<MemoryTransport> none;
    auto seen = std::make_shared<Seen>();
    CHECK(rig.srv->server->adopt_memory(rig.id, kPeer, std::make_unique<TestPeer>(seen), rig.loop, none) ==
          Adopted::loop_stopped);
    CHECK(none == nullptr);
    CHECK_EQ(seen->closed + seen->abandoned, 0);
    CHECK(!rig.srv->server->core()->connections->full());
  }
  // The slots are free again, for connections that an engine thread serves.
  rig.loop = nullptr;
  std::vector<std::unique_ptr<Conn>> again;
  for (int i = 0; i < 4; ++i) {
    again.push_back(std::make_unique<Conn>(rig));
    CHECK(again.back()->t != nullptr);
  }
  CHECK_EQ(again[0]->get(), std::to_string(rig.id) + " 203.0.113.7 0");
  for (auto& c : again) c->lose();
  CHECK(rig.idle());
  rig.srv->stop(0);
}

// The server gives up a response whose end the peer could not tell from its framing: closed(reset).
void test_reset(bool manual, bool tls) {
  TempCert cert;
  Rig rig(
      manual,
      [](std::shared_ptr<Exchange> ex) {
        ex->start_response(200, {}, nullptr);
        ex->write(Payload::from_string("part of it"), [ex](Error) { ex->abort(); });
      },
      tls ? server_tls(cert) : nullptr);
  Conn c(rig);
  if (tls) CHECK(c.start_tls());
  c.send("GET / HTTP/1.0\r\n\r\n");  // no Content-Length, no chunks: the body ends where the connection does
  CHECK(c.closed());
  c.absorb();
  CHECK(c.plain.find("part of it") != std::string::npos);
  {
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->resets, 1);
  }
  if (tls) CHECK((SSL_get_shutdown(c.ssl) & SSL_RECEIVED_SHUTDOWN) == 0);  // no close_notify either
  // A response that ends as it should is closed, not reset.
  Conn d(rig);
  if (tls) CHECK(d.start_tls());
  d.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\nGET /pipelined HTTP/1.1\r\n");
  CHECK(d.closed());
  d.absorb();
  CHECK(d.plain.find("part of it") != std::string::npos);
  {
    std::lock_guard lk(d.seen->mu);
    CHECK_EQ(d.seen->resets, 0);
  }
  CHECK(rig.idle());
  rig.srv->stop(0);
}

// ---- The peer resets the connection (peer_reset()), next to the peer that closes it (lost()).

// The TLS library's memory, counted with that of operator new (g_live_bytes, count_asked()).
// g_tls_no_block_from: it has no memory for a block of this size or more (0: for every one).
std::atomic<size_t> g_tls_no_block_from{0};
bool tls_has_none(size_t n) {
  const size_t from = g_tls_no_block_from.load(std::memory_order_relaxed);
  return from && n >= from;
}
// The largest block the TLS library asked for, since a test set it to 0: no buffer of its own held more.
std::atomic<size_t> g_tls_largest_block{0};
void count_tls_asked(size_t n) {
  count_asked(n);
  for (size_t seen = g_tls_largest_block.load(); n > seen && !g_tls_largest_block.compare_exchange_weak(seen, n);) {
  }
}
void* counted_malloc(size_t n, const char*, int) {
  if (tls_has_none(n)) return nullptr;
  count_tls_asked(n);
  void* p = std::malloc(n ? n : 1);
  if (p) g_live_bytes.fetch_add(static_cast<long long>(block_size(p)), std::memory_order_relaxed);
  return p;
}
void counted_free(void* p, const char*, int) {
  if (p) g_live_bytes.fetch_sub(static_cast<long long>(block_size(p)), std::memory_order_relaxed);
  std::free(p);
}
void* counted_realloc(void* p, size_t n, const char*, int) {
  if (!p) return counted_malloc(n, nullptr, 0);
  if (!n) {
    counted_free(p, nullptr, 0);
    return nullptr;
  }
  if (tls_has_none(n)) return nullptr;
  count_tls_asked(n);
  const size_t old = block_size(p);
  void* q = std::realloc(p, n);
  if (q)
    g_live_bytes.fetch_add(static_cast<long long>(block_size(q)) - static_cast<long long>(old),
                           std::memory_order_relaxed);
  return q;
}

struct BodyRead {
  std::string data;
  Error error;  // none: the whole body
  bool done = false;
};
// Reads the request body to its end, on whatever thread serves the connection.
BodyRead read_all(Rig& rig, const std::shared_ptr<Exchange>& ex) {
  struct State {
    std::mutex mu;
    BodyRead got;
  };
  auto st = std::make_shared<State>();
  auto step = std::make_shared<std::function<void()>>();
  *step = [ex, st, weak = std::weak_ptr<std::function<void()>>(step)] {
    ex->read_body([st, next = weak.lock()](Payload chunk, bool eof, Error err) {
      std::unique_lock lk(st->mu);
      st->got.data.append(chunk.data, chunk.size);
      if (err) st->got.error = std::move(err);
      if (err || eof || !next) {
        st->got.done = true;
        return;
      }
      lk.unlock();
      (*next)();
    });
  };
  (*step)();
  CHECK(rig.wait(
      [&] {
        std::lock_guard lk(st->mu);
        return st->got.done;
      },
      20000));
  std::lock_guard lk(st->mu);
  return st->got;
}

// A handler that does not read, and a whole body behind it. A peer that closed leaves all of it
// for the handler. A peer that reset takes with it what the connection has not read: the memory is
// free when peer_reset() returns, and the handler gets what was read before, then the error.
void test_peer_goes_with_input_unread(bool manual, bool tls, bool reset) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Rig rig(
      manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, tls ? server_tls(cert) : nullptr, cfg);
  const size_t read_ahead = cfg.limits.body_high_water + 256 * 1024;  // what the server may have taken, at most
  {
    Conn c(rig);
    if (tls) CHECK(c.start_tls());
    c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(kBig.size()) + "\r\n\r\n");
    CHECK(rig.wait([&] { return held.size() == 1; }));
    c.send(kBig);
    size_t unread = 0, left = 1;
    long long before = 0, after = 0;
    // The server has read what it reads without the handler; the rest waits in the transport.
    CHECK(rig.wait([&] {
      size_t now = 0;
      c.on_io([&] { now = c.t->unread(); });
      return now == std::exchange(unread, now) && now != 0;
    }));
    CHECK(unread >= kBig.size() - read_ahead);
    c.on_io([&] {
      before = g_live_bytes.load();
      if (reset)
        c.t->peer_reset();
      else
        c.t->lost();
      after = g_live_bytes.load();
      left = c.t->unread();
      if (reset) c.t->peer_reset();  // once is all
      c.t->feed("more");             // not taken
      CHECK_EQ(c.t->unread(), left);
    });
    if (reset) {
      CHECK(before - after >= static_cast<long long>(unread) - 64 * 1024);  // but for what other threads took
      CHECK_EQ(left, 0u);
    } else {
      CHECK(before - after < 64 * 1024);
      CHECK_EQ(left, unread);
    }
    CHECK_EQ(held.size(), 1u);
    std::shared_ptr<Exchange> ex;
    {
      std::lock_guard lk(held.mu);
      ex = held.exchanges.at(0);
    }
    const BodyRead got = read_all(rig, ex);
    if (reset) {
      CHECK(got.error.kind == ErrorKind::closed);
      CHECK(got.data.size() <= read_ahead);
      CHECK(got.data == kBig.substr(0, got.data.size()));
    } else {
      CHECK(!got.error);
      CHECK(got.data == kBig);
    }
    ex.reset();
    held.drop();
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);  // the peer went first: nothing is said
  }
  rig.srv->stop(0);
}

// Input that keeps coming for a handler that does not read or reads slowly, as from a peer that
// cannot be held back: the backlog grows to whatever the application lets it. No step handles all
// of it again. The TLS engine's memory BIO did, in three ways: it grew by a third at a time,
// copying and wiping all it held; a write after a read moved all that was left; and every other
// write moved all of it onto itself, which costs nothing only where memmove() sees that (not in
// musl on x86-64: a feed took as long as the backlog was large, on the thread that serves every
// connection of the loop). The plaintext buffer doubled. Both kept their room once read.
void test_a_backlog_is_not_copied(bool manual, bool tls) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Rig rig(
      manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, tls ? server_tls(cert) : nullptr, cfg);
  const size_t piece = 64 * 1024, total = 16 * kBig.size(), late = kBig.size();
  const size_t read_ahead = cfg.limits.body_high_water + 256 * 1024;
  {
    Conn c(rig);
    if (tls) CHECK(c.start_tls());
    c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(total) + "\r\n\r\n");
    CHECK(rig.wait([&] { return held.size() == 1; }));
    size_t at = 2 * read_ahead;
    c.send(std::string_view(kBig).substr(0, at));  // the server has read what it reads by itself
    const long long live = g_live_bytes.load();
    g_largest_block = 0;
    g_tls_largest_block = 0;
    g_asked_bytes = 0;
    for (; at < total - late; at += piece) c.send(std::string_view(kBig).substr(at % kBig.size(), piece));
    const size_t fed = at - 2 * read_ahead;
    size_t unread = 0;
    c.on_io([&] { unread = c.t->unread(); });
    // What counts as unread is what it was: all that was fed and the connection has not read.
    CHECK(unread >= at - read_ahead);
    CHECK(unread <= at + at / 64);  // TLS: with the records' own bytes
    {
      std::lock_guard lk(c.seen->mu);
      CHECK_EQ(c.seen->not_wanted - c.seen->wanted_again, 1);
    }
    // The pieces this test feeds are the largest blocks there are, and the memory asked for is
    // what was fed: once by this test, for each piece, and once to keep it.
    CHECK(g_largest_block.load() <= 2 * piece);
    CHECK(g_asked_bytes.load() <= 2 * fed + fed / 4);
    CHECK(g_live_bytes.load() - live <= static_cast<long long>(fed + fed / 16));
    std::shared_ptr<Exchange> ex;
    {
      std::lock_guard lk(held.mu);
      ex = held.exchanges.at(0);
    }
    // A handler that reads slowly, with more coming all the while: a read, then a feed.
    struct Slow {
      std::mutex mu;
      std::string data;
      int reads = 0, failed = 0;
    };
    auto slow = std::make_shared<Slow>();
    for (; at < total; at += piece) {
      int before = 0;
      {
        std::lock_guard lk(slow->mu);
        before = slow->reads;
      }
      ex->read_body([slow](Payload chunk, bool, Error err) {
        std::lock_guard lk(slow->mu);
        slow->data.append(chunk.data, chunk.size);
        ++slow->reads;
        if (err) ++slow->failed;
      });
      CHECK(rig.wait([&] {
        std::lock_guard lk(slow->mu);
        return slow->reads > before;
      }));
      c.send(std::string_view(kBig).substr(at % kBig.size(), piece));
    }
    {
      // All of it arrives, in order.
      const BodyRead rest = read_all(rig, ex);
      CHECK(!rest.error);
      std::lock_guard lk(slow->mu);
      CHECK_EQ(slow->failed, 0);
      CHECK_EQ(slow->data.size() + rest.data.size(), total);
      const std::string got = std::move(slow->data) + rest.data;
      bool same = got.size() == total;
      for (size_t i = 0; same && i < total; i += kBig.size()) same = got.compare(i, kBig.size(), kBig) == 0;
      CHECK(same);
    }
    // In all that time no buffer of the TLS engine held more than a block of the backlog.
    if (tls) CHECK(g_tls_largest_block.load() <= 2 * piece);
    // Read, it is given back, with the connection open: not kept for a backlog that may never come again.
    CHECK(g_live_bytes.load() - live < 1024 * 1024);
    {
      std::lock_guard lk(c.seen->mu);
      CHECK_EQ(c.seen->not_wanted, c.seen->wanted_again);
    }
    ex->respond(200, {}, Payload::from_string("read"), nullptr);
    ex.reset();
    held.drop();
    CHECK_EQ(c.body(), "read");
    c.lose();
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

// A handler that reads its request body to the end and says whether it is the beginning of kBig.
void check_body(std::shared_ptr<Exchange> ex) {
  auto body = std::make_shared<std::string>();
  auto step = std::make_shared<std::function<void()>>();
  *step = [ex, body, weak = std::weak_ptr<std::function<void()>>(step)] {
    ex->read_body([ex, body, next = weak.lock()](Payload chunk, bool eof, Error err) {
      body->append(chunk.data, chunk.size);
      if (err) return;
      if (!eof && next) return (*next)();
      const bool same = *body == kBig.substr(0, body->size());
      ex->respond(200, {}, Payload::from_string(std::to_string(body->size()) + (same ? " same" : " differs")), nullptr);
    });
  };
  (*step)();
}

// What the client's TLS engine has written and not handed over yet.
std::string take_records(Conn& c) {
  char* p = nullptr;
  const long n = BIO_get_mem_data(c.out, &p);
  std::string records(p, n > 0 ? static_cast<size_t>(n) : 0);
  (void)BIO_reset(c.out);
  return records;
}

std::string post_records(Conn& c, size_t size) {
  c.send_to_engine("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(size) + "\r\n\r\n");
  c.send_to_engine(std::string_view(kBig).substr(0, size));
  return take_records(c);
}

// The client's last flight of the handshake with a request of 400 KiB behind it, in one feed: more
// than the engine is given at once, so all of it waits in blocks, and the handshake has to fetch
// its part of them itself. Nothing else would: no read is made before the handshake is over.
void test_tls_handshake_from_the_backlog(bool manual) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Rig rig(manual, check_body, server_tls(cert), cfg);
  {
    Conn c(rig);
    c.make_ssl();
    CHECK(rig.wait([&] {
      if (SSL_do_handshake(c.ssl) == 1) return true;  // its last flight stays with the client
      c.flush();
      c.absorb();
      return false;
    }));
    std::string all = post_records(c, 400000);
    CHECK(all.size() > MemoryTransport::kTlsAhead);
    c.feed(std::move(all));
    CHECK_EQ(c.body(), "400000 same");
    c.lose();
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

// Input that comes while blocks wait goes behind them, also when the engine's own buffer is empty.
// That is so when feeds come from inside output(): they are only taken, and the engine reads
// later. The first is too large to go to the engine, the second is not, and must not overtake it.
void test_tls_feed_behind_the_backlog(bool manual) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Rig rig(manual, check_body, server_tls(cert), cfg);
  {
    Conn c(rig);
    std::string first, second;
    std::atomic<bool> armed{false};
    c.seen->inside = [&] {
      if (!armed.exchange(false)) return;
      c.t->feed(first);
      c.t->feed(second);
    };
    CHECK(c.start_tls());
    CHECK_EQ(c.get(), "0 same");
    c.absorb();  // the engine has read all it was given
    c.send_to_engine("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    const std::string get = take_records(c);
    const std::string post = post_records(c, 400000);
    const size_t cut = post.size() - 20000;
    first = post.substr(0, cut);
    second = post.substr(cut);
    CHECK(first.size() > MemoryTransport::kTlsAhead);
    armed = true;
    c.feed(get);  // its response is the output that the two feeds come from
    CHECK_EQ(c.body(), "0 same");
    CHECK_EQ(c.body(), "400000 same");
    CHECK(!armed);
    c.lose();
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

// The TLS engine has no memory for the next block of what waits: the connection ends, and nothing
// of the stream is handed out with a hole in it.
void test_tls_backlog_without_memory(bool manual) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Rig rig(manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, server_tls(cert), cfg);
  {
    Conn c(rig);
    CHECK(c.start_tls());
    c.send("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: " + std::to_string(kBig.size()) + "\r\n\r\n");
    CHECK(rig.wait([&] { return held.size() == 1; }));
    // One feed of more than the engine is given at once, into a buffer that has never held a block:
    // it waits in blocks, and the engine's buffer has to grow for the first of them.
    std::string records;
    for (size_t at = 0; at < 1024 * 1024; at += 16384) {
      CHECK_EQ(SSL_write(c.ssl, kBig.data() + at, 16384), 16384);
      char* p = nullptr;
      const long n = BIO_get_mem_data(c.out, &p);
      records.append(p, static_cast<size_t>(n));
      (void)BIO_reset(c.out);
    }
    g_tls_no_block_from = 70 * 1024;  // a block of the backlog is 64 KiB
    c.on_io([&] { c.t->feed(records); });
    std::shared_ptr<Exchange> ex;
    {
      std::lock_guard lk(held.mu);
      ex = held.exchanges.at(0);
    }
    const BodyRead got = read_all(rig, ex);
    g_tls_no_block_from = 0;
    CHECK(static_cast<bool>(got.error));
    CHECK(got.data.size() < 64 * 1024);
    CHECK(got.data == kBig.substr(0, got.data.size()));
    ex.reset();
    held.drop();
    CHECK(c.closed());
    CHECK(rig.idle());
    CHECK_EQ(c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

// peer_reset() at the other points: with a reader that waits, inside output(), in the middle of
// the handshake, and after the server's own close.
void test_peer_reset_elsewhere(bool manual, bool tls) {
  TempCert cert;
  ServerConfig cfg;
  cfg.limits.max_body_size = 1 << 30;
  Held held;
  Rig rig(
      manual,
      [&](std::shared_ptr<Exchange> ex) {
        if (ex->head.target == "/hold") return held.take(std::move(ex));
        who(std::move(ex));
      },
      tls ? server_tls(cert) : nullptr, cfg);
  // A reader that waits for more gets the error at once.
  {
    Conn c(rig);
    if (tls) CHECK(c.start_tls());
    c.send("POST /hold HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n" + std::string(100, 'p'));
    CHECK(rig.wait([&] { return held.size() == 1; }));
    std::shared_ptr<Exchange> ex;
    {
      std::lock_guard lk(held.mu);
      ex = held.exchanges.at(0);
    }
    std::mutex mu;
    std::string data;
    Error error;
    bool ended = false;
    std::function<void()> next = [&] {
      ex->read_body([&](Payload chunk, bool eof, Error err) {
        std::unique_lock lk(mu);
        data.append(chunk.data, chunk.size);
        if (err) error = std::move(err);
        if (err || eof) {
          ended = true;
          return;
        }
        lk.unlock();
        next();
      });
    };
    next();
    CHECK(rig.wait([&] {
      std::lock_guard lk(mu);
      return data.size() == 100;
    }));
    c.on_io([&] { c.t->peer_reset(); });
    CHECK(rig.wait([&] {
      std::lock_guard lk(mu);
      return ended;
    }));
    {
      std::lock_guard lk(mu);
      CHECK(error.kind == ErrorKind::closed);
      CHECK_EQ(data.size(), 100u);
    }
    ex.reset();
    held.drop();
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);
  }
  // Inside output(), with most of a large response still to come.
  {
    auto armed = std::make_shared<std::atomic<bool>>(false);
    auto resets = std::make_shared<std::atomic<int>>(0);
    Conn c(rig);
    c.seen->inside = [armed, resets, seen = c.seen.get()] {
      if (!armed->load() || resets->fetch_add(1) != 0) return;
      seen->t->peer_reset();
      std::lock_guard lk(seen->mu);
      seen->ended = true;  // every call from here on is one too many
    };
    if (tls) CHECK(c.start_tls());
    armed->store(true);
    c.send("GET /big HTTP/1.1\r\nHost: x\r\n\r\n");
    CHECK(rig.wait([&] { return resets->load() >= 1; }));
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK(c.seen->out.size() < kBig.size());
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);
  }
  // In the middle of the handshake: the server has the first flight and waits for the next.
  if (tls) {
    Conn c(rig);
    c.make_ssl();
    (void)SSL_do_handshake(c.ssl);
    c.flush();
    CHECK(rig.wait([&] { return c.seen->size() != 0; }));
    c.on_io([&] { c.t->peer_reset(); });
    // The server lets go of it at once, long before its handshake timeout: nothing else holds it.
    std::weak_ptr<MemoryTransport> held_by_server = c.t;
    {
      std::lock_guard lk(c.seen->mu);
      c.seen->t = nullptr;
    }
    c.t.reset();
    CHECK(rig.wait([&] { return held_by_server.expired(); }, 3000));
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);
  }
  // Inside the output of a TLS alert, which the read of a broken record sends while the server's
  // read waits: the reset completes that read, and the feed that brought the record has nothing
  // left to call.
  if (tls) {
    auto armed = std::make_shared<std::atomic<bool>>(false);
    auto resets = std::make_shared<std::atomic<int>>(0);
    Conn c(rig);
    c.seen->inside = [armed, resets, seen = c.seen.get()] {
      if (!armed->load() || resets->fetch_add(1) != 0) return;
      seen->t->peer_reset();
      std::lock_guard lk(seen->mu);
      seen->ended = true;
    };
    CHECK(c.start_tls());
    armed->store(true);
    bool thrown = false;
    c.on_io([&] {
      try {
        c.t->feed(std::string("\x17\x03\x03\x00\x20", 5) + std::string(32, 'x'));  // a record that does not decrypt
      } catch (const std::exception&) {
        thrown = true;
      }
    });
    CHECK(!thrown);
    CHECK_EQ(resets->load(), 1);
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);
  }
  // After the server's own close it is nothing.
  {
    Conn c(rig);
    if (tls) CHECK(c.start_tls());
    c.send("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    CHECK(c.closed());
    c.on_io([&] { c.t->peer_reset(); });
    c.absorb();
    CHECK(c.plain.find(" 203.0.113.7 ") != std::string::npos);
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed, 1);
    CHECK_EQ(c.seen->abandoned + c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

std::string h2_frame(uint8_t type, uint8_t flags, uint32_t stream, std::string_view payload) {
  std::string f;
  f.push_back(static_cast<char>(payload.size() >> 16));
  f.push_back(static_cast<char>(payload.size() >> 8));
  f.push_back(static_cast<char>(payload.size()));
  f.push_back(static_cast<char>(type));
  f.push_back(static_cast<char>(flags));
  for (int shift : {24, 16, 8, 0}) f.push_back(static_cast<char>(stream >> shift));
  f.append(payload);
  return f;
}

// HTTP/2: the reset ends every stream of the connection, each reader with the error.
void test_peer_reset_h2(bool manual) {
  TempCert cert;
  Held held;
  Rig rig(manual, [&](std::shared_ptr<Exchange> ex) { held.take(std::move(ex)); }, server_tls(cert));
  {
    Conn c(rig);
    CHECK(c.start_tls({"h2"}));
    // POST /hold on two streams, each with a part of its body.
    const std::string head = std::string("\x83\x87\x04\x05/hold\x01\x01x", 12);
    std::string out = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0, {});
    for (uint32_t stream : {1u, 3u})
      out += h2_frame(1, 4, stream, head) + h2_frame(0, 0, stream, std::string(100, 'p'));
    c.send(out);
    CHECK(rig.wait([&] { return held.size() == 2; }));
    std::vector<std::shared_ptr<Exchange>> both;
    {
      std::lock_guard lk(held.mu);
      both = held.exchanges;
    }
    std::mutex mu;
    size_t got = 0;
    int ended = 0, failed = 0;
    std::function<void(std::shared_ptr<Exchange>)> next = [&](std::shared_ptr<Exchange> ex) {
      ex->read_body([&, ex](Payload chunk, bool eof, Error err) {
        std::unique_lock lk(mu);
        got += chunk.size;
        if (err || eof) {
          ++ended;
          failed += err.kind == ErrorKind::closed;
          return;
        }
        lk.unlock();
        next(ex);
      });
    };
    for (auto& ex : both) next(ex);
    CHECK(rig.wait([&] {
      std::lock_guard lk(mu);
      return got == 200;
    }));
    c.on_io([&] { c.t->peer_reset(); });
    CHECK(rig.wait([&] {
      std::lock_guard lk(mu);
      return ended == 2;
    }));
    {
      std::lock_guard lk(mu);
      CHECK_EQ(failed, 2);
      CHECK_EQ(got, 200u);
    }
    both.clear();
    held.drop();
    CHECK(rig.idle());
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed + c.seen->abandoned + c.seen->after_end, 0);
  }
  rig.srv->stop(0);
}

// A stop that begins while the first request of a connection is being dispatched. The request came
// with the bytes that told HTTP/1.1 from HTTP/2 (the sniff), so the connection is registered and its
// request handed to the application in one step of the loop. A stop during that step must take the
// connection for what it is, one with a request, and not for one that still waits for its first
// bytes: those it closes at once. The handler begins the stop itself, which is the same order as
// another thread that begins it while the loop is in that step.
void test_a_stop_while_the_first_request_is_dispatched(bool manual, bool h2, bool whole_server) {
  Held held;
  Rig* rigp = nullptr;
  std::promise<void> stopped;
  bool began = false;
  Rig rig(manual, [&](std::shared_ptr<Exchange> ex) {
    if (!std::exchange(began, true)) {
      if (whole_server)
        rigp->srv->server->stop(30.0, [&stopped] { stopped.set_value(); });
      else
        CHECK(rigp->srv->server->close_adopted(rigp->id, 30.0, [&stopped] { stopped.set_value(); }));
    }
    held.take(std::move(ex));
  });
  rigp = &rig;
  auto done = stopped.get_future();
  Conn c(rig);
  CHECK(c.result == Adopted::taken);
  if (h2) {
    // GET /hold on stream 1, behind the preface and the client's SETTINGS: one piece.
    const std::string head = std::string("\x82\x86\x04\x05/hold\x01\x01x", 12);
    c.send("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0, {}) + h2_frame(1, 5, 1, head));
  } else {
    c.send("GET /hold HTTP/1.1\r\nHost: x\r\n\r\n");
  }
  CHECK(rig.wait([&] { return held.size() == 1; }));
  // The stop waits for the request: nothing is closed, whatever the loop still had to do.
  CHECK(!rig.wait([&] { return done.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }, 100));
  {
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->closed, 0);
  }
  CHECK_EQ(rig.srv->server->connection_count(), size_t{1});
  // No new connection, and the one with the request gets its response; then the stop is complete.
  Conn late(rig);
  CHECK(late.result == (whole_server ? Adopted::stopped : Adopted::draining));
  std::shared_ptr<Exchange> ex;
  {
    std::lock_guard lk(held.mu);
    ex = held.exchanges.at(0);
    held.exchanges.clear();
  }
  ex->respond(200, {}, Payload::from_string("answered"), nullptr);
  ex.reset();
  if (h2) {
    CHECK(rig.wait([&] {
      c.absorb();
      return c.plain.find("answered") != std::string::npos;
    }));
  } else {
    CHECK_EQ(c.body(), "answered");
  }
  CHECK(c.closed());
  CHECK(rig.wait([&] { return done.wait_for(std::chrono::seconds(0)) == std::future_status::ready; }));
  CHECK_EQ(c.seen->after_end, 0);
  CHECK(rig.idle());
  if (!whole_server) rig.srv->stop(0);
}

// A peer on the transport's own thread does all it does inside output(): it
// pauses, answers the handshake, sends the next request, resumes, and ends.
void test_calls_from_inside_output(bool manual, bool tls, bool lose, int requests) {
  TempCert cert;
  Rig rig(manual, who, tls ? server_tls(cert) : nullptr);
  Conn c(rig);
  if (tls) c.make_ssl();
  int left = requests, answers = 0, depth = 0;
  std::atomic<bool> ended{false};
  std::string got;
  auto feed = [&] {  // the client's records, at once
    char* p = nullptr;
    const long n = BIO_get_mem_data(c.out, &p);
    if (n <= 0) return;
    const std::string data(p, static_cast<size_t>(n));
    (void)BIO_reset(c.out);
    c.t->feed(data);
  };
  auto next = [&] {
    if (left) {
      --left;
      const std::string request = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
      if (!tls) return c.t->feed(request);
      CHECK(SSL_write(c.ssl, request.data(), static_cast<int>(request.size())) > 0);
      feed();
    }
    if (left || ended) return;
    if (!lose) {  // with the last request, which is still answered
      ended = true;
      c.t->feed_eof();
    } else if (answers == requests) {
      ended = true;
      c.t->lost();
      std::lock_guard lk(c.seen->mu);
      c.seen->ended = true;
    }
  };
  c.seen->inside = [&] {
    CHECK_EQ(++depth, 1);  // never inside itself
    c.t->pause_output(true);
    std::string data = c.seen->take();
    bool start = false;
    if (tls) {
      BIO_write(c.in, data.data(), static_cast<int>(data.size()));
      if (!SSL_is_init_finished(c.ssl)) {
        start = SSL_do_handshake(c.ssl) == 1;
        if (!start) feed();
      }
      data.clear();
      char buf[4096];
      if (SSL_is_init_finished(c.ssl))
        for (int n; (n = SSL_read(c.ssl, buf, sizeof(buf))) > 0;) data.append(buf, static_cast<size_t>(n));
    }
    got += data;
    c.t->pause_output(false);
    if (start) next();
    const std::string body = std::to_string(rig.id) + " 203.0.113.7 0" + (tls ? " http/1.1" : "");
    for (size_t at; (at = got.find("\r\n\r\n" + body)) != std::string::npos;) {
      got.erase(0, at + 4 + body.size());
      ++answers;
      next();
    }
    --depth;
  };
  c.on_io([&] {
    if (!tls) return next();
    CHECK(SSL_do_handshake(c.ssl) != 1);
    feed();
  });
  // First of all: a connection in the TLS handshake does not count as one yet.
  CHECK(rig.wait([&] { return ended.load(); }));
  if (!lose) CHECK(c.closed());
  CHECK(rig.idle());
  c.on_io([&] { CHECK_EQ(answers, requests); });
  {
    std::lock_guard lk(c.seen->mu);
    CHECK_EQ(c.seen->after_end, 0);
    CHECK_EQ(c.seen->resets, 0);
    CHECK_EQ(c.seen->closed, lose ? 0 : 1);
  }
  rig.srv->stop(0);
}

// To wake whoever serves a manual loop may take memory, and there is none. The task was taken then: the call does not
// throw, the task runs when the loop is next served, and the next one asks for a wake again.
void test_manual_loop_without_memory_to_wake() {
  auto engine = Engine::create(1);
  int wakes = 0, fail = 1;
  IoThread& loop = engine->add_manual([&] {
    if (fail) {
      --fail;
      throw std::bad_alloc();
    }
    ++wakes;
  });
  int ran = 0;
  const auto serve = [&] {
    CHECK(loop.enter());
    loop.pump();
    loop.leave();
  };
  const auto submits = [&] {
    std::function<void()> task = [&ran] { ++ran; };
    try {
      loop.submit_kept(task);
    } catch (const std::bad_alloc&) {
      return false;
    }
    return !task;
  };
  CHECK(submits());
  CHECK_EQ(wakes, 0);
  CHECK(submits());
  CHECK_EQ(wakes, 1);
  serve();
  CHECK_EQ(ran, 2);
  // The same when the loop is left with a task in it.
  fail = 1;
  CHECK(loop.enter());
  loop.submit([&ran] { ++ran; });
  try {
    loop.leave();
  } catch (const std::bad_alloc&) {
    CHECK(!"leave() threw");
  }
  CHECK(submits());
  CHECK_EQ(wakes, 2);
  serve();
  CHECK_EQ(ran, 4);
  // Who may wait asks until there is memory: nothing else might come for long.
  fail = 3;
  loop.submit_patiently([&ran] { ++ran; });
  CHECK_EQ(fail, 0);
  CHECK_EQ(wakes, 3);
  serve();
  CHECK_EQ(ran, 5);
  engine->stop();
}

// Other threads submit to a manual loop while its thread serves it: every task runs once, on that thread.
void test_manual_loop_from_other_threads() {
  auto engine = Engine::create(1);
  std::atomic<int> wakes{0};
  IoThread& loop = engine->add_manual([&] { ++wakes; });
  const auto me = std::this_thread::get_id();
  std::atomic<int> ran{0}, wrong{0};
  constexpr int kThreads = 4, kEach = 5000;
  std::vector<std::thread> threads;
  for (int i = 0; i < kThreads; ++i)
    threads.emplace_back([&] {
      for (int j = 0; j < kEach; ++j)
        loop.submit([&] {
          if (std::this_thread::get_id() != me || !loop.in_thread()) ++wrong;
          // A task submits another: pump() runs it before it returns, without a wake.
          loop.submit([&] { ++ran; });
        });
    });
  while (ran.load() < kThreads * kEach) {
    CHECK(loop.enter());
    CHECK(!loop.enter());  // not twice
    loop.pump();
    loop.leave();
    CHECK(!loop.in_thread());
  }
  for (auto& t : threads) t.join();
  CHECK_EQ(ran.load(), kThreads * kEach);
  CHECK_EQ(wrong.load(), 0);
  CHECK(wakes.load() >= 1);
  CHECK(!engine->on_engine_thread());
  // A task that is submitted while the loop is served and not pumped: leave() asks for a wake.
  int before = wakes.load();
  CHECK(loop.enter());
  CHECK(engine->on_engine_thread());
  loop.submit([] {});
  CHECK_EQ(wakes.load(), before);
  CHECK(loop.has_tasks());
  loop.leave();
  CHECK_EQ(wakes.load(), before + 1);
  // From outside it is asked for at once, and once for all that follow.
  loop.submit([] {});
  CHECK_EQ(wakes.load(), before + 1);
  CHECK(loop.enter());
  loop.pump();
  loop.leave();
  CHECK(!loop.has_tasks());
  before = wakes.load();
  loop.submit([] {});
  loop.submit([] {});
  CHECK_EQ(wakes.load(), before + 1);
  // More tasks than one pump() runs: the rest gets its wake.
  std::function<void()> again;
  int rounds = 0;
  again = [&] {
    if (++rounds < 100) loop.submit(again);
  };
  loop.submit(again);
  before = wakes.load();
  CHECK(loop.enter());
  loop.pump();
  CHECK(rounds < 100);
  loop.leave();
  CHECK_EQ(wakes.load(), before + 1);
  while (rounds < 100) {
    CHECK(loop.enter());
    loop.pump();
    loop.leave();
  }
  engine->stop();
  CHECK(!loop.try_submit([] {}));
  CHECK(!loop.enter());
}

// The timers of a manual loop: the loop knows when the earliest is due, so
// that it is served then and at no other time.
void test_manual_loop_timers() {
  auto engine = Engine::create(1);
  std::atomic<int> wakes{0};
  IoThread& loop = engine->add_manual([&] { ++wakes; });
  const auto never = Clock::time_point::max();
  auto serve = [&] {
    CHECK(loop.enter());
    loop.pump();
    loop.leave();
  };
  CHECK(loop.next_timer() == never);
  int fired = 0, aborted = 0;
  auto count = [&](const asio::error_code& ec) { ++(ec ? aborted : fired); };
  {
    Timer a(loop), b(loop, std::chrono::milliseconds(40));
    CHECK(loop.next_timer() == never);  // nobody waits for it yet
    CHECK(loop.enter());
    a.expires_after(std::chrono::seconds(60));
    a.async_wait(count);
    CHECK(loop.next_timer() == a.expiry());
    b.async_wait(count);
    CHECK(loop.next_timer() == b.expiry());
    loop.leave();
    CHECK_EQ(wakes.load(), 0);  // whoever serves the loop looks at next_timer() itself
    serve();
    CHECK_EQ(fired, 0);
    std::this_thread::sleep_until(b.expiry());
    serve();
    CHECK_EQ(fired, 1);
    CHECK(loop.next_timer() == a.expiry());
    // Put off, and put off again: the earliest follows, and nothing fires.
    CHECK(loop.enter());
    CHECK_EQ(a.expires_after(std::chrono::seconds(30)), size_t{1});
    CHECK(loop.next_timer() == never);
    a.async_wait(count);
    CHECK(loop.next_timer() == a.expiry());
    loop.leave();
    CHECK_EQ(wakes.load(), 1);  // the cancelled wait has a handler that is ready
    serve();
    CHECK_EQ(aborted, 1);
    // Cancelled from another thread, as the last owner of a connection may be anywhere: the loop is woken for the
    // handler.
    const int before = wakes.load();
    std::thread([&] { a.cancel(); }).join();
    CHECK(loop.next_timer() == never);
    CHECK_EQ(wakes.load(), before + 1);
    serve();
    CHECK_EQ(aborted, 2);
    // Armed from another thread: the loop is woken to learn of it.
    std::thread([&] {
      b.expires_after(std::chrono::milliseconds(1));
      b.async_wait(count);
    }).join();
    CHECK_EQ(wakes.load(), before + 2);
    std::this_thread::sleep_until(b.expiry());
    serve();
    CHECK_EQ(fired, 2);
    CHECK(loop.next_timer() == never);
    // Two with the same deadline, and one of them goes.
    const auto at = Clock::now() + std::chrono::seconds(5);
    CHECK(loop.enter());
    a.expires_at(at);
    a.async_wait(count);
    b.expires_at(at);
    b.async_wait(count);
    a.cancel();
    CHECK(loop.next_timer() == at);
    b.cancel();
    CHECK(loop.next_timer() == never);
    loop.pump();
    loop.leave();
    CHECK_EQ(aborted, 4);
    // A Deadline is such a timer; moving it later arms nothing new.
    Deadline d(loop);
    int expired = 0;
    d.on_expire([&] { ++expired; });
    CHECK(loop.enter());
    d.expire_after(0.03);
    const auto first = loop.next_timer();
    CHECK(first != never);
    d.expire_after(0.06);
    CHECK(loop.next_timer() == first);
    loop.leave();
    std::this_thread::sleep_until(first);
    serve();  // early: armed again for the rest
    CHECK_EQ(expired, 0);
    CHECK(loop.next_timer() > first);
    CHECK(loop.next_timer() != never);
    std::this_thread::sleep_until(loop.next_timer());
    serve();
    CHECK_EQ(expired, 1);
    CHECK(loop.next_timer() == never);
    // One that is destroyed while it waits is forgotten.
    {
      Timer gone(loop, std::chrono::seconds(9));
      gone.async_wait(count);
      CHECK(loop.next_timer() == gone.expiry());
    }
    CHECK(loop.next_timer() == never);
    serve();
    CHECK_EQ(aborted, 5);
  }
  // A timer of a thread's loop is asio's: nothing is noted.
  Timer plain(engine->at(0), std::chrono::milliseconds(1));
  std::promise<void> done;
  plain.async_wait([&](const asio::error_code&) { done.set_value(); });
  done.get_future().wait();
  engine->stop();
}

// An idle connection with its keep-alive timeout: the loop is not woken until that is due, and closes it then.
void test_manual_loop_is_quiet(bool tls) {
  TempCert cert;
  ServerConfig cfg;
  cfg.timeouts.keepalive = 0.3;
  Rig rig(true, who, tls ? server_tls(cert) : nullptr, cfg);
  Conn c(rig);
  if (tls) CHECK(c.start_tls());
  CHECK(!c.get().empty());
  const auto due = rig.loop->next_timer();
  CHECK(due != Clock::time_point::max());
  CHECK(due > Clock::now() + std::chrono::milliseconds(150));
  CHECK(due < Clock::now() + std::chrono::milliseconds(400));
  const int wakes = rig.wakes.load();
  std::this_thread::sleep_until(due);
  CHECK_EQ(rig.wakes.load(), wakes);  // nothing asked for the loop meanwhile
  CHECK(c.closed());
  CHECK(rig.idle());
  // Nothing is left that would need the loop again.
  rig.pump();
  CHECK(rig.loop->next_timer() == Clock::time_point::max());
  CHECK(!rig.loop->has_tasks());
  rig.srv->stop(0);
}

// One plaintext write of several parts: small ones reach the peer in one output(), each as a whole, and
// what the peer does inside that call finds the write where it is.
void test_small_parts_are_joined() {
  constexpr size_t kJoined = 16 * 1024;
  constexpr size_t kChunk = MemoryTransport::kOutputChunk;
  struct Pieces final : MemoryTransport::Peer {
    std::vector<std::string>& got;
    std::function<void()> inside;
    explicit Pieces(std::vector<std::string>& g) : got(g) {}
    void output(std::string_view data) override {
      got.emplace_back(data);
      if (inside) inside();
      CHECK(data == got.back());  // still there, and the same, whatever was called from inside
    }
    void input_wanted(bool) override {}
    void closed(bool) override {}
    void abandoned() override {}
  };
  auto engine = Engine::create(1);
  IoThread& loop = engine->add_manual([] {});
  auto serve = [&] {
    CHECK(loop.enter());
    loop.pump();
    loop.leave();
  };
  enum class Inside { nothing, pause, lose, reset, close };
  auto run = [&](const std::vector<size_t>& parts, const std::vector<size_t>& expected, Inside what = Inside::nothing) {
    std::vector<std::string> got;
    auto peer = std::make_unique<Pieces>(got);
    Pieces& p = *peer;
    auto t = std::make_shared<MemoryTransport>(loop, kPeer, nullptr, std::move(peer));
    CHECK(t->watch_loop());
    std::string all;
    std::vector<asio::const_buffer> bufs;
    size_t total = 0;
    for (size_t n : parts) {
      bufs.push_back(asio::buffer(kBig.data() + total, n));
      total += n;
    }
    all = kBig.substr(0, total);
    int done = 0;
    asio::error_code error;
    size_t written = 0;
    p.inside = [&] {
      if (what == Inside::pause) t->pause_output(true);
      if (what == Inside::lose) t->lost();
      if (what == Inside::reset) t->peer_reset();
      if (what == Inside::close) t->close();
    };
    CHECK(loop.enter());
    t->write(bufs, [&](const asio::error_code& ec, size_t n) {
      ++done;
      error = ec;
      written = n;
    });
    loop.leave();
    serve();
    if (what == Inside::pause) {
      for (size_t i = 1; i < expected.size(); ++i) {
        CHECK_EQ(got.size(), i);  // nothing more while the peer takes no output
        CHECK_EQ(done, 0);
        CHECK(loop.enter());
        t->pause_output(false);
        loop.leave();
        serve();
      }
      CHECK(loop.enter());
      t->pause_output(false);
      loop.leave();
      serve();
    }
    CHECK_EQ(done, 1);
    if (what == Inside::lose || what == Inside::reset || what == Inside::close) {
      CHECK_EQ(got.size(), size_t{1});
      CHECK_EQ(got.at(0).size(), expected.at(0));
      CHECK(got.at(0) == all.substr(0, expected.at(0)));
      CHECK(error == (what == Inside::close ? asio::error::operation_aborted : asio::error::connection_reset));
    } else {
      std::vector<size_t> sizes;
      std::string joined;
      for (const auto& piece : got) {
        sizes.push_back(piece.size());
        joined += piece;
      }
      CHECK(sizes == expected);
      CHECK(joined == all);
      CHECK(!error);
      CHECK_EQ(written, total);
    }
    CHECK(loop.enter());
    t->close();
    loop.leave();
    serve();
  };
  for (Inside what : {Inside::nothing, Inside::pause, Inside::lose, Inside::reset, Inside::close}) {
    run({100, 2}, {102}, what);                           // a head and its body
    run({0, 100, 0, 0, 2, 0}, {102}, what);               // empty parts
    run({100, kJoined - 100}, {kJoined}, what);           // exactly full
    run({100, kJoined - 99}, {100, kJoined - 99}, what);  // one byte too many: not split
    run({100, 200000, 2}, {100, kChunk, kChunk, kChunk, 200000 - 3 * kChunk + 2}, what);
    run({70000, 10, 20}, {kChunk, 70000 - kChunk + 30}, what);  // the rest of a large part, and small ones
    run({9000, 9000, 9000}, {9000, 9000, 9000}, what);          // no two fit
    run({5, 9000, 5, 9000, 5}, {9010, 9005}, what);
    run({kChunk, kChunk + 1}, {kChunk, kChunk, 1}, what);
  }
}

// The peer calls from inside output(), and its turn comes in a task of the loop: one that could
// not be posted for want of memory is posted by the next call, and one that has no memory when it
// runs ends the transport, as the peer's own call would have, and takes nothing out of the loop.
void test_a_call_from_inside_output_without_memory() {
  constexpr size_t kChunk = MemoryTransport::kOutputChunk;
  struct Inside final : MemoryTransport::Peer {
    std::function<void(int)> inside;  // with the number of the output() call
    int outputs = 0, ends = 0;
    bool was_reset = false;
    void output(std::string_view) override {
      const int n = ++outputs;
      if (inside) inside(n);
    }
    void input_wanted(bool) override {}
    void closed(bool reset) override {
      ++ends;
      was_reset = reset;
    }
    void abandoned() override {}
  };
  auto engine = Engine::create(1);
  IoThread& loop = engine->add_manual([] {});
  struct Made {
    std::shared_ptr<MemoryTransport> t;
    Inside* peer;
  };
  auto make = [&] {
    auto peer = std::make_unique<Inside>();
    Inside* p = peer.get();
    auto t = std::make_shared<MemoryTransport>(loop, kPeer, nullptr, std::move(peer));
    CHECK(t->watch_loop());
    return Made{std::move(t), p};
  };
  const std::vector<asio::const_buffer> two{asio::buffer(kBig.data(), kChunk), asio::buffer(kBig.data(), kChunk)};
  {  // No memory to post the task: the bytes stay, and the next call from inside posts it.
    auto [t, peer] = make();
    std::string got(16, '\0');
    size_t read = 0;
    int reads = 0, written = 0, thrown = 0;
    peer->inside = [&, t = t.get()](int n) {
      if (n == 1) {
        t_fail_in = 1;
        t_fail_stays = true;
        try {
          t->feed("ab");
        } catch (const std::bad_alloc&) {
          ++thrown;
        }
        t_fail_in = 0;
        t_fail_stays = false;
      } else {
        t->feed("cd");
      }
    };
    CHECK(loop.enter());
    t->read_some(asio::buffer(got), [&](const asio::error_code& ec, size_t n) {
      CHECK(!ec);
      read = n;
      ++reads;
    });
    t->write(two, [&](const asio::error_code& ec, size_t) {
      CHECK(!ec);
      ++written;
    });
    for (int i = 0; i < 4; ++i) loop.pump();
    CHECK_EQ(peer->outputs, 2);
    CHECK_EQ(thrown, 1);
    CHECK_EQ(written, 1);
    CHECK_EQ(reads, 1);
    CHECK(got.substr(0, read) == "abcd");
    t->close();
    loop.pump();
    loop.leave();
  }
  {  // No memory when the task runs, in the read that it completes: the transport ends as reset.
    auto [t, peer] = make();
    std::string got(16, '\0');
    int reads = 0, written = 0;
    peer->inside = [&, t = t.get()](int n) {
      if (n == 1) t->feed("ab");
    };
    CHECK(loop.enter());
    t->read_some(asio::buffer(got), [&](const asio::error_code&, size_t) {
      ++reads;
      throw std::bad_alloc();  // the connection has no memory for what came
    });
    t->write(two, [&](const asio::error_code&, size_t) { ++written; });
    bool thrown = false;
    try {
      for (int i = 0; i < 4; ++i) loop.pump();
    } catch (const std::exception&) {
      thrown = true;
    }
    for (int i = 0; i < 4; ++i) loop.pump();
    CHECK(!thrown);
    CHECK_EQ(reads, 1);
    CHECK_EQ(written, 1);
    CHECK_EQ(peer->ends, 1);
    CHECK(peer->was_reset);
    t->close();
    loop.pump();
    loop.leave();
  }
}

}  // namespace

int main() {
  // Before the library allocates anything: its memory counts as well (peer_reset() frees some of it).
  CHECK_EQ(CRYPTO_set_mem_functions(counted_malloc, counted_realloc, counted_free), 1);
  for (bool manual : {false, true}) {
    const char* where = manual ? "manual loop" : "engine thread";
    std::fprintf(stderr, "[plain and tls, %s]\n", where);
    test_plain_and_tls(manual);
    for (bool tls : {false, true}) {
      std::fprintf(stderr, "[output stops while paused, %s, %s]\n", where, tls ? "tls" : "plain");
      test_output_stops_while_paused(manual, tls);
      std::fprintf(stderr, "[input is bounded, %s, %s]\n", where, tls ? "tls" : "plain");
      test_input_is_bounded(manual, tls);
    }
    std::fprintf(stderr, "[tls output waits while paused, %s]\n", where);
    test_tls_output_waits_while_paused(manual);
    std::fprintf(stderr, "[a tls feed beyond INT_MAX, %s]\n", where);
    test_tls_feed_beyond_int_max(manual);
    std::fprintf(stderr, "[refusals and the declared port, %s]\n", where);
    test_refusals_and_the_declared_port(manual);
    std::fprintf(stderr, "[churn, limits and stop, %s]\n", where);
    test_churn_limits_and_stop(manual);
  }
  for (bool manual : {false, true})
    for (bool tls : {false, true}) {
      std::fprintf(stderr, "[reset, %s, %s]\n", manual ? "manual loop" : "engine thread", tls ? "tls" : "plain");
      test_reset(manual, tls);
      std::fprintf(stderr, "[calls from inside output()]\n");
      for (int requests : {1, 20}) {  // 1: over TLS the end comes inside the server's handshake flight
        test_calls_from_inside_output(manual, tls, false, requests);
        test_calls_from_inside_output(manual, tls, true, requests);
      }
    }
  for (bool manual : {false, true}) {
    for (bool tls : {false, true}) {
      const char* where = manual ? "manual loop" : "engine thread";
      for (bool reset : {false, true}) {
        std::fprintf(stderr, "[the peer %s with input unread, %s, %s]\n", reset ? "resets" : "closes", where,
                     tls ? "tls" : "plain");
        test_peer_goes_with_input_unread(manual, tls, reset);
      }
      std::fprintf(stderr, "[a backlog is not copied, %s, %s]\n", where, tls ? "tls" : "plain");
      test_a_backlog_is_not_copied(manual, tls);
      std::fprintf(stderr, "[the peer resets elsewhere, %s, %s]\n", where, tls ? "tls" : "plain");
      test_peer_reset_elsewhere(manual, tls);
    }
    std::fprintf(stderr, "[the tls handshake from the backlog, %s]\n", manual ? "manual loop" : "engine thread");
    test_tls_handshake_from_the_backlog(manual);
    std::fprintf(stderr, "[a tls feed behind the backlog, %s]\n", manual ? "manual loop" : "engine thread");
    test_tls_feed_behind_the_backlog(manual);
    std::fprintf(stderr, "[a tls backlog without memory, %s]\n", manual ? "manual loop" : "engine thread");
    test_tls_backlog_without_memory(manual);
    std::fprintf(stderr, "[the peer resets, HTTP/2, %s]\n", manual ? "manual loop" : "engine thread");
    test_peer_reset_h2(manual);
    for (bool h2 : {false, true})
      for (bool whole_server : {false, true}) {
        std::fprintf(stderr, "[a stop while the first request is dispatched, %s, %s, %s]\n",
                     manual ? "manual loop" : "engine thread", h2 ? "HTTP/2" : "HTTP/1.1",
                     whole_server ? "the server" : "the listener");
        test_a_stop_while_the_first_request_is_dispatched(manual, h2, whole_server);
      }
  }
  std::fprintf(stderr, "[a loop that nobody serves]\n");
  test_a_loop_that_nobody_serves();
  std::fprintf(stderr, "[small parts of a plaintext write are joined]\n");
  test_small_parts_are_joined();
  std::fprintf(stderr, "[a call from inside output() without memory]\n");
  test_a_call_from_inside_output_without_memory();
  std::fprintf(stderr, "[engine dropped with a manual loop]\n");
  test_engine_dropped();
  test_engine_dropped_in_the_handshake();
  std::fprintf(stderr, "[a manual loop is retired]\n");
  test_loop_retired();
  std::fprintf(stderr, "[manual loop from other threads]\n");
  test_manual_loop_from_other_threads();
  test_manual_loop_without_memory_to_wake();
  std::fprintf(stderr, "[timers of a manual loop]\n");
  test_manual_loop_timers();
  for (bool tls : {false, true}) {
    std::fprintf(stderr, "[a manual loop is quiet, %s]\n", tls ? "tls" : "plain");
    test_manual_loop_is_quiet(tls);
  }
  return finish_tests("test_memory_stream");
}
