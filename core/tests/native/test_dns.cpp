// The native DNS resolver (client/dns.cpp) against a nameserver that never
// answers: cancellation, timeouts, shared lookups, close, the lookup queue,
// the hosts file, and the lifetime paths (resolver dropped off its thread,
// engine stopped mid-lookup) that the sanitizer build must see free of
// use-after-free and leaks.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <ctime>

#include <future>
#include <thread>

#include "client/dns.hpp"
#include "client/pool.hpp"
#include "test_h2_common.hpp"
#include "test_h3_common.hpp"

using namespace wh;
using namespace wh::test;

namespace {

// A bound UDP socket nobody reads: queries to it are never answered.
struct BlackHole {
  int fd = -1;
  uint16_t port = 0;
  BlackHole() {
    fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
    port = ntohs(a.sin_port);
  }
  ~BlackHole() { ::close(fd); }
  std::string server() const { return "127.0.0.1:" + std::to_string(port); }
};

template <class F>
auto on_io(IoThread& io, F f) -> decltype(f()) {
  std::promise<decltype(f())> p;
  io.submit([&] {
    if constexpr (std::is_void_v<decltype(f())>) {
      f();
      p.set_value();
    } else {
      p.set_value(f());
    }
  });
  return p.get_future().get();
}

struct Outcome {
  DnsAnswer answer;
  Error error;
};

struct Pending {
  std::shared_ptr<std::promise<Outcome>> p = std::make_shared<std::promise<Outcome>>();
  std::future<Outcome> f = p->get_future();
  DnsCb cb() {
    auto pp = p;
    return [pp](DnsAnswer a, Error e) { pp->set_value(Outcome{std::move(a), std::move(e)}); };
  }
  bool ready(int ms = 3000) { return f.wait_for(std::chrono::milliseconds(ms)) == std::future_status::ready; }
};

DnsOptions options(const BlackHole& hole) {
  DnsOptions o;
  o.enabled = true;
  o.nameservers = {hole.server()};
  o.timeout_ms = 100;
  o.tries = 16;  // c-ares keeps retrying: only the caller ends the lookup
  return o;
}

void test_cancel_ends_the_lookup() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a;
  auto w = on_io(io, [&] { return r->resolve("slow.test", 0, a.cb()); });
  std::this_thread::sleep_for(std::chrono::milliseconds(150));
  CHECK(!a.ready(0));
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(1));
  on_io(io, [&] { w->cancel(); });
  CHECK(a.ready());
  CHECK(a.f.get().error.kind == ErrorKind::cancelled);
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));
  on_io(io, [&] { w->cancel(); });  // idempotent
}

void test_caller_timeout() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a;
  auto t0 = Clock::now();
  on_io(io, [&] { r->resolve("slow.test", 0.3, a.cb()); });
  CHECK(a.ready());
  auto took = std::chrono::duration<double>(Clock::now() - t0).count();
  Outcome o = a.f.get();
  CHECK(o.error.kind == ErrorKind::timeout);
  CHECK(o.error.detail == ErrorDetail::connect_timeout);
  CHECK(took >= 0.25 && took < 2.0);
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));
}

void test_shared_lookup_lives_until_the_last_waiter_leaves() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a, b;
  auto wa = on_io(io, [&] { return r->resolve("slow.test", 0, a.cb()); });
  auto wb = on_io(io, [&] { return r->resolve("SLOW.test", 0, b.cb()); });  // names are case-insensitive
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(1));
  on_io(io, [&] { wa->cancel(); });
  CHECK(a.ready());
  CHECK(!b.ready(200));
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(1));
  on_io(io, [&] { wb->cancel(); });
  CHECK(b.ready());
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));
}

void test_cancel_tag() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a, b;
  on_io(io, [&] { r->resolve("one.test", 0, a.cb(), "dial x"); });
  on_io(io, [&] { r->resolve("two.test", 0, b.cb(), "dial y"); });
  on_io(io, [&] { r->cancel_tag("dial x"); });
  CHECK(a.ready());
  CHECK(a.f.get().error.kind == ErrorKind::cancelled);
  CHECK(!b.ready(100));
  on_io(io, [&] { r->cancel_tag(""); });  // no-op
  on_io(io, [&] { r->close(); });
  CHECK(b.ready());
  CHECK(b.f.get().error.kind == ErrorKind::closed);
}

void test_close() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a, b, c;
  on_io(io, [&] { r->resolve("one.test", 5, a.cb()); });
  on_io(io, [&] { r->resolve("two.test", 0, b.cb()); });
  on_io(io, [&] { r->close(); });
  CHECK(a.ready() && b.ready());
  CHECK(a.f.get().error.kind == ErrorKind::closed);
  CHECK(b.f.get().error.kind == ErrorKind::closed);
  on_io(io, [&] { r->resolve("three.test", 0, c.cb()); });
  CHECK(c.ready());
  CHECK(c.f.get().error.kind == ErrorKind::closed);
}

void test_resolver_dropped_off_thread_mid_lookup() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a;
  on_io(io, [&] { r->resolve("slow.test", 0, a.cb()); });
  r.reset();  // ~DnsResolver here, on the test thread: ends the lookups on the I/O thread
  CHECK(a.ready());
  CHECK(a.f.get().error.kind == ErrorKind::closed);
}

void test_engine_stopped_mid_lookup() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a;
  std::weak_ptr<DnsWaiter> waiter = on_io(io, [&] { return r->resolve("slow.test", 0, a.cb()); });
  CHECK(!waiter.expired());
  engine->stop();
  r.reset();
  engine.reset();
  CHECK(waiter.expired());
  CHECK_EQ(a.p.use_count(), 1L);  // the callback no longer owns the promise
}

void test_fork_with_pending_lookup() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a;
  on_io(io, [&] { r->resolve("slow.test", 0, a.cb()); });
  const auto pid = ::fork();
  if (pid == 0) {
    ::alarm(5);
    r.reset();  // the parent's I/O thread is gone
    ::_exit(0);
  }
  CHECK(pid > 0);
  if (pid > 0) {
    int status = 0;
    CHECK(::waitpid(pid, &status, 0) == pid);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  }
  r.reset();
  const bool ready = a.ready();
  CHECK(ready);
  if (ready) CHECK(a.f.get().error.kind == ErrorKind::closed);
}

void test_literals_bad_names_and_bad_config() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  Pending a, b, c;
  on_io(io, [&] { r->resolve("::ffff:192.0.2.1", 0, a.cb()); });
  CHECK(a.ready());
  Outcome o = a.f.get();
  CHECK(!o.error);
  CHECK(o.answer.addresses.size() == 1 && o.answer.addresses[0].to_string() == "192.0.2.1");
  on_io(io, [&] { r->resolve("bad name", 0, b.cb()); });
  CHECK(b.ready());
  CHECK(b.f.get().error.kind == ErrorKind::invalid);
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));

  DnsOptions bad = options(hole);
  bad.nameservers = {"dns.example"};
  CHECK(validate_dns_options(bad).kind == ErrorKind::invalid);
  for (const char* s : {"1.2.3.4:", "[::1", "[::1]x", "[::1]:", "1.2.3.4:0", "1.2.3.4:65536", "fe80::1%1", ""}) {
    DnsOptions o = options(hole);
    o.nameservers = {s};
    CHECK(validate_dns_options(o).kind == ErrorKind::invalid);
  }
  for (const char* s : {"1.2.3.4", "1.2.3.4:53", "::1", "[::1]", "[::1]:5353"}) {
    DnsOptions o = options(hole);
    o.nameservers = {s};
    CHECK(!validate_dns_options(o));
  }
  auto broken = DnsResolver::create(io, bad);
  on_io(io, [&] { broken->resolve("a.test", 0, c.cb()); });
  CHECK(c.ready());
  CHECK(c.f.get().error.kind == ErrorKind::invalid);
  CHECK_EQ(on_io(io, [&] { return broken->lookups(); }), size_t(0));
}

void test_bounds_and_queue() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  // Fill every lookup slot; the next names queue instead of failing.
  std::vector<Pending> pend(kMaxDnsLookups);
  std::vector<std::shared_ptr<DnsWaiter>> ws;
  on_io(io, [&] {
    for (size_t i = 0; i < pend.size(); ++i)
      ws.push_back(r->resolve("n" + std::to_string(i) + ".test", 0, pend[i].cb(), i == 0 ? "first" : ""));
  });
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), kMaxDnsLookups);
  Pending queued, timed, cancelled, joined, tagged;
  auto wq = on_io(io, [&] { return r->resolve("q1.test", 0, queued.cb()); });
  on_io(io, [&] { r->resolve("q2.test", 0.2, timed.cb()); });
  auto wc = on_io(io, [&] { return r->resolve("q3.test", 0, cancelled.cb()); });
  on_io(io, [&] { r->resolve("q4.test", 0, tagged.cb(), "dial q4"); });
  // A name already resolving joins its lookup at once (no slot needed).
  auto wj = on_io(io, [&] { return r->resolve("N1.test", 0, joined.cb()); });
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(4));
  CHECK(!queued.ready(100));
  // A queued caller's own deadline still applies ...
  CHECK(timed.ready());
  CHECK(timed.f.get().error.kind == ErrorKind::timeout);
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(3));
  // ... and so do cancellation and tags: each leaves the queue at once.
  on_io(io, [&] { wc->cancel(); });
  CHECK(cancelled.ready());
  CHECK(cancelled.f.get().error.kind == ErrorKind::cancelled);
  on_io(io, [&] { r->cancel_tag("dial q4"); });
  CHECK(tagged.ready());
  CHECK(tagged.f.get().error.kind == ErrorKind::cancelled);
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(1));
  // A slot frees: the oldest queued name starts.
  on_io(io, [&] { ws[0]->cancel(); });
  CHECK(pend[0].ready());
  for (int i = 0; i < 100 && on_io(io, [&] { return r->queued(); }) != 0; ++i)
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(0));
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), kMaxDnsLookups);
  CHECK(!queued.ready(0));
  on_io(io, [&] { wq->cancel(); });
  CHECK(queued.ready());
  CHECK(queued.f.get().error.kind == ErrorKind::cancelled);

  // Waiters (resolving or queued) are bounded: beyond the cap, fail at once.
  std::vector<Pending> more(kMaxDnsWaiters);
  on_io(io, [&] {
    for (size_t i = 0; i < more.size(); ++i) r->resolve("m" + std::to_string(i) + ".test", 0, more[i].cb());
  });
  size_t accepted = 0;
  while (accepted < more.size() && !more[accepted].ready(accepted == 0 ? 200 : 0)) ++accepted;
  // Those already waiting (about 256) leave room for the rest of the cap.
  CHECK(accepted > kMaxDnsWaiters - kMaxDnsLookups - 8 && accepted < kMaxDnsWaiters - kMaxDnsLookups + 8);
  for (size_t i = accepted; i < more.size(); ++i) {
    CHECK(more[i].ready());
    Outcome o = more[i].f.get();
    CHECK(o.error.kind == ErrorKind::connect);
    CHECK(o.error.message.find("too many DNS lookups") != std::string::npos);
  }
  CHECK(on_io(io, [&] { return r->queued(); }) + 8 > accepted);
  // close() fails the queued callers too.
  on_io(io, [&] { r->close(); });
  for (size_t i = 0; i < accepted; ++i) {
    CHECK(more[i].ready());
    CHECK(more[i].f.get().error.kind == ErrorKind::closed);
  }
  CHECK(joined.ready());
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(0));
  (void)wj;
}

void test_queued_callers_when_resolver_dropped() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  std::vector<Pending> pend(kMaxDnsLookups + 2);
  on_io(io, [&] {
    for (size_t i = 0; i < pend.size(); ++i) r->resolve("n" + std::to_string(i) + ".test", 0, pend[i].cb());
  });
  CHECK_EQ(on_io(io, [&] { return r->queued(); }), size_t(2));
  r.reset();
  for (auto& p : pend) CHECK(p.ready());
  CHECK(pend.back().f.get().error.kind == ErrorKind::closed);
}

struct TempFile {
  std::string path;
  TempFile() {
    char tmpl[] = "/tmp/wh_dns_hosts_XXXXXX";
    int fd = ::mkstemp(tmpl);
    if (fd >= 0) ::close(fd);
    path = tmpl;
  }
  ~TempFile() { ::unlink(path.c_str()); }
  void write(const std::string& text, bool backdate) const {
    FILE* f = std::fopen(path.c_str(), "w");
    std::fwrite(text.data(), 1, text.size(), f);
    std::fclose(f);
    if (backdate) {
      // c-ares re-reads a file modified in the second it was parsed: make
      // this one clearly older so the parsed copy is kept.
      timeval tv[2] = {{::time(nullptr) - 60, 0}, {::time(nullptr) - 60, 0}};
      ::utimes(path.c_str(), tv);
    }
  }
};

double resolve_many(IoThread& io, const std::shared_ptr<DnsResolver>& r, const std::vector<std::string>& names,
                    std::vector<Outcome>* out = nullptr) {
  std::vector<Pending> pend(names.size());
  auto t0 = Clock::now();
  on_io(io, [&] {
    for (size_t i = 0; i < names.size(); ++i) r->resolve(names[i], 2.0, pend[i].cb());
  });
  for (auto& p : pend) {
    CHECK(p.ready(10000));
    if (out) out->push_back(p.f.get());
  }
  return std::chrono::duration<double>(Clock::now() - t0).count();
}

void test_hosts_file_is_parsed_once() {
  BlackHole hole;
  TempFile hosts;
  std::string text;
  for (int i = 0; i < 120000; ++i)
    text += "10." + std::to_string(i >> 16) + "." + std::to_string((i >> 8) & 255) + "." + std::to_string(i & 255) +
            " h" + std::to_string(i) + ".test alias" + std::to_string(i) + ".test\n";
  hosts.write(text, true);
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  DnsOptions o = options(hole);
  o.hosts_file = hosts.path;
  auto r = DnsResolver::create(io, o);
  std::vector<Outcome> first;
  double parse = resolve_many(io, r, {"h7.test"}, &first);
  CHECK(!first[0].error);
  CHECK(first[0].answer.addresses.size() == 1 && first[0].answer.addresses[0].to_string() == "10.0.0.7");
  std::vector<std::string> names;
  for (int i = 0; i < 20; ++i) names.push_back("h" + std::to_string(1000 * i + 1) + ".test");
  std::vector<Outcome> many;
  double twenty = resolve_many(io, r, names, &many);
  for (auto& m : many) CHECK(!m.error && m.answer.addresses.size() == 1);
  // Parsed once per change, not once per lookup (which would take ~20x).
  std::fprintf(stderr, "  first lookup %.3fs, 20 more %.3fs\n", parse, twenty);
  CHECK(twenty < parse * 4);
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));  // never reached DNS

  // A changed file is read again.
  hosts.write("192.0.2.9 fresh.test\n192.0.2.1 dotted.test.\n192.0.2.3 both.test.\n192.0.2.4 both.test\n", false);
  std::vector<Outcome> fresh;
  resolve_many(io, r, {"fresh.test", "FRESH.test.", "dotted.test.", "both.test.", "both.test"}, &fresh);
  CHECK(!fresh[0].error && fresh[0].answer.addresses[0].to_string() == "192.0.2.9");
  CHECK(!fresh[1].error && fresh[1].answer.addresses == fresh[0].answer.addresses);
  CHECK(!fresh[2].error && fresh[2].answer.addresses.at(0).to_string() == "192.0.2.1");
  CHECK(!fresh[3].error && fresh[3].answer.addresses.at(0).to_string() == "192.0.2.3");
  CHECK(!fresh[4].error && fresh[4].answer.addresses.at(0).to_string() == "192.0.2.4");
  // Stripping one dot must not turn an empty label into a dotted hosts entry.
  std::vector<Outcome> malformed;
  resolve_many(io, r, {"dotted.test.."}, &malformed);
  CHECK(malformed[0].error.kind == ErrorKind::invalid);
  CHECK(malformed[0].answer.addresses.empty());
  // Names not in the file still go to DNS (here: a server that never answers).
  Pending dns;
  auto w = on_io(io, [&] { return r->resolve("h7.test", 0, dns.cb()); });
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(1));
  on_io(io, [&] { w->cancel(); });
  CHECK(dns.ready());
}

void test_localhost_names() {
  BlackHole hole;
  TempFile hosts;
  hosts.write("", true);
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  DnsOptions o = options(hole);
  o.hosts_file = hosts.path;
  for (const char* file : {"", "/nonexistent/hosts"}) {
    if (*file) o.hosts_file = file;
    auto r = DnsResolver::create(io, o);
    std::vector<Outcome> out;
    resolve_many(io, r, {"localhost", "localhost.", "LOCALHOST.", "foo.localhost.", "Foo.LocalHost"}, &out);
    for (auto& x : out) {
      CHECK(!x.error);
      bool loopback = !x.answer.addresses.empty();
      for (auto& a : x.answer.addresses) loopback = loopback && a.is_loopback();
      CHECK(loopback);
    }
    CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(0));  // never sent to DNS
  }
}

// A connect resolving natively owns no reference back to the resolver: when
// the resolver goes (pool dropped, engine stopping) the lookup ends, and
// nothing keeps the channel, its sockets or the connector alive.
void test_connect_does_not_keep_the_resolver_alive(bool h3) {
  BlackHole hole;
  for (bool stop_engine : {false, true}) {
    auto engine = Engine::create(1);
    IoThread& io = engine->at(0);
    auto r = DnsResolver::create(io, options(hole));
    std::weak_ptr<DnsResolver> weak_r = r;
    auto sentinel = std::make_shared<int>(0);
    std::weak_ptr<int> weak_s = sentinel;
    auto done = std::make_shared<std::promise<Error>>();
    auto fut = done->get_future();
    on_io(io, [&] {
      ConnectSpec spec;
      spec.origin.scheme = h3 ? "https" : "http";
      spec.origin.host = "slow.test";
      spec.origin.port = h3 ? 443 : 80;
      spec.timeout = 30;
      spec.dns = DnsUse{r, "dial slow"};
      if (h3) {
        connect_h3(io, spec.origin, spec.origin.port, h3test::client_quic_tls(), {}, spec.timeout, {},
                   std::move(spec.dns), [sentinel, done](std::shared_ptr<ClientConn>, Error e) {
                     done->set_value(std::move(e));
                   });
        return;
      }
      connect_transport(io, std::move(spec), [sentinel, done](std::shared_ptr<Transport>, std::shared_ptr<const TlsInfo>,
                                                               Error e) { done->set_value(std::move(e)); });
    });
    sentinel.reset();
    CHECK_EQ(on_io(io, [&] { return r->lookups(); }), size_t(1));
    if (stop_engine) engine->stop();
    r.reset();
    CHECK(weak_r.expired());
    if (!stop_engine) {
      const bool ready = fut.wait_for(std::chrono::seconds(3)) == std::future_status::ready;
      CHECK(ready);
      if (ready) CHECK(fut.get().kind == ErrorKind::closed);
    }
    engine.reset();
    CHECK(weak_s.expired());  // the connector (and its callback) are gone
  }
}

// Hold the proxy reply until the connector is the only owner of its settings.
void test_proxy_auth_after_pool_destruction() {
  using asio::ip::tcp;
  asio::io_context ctx;
  tcp::acceptor listener(ctx, {asio::ip::address_v4::loopback(), 0});
  tcp::socket peer(ctx);
  auto engine = Engine::create(1);
  PoolOptions opts;
  opts.proxy.scheme = "socks5";
  opts.proxy.host = "127.0.0.1";
  opts.proxy.port = listener.local_endpoint().port();
  opts.proxy.username = "user";
  opts.proxy.password = "secret";
  auto pool = Pool::create(engine, std::move(opts));
  std::weak_ptr<Pool> weak = pool;
  ClientRequest req;
  req.origin.scheme = "http";
  req.origin.host = "target.test";
  req.origin.port = 80;
  auto abandoned = std::make_shared<std::promise<Error>>();
  auto result = abandoned->get_future();
  pool->request(std::move(req), [abandoned](std::shared_ptr<ClientResponse>, Error e) {
    abandoned->set_value(std::move(e));
  });

  std::string greeting(4, '\0');
  listener.async_accept(peer, [&](asio::error_code ec) {
    if (!ec) asio::async_read(peer, asio::buffer(greeting), [](asio::error_code, size_t) {});
  });
  ctx.run_for(std::chrono::seconds(3));
  CHECK(greeting == std::string("\x05\x02\x00\x02", 4));
  if (!ctx.stopped() || !peer.is_open()) return;

  pool.reset();
  CHECK(weak.expired());
  const bool ready = result.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  CHECK(ready);
  if (ready) CHECK(result.get().kind == ErrorKind::cancelled);

  ctx.restart();
  std::string auth(13, '\0');
  asio::write(peer, asio::buffer("\x05\x02", 2));
  asio::async_read(peer, asio::buffer(auth), [](asio::error_code, size_t) {});
  ctx.run_for(std::chrono::seconds(3));
  CHECK(auth == "\x01\x04user\x06secret");
}

void test_pool_stopped_mid_lookup(bool h3) {
  BlackHole hole;
  auto engine = Engine::create(1);
  PoolOptions opts;
  opts.dns = options(hole);
  if (h3) {
    opts.http3 = true;
    opts.tls = client_tls();
    opts.quic_tls = h3test::client_quic_tls();
  }
  auto pool = Pool::create(engine, std::move(opts));
  std::weak_ptr<Pool> weak_pool = pool;
  ClientRequest req;
  req.origin.scheme = h3 ? "https" : "http";
  req.origin.host = "slow.test";
  req.origin.port = h3 ? 443 : 80;
  req.version = h3 ? 3 : 1;
  auto sentinel = std::make_shared<int>(0);
  std::weak_ptr<int> weak = sentinel;
  // A WebSocket dial can share the same pending lookup. (Its connection counts until the handshake is over.)
  auto ws = req;
  ws.origin.scheme = "ws";
  pool->websocket(std::move(ws), {}, [sentinel](WsConnectResult, Error) {});
  pool->request(std::move(req), [sentinel](std::shared_ptr<ClientResponse>, Error) {});
  sentinel.reset();
  on_io(pool->io(), [] {});
  CHECK_EQ(pool->connection_count(), size_t(2));
  engine->stop();
  pool.reset();
  engine.reset();
  CHECK(weak_pool.expired());
  CHECK(weak.expired());
}

}  // namespace

int main() {
  std::fprintf(stderr, "[cancel]\n");
  test_cancel_ends_the_lookup();
  std::fprintf(stderr, "[caller timeout]\n");
  test_caller_timeout();
  std::fprintf(stderr, "[shared lookup]\n");
  test_shared_lookup_lives_until_the_last_waiter_leaves();
  std::fprintf(stderr, "[cancel_tag]\n");
  test_cancel_tag();
  std::fprintf(stderr, "[close]\n");
  test_close();
  std::fprintf(stderr, "[resolver dropped off thread]\n");
  test_resolver_dropped_off_thread_mid_lookup();
  std::fprintf(stderr, "[engine stopped mid-lookup]\n");
  test_engine_stopped_mid_lookup();
  test_fork_with_pending_lookup();
  std::fprintf(stderr, "[literals, bad names, bad config]\n");
  test_literals_bad_names_and_bad_config();
  std::fprintf(stderr, "[bounds and queue]\n");
  test_bounds_and_queue();
  std::fprintf(stderr, "[queued callers, resolver dropped]\n");
  test_queued_callers_when_resolver_dropped();
  std::fprintf(stderr, "[hosts file parsed once]\n");
  test_hosts_file_is_parsed_once();
  std::fprintf(stderr, "[localhost names]\n");
  test_localhost_names();
  std::fprintf(stderr, "[connect does not keep the resolver alive]\n");
  for (bool h3 : {false, true}) {
    test_connect_does_not_keep_the_resolver_alive(h3);
    test_pool_stopped_mid_lookup(h3);
  }
  test_proxy_auth_after_pool_destruction();
  return finish_tests("test_dns");
}
