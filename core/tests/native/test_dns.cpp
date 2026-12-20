// The native DNS resolver (client/dns.cpp) against a nameserver that never
// answers: cancellation, timeouts, shared lookups, close, and the lifetime
// paths (resolver dropped off its thread, engine stopped mid-lookup) that
// the sanitizer build must see free of use-after-free and leaks.
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <future>
#include <thread>

#include "client/dns.hpp"
#include "test_h2_common.hpp"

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
  Pending a;
  {
    auto engine = Engine::create(1);
    IoThread& io = engine->at(0);
    auto r = DnsResolver::create(io, options(hole));
    on_io(io, [&] { r->resolve("slow.test", 0, a.cb()); });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    engine->stop();  // drops the lookup's handlers: its destructor cleans up
    r.reset();
  }
  CHECK(true);  // reaching here without a sanitizer report is the test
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

void test_bounds() {
  BlackHole hole;
  auto engine = Engine::create(1);
  IoThread& io = engine->at(0);
  auto r = DnsResolver::create(io, options(hole));
  std::vector<Pending> pend(kMaxDnsLookups + 1);
  std::vector<std::shared_ptr<DnsWaiter>> ws;
  on_io(io, [&] {
    for (size_t i = 0; i < pend.size(); ++i)
      ws.push_back(r->resolve("n" + std::to_string(i) + ".test", 0, pend[i].cb()));
  });
  CHECK(pend.back().ready());
  Outcome o = pend.back().f.get();
  CHECK(o.error.kind == ErrorKind::connect);
  CHECK_EQ(on_io(io, [&] { return r->lookups(); }), kMaxDnsLookups);
  on_io(io, [&] { r->close(); });
  for (size_t i = 0; i + 1 < pend.size(); ++i) CHECK(pend[i].ready());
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
  std::fprintf(stderr, "[literals, bad names, bad config]\n");
  test_literals_bad_names_and_bad_config();
  std::fprintf(stderr, "[bounds]\n");
  test_bounds();
  return finish_tests("test_dns");
}
