// ClientLimiter: which addresses are one client, and which are exempt.
#include <atomic>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "server/client_limit.hpp"
#include "test_alloc_fail.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

static asio::ip::address ip(const char* s) { return asio::ip::make_address(s); }

static std::shared_ptr<ClientLimiter> limiter(size_t limit, std::vector<std::string> exempt = {}, unsigned bits = 64) {
  ServerLimits l;
  l.max_connections_per_client = limit;
  l.client_ipv6_prefix = bits;
  l.exempt_clients = std::move(exempt);
  return std::make_shared<ClientLimiter>(l);
}

// Whether `b` is refused while `a` has the only connection it may have.
static bool same_client(const char* a, const char* b, unsigned bits = 64) {
  auto l = limiter(1, {}, bits);
  ClientLimiter::SlotPtr s1, s2;
  CHECK(l->acquire(ip(a), s1) && s1);
  return !l->acquire(ip(b), s2);
}

static bool exempt(const char* network, const char* a) {
  auto l = limiter(1, {network});
  ClientLimiter::SlotPtr s1, s2;
  CHECK(l->acquire(ip(a), s1));
  return l->acquire(ip(a), s2);
}

int main() {
  CHECK(same_client("192.0.2.1", "192.0.2.1"));
  CHECK(!same_client("192.0.2.1", "192.0.2.2"));
  CHECK(same_client("192.0.2.1", "::ffff:192.0.2.1"));  // a dual-stack socket's view
  CHECK(!same_client("::ffff:192.0.2.1", "::ffff:192.0.2.2"));
  CHECK(same_client("2001:db8::1", "2001:db8::ffff:ffff:ffff:ffff"));
  CHECK(!same_client("2001:db8::1", "2001:db8:0:1::1"));
  CHECK(same_client("2001:db8:0:1::1", "2001:db8:0:ff::1", 56));
  CHECK(!same_client("2001:db8:0:1::1", "2001:db8:0:100::1", 56));
  CHECK(same_client("2001:db8:0:10::1", "2001:db8:0:1f::1", 60));  // not on a byte boundary
  CHECK(!same_client("2001:db8:0:10::1", "2001:db8:0:20::1", 60));
  CHECK(!same_client("2001:db8::1", "2001:db8::2", 128));
  CHECK(!same_client("0.0.0.1", "::1"));  // no mix-up of the families

  CHECK(exempt("10.0.0.0/8", "10.1.2.3"));
  CHECK(exempt("10.0.0.0/8", "::ffff:10.1.2.3"));
  CHECK(!exempt("10.0.0.0/8", "11.0.0.1"));
  CHECK(!exempt("::/0", "10.1.2.3"));
  CHECK(exempt("::/0", "2001:db8::1"));
  CHECK(!exempt("0.0.0.0/0", "2001:db8::1"));
  CHECK(exempt("192.0.2.128/25", "192.0.2.129"));
  CHECK(!exempt("192.0.2.128/25", "192.0.2.127"));

  // Which networks are exempt is known without a limit, too: there is more to ask it for than a slot.
  for (size_t limit : {size_t{0}, size_t{1}}) {
    auto l = limiter(limit, {"10.0.0.0/8", "2001:db8::/32", "192.0.2.7/32"});
    CHECK(l->exempt(ip("10.255.0.1")) && l->exempt(ip("::ffff:10.255.0.1")) && l->exempt(ip("192.0.2.7")));
    CHECK(l->exempt(ip("2001:db8:ffff::1")));
    CHECK(!l->exempt(ip("11.0.0.1")) && !l->exempt(ip("192.0.2.8")) && !l->exempt(ip("2001:db9::1")));
    CHECK(!l->exempt(ip("::10.0.0.1")));  // not IPv4-mapped: an IPv6 address of its own
    CHECK(!limiter(limit)->exempt(ip("10.0.0.1")));
  }
  CHECK(unmapped(ip("::ffff:192.0.2.1")) == ip("192.0.2.1"));
  CHECK(unmapped(ip("192.0.2.1")) == ip("192.0.2.1"));
  CHECK(unmapped(ip("2001:db8::1")) == ip("2001:db8::1"));
  CHECK(unmapped(ip("::ffff:0.0.0.0")).is_unspecified() && !ip("::ffff:0.0.0.0").is_unspecified());

  {  // A slot is given back when it goes; it outlives the limiter's owner.
    auto l = limiter(3);
    const auto a = ip("192.0.2.1");
    ClientLimiter::SlotPtr s[4];
    CHECK(l->acquire(a, s[0]) && l->acquire(a, s[1]) && l->acquire(a, s[2]) && !l->acquire(a, s[3]) && !s[3]);
    s[1].reset();
    CHECK(l->acquire(a, s[3]));
    s[0].reset();
    CHECK(l->acquire(a, s[2]));  // replaces the slot it held, which is given back
    CHECK(l->acquire(a, s[0]) && !l->acquire(a, s[1]));
    l.reset();
  }
  {  // Unverified addresses get half of the slots, counting all connections.
    auto l = limiter(4);
    const auto a = ip("192.0.2.1");
    ClientLimiter::SlotPtr s[5];
    CHECK(l->acquire(a, s[0]) && l->acquire(a, s[1], true) && !l->acquire(a, s[2], true) && !s[2]);
    CHECK(l->acquire(ip("192.0.2.2"), s[4], true));
    CHECK(l->acquire(a, s[2]) && l->acquire(a, s[3]));
    ClientLimiter::SlotPtr one;
    CHECK(!limiter(1)->acquire(a, one, true));
    CHECK(limiter(1, {"192.0.2.0/24"})->acquire(a, one, true) && !one);
  }
  {  // Several listeners at once don't take more than that either.
    auto l = limiter(4);
    std::atomic<int> held{0}, most{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
      threads.emplace_back([&] {
        for (int i = 0; i < 20000; ++i) {
          ClientLimiter::SlotPtr s;
          if (!l->acquire(ip("192.0.2.1"), s, true)) continue;
          int now = ++held, seen = most.load();
          while (now > seen && !most.compare_exchange_weak(seen, now)) {
          }
          std::this_thread::yield();
          --held;
        }
      });
    for (auto& t : threads) t.join();
    CHECK(most.load() <= 2);
  }
  {
    auto l = limiter(0);
    ClientLimiter::SlotPtr s;
    CHECK(!l->enabled() && l->acquire(ip("192.0.2.1"), s) && l->acquire(ip("192.0.2.1"), s, true) && !s);
  }

  {  // Out of memory: nothing is counted, and no entry stays behind for the client.
    auto l = limiter(2);
    const auto a = ip("192.0.2.1");
    size_t failed = 0;
    for (bool known : {false, true}) {
      ClientLimiter::SlotPtr held, s;
      if (known) CHECK(l->acquire(a, held));
      for (size_t nth = 1; nth < 10; ++nth) {
        const long live = test::t_live;
        bool thrown = false;
        test::t_fail_in = nth;
        try {
          CHECK(l->acquire(a, s));
        } catch (const std::bad_alloc&) {
          thrown = true;
        }
        test::t_fail_in = 0;
        if (!thrown) break;
        ++failed;
        CHECK(!s);
        CHECK(test::t_live == live);
      }
      ClientLimiter::SlotPtr rest, more;
      CHECK(s && l->acquire(a, rest) == !known && !l->acquire(a, more));
    }
    CHECK(failed == 3);  // the entry and the slot of a new client, the slot of a known one
  }

  for (const char* bad : {"", "10.0.0.0", "10.0.0.0/", "10.0.0.0/33", "::/129", "10.0.0.0/8x", "x/8", "10.0.0.0/-1"}) {
    bool thrown = false;
    try {
      limiter(1, {bad});
    } catch (const std::invalid_argument&) {
      thrown = true;
    }
    CHECK(thrown);
  }
  for (unsigned bits : {0u, 129u}) {
    bool thrown = false;
    try {
      limiter(1, {}, bits);
    } catch (const std::invalid_argument&) {
      thrown = true;
    }
    CHECK(thrown);
  }
  std::fprintf(stderr, "client limit: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
