// RefusalCounter: grouping, bounds, and which peers are named.
#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "server/refusals.hpp"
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

using Reason = RefusalReason;

static asio::ip::address ip(const char* s) { return asio::ip::make_address(s); }

// What was counted for `reason` and `client` (null: without one).
static uint64_t counted(const std::vector<RefusalCounter::Group>& groups, Reason reason, const char* client,
                        unsigned bits = 64) {
  uint64_t n = 0;
  for (const auto& g : groups) {
    const bool same = client ? g.client && *g.client == ClientAddress::client(ip(client), bits) : !g.client;
    if (g.reason == reason && same) n += g.count;
  }
  return n;
}

int main() {
  {
    RefusalCounter c(100, 64, {"10.0.0.0/8", "2001:db8:ffff::1/128"});
    CHECK(c.take().empty());
    c.count(Reason::malformed, ip("192.0.2.1"));
    c.count(Reason::malformed, std::string("::ffff:192.0.2.1"));
    c.count(Reason::slow_head, ip("192.0.2.1"));
    c.count(Reason::malformed, ip("2001:db8::1"));
    c.count(Reason::malformed, ip("2001:db8::ffff"));
    c.count(Reason::malformed, ip("2001:db8:0:1::1"));
    auto groups = c.take();
    CHECK(groups.size() == 4);
    CHECK(counted(groups, Reason::malformed, "192.0.2.1") == 2);
    CHECK(counted(groups, Reason::slow_head, "192.0.2.1") == 1);
    CHECK(counted(groups, Reason::malformed, "2001:db8::") == 2);
    CHECK(counted(groups, Reason::malformed, "2001:db8:0:1::") == 1);
    CHECK(c.take().empty());

    // Peers that are no client: proxies (compared before masking), Unix sockets, no address at all.
    for (const char* peer : {"10.1.2.3", "::ffff:10.1.2.3", "2001:db8:ffff::1", "0.0.0.0", "::", "", "unix"})
      c.count(Reason::unknown_host, std::string(peer));
    c.count(Reason::unknown_host);
    c.count(Reason::unknown_host, ip("2001:db8:ffff::2"));
    groups = c.take();
    CHECK(groups.size() == 2);
    CHECK(counted(groups, Reason::unknown_host, nullptr) == 8);
    CHECK(counted(groups, Reason::unknown_host, "2001:db8:ffff::") == 1);
  }
  {  // Past the bound, known pairs go on and new ones lose their client.
    RefusalCounter c(2, 64, {});
    for (const char* peer : {"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.1"})
      c.count(Reason::malformed, ip(peer));
    auto groups = c.take();
    CHECK(groups.size() == 3);
    CHECK(counted(groups, Reason::malformed, "192.0.2.1") == 2);
    CHECK(counted(groups, Reason::malformed, nullptr) == 2);
    c.count(Reason::malformed, ip("192.0.2.3"));  // take() made room
    CHECK(counted(c.take(), Reason::malformed, "192.0.2.3") == 1);
  }
  {  // Out of memory: counted without the client.
    RefusalCounter c(100, 64, {});
    test::t_fail_in = 1;
    c.count(Reason::malformed, ip("192.0.2.1"));
    CHECK(test::t_fail_in == 0 && test::t_failed == 1);
    CHECK(counted(c.take(), Reason::malformed, nullptr) == 1);
  }
  {  // Threads count while another takes: nothing is lost or counted twice.
    RefusalCounter c(50, 64, {});
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t)
      threads.emplace_back([&c] {
        for (uint32_t i = 0; i < 20000; ++i)
          c.count(Reason::connections, asio::ip::address(asio::ip::address_v4(0x0a000000u + i % 100)));
      });
    uint64_t total = 0;
    const auto add = [&] {
      for (const auto& g : c.take()) total += g.count;
    };
    for (int i = 0; i < 200; ++i) add();
    for (auto& t : threads) t.join();
    add();
    CHECK(total == 80000);
  }
  for (size_t i = 0; i < kRefusals; ++i) CHECK(refusal_of(kRefusalNames[i]) == static_cast<Reason>(i));
  CHECK(!refusal_of("other"));
  for (int bad = 0; bad < 2; ++bad) {
    bool thrown = false;
    try {
      bad ? RefusalCounter(1, 0, {}) : RefusalCounter(1, 64, {"10.0.0.0"});
    } catch (const std::invalid_argument&) {
      thrown = true;
    }
    CHECK(thrown);
  }
  std::fprintf(stderr, "refusals: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
