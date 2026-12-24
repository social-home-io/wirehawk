// PoolSlots: which requests a pool's connection limits hold up.
#include <cstdio>
#include <memory>
#include <thread>
#include <vector>

#include "client/slots.hpp"

using namespace wh;

static int g_failures = 0;
static void check(int line, bool ok) {
  if (ok) return;
  ++g_failures;
  std::fprintf(stderr, "FAIL %s:%d\n", __FILE__, line);
}
#define CHECK(x) check(__LINE__, (x))

namespace {
Origin origin(const char* host) {
  Origin o;
  o.scheme = "https";
  o.host = host;
  o.port = 443;
  return o;
}
const Origin A = origin("a"), B = origin("b");
constexpr auto never = Sharing::never, maybe = Sharing::maybe, yes = Sharing::yes;
constexpr auto none = Shortage::none, waits = Shortage::waits, streams = Shortage::streams;

void test_without_limits() {
  auto s = std::make_shared<PoolSlots>(0, 0);
  CHECK(!s->take(A, true, maybe));
  s->multiplexed(A.key(), 1, 1);
  CHECK(!s->crowded() && s->shortage(A) == none);
}

void test_one_connection_each() {
  auto s = std::make_shared<PoolSlots>(2, 0);
  auto first = s->take(A, true, maybe);
  CHECK(!s->crowded());
  auto second = s->take(B, false, never);
  CHECK(s->crowded() && s->shortage(A) == waits && s->shortage(B) == waits);
  second = s->take(B, true, never);  // the old one ends after the new one began
  CHECK(s->shortage(A) == streams);
  first.reset();
  CHECK(!s->crowded() && s->shortage(A) == none);
}

void test_the_limit_of_a_host_spares_the_others() {
  auto s = std::make_shared<PoolSlots>(2, 1);
  std::vector<std::shared_ptr<void>> uses;
  for (int i = 0; i < 5; ++i) uses.push_back(s->take(A, true, maybe));
  CHECK(s->shortage(A) == streams && s->shortage(B) == none);
  auto other = s->take(B, false, maybe);
  CHECK(s->shortage(origin("c")) == waits);
  uses.clear();
  CHECK(s->shortage(A) == none && s->shortage(B) == waits);
}

void test_shared_connections() {
  auto s = std::make_shared<PoolSlots>(0, 1);
  auto first = s->take(A, true, yes);
  auto second = s->take(A, true, yes);
  CHECK(s->shortage(A) == none);  // both get the connection being opened
  CHECK(s->shortage(A, true) == waits);
  s->multiplexed(A.key(), 1, 3);
  CHECK(s->shortage(A) == none);
  s->multiplexed(A.key(), 1, 2);
  CHECK(s->shortage(A) == streams);
  second.reset();
  CHECK(s->shortage(A) == none);  // at once, without another word from the pool
  first.reset();
  CHECK(!s->crowded());  // an idle connection holds nothing
  s->multiplexed(A.key(), 0, 0);
  CHECK(!s->crowded());
}

void test_a_connection_that_takes_no_more() {
  auto s = std::make_shared<PoolSlots>(2, 0);
  auto stream = s->take(A, true, yes);
  s->multiplexed(A.key(), 1, 100);
  s->multiplexed(A.key(), 1, 1);  // GOAWAY: it has its stream only
  CHECK(s->shortage(A) == none);  // another one may be opened
  auto next = s->take(A, false, yes);
  CHECK(s->shortage(B) == waits);
  next.reset();
  CHECK(s->shortage(B) == none);
}

void test_requests_of_both_kinds() {
  auto s = std::make_shared<PoolSlots>(0, 2);
  auto alone = s->take(A, false, never);
  auto shared = s->take(A, false, yes);
  s->multiplexed(A.key(), 1, 100);
  CHECK(s->shortage(A) == none && s->shortage(A, true) == waits);
  shared.reset();
  CHECK(s->shortage(A, true) == none);
}

// Whatever the order, nothing stays behind.
void test_threads() {
  auto s = std::make_shared<PoolSlots>(4, 2);
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t)
    threads.emplace_back([&, t] {
      const Origin& o = t % 2 ? A : B;
      for (int i = 0; i < 20000; ++i) {
        auto use = s->take(o, i % 3 == 0, static_cast<Sharing>(i % 3));
        if (i % 5 == 0) s->multiplexed(o.key(), i % 2, i % 4);
        (void)s->shortage(o);
      }
    });
  for (auto& t : threads) t.join();
  s->multiplexed(A.key(), 0, 0);
  s->multiplexed(B.key(), 0, 0);
  CHECK(!s->crowded());
  auto one = s->take(A, false, maybe);
  CHECK(!s->crowded());
}
}  // namespace

int main() {
  test_without_limits();
  test_one_connection_each();
  test_the_limit_of_a_host_spares_the_others();
  test_shared_connections();
  test_a_connection_that_takes_no_more();
  test_requests_of_both_kinds();
  test_threads();
  std::printf("test_pool_slots: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
