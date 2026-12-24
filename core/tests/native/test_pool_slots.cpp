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
constexpr auto none = Shortage::none, opens = Shortage::opens, evicts = Shortage::evicts, waits = Shortage::waits, streams = Shortage::streams;

void test_without_limits() {
  auto s = std::make_shared<PoolSlots>(0, 0);
  CHECK(!s->take(A, true, maybe));
  s->connections(A.key(), 1, 1);
  CHECK(!s->tight() && s->shortage(A) == none);
}

void test_one_connection_each() {
  auto s = std::make_shared<PoolSlots>(2, 0);
  auto first = s->take(A, true, maybe);
  CHECK(!s->tight() && s->shortage(A) == opens && s->shortage(B) == opens);
  auto second = s->take(B, false, never);
  CHECK(s->tight() && s->shortage(A) == waits && s->shortage(B) == waits);
  second = s->take(B, true, never);  // the old one ends after the new one began
  CHECK(s->shortage(A) == streams);
  first.reset();
  CHECK(!s->tight() && s->shortage(A) == opens);
}

void test_the_limit_of_a_host_spares_the_others() {
  auto s = std::make_shared<PoolSlots>(2, 1);
  std::vector<std::shared_ptr<void>> uses;
  for (int i = 0; i < 5; ++i) uses.push_back(s->take(A, true, maybe));
  CHECK(s->shortage(A) == streams && s->shortage(B) == opens);
  auto other = s->take(B, false, maybe);
  CHECK(s->shortage(origin("c")) == waits);
  uses.clear();
  CHECK(s->shortage(A) == opens && s->shortage(B) == waits);
}

void test_shared_connections() {
  auto s = std::make_shared<PoolSlots>(0, 1);
  auto first = s->take(A, true, yes);
  auto second = s->take(A, true, yes);
  CHECK(s->shortage(A) == none);  // both get the connection being opened
  CHECK(s->shortage(A, true) == waits);
  s->connections(A.key(), 1, 3);
  CHECK(s->shortage(A) == none);
  s->connections(A.key(), 1, 2);
  CHECK(s->shortage(A) == streams);
  second.reset();
  CHECK(s->shortage(A) == none);  // at once, without another word from the pool
  first.reset();
  CHECK(!s->tight() && s->shortage(A) == none);  // an idle connection holds nothing
  s->connections(A.key(), 0, 0);
  CHECK(!s->tight() && s->shortage(A) == opens);
}

void test_a_connection_that_takes_no_more() {
  auto s = std::make_shared<PoolSlots>(2, 0);
  auto stream = s->take(A, true, yes);
  s->connections(A.key(), 1, 100);
  s->connections(A.key(), 1, 1);  // GOAWAY: it has its stream only
  CHECK(s->shortage(A) == opens);  // another one may be opened
  auto next = s->take(A, false, yes);
  CHECK(s->shortage(B) == waits);
  next.reset();
  CHECK(s->shortage(B) == opens);
}

void test_requests_of_both_kinds() {
  auto s = std::make_shared<PoolSlots>(0, 2);
  auto alone = s->take(A, false, never);
  auto shared = s->take(A, false, yes);
  s->connections(A.key(), 1, 100);
  CHECK(s->shortage(A) == none && s->shortage(A, true) == waits);
  shared.reset();
  CHECK(s->shortage(A, true) == opens);
}

// They count for the limit of the pool until another origin takes their place.
void test_idle_connections() {
  auto s = std::make_shared<PoolSlots>(2, 0);
  s->connections(A.key(), 0, 0, 1);
  CHECK(!s->tight() && s->shortage(A) == none && s->shortage(B) == opens);
  s->connections(B.key(), 1, 100);
  CHECK(s->tight());
  CHECK(s->shortage(A) == none && s->shortage(B) == none);  // they have one
  CHECK(s->shortage(origin("c")) == evicts);
  CHECK(s->shortage(A, true) == evicts);  // it shares none
  auto use = s->take(A, false, maybe);  // on the idle one
  CHECK(s->shortage(A) == evicts && s->shortage(origin("c")) == evicts);
  auto more = s->take(A, false, maybe);  // in place of the one to B
  CHECK(s->shortage(A) == waits && s->shortage(origin("c")) == waits);
  s->connections(B.key(), 0, 0);
  s->connections(A.key(), 0, 0, 2);
  use.reset();
  CHECK(s->shortage(A) == none && s->shortage(B) == evicts);
  more.reset();
  s->connections(A.key(), 0, 0);
  CHECK(!s->tight() && s->shortage(B) == opens);
}

// A dial for HTTP/2 goes on while the old HTTP/1.1 connections close.
void test_a_dial_is_still_expected_to_be_shared() {
  auto s = std::make_shared<PoolSlots>(1, 0);
  auto first = s->take(A, false, yes);
  s->connections(A.key(), 0, 0, 1);
  s->connections(A.key(), 0, 0, 0);
  CHECK(s->shortage(A) == none && s->shortage(B) == waits);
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
        if (i % 5 == 0) s->connections(o.key(), i % 2, i % 4, i % 3);
        (void)s->shortage(o);
      }
    });
  for (auto& t : threads) t.join();
  s->connections(A.key(), 0, 0);
  s->connections(B.key(), 0, 0);
  CHECK(!s->tight());
  auto one = s->take(A, false, maybe);
  CHECK(!s->tight());
}
}  // namespace

int main() {
  test_without_limits();
  test_one_connection_each();
  test_the_limit_of_a_host_spares_the_others();
  test_shared_connections();
  test_a_connection_that_takes_no_more();
  test_requests_of_both_kinds();
  test_idle_connections();
  test_a_dial_is_still_expected_to_be_shared();
  test_threads();
  std::printf("test_pool_slots: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
