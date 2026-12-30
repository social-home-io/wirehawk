// AcceptFailures: what is counted, and how often it is reported.
#include <cstdio>
#include <new>
#include <utility>
#include <vector>

#include "server/accept_failures.hpp"

using namespace wh;

static int g_failures = 0;
#define CHECK(c)                                                        \
  do {                                                                  \
    if (!(c)) {                                                         \
      ++g_failures;                                                     \
      std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
    }                                                                   \
  } while (0)

int main() {
  using std::chrono::milliseconds;
  using Reports = std::vector<std::pair<int, uint64_t>>;
  const AcceptFailures::Clock::time_point start{};
  {
    Reports got;
    AcceptFailures f([&](int code, uint64_t count) { got.emplace_back(code, count); });
    CHECK(f.total() == 0);
    f.failed(24, start);  // the first one is reported at once
    CHECK((got == Reports{{24, 1}}));
    f.failed(24, start + milliseconds(50));
    f.failed(23, start + AcceptFailures::kInterval - milliseconds(1));
    CHECK(got.size() == 1);
    f.failed(12, start + AcceptFailures::kInterval);
    CHECK((got == Reports{{24, 1}, {12, 3}}));  // with those in between
    f.failed(24, start + AcceptFailures::kInterval + milliseconds(1));
    CHECK(got.size() == 2);
    f.failed(24, start + 5 * AcceptFailures::kInterval);
    CHECK((got.back() == std::pair<int, uint64_t>{24, 2}));
    CHECK(f.total() == 6);
  }
  {
    AcceptFailures f(nullptr);  // nobody listens
    f.failed(24);
    f.failed(24);
    CHECK(f.total() == 2);
  }
  {
    AcceptFailures f([](int, uint64_t) { throw std::bad_alloc(); });
    bool thrown = false;
    try {
      f.failed(24, start);
    } catch (const std::bad_alloc&) {
      thrown = true;
    }
    CHECK(thrown && f.total() == 1);  // the lock is free again
  }
  std::printf("%s\n", g_failures ? "FAILED" : "test_accept_failures: ok");
  return g_failures ? 1 : 0;
}
