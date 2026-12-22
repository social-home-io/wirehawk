// seconds_to_duration(): any configured number of seconds is a duration
// ngtcp2 can work with, never an out-of-range cast.
#include <cstdio>
#include <limits>

#include "http3/quic_util.hpp"

using namespace wh;

static int g_failures = 0;
static void check(int line, double seconds, ngtcp2_duration want) {
  // volatile: convert at run time, as for a configured value.
  volatile double s = seconds;
  ngtcp2_duration got = h3::seconds_to_duration(s);
  if (got == want) return;
  ++g_failures;
  std::fprintf(stderr, "FAIL %s:%d: %g s is %llu ns, not %llu\n", __FILE__, line, seconds,
               static_cast<unsigned long long>(got), static_cast<unsigned long long>(want));
}
#define CHECK_NS(seconds, want) check(__LINE__, seconds, want)

int main() {
  using Limits = std::numeric_limits<double>;
  constexpr double kTenYears = 10.0 * 365 * 24 * 3600;
  constexpr ngtcp2_duration kTenYearsNs = 10ULL * 365 * 24 * 3600 * NGTCP2_SECONDS;

  // Off.
  for (double s : {0.0, -0.0, -Limits::denorm_min(), -1.0, -1e300, -Limits::infinity(), Limits::quiet_NaN()})
    CHECK_NS(s, 0);

  // Ordinary values, to the nanosecond.
  CHECK_NS(30, 30 * NGTCP2_SECONDS);
  CHECK_NS(0.5, 500 * NGTCP2_MILLISECONDS);
  CHECK_NS(1e-3, NGTCP2_MILLISECONDS);

  // Positive but below a nanosecond: not 0, which means "no timeout".
  for (double s : {1e-10, 1e-300, Limits::denorm_min()}) CHECK_NS(s, 1);

  // Ten years at most.
  CHECK_NS(kTenYears - 1, kTenYearsNs - NGTCP2_SECONDS);
  for (double s : {kTenYears, kTenYears + 1, 1e9, 1.8e10, 1.9e10, 1e300, Limits::max(), Limits::infinity()})
    CHECK_NS(s, kTenYearsNs);

  std::fprintf(stderr, "quic duration: %d failure(s)\n", g_failures);
  return g_failures ? 1 : 0;
}
