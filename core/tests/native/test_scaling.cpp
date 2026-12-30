// IoScaling: when an I/O thread is added and when one goes. The rule alone, with made-up measurements.
#include <algorithm>
#include <cstdio>

#include "base/scaling.hpp"
#include "test_h2_common.hpp"

using namespace wh;
using namespace std::chrono_literals;

namespace {

// Loops with a load each, on threads that are as busy as their loops.
struct Model {
  std::vector<double> load;
  std::vector<size_t> at;
  size_t most;
  double python = 0;
  IoScaling rule;
  Clock::time_point now = Clock::now();

  Model(size_t loops, size_t least, size_t threads, double each)
      : load(loops, each), at(loops), most(threads), rule(least, threads) {
    for (size_t i = 0; i < loops; ++i) at[i] = i % least;
  }
  IoScaling::Sample sample() const {
    IoScaling::Sample s;
    s.carriers.resize(most);
    for (size_t i = 0; i < load.size(); ++i) s.carriers[at[i]] += load[i];
    for (size_t i = 0; i < load.size(); ++i) {
      const double of = std::max(1.0, s.carriers[at[i]]);  // a full thread shares its time out
      s.loops.push_back({.carrier = at[i], .load = load[i] / of});
    }
    for (auto& c : s.carriers) c = std::min(c, 1.0);
    s.python = python;
    return s;
  }
  // Returns how many loops moved.
  size_t run(Clock::duration time) {
    size_t moved = 0;
    for (const auto end = now + time; now < end; now += IoScaling::kTick)
      for (const auto& m : rule.tick(sample(), now)) {
        CHECK(m.loop < at.size() && m.to < most && at[m.loop] != m.to);
        at[m.loop] = m.to;
        ++moved;
      }
    return moved;
  }
  size_t active() const {
    std::vector<size_t> all = at;
    std::ranges::sort(all);
    return static_cast<size_t>(std::ranges::unique(all).begin() - all.begin());
  }
};

void grows_and_shrinks() {
  Model m(8, 2, 8, 0.0);
  CHECK_EQ(m.run(10s), 0U);
  CHECK_EQ(m.active(), 2U);
  m.load.assign(8, 0.9);
  m.run(200ms);
  CHECK_EQ(m.active(), 2U);  // two looks may be chance
  m.run(1800ms);
  CHECK_EQ(m.active(), 8U);  // all of them within two seconds
  CHECK_EQ(m.rule.stats().active, 8U);
  CHECK_EQ(m.run(30s), 0U);
  m.load.assign(8, 0.05);
  m.run(60s);
  CHECK_EQ(m.active(), 2U);
  CHECK_EQ(m.rule.stats().shrunk, 6U);
  CHECK(!m.rule.idle(m.sample()));  // 0.2 each
  m.load.assign(8, 0.001);
  CHECK(m.rule.idle(m.sample()));
  CHECK_EQ(m.run(10s), 0U);
}

void stops_at_what_is_needed() {
  Model m(8, 2, 8, 0.3);  // 2.4 threads of work
  m.run(20s);
  CHECK(m.active() >= 3 && m.active() <= 4);
  CHECK_EQ(m.run(60s), 0U);
}

void not_behind_python() {
  Model m(8, 2, 8, 0.5);
  m.python = 0.97;
  m.run(20s);
  CHECK_EQ(m.active(), 2U);
  // It has become the limit: threads that have little to do for it go again.
  m.python = 0.1;
  m.run(20s);
  CHECK(m.active() > 3);
  m.python = 1.0;
  m.load.assign(8, 0.15);
  m.run(120s);
  CHECK_EQ(m.active(), 2U);
}

void one_busy_connection() {
  // Nothing helps it but to have the thread for itself.
  Model m(4, 2, 4, 0.0);
  m.load[0] = 1.0;
  m.run(20s);
  CHECK_EQ(m.active(), 2U);
  CHECK_EQ(std::ranges::count(m.at, m.at[0]), 1);
  CHECK_EQ(m.run(60s), 0U);
}

void no_swinging() {
  // A load that comes and goes: ever fewer changes.
  Model m(4, 2, 4, 0.0);
  size_t last = 0;
  for (int i = 0; i < 30; ++i) {
    m.load.assign(4, 0.9);
    m.run(3s);
    m.load.assign(4, 0.0);
    m.run(3s);
    if (i == 19) last = m.rule.stats().shrunk;
  }
  CHECK(m.rule.stats().shrunk - last <= 4);
}

void range() {
  Model one(4, 1, 1, 0.9);
  CHECK_EQ(one.run(10s), 0U);
  Model fixed(4, 4, 4, 0.0);
  CHECK_EQ(fixed.run(30s), 0U);
  Model from_one(2, 1, 2, 0.9);
  from_one.run(1s);
  CHECK_EQ(from_one.active(), 2U);
}

}  // namespace

int main() {
  grows_and_shrinks();
  stops_at_what_is_needed();
  not_behind_python();
  one_busy_connection();
  no_swinging();
  range();
  std::printf("%d checks, %d failures\n", test::g_checks.load(), test::g_failures.load());
  return test::g_failures ? 1 : 0;
}
