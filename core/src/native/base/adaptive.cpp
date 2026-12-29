#include "base/adaptive.hpp"

#include <algorithm>
#include <new>

namespace wh {

namespace {
constexpr auto kIdleTick = std::chrono::seconds(1);

std::chrono::nanoseconds total(const PythonThreads& group) {
  std::chrono::nanoseconds sum{};
  for (const auto& clock : group.clocks) sum += clock.now().value_or(std::chrono::nanoseconds());
  return sum;
}
// The part of `elapsed` (in seconds) since the last look, which was at `last`.
double part(std::chrono::nanoseconds now, std::chrono::nanoseconds& last, double elapsed) {
  const double used = std::chrono::duration<double>(now - std::exchange(last, now)).count();
  return std::clamp(used / elapsed, 0.0, 1.0);  // a thread that ended took its time with it
}
}  // namespace

Adaptive::Adaptive(const Engine* engine, Loops& loops, size_t least, size_t most)
    : engine_(engine),
      loops_(loops),
      timer_(loops.front()->context()),
      rule_(least, most),
      cpu_(most),
      busy_(loops.size()),
      active_(least) {
  sample_.carriers.resize(most);
  sample_.loops.resize(loops.size());
  for (size_t i = 0; i < most; ++i) carriers_.push_back(std::make_unique<Carrier>(engine, loops.size()));
  for (size_t i = 0; i < loops.size(); ++i) carriers_[i % least]->take_first(*loops[i]);
  wait(IoScaling::kTick);  // while no thread runs yet
  for (auto& c : carriers_) c->start();
}

bool Adaptive::mine() const noexcept {
  const auto* carrier = Carrier::current();
  return carrier && carrier->engine() == engine_;
}

void Adaptive::end() {
  for (auto& c : carriers_) c->quit();
  for (auto& c : carriers_) c->join();
}

void Adaptive::abandon() {
  for (auto& c : carriers_) c->abandon();
}

void Adaptive::count_python(std::vector<PythonThreads> threads) {
  std::vector<std::chrono::nanoseconds> cpu;
  cpu.reserve(threads.size());
  for (const auto& group : threads) cpu.push_back(total(group));
  std::lock_guard lk(python_mu_);
  python_.swap(threads);
  python_cpu_.swap(cpu);
}

void Adaptive::add_python(const CpuClock& thread) {
  std::lock_guard lk(python_mu_);
  if (python_.empty()) return;
  python_.back().clocks.push_back(thread);
  python_cpu_.back() += thread.now().value_or(std::chrono::nanoseconds());  // only from now on
}

size_t Adaptive::python_threads() {
  std::lock_guard lk(python_mu_);
  size_t n = 0;
  for (const auto& group : python_) n += group.clocks.size();
  return n;
}

IoScaling::Stats Adaptive::stats() const noexcept {
  return {.active = active_.load(std::memory_order_relaxed),
          .grown = grown_.load(std::memory_order_relaxed),
          .shrunk = shrunk_.load(std::memory_order_relaxed)};
}

void Adaptive::wait(Clock::duration time) {
  timer_.expires_after(time);
  timer_.async_wait([this](const asio::error_code& ec) {
    if (ec) return;
    Clock::duration next = IoScaling::kTick;
    try {
      next = look();
    } catch (const std::bad_alloc&) {  // the next one may have the memory
    }
    wait(next);
  });
}

size_t Adaptive::index(const Carrier* carrier) const noexcept {
  size_t i = 0;
  while (i < carriers_.size() && carriers_[i].get() != carrier) ++i;
  return i;
}

double Adaptive::python(double elapsed) {
  double most = 0;
  std::lock_guard lk(python_mu_);
  for (size_t i = 0; i < python_.size(); ++i)
    most = std::max(most, part(total(python_[i]), python_cpu_[i], elapsed * static_cast<double>(python_[i].at_once)));
  return most;
}

Clock::duration Adaptive::look() {
  // Never a second move of a loop that is on its way: this look covers the time of the next one, too.
  for (size_t i = 0; i < loops_.size(); ++i) {
    sample_.loops[i].carrier = index(loops_[i]->carrier());
    if (loops_[i]->moving() || sample_.loops[i].carrier == carriers_.size()) return IoScaling::kTick;
  }
  const auto now = Clock::now();
  const double elapsed = std::chrono::duration<double>(now - std::exchange(looked_, now)).count();
  if (elapsed <= 0) return IoScaling::kTick;
  for (size_t i = 0; i < carriers_.size(); ++i) sample_.carriers[i] = part(carriers_[i]->cpu(), cpu_[i], elapsed);
  for (size_t i = 0; i < loops_.size(); ++i) sample_.loops[i].load = part(loops_[i]->busy(), busy_[i], elapsed);
  sample_.python = python(elapsed);
  for (const auto& m : rule_.tick(sample_, now))
    carriers_[sample_.loops[m.loop].carrier]->hand_over(*loops_[m.loop], *carriers_[m.to]);
  active_.store(rule_.stats().active, std::memory_order_relaxed);
  grown_.store(rule_.stats().grown, std::memory_order_relaxed);
  shrunk_.store(rule_.stats().shrunk, std::memory_order_relaxed);
  return rule_.idle(sample_) ? Clock::duration(kIdleTick) : Clock::duration(IoScaling::kTick);
}

}  // namespace wh
