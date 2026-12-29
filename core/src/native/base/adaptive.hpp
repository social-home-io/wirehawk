// wirehawk core: an engine whose loops are served by as many threads as the load asks for.
#pragma once

#include <asio.hpp>

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

#include "base/carrier.hpp"
#include "base/cpu_clock.hpp"
#include "base/scaling.hpp"

namespace wh {

// Threads that run Python code, and how many of them can at the same time (1, but on a free-threaded build).
struct PythonThreads {
  std::vector<CpuClock> clocks;
  size_t at_once = 1;
};

// The threads of an Engine and what decides which of them serve its loops: every IoScaling::kTick,
// on the engine's first loop, it looks at the CPU time of the threads. Nothing of it costs a request anything.
class Adaptive {
 public:
  using Loops = std::vector<std::unique_ptr<IoThread>>;
  // Between `least` and `most` threads for `loops`; all `most` are started, and sleep until they are needed.
  Adaptive(const Engine* engine, Loops& loops, size_t least, size_t most);

  // The calling thread is one of them.
  bool mine() const noexcept;
  // Once the loops are stopped: ends the threads, and waits for all but the calling one.
  void end();
  void abandon();

  void count_python(std::vector<PythonThreads> threads);
  void add_python(const CpuClock& thread);
  size_t python_threads();
  // Any thread. As of the last look.
  IoScaling::Stats stats() const noexcept;

 private:
  friend struct EngineTest;
  void wait(Clock::duration time);
  // The time until the next one.
  Clock::duration look();
  double python(double elapsed);
  size_t index(const Carrier* carrier) const noexcept;

  const Engine* const engine_;
  Loops& loops_;
  asio::steady_timer timer_;
  // Those of the loop that runs look().
  IoScaling rule_;
  IoScaling::Sample sample_;
  Clock::time_point looked_ = Clock::now();
  std::vector<std::chrono::nanoseconds> cpu_, busy_;  // at the last look
  std::mutex python_mu_;
  std::vector<PythonThreads> python_;                 // under python_mu_
  std::vector<std::chrono::nanoseconds> python_cpu_;  // under python_mu_
  std::atomic<size_t> active_, grown_{0}, shrunk_{0};
  std::vector<std::unique_ptr<Carrier>> carriers_;  // last: their threads end before the rest goes
};

}  // namespace wh
