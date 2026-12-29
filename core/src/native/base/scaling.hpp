// wirehawk core: how many threads serve the loops of an engine. The rule alone, without clocks and threads.
#pragma once

#include <cstddef>
#include <vector>

#include "base/common.hpp"

namespace wh {

// More threads help only while the I/O side is what a server waits for. Behind a busy Python they
// cost: spread over more of them, each one sleeps more often, and Python pays to wake it for nearly
// each response. So a thread is added when one that serves several loops is busy and Python is not,
// and one goes when two have little to do, or when Python has become the limit.
class IoScaling {
 public:
  struct Loop {
    size_t carrier = 0;  // who serves it
    double load = 0;     // the part of the time that it was busy, 0 to 1
  };
  struct Sample {
    std::vector<double> carriers;  // of each thread: CPU time per time, 0 to 1
    std::vector<Loop> loops;
    double python = 0;  // CPU time per time of the threads that run Python code; 1: it can do no more
  };
  struct Move {
    size_t loop;
    size_t to;
  };
  struct Stats {
    size_t active = 0;
    size_t grown = 0;
    size_t shrunk = 0;
  };

  static constexpr auto kTick = std::chrono::milliseconds(100);
  static constexpr double kBusy = 0.85;        // of a thread: it is the limit
  static constexpr double kIdle = 0.5;         // two together: one can do it. Alone: it has room for a loop
  static constexpr double kPythonRoom = 0.8;   // up to here Python can take more
  static constexpr double kPythonFull = 0.95;  // from here it is the limit
  static constexpr double kMerge = 1.2;        // two together, behind a full Python: they do less for it as one
  static constexpr int kGrowTicks = 3;
  static constexpr int kShrinkTicks = 20;
  static constexpr auto kDwell = std::chrono::seconds(1);      // between two changes, except to grow again
  static constexpr auto kReversal = std::chrono::seconds(10);  // a change back within this time was a mistake
  static constexpr auto kMaxHold = std::chrono::seconds(60);
  static constexpr auto kForget = std::chrono::minutes(5);

  // Between `least` and `most` of the threads serve the loops.
  IoScaling(size_t least, size_t most) : least_(least), most_(most) {}

  // Once per kTick. What to move now; empty, most of the time.
  std::vector<Move> tick(const Sample& sample, Clock::time_point now);
  // Nothing to do, and nothing to give up: the next look may come later.
  bool idle(const Sample& sample) const;
  const Stats& stats() const noexcept { return stats_; }

 private:
  enum class Change { none, grow, shrink };
  bool may(Change change, Clock::time_point now) const;
  void changed(Change change, Clock::time_point now);

  const size_t least_, most_;
  int hot_ = 0, calm_ = 0;
  Change last_ = Change::none;
  Clock::time_point at_{};
  Clock::duration hold_ = kDwell;
  Stats stats_;
};

}  // namespace wh
