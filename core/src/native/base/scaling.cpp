#include "base/scaling.hpp"

#include <algorithm>
#include <numeric>

namespace wh {

namespace {
struct View {
  std::vector<size_t> count;   // loops of each thread
  std::vector<double> load;    // and their load
  std::vector<size_t> active;  // threads with loops, the least busy first
};

View look(const IoScaling::Sample& s) {
  View v;
  v.count.resize(s.carriers.size());
  v.load.resize(s.carriers.size());
  for (const auto& l : s.loops) {
    ++v.count[l.carrier];
    v.load[l.carrier] += l.load;
  }
  for (size_t i = 0; i < s.carriers.size(); ++i)
    if (v.count[i]) v.active.push_back(i);
  std::ranges::stable_sort(v.active, {}, [&](size_t i) { return s.carriers[i]; });
  return v;
}
}  // namespace

bool IoScaling::may(Change change, Clock::time_point now) const {
  if (last_ == Change::none || (change == Change::grow && last_ == Change::grow)) return true;
  return now - at_ >= (change == last_ ? Clock::duration(kDwell) : hold_);
}

void IoScaling::changed(Change change, Clock::time_point now) {
  if (last_ != Change::none && change != last_ && now - at_ < std::max<Clock::duration>(kReversal, 2 * hold_)) {
    hold_ = std::min<Clock::duration>(hold_ * 2, kMaxHold);
  } else if (now - at_ >= kForget) {
    hold_ = kDwell;
  }
  last_ = change;
  at_ = now;
  hot_ = calm_ = 0;
  ++(change == Change::grow ? stats_.grown : stats_.shrunk);
}

bool IoScaling::idle(const Sample& s) const {
  return stats_.active <= least_ && std::ranges::all_of(s.carriers, [](double u) { return u < 0.05; });
}

std::vector<IoScaling::Move> IoScaling::tick(const Sample& s, Clock::time_point now) {
  View v = look(s);
  stats_.active = v.active.size();
  std::vector<Move> moves;
  if (v.active.empty()) return moves;
  std::vector<size_t> at(s.loops.size());
  for (size_t i = 0; i < at.size(); ++i) at[i] = s.loops[i].carrier;
  auto move = [&](size_t loop, size_t to) {
    --v.count[at[loop]];
    v.load[at[loop]] -= s.loops[loop].load;
    at[loop] = to;
    ++v.count[to];
    v.load[to] += s.loops[loop].load;
    moves.push_back({loop, to});
  };
  // The busiest loop of the busiest thread that has more than one; loops.size() if there is none.
  auto heaviest = [&](size_t not_from) {
    size_t from = s.carriers.size(), best = at.size();
    for (size_t c : v.active)
      if (c != not_from && v.count[c] > 1 && (from == s.carriers.size() || v.load[c] >= v.load[from])) from = c;
    for (size_t i = 0; i < at.size(); ++i)
      if (at[i] == from && (best == at.size() || s.loops[i].load > s.loops[best].load)) best = i;
    return best;
  };

  size_t hot = s.carriers.size();
  for (size_t c : v.active)
    if (v.count[c] > 1 && s.carriers[c] >= kBusy) hot = c;
  const size_t calmest = v.active.front();
  // No more threads if one of these has time for a loop of the busy one, and doesn't get too busy itself.
  size_t spare = at.size();
  for (size_t i = 0; i < at.size(); ++i)
    if (at[i] == hot && (spare == at.size() || s.loops[i].load < s.loops[spare].load)) spare = i;
  const bool room =
      hot < s.carriers.size() && s.carriers[calmest] < kIdle && s.carriers[calmest] + s.loops[spare].load < kBusy;
  const bool grow = hot < s.carriers.size() && !room && v.active.size() < most_ && s.python <= kPythonRoom;
  hot_ = room || grow ? hot_ + 1 : 0;
  if (hot_ >= kGrowTicks) {
    if (room) {
      move(spare, calmest);
      hot_ = 0;
      return moves;
    }
    if (may(Change::grow, now)) {
      size_t to = 0;
      while (v.count[to]) ++to;
      const double share =
          std::accumulate(v.load.begin(), v.load.end(), 0.0) / static_cast<double>(v.active.size() + 1);
      for (;;) {
        const size_t loop = heaviest(to);
        if (loop == at.size() || (v.count[to] && v.load[to] + s.loops[loop].load > share * 1.1)) break;
        move(loop, to);
      }
      changed(Change::grow, now);
      ++stats_.active;
      return moves;
    }
  }

  if (v.active.size() > least_) {
    const double two = s.carriers[v.active[0]] + s.carriers[v.active[1]];
    calm_ = two <= kIdle || (s.python >= kPythonFull && two <= kMerge) ? calm_ + 1 : 0;
    if (calm_ >= kShrinkTicks && may(Change::shrink, now)) {
      for (size_t i = 0; i < at.size(); ++i) {
        if (at[i] != calmest) continue;
        // Each to whoever has the least by now.
        move(i, *std::min_element(v.active.begin() + 1, v.active.end(), [&](size_t a, size_t b) {
               return v.load[a] != v.load[b] ? v.load[a] < v.load[b] : v.count[a] < v.count[b];
             }));
      }
      changed(Change::shrink, now);
      --stats_.active;
    }
  } else {
    calm_ = 0;
  }
  return moves;
}

}  // namespace wh
