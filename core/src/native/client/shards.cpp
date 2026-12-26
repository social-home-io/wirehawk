#include "client/shards.hpp"

namespace wh {

int PoolShards::pick(uint32_t spill, bool limited) const {
  if (limited)
    for (auto& p : pools_)
      if (p->slots().tight()) return -1;
  uint32_t least = pools_[0]->load();
  if (least < spill) return 0;
  size_t best = 0;
  for (size_t i = 1; i < pools_.size(); ++i)
    if (uint32_t load = pools_[i]->load(); load < least) least = load, best = i;
  return static_cast<int>(best);
}

}  // namespace wh
