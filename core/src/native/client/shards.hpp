// wirehawk core: the pools of a client, one per I/O thread, seen as one.
#pragma once

#include <memory>
#include <vector>

#include "client/pool.hpp"

namespace wh {

// The shards of a PoolGroup, for the choice that needs nothing but their load.
class PoolShards {
 public:
  // Not empty.
  explicit PoolShards(std::vector<std::shared_ptr<Pool>> pools) : pools_(std::move(pools)) {}

  // The first shard below `spill`, else the least loaded one. -1: a connection limit is reached somewhere,
  // so it matters where the host has a connection (PoolGroup.pick() decides).
  int pick(uint32_t spill, bool limited) const;

 private:
  const std::vector<std::shared_ptr<Pool>> pools_;
};

}  // namespace wh
