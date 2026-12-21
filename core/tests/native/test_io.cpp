#include <chrono>
#include <cstdio>

#include "base/io.hpp"

int main() {
  wh::SyncSlot<int> slot;
  slot.set(1);
  slot.set(2);
  if (!slot.wait_for(std::chrono::milliseconds(100)) || slot.take() != 1) {
    std::fprintf(stderr, "SyncSlot did not retain the first completion\n");
    return 1;
  }
  return 0;
}
