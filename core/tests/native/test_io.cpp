#include <barrier>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <latch>
#include <thread>
#include <vector>

#include "base/io.hpp"

int main() {
  using namespace std::chrono_literals;

  wh::SyncSlot<int> slot;
  slot.set(1);
  slot.set(2);
  if (!slot.wait_for(100ms) || slot.take() != 1) {
    std::fprintf(stderr, "SyncSlot did not retain the first completion\n");
    return 1;
  }

  wh::SyncSlot<int> pending;
  std::latch ready(1);
  auto waiter = std::async(std::launch::async, [&] {
    ready.count_down();
    return pending.wait();
  });
  ready.wait();
  pending.set(42);
  if (waiter.wait_for(5s) != std::future_status::ready) {
    std::fprintf(stderr, "SyncSlot did not wake the waiter\n");
    std::abort();  // Destroying the future would wait indefinitely.
  }
  if (waiter.get() != 42) return 1;

  // Count assignments under the slot's lock, even if all writers finish
  // before the reader runs.
  struct Result {
    int id = 0;
    int assignments = 0;
    Result() = default;
    explicit Result(int writer) : id(writer) {}
    Result(const Result&) = default;
    Result& operator=(const Result& other) {
      id = other.id;
      ++assignments;
      return *this;
    }
  };
  wh::SyncSlot<Result> race;
  constexpr int writers = 8;
  std::barrier start(writers);
  std::vector<std::jthread> threads;
  for (int i = 1; i <= writers; ++i) {
    threads.emplace_back([&, i] {
      start.arrive_and_wait();
      race.set(Result{i});
    });
  }
  for (auto& thread : threads) thread.join();
  const auto result = race.take();
  if (result.id < 1 || result.id > writers || result.assignments != 1) {
    std::fprintf(stderr, "SyncSlot changed the first concurrent completion\n");
    return 1;
  }
  return 0;
}
